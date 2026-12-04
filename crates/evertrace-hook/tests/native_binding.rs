use std::{
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    process::{Command, Stdio},
    thread,
};

use evertrace_capture::{
    CaptureRuntime, DeviceKeyStore, DurableSpool, RUNTIME_SNAPSHOT_VERSION, RecallCueGateMode,
    RecoveryGateMode, RuntimeSnapshot, SpoolLimits, decode_validated_record_body,
};
use evertrace_codex::binding::CODEX_EVERTRACE_TOOL_NAME;
use evertrace_domain::{
    evidence::{EvidenceSourceKind, ObservationRole, SourceLocalEvidence},
    ids::{ExecutionLaneId, PresentationAttemptId, RecoveryBundleId},
    recall::RecallCueSnapshot,
    repository::RecoveryRequestStatus,
    revision::RevisionId,
};
use evertrace_protocol::{
    command::Command as ProtocolCommand,
    dto::{ClientKind, MAX_FRAME_SIZE, PROTOCOL_VERSION},
    envelope::{ClientEnvelope, ServerEnvelope},
    error::{ErrorCode, WireError},
    frame::{read_frame_sync, write_frame_sync},
    handshake::HandshakeAck,
    response::{
        McpBindingIssuedResponse, RecoveryTerminalResponse, Response, ResponseEnvelope,
        SessionSourceObservedResponse,
    },
};

fn unique_root() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "evertrace-hook-native-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn stable_launcher_performs_native_pretooluse_uds_issue_and_exact_rewrite() {
    let root = unique_root();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let data = root.join("data");
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = data.join("runtime");
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = runtime.join("evertraced-v1.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();

    let snapshot = RuntimeSnapshot {
        snapshot_version: RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: data.join("keys"),
        cas_dir: data.join("cas"),
        spool_dir: data.join("spool"),
        main_high_watermark_bytes: 256 * 1024,
        main_low_watermark_bytes: 64 * 1024,
        max_main_files: 8,
        emergency_slots: 2,
        effective_config_hash: [1; 32],
        recovery_gate: RecoveryGateMode::Disabled,
        recovery_adapter_manifest_id: None,
        recovery_classifier_revision: 1,
        recovery_socket_path: socket.clone(),
        recovery_preflight_timeout_ms: 250,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
        recall_cue_adapter_manifest_id: None,
        recall_cues: Vec::new(),
    };
    assert!(snapshot.spool_limits().is_ok_and(|limits| limits
        == SpoolLimits {
            high_watermark_bytes: 256 * 1024,
            low_watermark_bytes: 64 * 1024,
            max_main_files: 8,
            emergency_slots: 2,
        }));
    let snapshot_path = RuntimeSnapshot::snapshot_path(&data);
    snapshot.publish(&snapshot_path).unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let ClientEnvelope::Handshake(handshake) =
            read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap()
        else {
            panic!("expected handshake")
        };
        assert_eq!(handshake.client_kind, ClientKind::Hook);
        write_frame_sync(
            &mut stream,
            &ServerEnvelope::HandshakeAck(HandshakeAck {
                protocol_version: PROTOCOL_VERSION,
                build_id: "s20-native-test".into(),
                max_frame: MAX_FRAME_SIZE as u32,
            }),
            MAX_FRAME_SIZE,
        )
        .unwrap();
        let ClientEnvelope::Command(command) =
            read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap()
        else {
            panic!("expected command")
        };
        let ProtocolCommand::IssueMcpBinding(issue) = command.command else {
            panic!("expected binding issue")
        };
        assert_eq!(issue.session_id, "session-native");
        assert_eq!(issue.agent_id.as_deref(), Some("agent-native"));
        assert_eq!(issue.original_input.workspace, "@active");
        assert_eq!(issue.original_input.input, "needle");
        assert_eq!(issue.original_input.refs, ["atom:a"]);
        write_frame_sync(
            &mut stream,
            &ServerEnvelope::Response(ResponseEnvelope {
                request_id: command.request_id,
                response: Response::McpBindingIssued(McpBindingIssuedResponse {
                    bound_workspace: "@bound:v1:01234567890123456789012345678901".into(),
                    expires_at_us: 1,
                }),
            }),
            MAX_FRAME_SIZE,
        )
        .unwrap();
    });

    let native = format!(
        "{{\"agent_id\":\"agent-native\",\"cwd\":\"/workspace/project\",\"hook_event_name\":\"PreToolUse\",\"model\":\"gpt-5\",\"permission_mode\":\"default\",\"session_id\":\"session-native\",\"tool_input\":{{\"action\":\"search\",\"workspace\":\"@active\",\"input\":\"needle\",\"refs\":[\"atom:a\"]}},\"tool_name\":\"{CODEX_EVERTRACE_TOOL_NAME}\",\"tool_use_id\":\"tool-native\",\"transcript_path\":null,\"turn_id\":\"turn-native\"}}"
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_evertrace-hook"))
        .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(native.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\",\"updatedInput\":{\"action\":\"search\",\"workspace\":\"@bound:v1:01234567890123456789012345678901\",\"input\":\"needle\",\"refs\":[\"atom:a\"]}}}"
    );
    server.join().unwrap();

    for unchanged in [
        native.replace(CODEX_EVERTRACE_TOOL_NAME, "mcp__other__evertrace"),
        native.clone(),
        native.replacen("{", "{\"unknown\":true,", 1),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_evertrace-hook"))
            .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(unchanged.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pi_hooks_bind_nested_codemode_skip_recall_cue_and_capture_pi_hook() {
    let raw_root = unique_root();
    fs::create_dir(&raw_root).unwrap();
    fs::set_permissions(&raw_root, fs::Permissions::from_mode(0o700)).unwrap();
    let root = fs::canonicalize(&raw_root).unwrap();
    let data = root.join("data");
    let runtime = data.join("runtime");
    let sessions = root.join("sessions");
    let project_sessions = sessions.join("--workspace-project--");
    for dir in [&data, &runtime, &sessions, &project_sessions] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let session_id = "019d0000-0000-7000-8000-000000000042";
    let transcript = project_sessions.join(format!("2026-12-04T08-00-00-000Z_{session_id}.jsonl"));
    fs::write(
        &transcript,
        format!(
            "{{\"type\":\"session\",\"version\":3,\"id\":\"{session_id}\",\
             \"timestamp\":\"2026-12-04T08:00:00.000Z\",\"cwd\":\"/workspace/project\"}}\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();
    let transcript_str = transcript.to_str().unwrap().to_owned();

    let socket = runtime.join("evertraced-v1.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();

    let cue = RecallCueSnapshot {
        session_id: session_id.into(),
        execution_lane_id: ExecutionLaneId::new_v7(),
        host_lane_key: "lane:pi".into(),
        adapter_manifest_id: "native-hook-v1-generation-1".into(),
        runtime_generation: 1,
        recall_need_hash: [8; 32],
        presentation_attempt_id: PresentationAttemptId::new_v7(),
        expires_at_us: i64::MAX,
        checksum: [0; 32],
    }
    .seal()
    .unwrap();
    let snapshot = RuntimeSnapshot {
        snapshot_version: RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: data.join("keys"),
        cas_dir: data.join("cas"),
        spool_dir: data.join("spool"),
        main_high_watermark_bytes: 256 * 1024,
        main_low_watermark_bytes: 64 * 1024,
        max_main_files: 8,
        emergency_slots: 2,
        effective_config_hash: [1; 32],
        recovery_gate: RecoveryGateMode::Disabled,
        recovery_adapter_manifest_id: None,
        recovery_classifier_revision: 1,
        recovery_socket_path: socket,
        recovery_preflight_timeout_ms: 250,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: RecallCueGateMode::Active,
        recall_cue_adapter_manifest_id: Some("native-hook-v1-generation-1".into()),
        recall_cues: vec![cue],
    };
    DeviceKeyStore::new(&snapshot.device_key_dir)
        .load_or_create()
        .unwrap();
    drop(CaptureRuntime::open(snapshot.clone()).unwrap());
    let snapshot_path = RuntimeSnapshot::snapshot_path(&data);
    snapshot.publish(&snapshot_path).unwrap();

    let expected_transcript = transcript_str.clone();
    let server = thread::spawn(move || {
        for expected in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let ClientEnvelope::Handshake(handshake) =
                read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap()
            else {
                panic!("expected handshake")
            };
            assert_eq!(handshake.client_kind, ClientKind::Hook);
            write_frame_sync(
                &mut stream,
                &ServerEnvelope::HandshakeAck(HandshakeAck {
                    protocol_version: PROTOCOL_VERSION,
                    build_id: "pi-hook-test".into(),
                    max_frame: MAX_FRAME_SIZE as u32,
                }),
                MAX_FRAME_SIZE,
            )
            .unwrap();
            let ClientEnvelope::Command(command) =
                read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap()
            else {
                panic!("expected command")
            };
            let response = match (expected, command.command) {
                (0 | 1 | 3, ProtocolCommand::ObserveSessionSource(observe)) => {
                    assert_eq!(observe.session_id, session_id);
                    assert_eq!(observe.transcript_path, expected_transcript);
                    Response::SessionSourceObserved(SessionSourceObservedResponse {
                        changed: expected == 0,
                    })
                }
                (2, ProtocolCommand::IssueMcpBinding(issue)) => {
                    assert_eq!(issue.session_id, session_id);
                    assert_eq!(issue.tool_use_id, "call_1/0");
                    assert_eq!(
                        issue.transcript_path.as_deref(),
                        Some(expected_transcript.as_str())
                    );
                    assert_eq!(issue.original_input.workspace, "@active");
                    Response::McpBindingIssued(McpBindingIssuedResponse {
                        bound_workspace: "@bound:v1:01234567890123456789012345678901".into(),
                        expires_at_us: 1,
                    })
                }
                (step, other) => panic!("unexpected command at step {step}: {other:?}"),
            };
            write_frame_sync(
                &mut stream,
                &ServerEnvelope::Response(ResponseEnvelope {
                    request_id: command.request_id,
                    response,
                }),
                MAX_FRAME_SIZE,
            )
            .unwrap();
        }
    });

    let invoke = |payload: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_evertrace-hook"))
            .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };

    let session_start = format!(
        "{{\"host_kind\":\"pi\",\"cwd\":\"/workspace/project\",\
         \"hook_event_name\":\"SessionStart\",\"model\":\"claude-sonnet-4-5\",\
         \"permission_mode\":\"default\",\"session_id\":\"{session_id}\",\
         \"source\":\"fork\",\"transcript_path\":\"{transcript_str}\"}}"
    );
    assert!(invoke(&session_start).is_empty());

    let user_prompt = format!(
        "{{\"host_kind\":\"pi\",\"cwd\":\"/workspace/project\",\
         \"hook_event_name\":\"UserPromptSubmit\",\"model\":\"claude-sonnet-4-5\",\
         \"permission_mode\":\"default\",\"session_id\":\"{session_id}\",\
         \"turn_id\":\"turn-1\",\"transcript_path\":\"{transcript_str}\",\
         \"prompt\":\"check memory\"}}"
    );
    assert!(invoke(&user_prompt).is_empty());

    let pre_evertrace = format!(
        "{{\"host_kind\":\"pi\",\"cwd\":\"/workspace/project\",\
         \"hook_event_name\":\"PreToolUse\",\"model\":\"claude-sonnet-4-5\",\
         \"permission_mode\":\"default\",\"session_id\":\"{session_id}\",\
         \"tool_input\":{{\"action\":\"search\",\"workspace\":\"@active\",\
         \"input\":\"needle\",\"refs\":[]}},\
         \"tool_name\":\"{CODEX_EVERTRACE_TOOL_NAME}\",\
         \"tool_use_id\":\"call_1/0\",\"transcript_path\":\"{transcript_str}\",\
         \"turn_id\":\"turn-1\"}}"
    );
    assert_eq!(
        invoke(&pre_evertrace),
        "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\
         \"permissionDecision\":\"allow\",\"updatedInput\":{\"action\":\"search\",\
         \"workspace\":\"@bound:v1:01234567890123456789012345678901\",\
         \"input\":\"needle\",\"refs\":[]}}}"
    );

    let pre_bash = format!(
        "{{\"host_kind\":\"pi\",\"cwd\":\"/workspace/project\",\
         \"hook_event_name\":\"PreToolUse\",\"model\":\"claude-sonnet-4-5\",\
         \"permission_mode\":\"default\",\"session_id\":\"{session_id}\",\
         \"tool_input\":{{\"command\":\"echo ok\"}},\"tool_name\":\"bash\",\
         \"tool_use_id\":\"call_1/0\",\"transcript_path\":\"{transcript_str}\",\
         \"turn_id\":\"turn-1\"}}"
    );
    assert!(invoke(&pre_bash).is_empty());

    let post_bash = format!(
        "{{\"host_kind\":\"pi\",\"cwd\":\"/workspace/project\",\
         \"hook_event_name\":\"PostToolUse\",\"model\":\"claude-sonnet-4-5\",\
         \"permission_mode\":\"default\",\"session_id\":\"{session_id}\",\
         \"tool_input\":{{\"command\":\"echo ok\"}},\"tool_response\":{{\"output\":\"ok\"}},\
         \"tool_name\":\"bash\",\"tool_use_id\":\"call_1/0\",\
         \"transcript_path\":\"{transcript_str}\",\"turn_id\":\"turn-1\"}}"
    );
    assert!(invoke(&post_bash).is_empty());

    let stop = format!(
        "{{\"host_kind\":\"pi\",\"cwd\":\"/workspace/project\",\
         \"hook_event_name\":\"Stop\",\"model\":\"claude-sonnet-4-5\",\
         \"permission_mode\":\"default\",\"session_id\":\"{session_id}\",\
         \"turn_id\":\"turn-1\",\"transcript_path\":\"{transcript_str}\",\
         \"reason\":\"agent_end\"}}"
    );
    assert!(invoke(&stop).is_empty());

    server.join().unwrap();

    let spool = DurableSpool::open_read_only(&snapshot.spool_dir, snapshot.spool_limits().unwrap())
        .unwrap();
    let frames = spool.read_active().unwrap();
    assert_eq!(frames.len(), 5);
    let mut saw_post_tool = false;
    for frame in &frames {
        let (body, _) = decode_validated_record_body(&frame.record).unwrap();
        assert_eq!(body.source_kind, EvidenceSourceKind::PiHook);
        assert_eq!(body.identity_domain, "pi-hook-delivery-v1");
        assert_eq!(body.eligible_event_manifest_ref, "pi_host_events_v1");
        if body.observation_role == ObservationRole::Result {
            saw_post_tool = true;
            let Some(SourceLocalEvidence::NativeCall(call)) = &body.source_local_evidence else {
                panic!("expected NativeCall on Pi PostToolUse")
            };
            assert_eq!(call.request_id, "call_1/0");
            assert_eq!(call.tool_name, "bash");
            let witness = call
                .namespace_witness
                .as_ref()
                .expect("Pi namespace witness frozen");
            assert_eq!(witness.namespace.root_session, session_id);
            assert_eq!(witness.transcript_path, transcript_str);
        }
    }
    assert!(saw_post_tool);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pi_bash_recovery_barrier_allows_complete_blocks_fail_closed_and_skips_complex_shell() {
    let raw_root = unique_root();
    fs::create_dir(&raw_root).unwrap();
    fs::set_permissions(&raw_root, fs::Permissions::from_mode(0o700)).unwrap();
    let root = fs::canonicalize(&raw_root).unwrap();
    let data = root.join("data");
    let runtime = data.join("runtime");
    let worktree = root.join("repo");
    let sub = worktree.join("sub");
    for dir in [&data, &runtime, &worktree, &sub] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let socket = runtime.join("evertraced-v1.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();

    let snapshot = RuntimeSnapshot {
        snapshot_version: RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: data.join("keys"),
        cas_dir: data.join("cas"),
        spool_dir: data.join("spool"),
        main_high_watermark_bytes: 256 * 1024,
        main_low_watermark_bytes: 64 * 1024,
        max_main_files: 8,
        emergency_slots: 2,
        effective_config_hash: [2; 32],
        recovery_gate: RecoveryGateMode::Active,
        recovery_adapter_manifest_id: Some("native-hook-v1-generation-1".into()),
        recovery_classifier_revision: 1,
        recovery_socket_path: socket,
        recovery_preflight_timeout_ms: 1_000,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: RecallCueGateMode::Disabled,
        recall_cue_adapter_manifest_id: None,
        recall_cues: Vec::new(),
    };
    DeviceKeyStore::new(&snapshot.device_key_dir)
        .load_or_create()
        .unwrap();
    drop(CaptureRuntime::open(snapshot.clone()).unwrap());
    let snapshot_path = RuntimeSnapshot::snapshot_path(&data);
    snapshot.publish(&snapshot_path).unwrap();

    let server = thread::spawn(move || {
        for step in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let ClientEnvelope::Handshake(handshake) =
                read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap()
            else {
                panic!("expected handshake")
            };
            assert_eq!(handshake.client_kind, ClientKind::Hook);
            write_frame_sync(
                &mut stream,
                &ServerEnvelope::HandshakeAck(HandshakeAck {
                    protocol_version: PROTOCOL_VERSION,
                    build_id: "pi-recovery-hook-test".into(),
                    max_frame: MAX_FRAME_SIZE as u32,
                }),
                MAX_FRAME_SIZE,
            )
            .unwrap();
            let ClientEnvelope::Command(command) =
                read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap()
            else {
                panic!("expected command")
            };
            let ProtocolCommand::RecoveryBarrier(locator) = command.command else {
                panic!("expected RecoveryBarrier at step {step}")
            };
            let reply = if step == 2 {
                ServerEnvelope::Error(WireError {
                    code: ErrorCode::Untrusted,
                    request_id: Some(command.request_id),
                })
            } else {
                let (status, bundle) = if step == 0 {
                    (
                        RecoveryRequestStatus::Complete,
                        Some(RecoveryBundleId::new_v7()),
                    )
                } else {
                    (RecoveryRequestStatus::Failed, None)
                };
                ServerEnvelope::Response(ResponseEnvelope {
                    request_id: command.request_id,
                    response: Response::RecoveryTerminal(RecoveryTerminalResponse {
                        recovery_capture_request_id: locator.recovery_capture_request_id,
                        pending_revision_id: locator.pending_revision_id,
                        terminal_revision_id: RevisionId::new_v7(),
                        status,
                        recovery_bundle_id: bundle,
                        durable_terminal_proven: true,
                    }),
                })
            };
            write_frame_sync(&mut stream, &reply, MAX_FRAME_SIZE).unwrap();
        }
    });

    let invoke_bash = |tool_use_id: &str, cmd: &str| {
        let payload = format!(
            concat!(
                "{{\"host_kind\":\"pi\",\"cwd\":\"{}\",\"hook_event_name\":\"PreToolUse\",",
                "\"model\":\"claude-sonnet-4-5\",\"permission_mode\":\"default\",",
                "\"session_id\":\"pi-recovery-sess\",\"tool_input\":{{\"command\":\"{}\"}},",
                "\"tool_name\":\"bash\",\"tool_use_id\":\"{}\",",
                "\"transcript_path\":null,\"turn_id\":\"turn-1\"}}"
            ),
            worktree.display(),
            cmd,
            tool_use_id
        );
        let mut child = Command::new(env!("CARGO_BIN_EXE_evertrace-hook"))
            .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    // Step 0: matched destructive command with Complete snapshot -> allowed (empty stdout).
    assert!(invoke_bash("call_1", "git reset --hard").is_empty());

    // Step 1: matched chained destructive command with Failed snapshot -> fail-closed deny output.
    let failed_out = invoke_bash("call_2", "cd sub && git reset --hard");
    assert!(
        failed_out.contains("\"permissionDecision\":\"deny\""),
        "expected deny decision, got: {failed_out}"
    );
    assert!(failed_out.contains("Blocked by EverTrace recovery barrier"));

    // Step 2: benign rm of untracked file -> daemon returns NotAdmitted -> allowed (no false block).
    assert!(invoke_bash("call_2b", "rm untracked.txt").is_empty());

    // Wait for mock daemon to exit so socket is now unreachable.
    server.join().unwrap();

    // Complex shell ($var, leading complex segment, pipe) stays Unknown -> no barrier RPC, no false block.
    assert!(invoke_bash("call_3", "rm -rf $VAR").is_empty());
    assert!(invoke_bash("call_3b", "echo $VAR && git reset --hard").is_empty());
    assert!(invoke_bash("call_4", "cat a | rm tracked.txt").is_empty());

    // Matched destructive command (incl. trailing pipe/var after matched segment) when daemon is unreachable -> fail-closed deny.
    for (id, cmd) in [
        ("call_5", "rm tracked.txt && cargo test"),
        ("call_6", "git reset --hard && cargo test 2>&1 | tail -n 20"),
    ] {
        let offline_out = invoke_bash(id, cmd);
        assert!(
            offline_out.contains("\"permissionDecision\":\"deny\""),
            "expected fail-closed deny for `{cmd}` when daemon unreachable, got: {offline_out}"
        );
    }

    fs::remove_dir_all(root).unwrap();
}
