use std::{
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    process::{Command, Stdio},
    thread,
};

use evertrace_capture::{
    CaptureRuntime, DeviceKeyStore, DurableSpool, RUNTIME_SNAPSHOT_VERSION, RecallCueGateMode,
    RecoveryGateMode, RuntimeSnapshot, SpoolLimits,
};
use evertrace_codex::binding::CODEX_EVERTRACE_TOOL_NAME;
use evertrace_domain::{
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
fn pi_hooks_bind_nested_codemode_skip_recall_cue_and_notify_without_spool() {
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
        for expected in 0..5 {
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
                (0 | 1 | 3 | 4, ProtocolCommand::ObserveSessionSource(observe)) => {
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
    assert!(
        frames.is_empty(),
        "ordinary native hooks must not write spool frames, got {}",
        frames.len()
    );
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
        for step in 0..5 {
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
            } else if step == 3 {
                ServerEnvelope::Error(WireError {
                    code: ErrorCode::Internal,
                    request_id: Some(command.request_id),
                })
            } else {
                let (status, bundle) = if step == 0 || step == 4 {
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

    let invoke_bash_at = |cwd: &std::path::Path, tool_use_id: &str, cmd: &str| {
        let payload = format!(
            concat!(
                "{{\"host_kind\":\"pi\",\"cwd\":\"{}\",\"hook_event_name\":\"PreToolUse\",",
                "\"model\":\"claude-sonnet-4-5\",\"permission_mode\":\"default\",",
                "\"session_id\":\"pi-recovery-sess\",\"tool_input\":{{\"command\":\"{}\"}},",
                "\"tool_name\":\"bash\",\"tool_use_id\":\"{}\",",
                "\"transcript_path\":null,\"turn_id\":\"turn-1\"}}"
            ),
            cwd.display(),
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
    let invoke_bash = |tool_use_id: &str, cmd: &str| invoke_bash_at(&worktree, tool_use_id, cmd);

    // Step 0: matched destructive command with Complete snapshot -> explicit allow JSON.
    let allow_1 = invoke_bash("call_1", "git reset --hard");
    assert!(
        allow_1.contains("\"permissionDecision\":\"allow\""),
        "expected explicit allow decision, got: {allow_1}"
    );

    // Step 1: matched chained destructive command with Failed snapshot -> fail-closed deny output.
    let failed_out = invoke_bash("call_2", "cd sub && git reset --hard");
    assert!(
        failed_out.contains("\"permissionDecision\":\"deny\""),
        "expected deny decision, got: {failed_out}"
    );
    assert!(failed_out.contains("Blocked by EverTrace recovery barrier"));

    // Step 2: benign rm of untracked file -> daemon returns NotAdmitted -> explicit allow JSON.
    let allow_2b = invoke_bash("call_2b", "rm untracked.txt");
    assert!(
        allow_2b.contains("\"permissionDecision\":\"allow\""),
        "expected explicit allow after NotAdmitted, got: {allow_2b}"
    );

    // Step 3: daemon probe failure (ErrorCode::Internal) -> fail-closed deny (NOT allow).
    let probe_err_out = invoke_bash("call_2c", "git reset --hard");
    assert!(
        probe_err_out.contains("\"permissionDecision\":\"deny\""),
        "expected fail-closed deny on probe Internal error, got: {probe_err_out}"
    );

    // Step 4: non-read-only Pi custom tool triggers RecoveryBarrier and returns explicit allow on Complete.
    let custom_payload = format!(
        concat!(
            "{{\"host_kind\":\"pi\",\"cwd\":\"{}\",\"hook_event_name\":\"PreToolUse\",",
            "\"model\":\"claude-sonnet-4-5\",\"permission_mode\":\"default\",",
            "\"session_id\":\"pi-recovery-sess\",\"tool_input\":{{\"target\":\"a.rs\"}},",
            "\"tool_name\":\"deploy_patch\",\"tool_use_id\":\"call_custom_1\",",
            "\"transcript_path\":null,\"turn_id\":\"turn-1\"}}"
        ),
        worktree.display()
    );
    let mut custom_child = Command::new(env!("CARGO_BIN_EXE_evertrace-hook"))
        .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    custom_child
        .stdin
        .take()
        .unwrap()
        .write_all(custom_payload.as_bytes())
        .unwrap();
    let custom_out = String::from_utf8(custom_child.wait_with_output().unwrap().stdout).unwrap();
    assert!(
        custom_out.contains("\"permissionDecision\":\"allow\""),
        "expected allow for custom Pi tool after Complete snapshot, got: {custom_out}"
    );

    // Wait for mock daemon to exit so socket is now unreachable.
    server.join().unwrap();

    // Custom Pi tool when daemon is offline -> fail-closed deny.
    let mut offline_custom = Command::new(env!("CARGO_BIN_EXE_evertrace-hook"))
        .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    offline_custom
        .stdin
        .take()
        .unwrap()
        .write_all(custom_payload.as_bytes())
        .unwrap();
    let offline_custom_out =
        String::from_utf8(offline_custom.wait_with_output().unwrap().stdout).unwrap();
    assert!(
        offline_custom_out.contains("\"permissionDecision\":\"deny\""),
        "expected fail-closed deny for offline custom Pi tool, got: {offline_custom_out}"
    );

    // Truncated bash tool_input (`{_truncated:true}`) under Active mode -> explicit fail-closed deny.
    let trunc_payload = format!(
        concat!(
            "{{\"host_kind\":\"pi\",\"cwd\":\"{}\",\"hook_event_name\":\"PreToolUse\",",
            "\"model\":\"claude-sonnet-4-5\",\"permission_mode\":\"default\",",
            "\"session_id\":\"pi-recovery-sess\",\"tool_input\":{{\"_truncated\":true}},",
            "\"tool_name\":\"bash\",\"tool_use_id\":\"call_trunc\",",
            "\"transcript_path\":null,\"turn_id\":\"turn-1\"}}"
        ),
        worktree.display()
    );
    let mut trunc_child = Command::new(env!("CARGO_BIN_EXE_evertrace-hook"))
        .args(["--runtime-snapshot", snapshot_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    trunc_child
        .stdin
        .take()
        .unwrap()
        .write_all(trunc_payload.as_bytes())
        .unwrap();
    let trunc_out = String::from_utf8(trunc_child.wait_with_output().unwrap().stdout).unwrap();
    assert!(
        trunc_out.contains("\"permissionDecision\":\"deny\""),
        "expected fail-closed deny on truncated bash input, got: {trunc_out}"
    );

    // Complex shell ($var, leading complex segment, pipe) stays Unknown -> explicit allow without barrier RPC.
    for (id, cmd) in [
        ("call_3", "rm -rf $VAR"),
        ("call_3b", "echo $VAR && git reset --hard"),
        ("call_4", "cat a | rm tracked.txt"),
    ] {
        let out = invoke_bash(id, cmd);
        assert!(
            out.contains("\"permissionDecision\":\"allow\""),
            "expected explicit allow for `{cmd}`, got: {out}"
        );
    }

    // Matched destructive commands (incl. trailing pipe/var and parent-dir cd from subdir) deny when daemon unreachable.
    for (cwd, id, cmd) in [
        (&worktree, "call_5", "rm tracked.txt && cargo test"),
        (
            &worktree,
            "call_6",
            "git reset --hard && cargo test 2>&1 | tail -n 20",
        ),
        (
            &sub,
            "call_7",
            &format!("cd {} && git reset --hard", worktree.display()),
        ),
    ] {
        let offline_out = invoke_bash_at(cwd, id, cmd);
        assert!(
            offline_out.contains("\"permissionDecision\":\"deny\""),
            "expected fail-closed deny for `{cmd}` when daemon unreachable, got: {offline_out}"
        );
    }

    // Active mode + unreadable capture spool -> explicit fail-closed deny (never silent exit 0).
    let spool_dir = data.join("spool");
    fs::set_permissions(&spool_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let storage_err_out = invoke_bash("call_8", "git reset --hard");
    fs::set_permissions(&spool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        storage_err_out.contains("\"permissionDecision\":\"deny\""),
        "expected fail-closed deny on capture storage failure, got: {storage_err_out}"
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pi_extension_respects_snapshot_recovery_timeout_and_fails_closed_on_hook_error() {
    use evertrace_capture::{
        CaptureRuntime, DeviceKeyStore, RUNTIME_SNAPSHOT_VERSION, RecallCueGateMode,
        RecoveryGateMode, RuntimeSnapshot,
    };

    let root = std::env::temp_dir().join(format!(
        "evertrace-pi-ext-fail-closed-{}",
        evertrace_domain::ids::CommandId::new_v7()
    ));
    let data = root.join("data");
    let runtime = data.join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    for dir in [&root, &data, &runtime] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    DeviceKeyStore::new(data.join("keys"))
        .load_or_create()
        .unwrap();

    let make_snapshot = |gate: RecoveryGateMode, timeout_ms: u32| RuntimeSnapshot {
        snapshot_version: RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: data.join("keys"),
        cas_dir: data.join("cas"),
        spool_dir: data.join("spool"),
        main_high_watermark_bytes: 256 * 1024,
        main_low_watermark_bytes: 64 * 1024,
        max_main_files: 8,
        emergency_slots: 2,
        effective_config_hash: [3; 32],
        recovery_gate: gate,
        recovery_adapter_manifest_id: (gate == RecoveryGateMode::Active)
            .then(|| "native-hook-v1-generation-1".into()),
        recovery_classifier_revision: 1,
        recovery_socket_path: runtime.join("evertraced-v1.sock"),
        recovery_preflight_timeout_ms: timeout_ms,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: RecallCueGateMode::Disabled,
        recall_cue_adapter_manifest_id: None,
        recall_cues: Vec::new(),
    };
    let active_snap = make_snapshot(RecoveryGateMode::Active, 500);
    drop(CaptureRuntime::open(active_snap.clone()).unwrap());
    let snap_path = RuntimeSnapshot::snapshot_path(&data);
    active_snap.publish(&snap_path).unwrap();

    let write_stub = |name: &str, body: &[u8]| {
        let p = root.join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    };
    let allow_json = concat!(
        "#!/bin/sh\n",
        "printf '%s' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}'\n",
        "exit 0\n"
    );
    let ok_hook = write_stub("hook-ok.sh", allow_json.as_bytes());
    let silent_exit0_hook = write_stub("hook-silent-zero.sh", b"#!/bin/sh\nexit 0\n");
    let fail_hook = write_stub("hook-fail.sh", b"#!/bin/sh\nexit 1\n");
    let slow_hook = write_stub("hook-slow.sh", b"#!/bin/sh\nsleep 4\nexit 0\n");
    let missing_hook = root.join("hook-missing.sh");

    let run_ext = |hook_path: &std::path::Path| -> String {
        let rendered =
            evertrace_pi::extension_assets::render_managed_extension(hook_path, &snap_path)
                .unwrap();
        let ext_file = root.join("ext.ts");
        fs::write(&ext_file, &rendered).unwrap();
        let driver = format!(
            concat!(
                "import ext from \"{ext}\";\n",
                "let handler;\n",
                "ext({{ on(ev, fn) {{ if (ev === 'tool_call') handler = fn; }} }});\n",
                "const res = handler(",
                "{{ toolName: 'bash', toolCallId: 'tc1', input: {{ command: 'git reset --hard' }} }},",
                "{{ cwd: \"{cwd}\", sessionManager: {{ getSessionId: () => 'sid-1', getSessionFile: () => undefined }} }}",
                ");\n",
                "process.stdout.write(JSON.stringify(res ?? null));\n",
            ),
            ext = ext_file.display(),
            cwd = root.display(),
        );
        let driver_file = root.join("driver.mts");
        fs::write(&driver_file, driver).unwrap();
        let output = Command::new("node")
            .arg(&driver_file)
            .output()
            .expect("node must run rendered Pi extension");
        assert!(
            output.status.success(),
            "node driver failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    // Active recovery + healthy hook emitting explicit allow JSON -> allowed (null/undefined).
    assert_eq!(run_ext(&ok_hook), "null");

    // Active recovery + silent exit-0 / non-zero exit / missing executable / timeout -> fail-closed block!
    for hook in [&silent_exit0_hook, &fail_hook, &missing_hook, &slow_hook] {
        let out = run_ext(hook);
        assert!(
            out.contains("\"block\":true"),
            "expected fail-closed block for {}, got {out}",
            hook.display()
        );
    }

    // Active recovery with 25s timeout (> 15s) allows a 1s slow hook emitting explicit allow JSON.
    let long_snap = make_snapshot(RecoveryGateMode::Active, 25_000);
    long_snap.publish(&snap_path).unwrap();
    let slow_allow = format!("#!/bin/sh\nsleep 1\n{}", &allow_json["#!/bin/sh\n".len()..]);
    let slow_ok_hook = write_stub("hook-slow-ok.sh", slow_allow.as_bytes());
    assert_eq!(run_ext(&slow_ok_hook), "null");

    // Disabled recovery + silent/failing hook -> does NOT block user bash commands.
    let disabled_snap = make_snapshot(RecoveryGateMode::Disabled, 500);
    disabled_snap.publish(&snap_path).unwrap();
    assert_eq!(run_ext(&fail_hook), "null");
    assert_eq!(run_ext(&silent_exit0_hook), "null");

    // R3-2 + R4-1:
    // - r1: 40-KiB bash command with 40,000 backslashes (serializes > 64 KiB, <= 256 KiB) is preserved
    //   intact and reaches real evertrace-hook -> classified & denied when daemon is offline.
    // - r2: > 256 KiB serialized bash input is blocked directly by the extension.
    // - r3: 70-KiB raw command (valid transport <= 256 KiB, but > 64 KiB classifier MAX_COMMAND_BYTES)
    //   MUST be denied fail-closed by real evertrace-hook instead of returning allow on command_too_large!
    active_snap.publish(&snap_path).unwrap();
    let real_hook = std::path::Path::new(env!("CARGO_BIN_EXE_evertrace-hook"));
    let rendered_real =
        evertrace_pi::extension_assets::render_managed_extension(real_hook, &snap_path).unwrap();
    let ext_real = root.join("ext-real.ts");
    fs::write(&ext_real, &rendered_real).unwrap();
    let backslash_driver = format!(
        concat!(
            "import ext from \"{ext}\";\n",
            "const handlers: Record<string, any> = {{}};\n",
            "ext({{ on(ev, fn) {{ handlers[ev] = fn; }} }});\n",
            "const ctx = {{ cwd: \"{cwd}\", sessionManager: {{ ",
            "getSessionId: () => 'sid-bs', getSessionFile: () => undefined }} }};\n",
            "const escapedCmd = \"git reset --hard && printf '\" + \"\\\\\".repeat(40000) + \"'\";\n",
            "const r1 = handlers.tool_call({{ toolName: 'bash', toolCallId: 'tc-bs', input: {{ command: escapedCmd }} }}, ctx);\n",
            "const hugeCmd = \"echo \" + \"a\".repeat(270000);\n",
            "const r2 = handlers.tool_call({{ toolName: 'bash', toolCallId: 'tc-huge', input: {{ command: hugeCmd }} }}, ctx);\n",
            "const overClassifierCmd = \"echo \" + \"x\".repeat(70000) + \" && git reset --hard\";\n",
            "const r3 = handlers.tool_call({{ toolName: 'bash', toolCallId: 'tc-over', input: {{ command: overClassifierCmd }} }}, ctx);\n",
            "process.stdout.write(JSON.stringify({{ r1: r1 ?? null, r2: r2 ?? null, r3: r3 ?? null }}));\n",
        ),
        ext = ext_real.display(),
        cwd = root.display(),
    );
    let bs_driver_file = root.join("driver-bs.mts");
    fs::write(&bs_driver_file, backslash_driver).unwrap();
    let bs_out = Command::new("node")
        .arg(&bs_driver_file)
        .output()
        .expect("node must run backslash bash test");
    assert!(
        bs_out.status.success(),
        "backslash driver failed: {}",
        String::from_utf8_lossy(&bs_out.stderr)
    );
    let bs_text = String::from_utf8(bs_out.stdout).unwrap();
    assert!(
        bs_text.contains("\"r1\":{\"block\":true")
            && bs_text.contains("\"r2\":{\"block\":true")
            && bs_text.contains("exceeds preflight size limit")
            && bs_text.contains("\"r3\":{\"block\":true")
            && bs_text.contains("exceeds classifier budget"),
        "expected 40k-backslash, >256KiB, and >64KiB-classifier bash calls to block fail-closed, got: {bs_text}"
    );
    // Disabled mode still allows the 70-KiB command (no false block when recovery is off).
    disabled_snap.publish(&snap_path).unwrap();
    let dis_out = Command::new("node")
        .arg(&bs_driver_file)
        .output()
        .expect("node must run disabled over-budget check");
    assert!(dis_out.status.success());
    let dis_text = String::from_utf8(dis_out.stdout).unwrap();
    assert_eq!(
        dis_text, "{\"r1\":null,\"r2\":null,\"r3\":null}",
        "disabled mode must not block bash commands, got: {dis_text}"
    );
    active_snap.publish(&snap_path).unwrap();

    // R3-5: Extension confirms a brand-new session on `message_start` right after the lazily-created
    // JSONL file appears on disk, without waiting for `agent_end` / `Stop`.
    let log_file = root.join("fresh-events.log");
    let log_hook = write_stub(
        "hook-log.sh",
        format!(
            "#!/bin/sh\ncat >> \"{}\"\nprintf '\\n' >> \"{}\"\nexit 0\n",
            log_file.display(),
            log_file.display()
        )
        .as_bytes(),
    );
    let rendered_log =
        evertrace_pi::extension_assets::render_managed_extension(&log_hook, &snap_path).unwrap();
    let ext_log = root.join("ext-log.ts");
    fs::write(&ext_log, &rendered_log).unwrap();
    let lazy_session =
        root.join("2026-10-18T12-34-56-789Z_019d0000-0000-7000-8000-00000000f901.jsonl");
    let fresh_driver = format!(
        concat!(
            "import {{ writeFileSync }} from 'node:fs';\n",
            "import ext from \"{ext}\";\n",
            "const handlers: Record<string, any> = {{}};\n",
            "ext({{ on(ev, fn) {{ handlers[ev] = fn; }} }});\n",
            "const ctx = {{ cwd: \"{cwd}\", sessionManager: {{ ",
            "getSessionId: () => '019d0000-0000-7000-8000-00000000f901', getSessionFile: () => \"{sess}\" }} }};\n",
            "handlers.session_start({{ reason: 'startup' }}, ctx);\n",
            "handlers.before_agent_start({{ messageType: 'user', prompt: 'hi' }}, ctx);\n",
            "handlers.message_start({{}}, ctx);\n",
            "writeFileSync(\"{sess}\", '{{\"type\":\"session\",\"version\":3}}\\n');\n",
            "handlers.message_start({{}}, ctx);\n",
            "handlers.message_start({{}}, ctx);\n",
            "const roRes = handlers.tool_call({{ toolName: 'read', toolCallId: 'tc-ro', input: {{ path: 'a.rs' }} }}, ctx);\n",
            "const custRes = handlers.tool_call({{ toolName: 'deploy_patch', toolCallId: 'tc-c', input: {{ path: 'a.rs' }} }}, ctx);\n",
            "handlers.tool_result({{ toolName: 'deploy_patch', toolCallId: 'tc-c', content: [{{ type: 'text', text: 'huge' }}] }}, ctx);\n",
            "process.stdout.write(JSON.stringify({{ ro: roRes ?? null, cust: custRes ?? null }}));\n",
        ),
        ext = ext_log.display(),
        cwd = root.display(),
        sess = lazy_session.display(),
    );
    let fresh_driver_file = root.join("driver-fresh.mts");
    fs::write(&fresh_driver_file, fresh_driver).unwrap();
    let fresh_out = Command::new("node")
        .arg(&fresh_driver_file)
        .output()
        .expect("node must run fresh confirm test");
    assert!(
        fresh_out.status.success(),
        "fresh driver failed: {}",
        String::from_utf8_lossy(&fresh_out.stderr)
    );
    let fresh_stdout = String::from_utf8(fresh_out.stdout).unwrap();
    assert!(
        fresh_stdout.contains("\"ro\":null") && fresh_stdout.contains("\"cust\":{\"block\":true"),
        "expected read-only tool allowed without hook and custom tool fail-closed blocked when hook omits allow: {fresh_stdout}"
    );
    let logged = fs::read_to_string(&log_file).unwrap();
    let session_starts = logged
        .lines()
        .filter(|line| line.contains("\"hook_event_name\":\"SessionStart\""))
        .count();
    assert_eq!(
        session_starts, 2,
        "expected initial SessionStart plus exactly one early confirmation on message_start after file creation, got:\n{logged}"
    );
    assert!(
        !logged.contains("\"tool_name\":\"read\""),
        "read-only Pi tool_call must not spawn evertrace-hook:\n{logged}"
    );
    let post_custom = logged
        .lines()
        .find(|line| {
            line.contains("\"hook_event_name\":\"PostToolUse\"")
                && line.contains("\"tool_name\":\"deploy_patch\"")
        })
        .expect("custom tool_result must still emit lightweight PostToolUse refresh");
    assert!(
        !post_custom.contains("huge"),
        "lightweight PostToolUse refresh must not copy tool_response body:\n{post_custom}"
    );

    fs::remove_dir_all(root).unwrap();
}
