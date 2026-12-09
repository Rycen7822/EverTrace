use std::{
    io::Write,
    str::FromStr,
    time::{Duration, Instant},
};

use evertrace_agy::hook_protocol::{
    AgyEvertraceCall, AgyHookCommon, AgyHookEvent, AgyPreToolUseOutput, AgyToolCall,
    detect_agy_event_name, render_pre_invocation_output,
};
use evertrace_capture::{RecallCueGateMode, RecoveryGateMode, RuntimeSnapshot};
use evertrace_codex::{
    binding::{BINDING_PROTOCOL_REVISION, CanonicalBindingCall, NativeHostKind, PublicWorkspace},
    hook_input::CaptureHookInput,
};
use evertrace_domain::recall::PresentationAttemptState;
use evertrace_protocol::{
    command::McpBindingIssueCommand,
    mcp::{McpAction, McpToolInput},
    request_mcp_binding_sync, request_recall_cue_sync,
};

use crate::{
    CHILD_TIMEOUT, RECALL_CUE_MESSAGE, blocking_recovery_pretool, eligible_recall_cues,
    emit_recall_bytes, emit_recovery_block, notify_session_source,
};

const OVERSIZED_DENY_REASON: &str =
    "Blocked by EverTrace recovery barrier: hook input exceeded size limit.";
const AGY_ALLOW_OUTPUT: &[u8] = br#"{"decision":"allow"}"#;
const AGY_EMPTY_OUTPUT: &[u8] = b"{}";
const AGY_STOP_OUTPUT: &[u8] = br#"{"decision":""}"#;

fn agy_has_parent_session(common: &AgyHookCommon) -> Option<bool> {
    common
        .root_conversation_id
        .as_deref()
        .map(|root| root != common.conversation_id)
}

fn notify_agy_session_source(
    snapshot: &RuntimeSnapshot,
    started: Instant,
    common: &AgyHookCommon,
    include_fresh_cwd: bool,
) {
    let _ = notify_session_source(
        snapshot,
        started,
        common.conversation_id.clone(),
        common.canonical_transcript_path(),
        None,
        include_fresh_cwd.then(|| common.cwd.clone()),
        agy_has_parent_session(common),
    );
}

pub(crate) fn dispatch_agy_fallback(
    snapshot: &RuntimeSnapshot,
    bytes: &[u8],
    oversized: bool,
    output: &mut impl Write,
) -> Option<Result<(), ()>> {
    let event_name = detect_agy_event_name(bytes, oversized)?;
    Some(match event_name {
        "PreToolUse" => {
            if snapshot.recovery_gate != RecoveryGateMode::Active {
                return Some(write_agy_bytes(output, AGY_ALLOW_OUTPUT));
            }
            let reason = if oversized {
                OVERSIZED_DENY_REASON
            } else {
                "Blocked by EverTrace recovery barrier: invalid PreToolUse hook payload."
            };
            let rendered = AgyPreToolUseOutput::deny(reason).to_json().ok();
            write_agy_output(output, &rendered)
        }
        "Stop" => write_agy_bytes(output, AGY_STOP_OUTPUT),
        "SessionStart" | "PreInvocation" | "PostToolUse" | "PostInvocation" => {
            write_agy_bytes(output, AGY_EMPTY_OUTPUT)
        }
        _ if oversized && snapshot.recovery_gate == RecoveryGateMode::Active => write_agy_output(
            output,
            &AgyPreToolUseOutput::deny(OVERSIZED_DENY_REASON)
                .to_json()
                .ok(),
        ),
        _ => write_agy_bytes(output, AGY_EMPTY_OUTPUT),
    })
}

pub(crate) fn dispatch_agy(
    snapshot: RuntimeSnapshot,
    event: AgyHookEvent,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    match &event {
        AgyHookEvent::PreToolUse {
            common,
            tool_call,
            step_idx,
        } => match tool_call.extract_evertrace_call() {
            Ok(Some(evertrace_call)) => agy_binding_rewrite(
                &snapshot,
                common,
                tool_call,
                *step_idx,
                &evertrace_call,
                started,
                output,
            ),
            Err(_) => write_agy_bytes(output, AGY_ALLOW_OUTPUT),
            Ok(None) => {
                if snapshot.recovery_gate != RecoveryGateMode::Active
                    || evertrace_agy::recovery::is_agy_read_only_tool(
                        &tool_call.name,
                        Some(&tool_call.args),
                    )
                {
                    return write_agy_bytes(output, AGY_ALLOW_OUTPUT);
                }
                agy_recovery_pretool(
                    snapshot,
                    &event,
                    &tool_call.name,
                    &common.cwd,
                    started,
                    output,
                )
            }
        },
        AgyHookEvent::SessionStart { common } => {
            notify_agy_session_source(&snapshot, started, common, true);
            write_agy_bytes(output, AGY_EMPTY_OUTPUT)
        }
        AgyHookEvent::PreInvocation {
            common,
            invocation_num,
            ..
        } => {
            if *invocation_num == 0 {
                let mut stdout_written = false;
                if snapshot.recall_cue_gate == RecallCueGateMode::Active
                    && !snapshot.recall_cues.is_empty()
                {
                    let cues = select_agy_recall_cues(&snapshot, &common.conversation_id);
                    if !cues.is_empty()
                        && let Ok(cue_bytes) =
                            render_pre_invocation_output(Some(RECALL_CUE_MESSAGE))
                    {
                        for cue in cues {
                            let remaining =
                                Duration::from_millis(250).saturating_sub(started.elapsed());
                            if remaining < Duration::from_millis(1) {
                                break;
                            }
                            let mut emit_attempted = false;
                            let _ = request_recall_cue_sync(
                                &snapshot.recovery_socket_path,
                                env!("CARGO_PKG_VERSION"),
                                cue,
                                remaining,
                                |_| {
                                    emit_attempted = true;
                                    let state = emit_recall_bytes(&mut *output, &cue_bytes);
                                    if state != PresentationAttemptState::FailedPreEmit {
                                        stdout_written = true;
                                    }
                                    state
                                },
                            );
                            if emit_attempted {
                                break;
                            }
                        }
                    }
                }
                notify_agy_session_source(&snapshot, started, common, true);
                if stdout_written {
                    return Ok(());
                }
            }
            write_agy_bytes(output, AGY_EMPTY_OUTPUT)
        }
        AgyHookEvent::PostToolUse {
            common, tool_call, ..
        } => {
            if !evertrace_agy::recovery::is_agy_read_only_tool(
                &tool_call.name,
                Some(&tool_call.args),
            ) {
                notify_agy_session_source(&snapshot, started, common, false);
            }
            write_agy_bytes(output, AGY_EMPTY_OUTPUT)
        }
        AgyHookEvent::PostInvocation { .. } => write_agy_bytes(output, AGY_EMPTY_OUTPUT),
        AgyHookEvent::Stop { common, .. } => {
            notify_agy_session_source(&snapshot, started, common, false);
            write_agy_bytes(output, AGY_STOP_OUTPUT)
        }
    }
}

fn agy_binding_rewrite(
    snapshot: &RuntimeSnapshot,
    common: &AgyHookCommon,
    tool_call: &AgyToolCall,
    step_idx: u64,
    evertrace_call: &AgyEvertraceCall,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    let Some(original_input) = mcp_tool_input_from_canonical(&evertrace_call.call) else {
        return write_agy_bytes(output, AGY_ALLOW_OUTPUT);
    };
    let Ok(parsed_workspace) = PublicWorkspace::parse(&original_input.workspace) else {
        return write_agy_bytes(output, AGY_ALLOW_OUTPUT);
    };
    let fallback = || {
        if parsed_workspace == PublicWorkspace::Active {
            AgyPreToolUseOutput::deny(
                "Blocked by EverTrace: unable to bind @active workspace to current session cwd.",
            )
            .to_json()
            .ok()
        } else {
            Some(AGY_ALLOW_OUTPUT.to_vec())
        }
    };
    let timeout = CHILD_TIMEOUT.saturating_sub(started.elapsed());
    if timeout < Duration::from_millis(1) {
        return write_agy_output(output, &fallback());
    }
    let issued = request_mcp_binding_sync(
        &snapshot.recovery_socket_path,
        env!("CARGO_PKG_VERSION"),
        McpBindingIssueCommand {
            session_id: common.conversation_id.clone(),
            turn_id: format!("step-{step_idx}"),
            tool_use_id: tool_call.id.clone(),
            agent_id: None,
            transcript_path: common.canonical_transcript_path(),
            bound_cwd: Some(common.cwd.clone()),
            original_input,
            launcher_protocol_revision: BINDING_PROTOCOL_REVISION,
        },
        timeout,
    );
    let rendered = issued
        .ok()
        .and_then(|grant| {
            AgyPreToolUseOutput::allow_with_bound_workspace(evertrace_call, &grant.bound_workspace)
                .ok()
        })
        .and_then(|out| out.to_json().ok())
        .or_else(fallback);
    write_agy_output(output, &rendered)
}

fn mcp_tool_input_from_canonical(call: &CanonicalBindingCall) -> Option<McpToolInput> {
    let action = McpAction::from_str(&call.action).ok()?;
    let input = McpToolInput {
        action,
        workspace: call.workspace.clone(),
        input: call.input.clone(),
        refs: call.refs.clone(),
    };
    input.validate().then_some(input)
}

fn agy_recovery_pretool(
    snapshot: RuntimeSnapshot,
    event: &AgyHookEvent,
    tool_name: &str,
    cwd: &str,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    let Some(normalized) = event
        .to_native_tool_use()
        .and_then(|native| CaptureHookInput::from_native(native, snapshot.generation).ok())
    else {
        let _ = emit_recovery_block(
            NativeHostKind::Agy,
            output,
            "Blocked by EverTrace recovery barrier: invalid tool payload",
        );
        return Ok(());
    };
    blocking_recovery_pretool(
        NativeHostKind::Agy,
        snapshot,
        normalized,
        std::path::PathBuf::from(cwd),
        tool_name == "run_command",
        started,
        output,
    )
}

fn select_agy_recall_cues(
    snapshot: &RuntimeSnapshot,
    conversation_id: &str,
) -> Vec<evertrace_domain::recall::RecallCueSnapshot> {
    let mut cues: Vec<_> = eligible_recall_cues(snapshot, conversation_id, None)
        .cloned()
        .collect();
    cues.sort_by(|left, right| {
        left.expires_at_us
            .cmp(&right.expires_at_us)
            .then(left.execution_lane_id.cmp(&right.execution_lane_id))
            .then(
                left.presentation_attempt_id
                    .cmp(&right.presentation_attempt_id),
            )
            .then(left.recall_need_hash.cmp(&right.recall_need_hash))
    });
    cues
}

#[cfg(test)]
fn select_agy_recall_cue(
    snapshot: &RuntimeSnapshot,
    conversation_id: &str,
) -> Option<evertrace_domain::recall::RecallCueSnapshot> {
    select_agy_recall_cues(snapshot, conversation_id)
        .into_iter()
        .next()
}

fn write_agy_output(output: &mut impl Write, bytes: &Option<Vec<u8>>) -> Result<(), ()> {
    let Some(bytes) = bytes else {
        return Err(());
    };
    write_agy_bytes(output, bytes)
}

fn write_agy_bytes(output: &mut impl Write, bytes: &[u8]) -> Result<(), ()> {
    output.write_all(bytes).map_err(|_| ())?;
    output.flush().map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs, io,
        os::unix::{fs::PermissionsExt, net::UnixListener},
        path::Path,
        sync::{Arc, Mutex},
        thread,
    };

    use evertrace_capture::{DeviceKeyStore, RecallCueGateMode};
    use evertrace_domain::recall::PresentationAttemptState;
    use evertrace_domain::{
        evidence::{EvidenceSourceKind, SourceLocalNativeCall},
        ids::RecoveryBundleId,
        repository::RecoveryRequestStatus,
        revision::RevisionId,
    };
    use evertrace_protocol::{
        command::{Command, RecallCueCommand},
        dto::{MAX_FRAME_SIZE, PROTOCOL_VERSION},
        envelope::{ClientEnvelope, ServerEnvelope},
        frame::{read_frame_sync, write_frame_sync},
        handshake::HandshakeAck,
        response::{
            McpBindingIssuedResponse, RecallCueResponse, RecoveryTerminalResponse, Response,
            ResponseEnvelope, SessionSourceObservedResponse,
        },
    };
    use serde_json::{Value, json};

    use crate::test_support::{build_test_snapshot, make_recall_cue};
    use crate::{dispatch_to, freeze_native_namespace};

    const CONV_ID: &str = "1ef42da6-2578-4c43-856c-b2f85c301c23";
    const BOUND_TOKEN: &str = "@bound:v1:01234567890123456789012345678901";

    fn test_manifest_id() -> String {
        evertrace_codex::hook_input::native_generation_report(7)
            .unwrap()
            .adapter_manifest_id
    }

    fn make_snapshot(
        dir: &Path,
        recovery_gate: RecoveryGateMode,
        recall_cue_gate: RecallCueGateMode,
    ) -> RuntimeSnapshot {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        let snapshot =
            build_test_snapshot(dir, 7, &test_manifest_id(), recovery_gate, recall_cue_gate);
        DeviceKeyStore::new(snapshot.device_key_dir.clone())
            .load_or_create()
            .unwrap();
        snapshot
    }

    fn brain_transcript(conv_id: &str, filename: &str) -> String {
        format!("/home/u/.gemini/antigravity/brain/{conv_id}/.system_generated/logs/{filename}")
    }

    fn agy_pretool(cwd: &str, step_idx: u64, id: &str, name: &str, args: Value) -> Value {
        json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": cwd,
            "stepIdx": step_idx,
            "toolCall": { "id": id, "name": name, "args": args }
        })
    }

    fn agy_session_start(conv_id: &str, root_conv_id: Option<&str>, transcript: &str) -> Value {
        let mut payload = json!({
            "hookEventName": "SessionStart",
            "conversationId": conv_id,
            "cwd": "/work/repo",
            "transcriptPath": transcript
        });
        if let Some(root) = root_conv_id {
            payload["rootConversationId"] = json!(root);
        }
        payload
    }

    fn agy_pre_invocation(transcript: &str, invocation_num: u64, initial_num_steps: u64) -> Value {
        json!({
            "hookEventName": "PreInvocation",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "transcriptPath": transcript,
            "invocationNum": invocation_num,
            "initialNumSteps": initial_num_steps
        })
    }

    fn agy_post_tool(transcript: &str, step_idx: u64, id: &str, name: &str) -> Value {
        json!({
            "hookEventName": "PostToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "transcriptPath": transcript,
            "stepIdx": step_idx,
            "toolCall": { "id": id, "name": name, "args": {} }
        })
    }

    fn agy_stop(transcript: &str) -> Value {
        json!({
            "hookEventName": "Stop",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "transcriptPath": transcript,
            "executionNum": 0,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true
        })
    }

    fn spawn_mock_daemon_with<F>(
        socket_path: &Path,
        expected_conns: usize,
        mut responder: F,
    ) -> (Arc<Mutex<Vec<Command>>>, thread::JoinHandle<()>)
    where
        F: FnMut(evertrace_domain::ids::RequestId, Command) -> ServerEnvelope + Send + 'static,
    {
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent).unwrap();
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let listener = UnixListener::bind(socket_path).unwrap();
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let handle = thread::spawn(move || {
            for idx in 0..expected_conns {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            assert!(
                                Instant::now() < deadline,
                                "mock daemon timed out waiting for conn {idx}/{expected_conns}"
                            );
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("mock daemon accept failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let ClientEnvelope::Handshake(hs) =
                    read_frame_sync::<ClientEnvelope>(&mut stream, MAX_FRAME_SIZE).unwrap()
                else {
                    panic!("expected handshake");
                };
                write_frame_sync(
                    &mut stream,
                    &ServerEnvelope::HandshakeAck(HandshakeAck {
                        protocol_version: PROTOCOL_VERSION,
                        build_id: hs.build_id,
                        max_frame: MAX_FRAME_SIZE as u32,
                    }),
                    MAX_FRAME_SIZE,
                )
                .unwrap();

                while let Ok(ClientEnvelope::Command(env)) =
                    read_frame_sync::<ClientEnvelope>(&mut stream, MAX_FRAME_SIZE)
                {
                    let cmd = env.command.clone();
                    recorded_bg.lock().unwrap().push(cmd.clone());
                    let reply = responder(env.request_id, cmd);
                    write_frame_sync(&mut stream, &reply, MAX_FRAME_SIZE).unwrap();
                }
            }
        });
        (recorded, handle)
    }

    fn default_mock_response(
        request_id: evertrace_domain::ids::RequestId,
        cmd: Command,
        barrier_status: RecoveryRequestStatus,
    ) -> ServerEnvelope {
        let response = match cmd {
            Command::IssueMcpBinding(_) => Response::McpBindingIssued(McpBindingIssuedResponse {
                bound_workspace: BOUND_TOKEN.into(),
                expires_at_us: i64::MAX,
            }),
            Command::ObserveSessionSource(_) => {
                Response::SessionSourceObserved(SessionSourceObservedResponse { changed: true })
            }
            Command::RecoveryBarrier(locator) => {
                Response::RecoveryTerminal(RecoveryTerminalResponse {
                    recovery_capture_request_id: locator.recovery_capture_request_id,
                    pending_revision_id: locator.pending_revision_id,
                    terminal_revision_id: RevisionId::new_v7(),
                    status: barrier_status,
                    recovery_bundle_id: (barrier_status == RecoveryRequestStatus::Complete)
                        .then(RecoveryBundleId::new_v7),
                    durable_terminal_proven: true,
                })
            }
            Command::RecallCue(RecallCueCommand::Authorize { .. }) => {
                Response::RecallCue(RecallCueResponse::Authorized)
            }
            Command::RecallCue(RecallCueCommand::Outcome { .. }) => {
                Response::RecallCue(RecallCueResponse::OutcomeAccepted)
            }
            other => panic!("unexpected command: {other:?}"),
        };
        ServerEnvelope::Response(ResponseEnvelope {
            request_id,
            response,
        })
    }

    fn spawn_mock_daemon(
        socket_path: &Path,
        expected_conns: usize,
        barrier_status: RecoveryRequestStatus,
    ) -> (Arc<Mutex<Vec<Command>>>, thread::JoinHandle<()>) {
        spawn_mock_daemon_with(socket_path, expected_conns, move |request_id, cmd| {
            default_mock_response(request_id, cmd, barrier_status)
        })
    }

    fn assert_barrier_denied(out: &Value) {
        assert_eq!(out["decision"], "deny");
        assert!(out["reason"].as_str().unwrap().contains("recovery barrier"));
    }

    fn run_agy(snapshot: RuntimeSnapshot, payload: &Value) -> Value {
        let bytes = serde_json::to_vec(payload).unwrap();
        let event = evertrace_agy::hook_protocol::parse_agy_hook_input(&bytes).unwrap();
        let mut out = Vec::new();
        dispatch_agy(snapshot, event, Instant::now(), &mut out).unwrap();
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn agy_pretooluse_rewrites_lazy_and_eager_mcp_with_bound_cwd_and_canonical_transcript() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = make_snapshot(
            dir.path(),
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Disabled,
        );
        let (recorded, handle) = spawn_mock_daemon(
            &snapshot.recovery_socket_path,
            2,
            RecoveryRequestStatus::Complete,
        );
        let full_transcript = brain_transcript(CONV_ID, "transcript_full.jsonl");
        let expected_transcript = brain_transcript(CONV_ID, "transcript.jsonl");

        let mut lazy = agy_pretool(
            "/work/repo-a",
            2,
            "call_lazy",
            "call_mcp_tool",
            json!({
                "ServerName": "evertrace_memory",
                "ToolName": "evertrace",
                "Arguments": { "action": "search", "workspace": "@active", "input": "hello" }
            }),
        );
        lazy["transcriptPath"] = json!(full_transcript);
        let lazy_out = run_agy(snapshot.clone(), &lazy);
        assert_eq!(lazy_out["decision"], "allow");
        assert_eq!(lazy_out["overwrite"]["Arguments"]["workspace"], BOUND_TOKEN);
        assert_eq!(lazy_out["overwrite"]["Arguments"]["input"], "hello");

        let mut eager = agy_pretool(
            "/work/repo-b",
            3,
            "call_eager",
            "mcp_evertrace_memory_evertrace",
            json!({
                "action": "search",
                "workspace": "@active",
                "input": "world",
                "toolSummary": "Search EverTrace"
            }),
        );
        eager["transcriptPath"] = json!(full_transcript);
        let eager_out = run_agy(snapshot.clone(), &eager);
        assert_eq!(
            eager_out,
            json!({"decision": "allow", "overwrite": {"workspace": BOUND_TOKEN}})
        );

        handle.join().unwrap();
        let cmds = recorded.lock().unwrap();
        assert_eq!(cmds.len(), 2);
        let Command::IssueMcpBinding(first) = &cmds[0] else {
            panic!("expected IssueMcpBinding");
        };
        assert_eq!(first.bound_cwd.as_deref(), Some("/work/repo-a"));
        assert_eq!(
            first.transcript_path.as_deref(),
            Some(expected_transcript.as_str())
        );
        assert_eq!(first.turn_id, "step-2");
        let Command::IssueMcpBinding(second) = &cmds[1] else {
            panic!("expected IssueMcpBinding");
        };
        assert_eq!(second.bound_cwd.as_deref(), Some("/work/repo-b"));
        assert_eq!(second.turn_id, "step-3");

        let offline_dir = tempfile::tempdir().unwrap();
        let offline_snapshot = make_snapshot(
            offline_dir.path(),
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Disabled,
        );
        let offline_active = run_agy(offline_snapshot.clone(), &lazy);
        assert_eq!(offline_active["decision"], "deny");
        assert!(
            offline_active["reason"]
                .as_str()
                .unwrap()
                .contains("@active")
        );
        let mut explicit_ws = lazy.clone();
        explicit_ws["toolCall"]["args"]["Arguments"]["workspace"] = json!("path_hint:/work/repo-a");
        assert_eq!(
            run_agy(offline_snapshot, &explicit_ws),
            json!({"decision": "allow"})
        );
    }

    #[test]
    fn agy_recovery_barrier_fast_allows_readonly_and_enforces_complete_vs_failed() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = make_snapshot(
            dir.path(),
            RecoveryGateMode::Active,
            RecallCueGateMode::Disabled,
        );

        let read_only = agy_pretool(
            "/work/repo",
            0,
            "c_ro",
            "read_file",
            json!({"Path": "/work/repo/a.rs"}),
        );
        assert_eq!(
            run_agy(snapshot.clone(), &read_only),
            json!({"decision": "allow"})
        );
        let safe_cmd = agy_pretool(
            "/work/repo",
            1,
            "c_ls",
            "run_command",
            json!({"CommandLine": "git status"}),
        );
        assert_eq!(
            run_agy(snapshot.clone(), &safe_cmd),
            json!({"decision": "allow"})
        );
        assert!(!snapshot.spool_dir.exists());

        let bad_cmd = agy_pretool("/work/repo", 2, "c_bad", "run_command", json!({}));
        assert_barrier_denied(&run_agy(snapshot.clone(), &bad_cmd));

        let (recorded, handle) = spawn_mock_daemon(
            &snapshot.recovery_socket_path,
            2,
            RecoveryRequestStatus::Complete,
        );
        let reset = agy_pretool(
            "/work/repo",
            3,
            "c_reset",
            "run_command",
            json!({"CommandLine": "git reset --hard HEAD~1"}),
        );
        assert_eq!(
            run_agy(snapshot.clone(), &reset),
            json!({"decision": "allow"})
        );
        let edit = agy_pretool(
            "/work/repo",
            4,
            "c_edit",
            "edit_file",
            json!({"Path": "/work/repo/src/lib.rs"}),
        );
        assert_eq!(
            run_agy(snapshot.clone(), &edit),
            json!({"decision": "allow"})
        );
        handle.join().unwrap();
        assert_eq!(recorded.lock().unwrap().len(), 2);

        let fail_dir = tempfile::tempdir().unwrap();
        let fail_snapshot = make_snapshot(
            fail_dir.path(),
            RecoveryGateMode::Active,
            RecallCueGateMode::Disabled,
        );
        let (_, fail_handle) = spawn_mock_daemon(
            &fail_snapshot.recovery_socket_path,
            1,
            RecoveryRequestStatus::Failed,
        );
        let denied = run_agy(fail_snapshot, &reset);
        fail_handle.join().unwrap();
        assert_barrier_denied(&denied);

        let err_dir = tempfile::tempdir().unwrap();
        let err_snapshot = make_snapshot(
            err_dir.path(),
            RecoveryGateMode::Active,
            RecallCueGateMode::Disabled,
        );
        let (_, err_handle) =
            spawn_mock_daemon_with(&err_snapshot.recovery_socket_path, 1, |request_id, cmd| {
                match cmd {
                    Command::RecoveryBarrier(_) => {
                        ServerEnvelope::Error(evertrace_protocol::error::WireError {
                            code: evertrace_domain::error::ErrorCode::StoreCorrupt,
                            request_id: Some(request_id),
                        })
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            });
        let err_denied = run_agy(err_snapshot, &reset);
        err_handle.join().unwrap();
        assert_barrier_denied(&err_denied);
    }

    #[test]
    fn agy_pre_invocation_cue_only_fires_at_zero_and_lifecycle_hooks_canonicalize() {
        let dir = tempfile::tempdir().unwrap();
        let mut snapshot = make_snapshot(
            dir.path(),
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Active,
        );
        let manifest = test_manifest_id();
        snapshot.recall_cues.push(make_recall_cue(
            CONV_ID,
            "lane:agy",
            &manifest,
            snapshot.generation,
            9,
            i64::MAX,
        ));

        let mut multi_snap = snapshot.clone();
        let earlier_cue = make_recall_cue(
            CONV_ID,
            "lane:agy-2",
            &manifest,
            snapshot.generation,
            10,
            i64::MAX - 1,
        );
        multi_snap.recall_cues.push(earlier_cue.clone());
        assert_eq!(
            select_agy_recall_cue(&multi_snap, CONV_ID),
            Some(earlier_cue.clone())
        );

        let retry_dir = tempfile::tempdir().unwrap();
        let mut retry_snap = make_snapshot(
            retry_dir.path(),
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Active,
        );
        retry_snap.recall_cues = multi_snap.recall_cues.clone();
        let rejected_attempt = earlier_cue.presentation_attempt_id;
        let (retry_recorded, retry_handle) = spawn_mock_daemon_with(
            &retry_snap.recovery_socket_path,
            3,
            move |request_id, cmd| match cmd {
                Command::RecallCue(RecallCueCommand::Authorize { ref snapshot })
                    if snapshot.presentation_attempt_id == rejected_attempt =>
                {
                    ServerEnvelope::Error(evertrace_protocol::error::WireError {
                        code: evertrace_domain::error::ErrorCode::Conflict,
                        request_id: Some(request_id),
                    })
                }
                other => default_mock_response(request_id, other, RecoveryRequestStatus::Complete),
            },
        );
        let expected_transcript = brain_transcript(CONV_ID, "transcript.jsonl");
        let expected_cue_json = json!({
            "injectSteps": [{ "systemMessage": { "systemMessage": RECALL_CUE_MESSAGE } }]
        });
        let retry_out = run_agy(retry_snap, &agy_pre_invocation(&expected_transcript, 0, 1));
        retry_handle.join().unwrap();
        assert_eq!(retry_out, expected_cue_json);
        let retry_cmds = retry_recorded.lock().unwrap();
        assert_eq!(
            retry_cmds
                .iter()
                .filter(|c| matches!(c, Command::RecallCue(RecallCueCommand::Authorize { .. })))
                .count(),
            2
        );
        assert!(retry_cmds.iter().any(|c| matches!(
            c,
            Command::RecallCue(RecallCueCommand::Outcome {
                snapshot,
                outcome: PresentationAttemptState::Emitted,
            }) if snapshot.presentation_attempt_id != rejected_attempt
        )));

        let (recorded, handle) = spawn_mock_daemon(
            &snapshot.recovery_socket_path,
            5,
            RecoveryRequestStatus::Complete,
        );
        let full_transcript = brain_transcript(CONV_ID, "transcript_full.jsonl");

        assert_eq!(
            run_agy(
                snapshot.clone(),
                &agy_session_start(CONV_ID, None, &full_transcript)
            ),
            json!({})
        );
        assert_eq!(
            run_agy(
                snapshot.clone(),
                &agy_pre_invocation(&full_transcript, 0, 1)
            ),
            expected_cue_json
        );
        assert_eq!(
            run_agy(
                snapshot.clone(),
                &agy_pre_invocation(&full_transcript, 1, 2)
            ),
            json!({})
        );
        assert_eq!(
            run_agy(
                snapshot.clone(),
                &agy_post_tool(&full_transcript, 2, "c_ro", "read_file")
            ),
            json!({})
        );
        assert_eq!(
            run_agy(
                snapshot.clone(),
                &agy_post_tool(&full_transcript, 3, "c_ed", "edit_file")
            ),
            json!({})
        );
        assert_eq!(
            run_agy(snapshot.clone(), &agy_stop(&full_transcript)),
            json!({"decision": ""})
        );

        handle.join().unwrap();
        let cmds = recorded.lock().unwrap();
        assert_eq!(cmds.len(), 6);
        let observed_paths: Vec<&str> = cmds
            .iter()
            .filter_map(|cmd| match cmd {
                Command::ObserveSessionSource(obs) => Some(obs.transcript_path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(observed_paths.len(), 4);
        assert!(
            observed_paths
                .iter()
                .all(|path| *path == expected_transcript)
        );
        assert!(cmds.iter().any(|cmd| matches!(
            cmd,
            Command::RecallCue(RecallCueCommand::Outcome {
                outcome: PresentationAttemptState::Emitted,
                ..
            })
        )));

        let brain = dir.path().join(".gemini/antigravity/brain");
        let logs = brain.join(CONV_ID).join(".system_generated/logs");
        fs::create_dir_all(&logs).unwrap();
        for ancestor in [
            dir.path().join(".gemini"),
            dir.path().join(".gemini/antigravity"),
            brain.clone(),
            brain.join(CONV_ID),
            brain.join(CONV_ID).join(".system_generated"),
            logs.clone(),
        ] {
            fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let compact = logs.join("transcript.jsonl");
        let line =
            b"{\"step_index\":0,\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-08T09:00:00Z\"}\n";
        fs::write(&compact, line).unwrap();
        fs::set_permissions(&compact, fs::Permissions::from_mode(0o600)).unwrap();
        let full = logs.join("transcript_full.jsonl");
        fs::write(&full, [line.as_slice(), line.as_slice()].concat()).unwrap();
        fs::set_permissions(&full, fs::Permissions::from_mode(0o600)).unwrap();
        for target in [&compact, &full] {
            let meta = fs::metadata(target).unwrap();
            let call = SourceLocalNativeCall {
                session_id: CONV_ID.into(),
                agent_id: None,
                transcript_path: Some(target.to_string_lossy().into_owned()),
                request_id: "call_1".into(),
                turn_id: "step-0".into(),
                tool_name: "run_command".into(),
                namespace_witness: None,
            };
            let witness = freeze_native_namespace(
                EvidenceSourceKind::AgyHook,
                &call,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            assert!(call.accepts_witness(&witness));
            assert_eq!(witness.namespace.root_session, CONV_ID);
            assert_eq!(
                witness.filesystem_inode,
                std::os::unix::fs::MetadataExt::ino(&meta)
            );
            assert_eq!(witness.observed_file_length, meta.len());
        }
    }

    #[test]
    fn agy_forwards_root_conversation_parent_flag_and_handles_oversize_or_invalid_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let active = make_snapshot(
            dir.path(),
            RecoveryGateMode::Active,
            RecallCueGateMode::Disabled,
        );
        let disabled = make_snapshot(
            dir.path(),
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Disabled,
        );

        let (recorded, handle) = spawn_mock_daemon(
            &disabled.recovery_socket_path,
            2,
            RecoveryRequestStatus::Complete,
        );
        let child_id = "0eeec7e3-7e58-4cd5-aaac-1a656aafcd4e";
        let child_tx = brain_transcript(child_id, "transcript.jsonl");
        let root_tx = brain_transcript(CONV_ID, "transcript.jsonl");
        assert_eq!(
            run_agy(
                disabled.clone(),
                &agy_session_start(child_id, Some(CONV_ID), &child_tx)
            ),
            json!({})
        );
        assert_eq!(
            run_agy(
                disabled.clone(),
                &agy_session_start(CONV_ID, Some(CONV_ID), &root_tx)
            ),
            json!({})
        );
        handle.join().unwrap();
        let cmds = recorded.lock().unwrap();
        let parent_flags: Vec<Option<bool>> = cmds
            .iter()
            .filter_map(|cmd| match cmd {
                Command::ObserveSessionSource(obs) => Some(obs.has_parent_session),
                _ => None,
            })
            .collect();
        assert_eq!(parent_flags, vec![Some(true), Some(false)]);

        let oversized_prefix = format!(
            "{{\"conversationId\":\"{CONV_ID}\",\"hookEventName\":\"PreToolUse\",\
             \"toolCall\":{{\"name\":\"write_file\",\"args\":{{\"Content\":\"{}",
            "x".repeat(64)
        );
        let invalid_pretool = serde_json::to_vec(&json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "relative/not-abs",
            "toolCall": {"id": "c1", "name": "write_file", "args": {}}
        }))
        .unwrap();
        let invalid_stop = serde_json::to_vec(&json!({
            "hookEventName": "Stop",
            "conversationId": CONV_ID,
            "cwd": "relative/not-abs"
        }))
        .unwrap();

        for (snap, raw, oversized, expected_decision, exact_json) in [
            (&active, oversized_prefix.as_bytes(), true, "deny", None),
            (&disabled, oversized_prefix.as_bytes(), true, "allow", None),
            (&active, invalid_pretool.as_slice(), false, "deny", None),
            (&disabled, invalid_pretool.as_slice(), false, "allow", None),
            (
                &active,
                invalid_stop.as_slice(),
                false,
                "",
                Some(json!({"decision": ""})),
            ),
        ] {
            let mut out = Vec::new();
            dispatch_to(snap.clone(), raw, oversized, Instant::now(), &mut out).unwrap();
            let parsed: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(parsed["decision"], expected_decision);
            if let Some(expected) = exact_json {
                assert_eq!(parsed, expected);
            }
        }

        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(
            dispatch_to(
                active.clone(),
                oversized_prefix.as_bytes(),
                true,
                Instant::now(),
                &mut FailingWriter,
            )
            .is_err()
        );

        let mut non_agy = Vec::new();
        assert!(
            dispatch_to(
                active,
                b"{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"bash\"}",
                true,
                Instant::now(),
                &mut non_agy,
            )
            .is_err()
        );
        assert!(non_agy.is_empty());
    }
}
