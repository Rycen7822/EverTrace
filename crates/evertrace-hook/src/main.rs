#![forbid(unsafe_code)]
#![deny(warnings)]

use std::{
    env,
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use evertrace_capture::{
    CaptureOutcome, CaptureRecordInput, CaptureRuntime, RecallCueGateMode, RecoveryGateMode,
    RecoveryPreflightCandidate, RuntimeSnapshot,
};
use evertrace_codex::{
    binding::{
        BINDING_PROTOCOL_REVISION, CanonicalBindingCall, NativeHookSpecificOutput, NativeHostKind,
        NativeInputSubmission, NativePermissionDecision, NativePreToolUseOutput,
        NativeSessionStart, NativeStop, NativeToolUse, NativeToolUseEvent, PublicWorkspace,
        validated_bound_workspace,
    },
    hook_input::{CaptureHookInput, HookEventKind, MAX_CAPTURE_HOOK_INPUT},
    recovery::classify_codex_pretool_candidate,
};
use evertrace_domain::evidence::{
    CaptureCompleteness, ContentTrust, EvidenceSourceKind, IdentityStrength, ObservationRole,
    SourceRole, UnsupportedRecordClassification,
};
use evertrace_domain::{
    ids::{CommandId, RecoveryCaptureRequestId},
    repository::{DestructiveDetectionStatus, RecoveryRequestStatus},
    revision::RevisionId,
};
use evertrace_protocol::{
    command::{McpBindingIssueCommand, RecoveryBarrierLocator},
    error::SyncProtocolError,
    mcp::McpToolInput,
    request_mcp_binding_sync, request_recall_cue_sync, request_recovery_barrier_sync,
    request_session_source_observation_sync,
};

const CHILD_TIMEOUT: Duration = Duration::from_secs(2);
const RECOVERY_CLEANUP_RESERVE: Duration = Duration::from_millis(25);
const RECALL_CUE_MESSAGE: &str =
    "EverTrace recall is due. Call evertrace with action=search and input=@due before continuing.";
const RECALL_CUE_CONTEXT: &[u8] = concat!(
    "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"additionalContext\":",
    "\"EverTrace recall is due. Call evertrace with action=search and input=@due before continuing.\"}}"
)
.as_bytes();

fn main() {
    let _ = run();
}

fn run() -> Result<(), ()> {
    let started = Instant::now();
    let mut arguments = env::args_os().skip(1);
    let flag = arguments.next().ok_or(())?;
    let path = arguments.next().ok_or(())?;
    if flag != "--runtime-snapshot" || arguments.next().is_some() {
        return Err(());
    }
    let (bytes, oversized) = read_input()?;
    let snapshot = RuntimeSnapshot::load(Path::new(&path)).map_err(|_| ())?;
    dispatch_to(
        snapshot,
        &bytes,
        oversized,
        started,
        &mut io::stdout().lock(),
    )
}

fn dispatch_to(
    snapshot: RuntimeSnapshot,
    bytes: &[u8],
    oversized: bool,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    if oversized {
        return dispatch_agy_fallback(&snapshot, bytes, true, output).unwrap_or(Err(()));
    }
    match evertrace_agy::hook_protocol::parse_agy_hook_input(bytes) {
        Ok(agy_event) => {
            return dispatch_agy(snapshot, agy_event, started, output);
        }
        Err(evertrace_agy::hook_protocol::AgyHookError::NotAgyEvent) => {}
        Err(_) => {
            return dispatch_agy_fallback(&snapshot, bytes, false, output).unwrap_or(Err(()));
        }
    }
    let capture_input = CaptureHookInput::from_json(bytes).ok();
    let native_input = NativeToolUse::from_json(bytes).ok();
    let submission = NativeInputSubmission::from_json(bytes).ok();
    let session_start = NativeSessionStart::from_json(bytes).ok();
    let stop = NativeStop::from_json(bytes).ok();
    match (capture_input, native_input, submission, session_start, stop) {
        (Some(input), None, None, None, None) => {
            capture(snapshot, input, None, None, started, output)
        }
        (None, Some(native), None, None, None)
            if native.hook_event_name == NativeToolUseEvent::PreToolUse
                && native.targets_evertrace() =>
        {
            binding_rewrite(&snapshot, bytes)
        }
        (None, Some(native), None, None, None) => {
            native.validate_host_fields().map_err(|_| ())?;
            match native.hook_event_name {
                NativeToolUseEvent::PreToolUse
                    if native.host_kind == NativeHostKind::Pi
                        && snapshot.recovery_gate == RecoveryGateMode::Active =>
                {
                    if evertrace_pi::recovery::is_pi_read_only_tool(&native.tool_name) {
                        let _ = emit_recovery_allow(NativeHostKind::Pi, output);
                        return Ok(());
                    }
                    let is_bash = native.tool_name == "bash";
                    let native_cwd = std::path::PathBuf::from(&native.cwd);
                    let raw = std::str::from_utf8(bytes).map_err(|_| ())?;
                    let mut normalized = CaptureHookInput::from_native(native, snapshot.generation)
                        .map_err(|_| ())?;
                    normalized.payload = raw.to_owned();
                    blocking_recovery_pretool(
                        NativeHostKind::Pi,
                        snapshot,
                        normalized,
                        native_cwd,
                        is_bash,
                        started,
                        output,
                    )
                }
                NativeToolUseEvent::PostToolUse => {
                    let fresh_cwd = (native.host_kind == NativeHostKind::Pi).then_some(native.cwd);
                    notify_session_source(
                        &snapshot,
                        started,
                        native.session_id,
                        native.transcript_path,
                        native.agent_id,
                        fresh_cwd,
                        None,
                    )
                }
                NativeToolUseEvent::PreToolUse => Ok(()),
            }
        }
        (None, None, Some(submission), None, None) => {
            let fresh_cwd = (submission.host_kind == NativeHostKind::Pi).then_some(submission.cwd);
            notify_session_source(
                &snapshot,
                started,
                submission.session_id,
                submission.transcript_path,
                submission.agent_id,
                fresh_cwd,
                None,
            )
        }
        (None, None, None, Some(session_start), None) => {
            let fresh_cwd = (session_start.host_kind == NativeHostKind::Pi
                && matches!(session_start.source.as_str(), "startup" | "new"))
            .then_some(session_start.cwd);
            notify_session_source(
                &snapshot,
                started,
                session_start.session_id,
                session_start.transcript_path,
                None,
                fresh_cwd,
                None,
            )
        }
        (None, None, None, None, Some(stop)) => notify_session_source(
            &snapshot,
            started,
            stop.session_id,
            stop.transcript_path,
            None,
            None,
            None,
        ),
        _ => Err(()),
    }
}

fn notify_session_source(
    snapshot: &RuntimeSnapshot,
    started: Instant,
    session_id: String,
    transcript_path: Option<String>,
    agent_id: Option<String>,
    fresh_session_cwd: Option<String>,
    has_parent_session: Option<bool>,
) -> Result<(), ()> {
    let Some(transcript_path) = transcript_path else {
        return Ok(());
    };
    let request = evertrace_protocol::command::ObserveSessionSourceCommand {
        session_id,
        transcript_path,
        agent_id,
        fresh_session_cwd,
        has_parent_session,
    };
    if request.validate() {
        send_session_source_observation(snapshot, started, request);
    }
    Ok(())
}

fn agy_has_parent_session(common: &evertrace_agy::hook_protocol::AgyHookCommon) -> Option<bool> {
    common
        .root_conversation_id
        .as_deref()
        .map(|root| root != common.conversation_id)
}

const OVERSIZED_DENY_REASON: &str =
    "Blocked by EverTrace recovery barrier: hook input exceeded size limit.";

fn notify_agy_session_source(
    snapshot: &RuntimeSnapshot,
    started: Instant,
    common: &evertrace_agy::hook_protocol::AgyHookCommon,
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

fn dispatch_agy_fallback(
    snapshot: &RuntimeSnapshot,
    bytes: &[u8],
    oversized: bool,
    output: &mut impl Write,
) -> Option<Result<(), ()>> {
    use evertrace_agy::hook_protocol::{
        AgyPreToolUseOutput, detect_agy_event_name, render_stop_output,
    };

    let event_name = detect_agy_event_name(bytes, oversized)?;
    Some(match event_name {
        "PreToolUse" => {
            let rendered = if snapshot.recovery_gate == RecoveryGateMode::Active {
                let reason = if oversized {
                    OVERSIZED_DENY_REASON
                } else {
                    "Blocked by EverTrace recovery barrier: invalid PreToolUse hook payload."
                };
                AgyPreToolUseOutput::deny(reason).to_json().ok()
            } else {
                AgyPreToolUseOutput::allow().to_json().ok()
            };
            write_agy_output(output, &rendered)
        }
        "Stop" => write_agy_bytes(output, &render_stop_output()),
        "SessionStart" | "PreInvocation" | "PostToolUse" | "PostInvocation" => {
            write_agy_bytes(output, b"{}\n")
        }
        _ if oversized && snapshot.recovery_gate == RecoveryGateMode::Active => write_agy_output(
            output,
            &AgyPreToolUseOutput::deny(OVERSIZED_DENY_REASON)
                .to_json()
                .ok(),
        ),
        _ => write_agy_bytes(output, b"{}\n"),
    })
}

fn send_session_source_observation(
    snapshot: &RuntimeSnapshot,
    started: Instant,
    request: evertrace_protocol::command::ObserveSessionSourceCommand,
) {
    let timeout = CHILD_TIMEOUT.saturating_sub(started.elapsed());
    if timeout >= Duration::from_millis(1) {
        let _ = request_session_source_observation_sync(
            &snapshot.recovery_socket_path,
            env!("CARGO_PKG_VERSION"),
            request,
            timeout,
        );
    }
}

fn dispatch_agy(
    snapshot: RuntimeSnapshot,
    event: evertrace_agy::hook_protocol::AgyHookEvent,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    use evertrace_agy::hook_protocol::{
        AgyHookEvent, AgyPreToolUseOutput, render_post_invocation_output,
        render_post_tool_use_output, render_pre_invocation_output, render_session_start_output,
        render_stop_output,
    };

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
            Err(_) => write_agy_output(output, &AgyPreToolUseOutput::allow().to_json().ok()),
            Ok(None) => {
                if snapshot.recovery_gate != RecoveryGateMode::Active
                    || evertrace_agy::recovery::is_agy_read_only_tool(
                        &tool_call.name,
                        Some(&tool_call.args),
                    )
                {
                    return write_agy_output(output, &AgyPreToolUseOutput::allow().to_json().ok());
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
            write_agy_bytes(output, &render_session_start_output())
        }
        AgyHookEvent::PreInvocation {
            common,
            invocation_num,
            ..
        } => {
            if *invocation_num == 0 {
                let mut stdout_written = false;
                if let Ok(cue_bytes) = render_pre_invocation_output(Some(RECALL_CUE_MESSAGE)) {
                    for cue in select_agy_recall_cues(&snapshot, &common.conversation_id) {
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
                                if state
                                    != evertrace_domain::recall::PresentationAttemptState::FailedPreEmit
                                {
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
                notify_agy_session_source(&snapshot, started, common, true);
                if stdout_written {
                    return Ok(());
                }
            }
            write_agy_output(output, &render_pre_invocation_output(None).ok())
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
            write_agy_bytes(output, &render_post_tool_use_output())
        }
        AgyHookEvent::PostInvocation { .. } => {
            write_agy_bytes(output, &render_post_invocation_output())
        }
        AgyHookEvent::Stop { common, .. } => {
            notify_agy_session_source(&snapshot, started, common, false);
            write_agy_bytes(output, &render_stop_output())
        }
    }
}

fn agy_binding_rewrite(
    snapshot: &RuntimeSnapshot,
    common: &evertrace_agy::hook_protocol::AgyHookCommon,
    tool_call: &evertrace_agy::hook_protocol::AgyToolCall,
    step_idx: u64,
    evertrace_call: &evertrace_agy::hook_protocol::AgyEvertraceCall,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    use evertrace_agy::hook_protocol::AgyPreToolUseOutput;

    let fallback_allow = AgyPreToolUseOutput::allow().to_json().ok();
    let Some(original_input) = mcp_tool_input_from_canonical(&evertrace_call.call) else {
        return write_agy_output(output, &fallback_allow);
    };
    let Ok(parsed_workspace) = PublicWorkspace::parse(&original_input.workspace) else {
        return write_agy_output(output, &fallback_allow);
    };
    let fallback = || {
        if parsed_workspace == PublicWorkspace::Active {
            AgyPreToolUseOutput::deny(
                "Blocked by EverTrace: unable to bind @active workspace to current session cwd.",
            )
            .to_json()
            .ok()
        } else {
            fallback_allow.clone()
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
    let action = match call.action.as_str() {
        "search" => evertrace_protocol::mcp::McpAction::Search,
        "get" => evertrace_protocol::mcp::McpAction::Get,
        "add" => evertrace_protocol::mcp::McpAction::Add,
        "organize" => evertrace_protocol::mcp::McpAction::Organize,
        _ => return None,
    };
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
    event: &evertrace_agy::hook_protocol::AgyHookEvent,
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

fn check_command_budget_or_block(
    host_kind: NativeHostKind,
    check: evertrace_pi::recovery::PiBashInputCheck,
    output: impl Write,
) -> bool {
    use evertrace_pi::recovery::PiBashInputCheck;
    let reason = match (host_kind, check) {
        (_, PiBashInputCheck::Classifiable) => return true,
        (NativeHostKind::Agy, PiBashInputCheck::MissingOrTruncated) => {
            "Blocked by EverTrace recovery barrier: run_command command missing or truncated"
        }
        (NativeHostKind::Agy, PiBashInputCheck::ExceedsClassifierBudget) => {
            "Blocked by EverTrace recovery barrier: run_command command exceeds classifier budget"
        }
        (_, PiBashInputCheck::MissingOrTruncated) => {
            "Blocked by EverTrace recovery barrier: bash command missing or truncated"
        }
        (_, PiBashInputCheck::ExceedsClassifierBudget) => {
            "Blocked by EverTrace recovery barrier: bash command exceeds classifier budget"
        }
    };
    let _ = emit_recovery_block(host_kind, output, reason);
    false
}

fn blocking_recovery_pretool(
    host_kind: NativeHostKind,
    snapshot: RuntimeSnapshot,
    normalized: CaptureHookInput,
    native_cwd: std::path::PathBuf,
    is_shell_tool: bool,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    if is_shell_tool {
        let check = match host_kind {
            NativeHostKind::Agy => {
                evertrace_agy::recovery::check_agy_run_command_budget(&normalized.payload)
            }
            _ => evertrace_pi::recovery::check_pi_bash_command_budget(&normalized.payload),
        };
        if !check_command_budget_or_block(host_kind, check, &mut *output) {
            return Ok(());
        }
    } else if host_kind == NativeHostKind::Agy
        && evertrace_agy::recovery::parse_agy_pretool_payload(&normalized.payload).is_none()
    {
        let _ = emit_recovery_block(
            host_kind,
            output,
            "Blocked by EverTrace recovery barrier: invalid or untargeted file mutation payload",
        );
        return Ok(());
    }
    let Some(preflight) = recovery_preflight(&snapshot, &normalized, Some(&native_cwd)) else {
        let _ = emit_recovery_allow(host_kind, output);
        return Ok(());
    };
    capture(
        snapshot,
        normalized,
        Some(native_cwd),
        Some(Some(preflight)),
        started,
        output,
    )
}

fn read_input() -> Result<(Vec<u8>, bool), ()> {
    let limit = u64::try_from(MAX_CAPTURE_HOOK_INPUT)
        .ok()
        .and_then(|value| value.checked_add(1))
        .ok_or(())?;
    let mut bytes = Vec::new();
    io::stdin()
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    let oversized = bytes.len() > MAX_CAPTURE_HOOK_INPUT;
    if oversized {
        bytes.truncate(MAX_CAPTURE_HOOK_INPUT);
    }
    Ok((bytes, oversized))
}

fn freeze_native_namespace(
    source_kind: EvidenceSourceKind,
    call: &evertrace_domain::evidence::SourceLocalNativeCall,
    deadline: Instant,
) -> Option<evertrace_domain::evidence::SourceLocalNamespaceWitness> {
    use evertrace_capture::{ConfinedReadError, ConfinedReadLimits, ConfinedRoot};
    use evertrace_codex::session_import::MAX_RECORD_BYTES;
    let transcript = call.transcript_path.as_deref()?;
    let (root, relative) = match source_kind {
        EvidenceSourceKind::CodexHook => {
            evertrace_codex::session_import::native_session_path(transcript).ok()?
        }
        EvidenceSourceKind::PiHook => {
            evertrace_pi::session_import::pi_session_path(transcript).ok()?
        }
        EvidenceSourceKind::AgyHook => {
            evertrace_agy::session_import::agy_transcript_witness_path(transcript).ok()?
        }
        _ => return None,
    };
    let root = ConfinedRoot::open_external_source(&root).ok()?;
    let identity = match root.read(
        &relative,
        ConfinedReadLimits {
            single_file_remaining: 0,
            untracked_total_remaining: 0,
            bundle_remaining: 0,
            deadline,
        },
    ) {
        Ok(file) => file.identity,
        Err(ConfinedReadError::LimitExceeded { metadata, .. }) => metadata.identity,
        Err(_) => return None,
    };
    if source_kind == EvidenceSourceKind::AgyHook {
        return evertrace_agy::session_import::namespace_from_transcript(
            call,
            identity.device,
            identity.inode,
            identity.size,
        )
        .ok();
    }
    let mut remaining = MAX_RECORD_BYTES + 1;
    let bytes = root
        .read_first_record(
            &relative,
            identity,
            MAX_RECORD_BYTES,
            &mut remaining,
            deadline,
        )
        .ok()?;
    match source_kind {
        EvidenceSourceKind::CodexHook => evertrace_codex::session_import::namespace_from_header(
            call,
            &bytes,
            identity.device,
            identity.inode,
            identity.size,
        )
        .ok(),
        EvidenceSourceKind::PiHook => evertrace_pi::session_import::namespace_from_header(
            call,
            &bytes,
            identity.device,
            identity.inode,
            identity.size,
        )
        .ok(),
        _ => None,
    }
}

fn capture(
    snapshot: RuntimeSnapshot,
    input: CaptureHookInput,
    native_cwd: Option<std::path::PathBuf>,
    precomputed_preflight: Option<Option<RecoveryPreflightCandidate>>,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    let cue_host_kind = host_kind_for_source(input.source_kind);
    let is_blocking_recovery_pretool =
        matches!(cue_host_kind, NativeHostKind::Pi | NativeHostKind::Agy)
            && input.event_kind == HookEventKind::PreToolUse;
    let gate = snapshot.recovery_gate;
    if precomputed_preflight.is_none()
        && is_blocking_recovery_pretool
        && gate == RecoveryGateMode::Active
    {
        use evertrace_agy::recovery::{AgyPretoolPayload, parse_agy_pretool_payload};
        use evertrace_pi::recovery::{
            MAX_COMMAND_BYTES, PiBashInputCheck, PiPretoolPayload, parse_pi_pretool_payload,
        };

        let shell_cmd = match cue_host_kind {
            NativeHostKind::Pi => match parse_pi_pretool_payload(&input.payload) {
                Some(PiPretoolPayload::Bash { command, .. }) => Some(command),
                _ => None,
            },
            NativeHostKind::Agy => match parse_agy_pretool_payload(&input.payload) {
                Some(AgyPretoolPayload::RunCommand { command, .. }) => Some(command),
                _ => None,
            },
            _ => None,
        };
        if let Some(cmd) = shell_cmd {
            let check = if cmd.len() > MAX_COMMAND_BYTES {
                PiBashInputCheck::ExceedsClassifierBudget
            } else {
                PiBashInputCheck::Classifiable
            };
            if !check_command_budget_or_block(cue_host_kind, check, &mut *output) {
                return Ok(());
            }
        }
    }
    let source_observation = source_observation_request(&input);
    // External metadata is frozen before opening/locking the capture spool.
    let source_local_evidence = input.native_source_call().map(|mut call| {
        call.namespace_witness = freeze_native_namespace(
            input.source_kind,
            &call,
            started + Duration::from_millis(50),
        );
        evertrace_domain::evidence::SourceLocalEvidence::NativeCall(call)
    });
    let preflight = precomputed_preflight
        .unwrap_or_else(|| recovery_preflight(&snapshot, &input, native_cwd.as_deref()));
    let mut runtime = match CaptureRuntime::open_for_admission(snapshot.clone()) {
        Ok(runtime) => runtime,
        Err(_) => {
            if is_blocking_recovery_pretool && gate == RecoveryGateMode::Active {
                let _ = emit_recovery_block(
                    cue_host_kind,
                    output,
                    "Blocked by EverTrace recovery barrier: capture storage unavailable",
                );
                return Ok(());
            }
            return Err(());
        }
    };
    let cue_session_id = input.session_id.clone();
    let cue_adapter_manifest_ref = input.adapter_manifest_ref.clone();
    let cue_host_lane_key = input
        .lifecycle
        .as_ref()
        .map(|lifecycle| lifecycle.host_lane_key.clone());
    let cue_boundary =
        cue_host_kind == NativeHostKind::Codex && input.event_kind == HookEventKind::PreToolUse;
    let socket = snapshot.recovery_socket_path.clone();
    let configured_timeout =
        Duration::from_millis(u64::from(snapshot.recovery_preflight_timeout_ms));
    let record = CaptureRecordInput {
        source_local_evidence,
        spool_record_id: input.spool_record_id,
        source_observation_id_hint: input.source_observation_id_hint,
        source_instance_id: input.source_instance_id,
        source_revision: input.source_revision,
        source_record_identity: input.source_record_identity,
        identity_strength: input.identity_strength,
        source_kind: input.source_kind,
        identity_domain: input.identity_domain,
        source_ref: input.source_ref,
        session_ref: input.session_id,
        turn_ref: input.turn_id,
        tool_ref: input.tool_use_id,
        source_sequence: input.source_sequence,
        source_sequence_origin: input.source_sequence_origin,
        task_id: input.task_id,
        repository_instance_id: input.repository_instance_id,
        worktree_instance_id: input.worktree_instance_id,
        source_byte_range: None,
        source_revision_mode: input.source_revision_mode,
        previous_source_revision: input.previous_source_revision,
        close_watermark: (input.event_kind == HookEventKind::SourceClose)
            .then_some(input.source_sequence),
        observation_role: observation_role(input.event_kind),
        correlation: input.correlation,
        scope_effect_claims: input.scope_effect_claims,
        lifecycle: input.lifecycle,
        unsupported_record_classification: unsupported_classification(
            input.event_kind,
            input.payload.len(),
        ),
        source_role: source_role(input.event_kind),
        content_trust: ContentTrust::Observed,
        capture_completeness: if matches!(
            input.identity_strength,
            Some(IdentityStrength::StableNative | IdentityStrength::StableSourceSequence)
        ) {
            CaptureCompleteness::Complete
        } else {
            CaptureCompleteness::Partial
        },
        surface_eligible: matches!(
            input.event_kind,
            HookEventKind::PreToolUse | HookEventKind::PostToolUse | HookEventKind::InputSubmitted
        ) && input.payload.len()
            <= evertrace_domain::evidence::MAX_EVIDENCE_SURFACE_BYTES,
        adapter_revision: 1,
        adapter_manifest_ref: input.adapter_manifest_ref,
        eligible_event_manifest_ref: input.eligible_event_manifest_ref,
        parser_revision: 1,
        canonicalization_revision: 1,
        event_time_us: input.event_time_us,
        event_time_provenance: None,
        raw_payload: input.payload.into_bytes(),
    };
    let preflight_requested = preflight.is_some();
    let recovery_gap_record = preflight_requested.then(|| record.clone());
    let outcome = match preflight {
        Some(intent) => runtime.capture_with_recovery_preflight(record, intent),
        None => runtime.capture(record),
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(_) => {
            if (preflight_requested
                || (is_blocking_recovery_pretool && gate == RecoveryGateMode::Active))
                && matches!(cue_host_kind, NativeHostKind::Pi | NativeHostKind::Agy)
            {
                let _ = emit_recovery_block(
                    cue_host_kind,
                    output,
                    "Blocked by EverTrace recovery barrier: preflight capture unavailable",
                );
                return Ok(());
            }
            return Err(());
        }
    };
    drop(runtime);
    let durable = matches!(&outcome, CaptureOutcome::Durable { .. });
    if let Some(recovery_gap_record) = recovery_gap_record
        && let CaptureOutcome::Durable {
            spool_record_id,
            recovery_preflight: Some(pending),
            ..
        } = &outcome
    {
        let remaining = recovery_barrier_budget(
            configured_timeout,
            started.elapsed(),
            RECOVERY_CLEANUP_RESERVE,
        );
        let barrier_result = remaining.map(|timeout| {
            request_recovery_barrier_sync(
                &socket,
                env!("CARGO_PKG_VERSION"),
                RecoveryBarrierLocator {
                    spool_record_id: spool_record_id.clone(),
                    recovery_capture_request_id: pending.request_id,
                    pending_revision_id: pending.pending_revision_id,
                },
                timeout,
            )
        });
        let barrier_failed = !matches!(
            (&barrier_result, cue_host_kind),
            (Some(Ok(_)), _)
                | (
                    Some(Err(SyncProtocolError::NotAdmitted)),
                    NativeHostKind::Pi | NativeHostKind::Agy
                )
        );
        if barrier_failed && let Ok(runtime) = CaptureRuntime::open_for_admission(snapshot.clone())
        {
            let _ = runtime.record_recovery_unavailable(&recovery_gap_record);
        }
        if matches!(cue_host_kind, NativeHostKind::Pi | NativeHostKind::Agy) {
            let block_reason = match barrier_result {
                Some(Ok(ref ack))
                    if matches!(
                        ack.status,
                        RecoveryRequestStatus::Complete | RecoveryRequestStatus::Skipped
                    ) =>
                {
                    None
                }
                Some(Err(SyncProtocolError::NotAdmitted)) => None,
                Some(Ok(_)) => Some(
                    "Blocked by EverTrace recovery barrier: recovery snapshot did not complete",
                ),
                Some(Err(_)) | None => {
                    Some("Blocked by EverTrace recovery barrier: recovery snapshot unavailable")
                }
            };
            if let Some(reason) = block_reason {
                let _ = emit_recovery_block(cue_host_kind, output, reason);
                return Ok(());
            }
        }
    } else if preflight_requested
        && matches!(cue_host_kind, NativeHostKind::Pi | NativeHostKind::Agy)
    {
        let _ = emit_recovery_block(
            cue_host_kind,
            output,
            "Blocked by EverTrace recovery barrier: preflight record was not durable",
        );
        return Ok(());
    }
    if durable && let Some(request) = source_observation {
        send_session_source_observation(&snapshot, started, request);
    }
    if is_blocking_recovery_pretool && gate == RecoveryGateMode::Active {
        let _ = emit_recovery_allow(cue_host_kind, &mut *output);
    }
    if let Some(cue) = select_recall_cue(
        &snapshot,
        cue_host_kind,
        &cue_session_id,
        cue_host_lane_key.as_deref(),
        &cue_adapter_manifest_ref,
        cue_boundary,
    ) {
        let remaining = Duration::from_millis(250).saturating_sub(started.elapsed());
        if remaining >= Duration::from_millis(1) {
            let _ = request_recall_cue_sync(
                &snapshot.recovery_socket_path,
                env!("CARGO_PKG_VERSION"),
                cue,
                remaining,
                |_| emit_recall_context(&mut *output),
            );
        }
    }
    Ok(())
}

const fn host_kind_for_source(source_kind: EvidenceSourceKind) -> NativeHostKind {
    match source_kind {
        EvidenceSourceKind::PiHook | EvidenceSourceKind::PiSessionJsonl => NativeHostKind::Pi,
        EvidenceSourceKind::AgyHook | EvidenceSourceKind::AgySessionJsonl => NativeHostKind::Agy,
        _ => NativeHostKind::Codex,
    }
}

fn select_agy_recall_cues(
    snapshot: &RuntimeSnapshot,
    conversation_id: &str,
) -> Vec<evertrace_domain::recall::RecallCueSnapshot> {
    let Some(manifest) = snapshot.recall_cue_adapter_manifest_id.as_deref() else {
        return Vec::new();
    };
    if snapshot.recall_cue_gate != RecallCueGateMode::Active {
        return Vec::new();
    }
    let Some(now) = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
    else {
        return Vec::new();
    };
    let mut cues: Vec<_> = snapshot
        .recall_cues
        .iter()
        .filter(|cue| {
            cue.session_id == conversation_id
                && cue.adapter_manifest_id == manifest
                && cue.runtime_generation == snapshot.generation
                && cue.expires_at_us > now
        })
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

fn select_recall_cue(
    snapshot: &RuntimeSnapshot,
    host_kind: NativeHostKind,
    session_id: &str,
    host_lane_key: Option<&str>,
    adapter_manifest_id: &str,
    cue_boundary: bool,
) -> Option<evertrace_domain::recall::RecallCueSnapshot> {
    if host_kind != NativeHostKind::Codex
        || snapshot.recall_cue_gate != RecallCueGateMode::Active
        || !cue_boundary
        || snapshot.recall_cue_adapter_manifest_id.as_deref() != Some(adapter_manifest_id)
    {
        return None;
    }
    let required_lane = host_lane_key?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())?;
    let mut matches = snapshot.recall_cues.iter().filter(|cue| {
        cue.session_id == session_id
            && cue.host_lane_key == required_lane
            && cue.adapter_manifest_id == adapter_manifest_id
            && cue.runtime_generation == snapshot.generation
            && cue.expires_at_us > now
    });
    let cue = matches.next()?.clone();
    matches.next().is_none().then_some(cue)
}

fn source_observation_request(
    input: &CaptureHookInput,
) -> Option<evertrace_protocol::command::ObserveSessionSourceCommand> {
    let (session_id, transcript_path, agent_id, fresh_session_cwd) = match input.event_kind {
        HookEventKind::SessionStarted => {
            let native = NativeSessionStart::from_json(input.payload.as_bytes()).ok()?;
            let fresh_cwd = (matches!(
                input.source_kind,
                EvidenceSourceKind::PiHook | EvidenceSourceKind::AgyHook
            ) && matches!(native.source.as_str(), "startup" | "new"))
            .then_some(native.cwd);
            (native.session_id, native.transcript_path?, None, fresh_cwd)
        }
        HookEventKind::InputSubmitted => {
            let native = NativeInputSubmission::from_json(input.payload.as_bytes()).ok()?;
            let fresh_cwd = matches!(
                input.source_kind,
                EvidenceSourceKind::PiHook | EvidenceSourceKind::AgyHook
            )
            .then_some(native.cwd);
            (
                native.session_id,
                native.transcript_path?,
                native.agent_id,
                fresh_cwd,
            )
        }
        HookEventKind::ParentSessionEnd => {
            let native = NativeStop::from_json(input.payload.as_bytes()).ok()?;
            (native.session_id, native.transcript_path?, None, None)
        }
        _ => return None,
    };
    let transcript_path = if input.source_kind == EvidenceSourceKind::AgyHook
        && let Ok(canonical) =
            evertrace_agy::session_import::canonical_agy_transcript_path(&transcript_path)
        && let Some(text) = canonical.to_str()
    {
        text.to_owned()
    } else {
        transcript_path
    };
    let request = evertrace_protocol::command::ObserveSessionSourceCommand {
        session_id,
        transcript_path,
        agent_id,
        fresh_session_cwd,
        has_parent_session: None,
    };
    request.validate().then_some(request)
}

fn emit_recall_bytes(
    mut output: impl Write,
    bytes: &[u8],
) -> evertrace_domain::recall::PresentationAttemptState {
    use evertrace_domain::recall::PresentationAttemptState;

    let mut written = 0;
    while written < bytes.len() {
        match output.write(&bytes[written..]) {
            Ok(0) | Err(_) if written == 0 => return PresentationAttemptState::FailedPreEmit,
            Ok(0) | Err(_) => return PresentationAttemptState::PresentationUnknown,
            Ok(count) => written += count,
        }
    }
    if output.flush().is_err() {
        PresentationAttemptState::PresentationUnknown
    } else {
        PresentationAttemptState::Emitted
    }
}

fn emit_recall_context(output: impl Write) -> evertrace_domain::recall::PresentationAttemptState {
    emit_recall_bytes(output, RECALL_CUE_CONTEXT)
}

fn recovery_preflight(
    snapshot: &RuntimeSnapshot,
    input: &CaptureHookInput,
    native_cwd: Option<&Path>,
) -> Option<RecoveryPreflightCandidate> {
    let cwd = recovery_observed_cwd(input, native_cwd)?;
    if !recovery_candidate_matches_at(snapshot, input, &cwd) {
        return None;
    }
    Some(RecoveryPreflightCandidate {
        pending_command_id: CommandId::new_v7(),
        recovery_capture_request_id: RecoveryCaptureRequestId::new_v7(),
        pending_revision_id: RevisionId::new_v7(),
        observed_cwd: cwd.to_string_lossy().into_owned(),
        classifier_revision: snapshot.recovery_classifier_revision,
        adapter_manifest_id: input.adapter_manifest_ref.clone(),
    })
}

fn recovery_observed_cwd(
    input: &CaptureHookInput,
    native_cwd: Option<&Path>,
) -> Option<std::path::PathBuf> {
    if matches!(
        input.source_kind,
        EvidenceSourceKind::PiHook | EvidenceSourceKind::AgyHook
    ) && let Some(path) = native_cwd
    {
        return path.is_absolute().then(|| path.to_path_buf());
    }
    env::current_dir().ok()
}

fn emit_recovery_allow(host_kind: NativeHostKind, mut output: impl Write) -> io::Result<()> {
    let bytes = match host_kind {
        NativeHostKind::Agy => br#"{"decision":"allow"}"#.as_slice(),
        _ => {
            br#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#
                .as_slice()
        }
    };
    output.write_all(bytes)?;
    output.flush()
}

fn emit_recovery_block(
    host_kind: NativeHostKind,
    mut output: impl Write,
    reason: &'static str,
) -> io::Result<()> {
    let payload = match host_kind {
        NativeHostKind::Agy => evertrace_agy::hook_protocol::AgyPreToolUseOutput::deny(reason)
            .to_json()
            .unwrap_or_else(|_| br#"{"decision":"deny"}"#.to_vec()),
        _ => format!(
            concat!(
                "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",",
                "\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"{}\"}}}}"
            ),
            reason
        )
        .into_bytes(),
    };
    output.write_all(&payload)?;
    output.flush()
}

fn binding_rewrite(snapshot: &RuntimeSnapshot, bytes: &[u8]) -> Result<(), ()> {
    let mut native = NativeToolUse::<McpToolInput>::from_json(bytes).map_err(|_| ())?;
    native.validate_host_fields().map_err(|_| ())?;
    if !native.targets_evertrace() || !native.tool_input.validate() {
        return Ok(());
    }
    PublicWorkspace::parse(&native.tool_input.workspace).map_err(|_| ())?;
    let original_call = CanonicalBindingCall {
        action: native.tool_input.action.as_str().into(),
        workspace: native.tool_input.workspace.clone(),
        input: native.tool_input.input.clone(),
        refs: native.tool_input.refs.clone(),
    };
    let issued = request_mcp_binding_sync(
        &snapshot.recovery_socket_path,
        env!("CARGO_PKG_VERSION"),
        McpBindingIssueCommand {
            session_id: native.session_id,
            turn_id: native.turn_id,
            tool_use_id: native.tool_use_id,
            agent_id: native.agent_id,
            transcript_path: native.transcript_path,
            bound_cwd: None,
            original_input: native.tool_input.clone(),
            launcher_protocol_revision: BINDING_PROTOCOL_REVISION,
        },
        CHILD_TIMEOUT,
    )
    .map_err(|_| ())?;
    native.tool_input.workspace =
        validated_bound_workspace(&original_call, &issued.bound_workspace).map_err(|_| ())?;
    let output = NativePreToolUseOutput {
        hook_specific_output: NativeHookSpecificOutput {
            hook_event_name: NativeToolUseEvent::PreToolUse,
            permission_decision: NativePermissionDecision::Allow,
            updated_input: native.tool_input,
        },
    };
    io::stdout()
        .write_all(&output.to_json().map_err(|_| ())?)
        .map_err(|_| ())
}

fn recovery_candidate_matches_at(
    snapshot: &RuntimeSnapshot,
    input: &CaptureHookInput,
    cwd: &Path,
) -> bool {
    if snapshot.recovery_gate != RecoveryGateMode::Active
        || input.event_kind != HookEventKind::PreToolUse
        || snapshot.recovery_adapter_manifest_id.as_deref()
            != Some(input.adapter_manifest_ref.as_str())
    {
        return false;
    }
    match input.source_kind {
        EvidenceSourceKind::CodexHook => {
            if input.repository_instance_id.is_none() || input.worktree_instance_id.is_none() {
                return false;
            }
            classify_codex_pretool_candidate(&input.payload, cwd).detection_status
                == DestructiveDetectionStatus::Matched
        }
        EvidenceSourceKind::PiHook => {
            evertrace_pi::recovery::classify_pi_pretool_candidate(&input.payload, cwd)
                .detection_status
                == DestructiveDetectionStatus::Matched
        }
        EvidenceSourceKind::AgyHook => {
            evertrace_agy::recovery::classify_agy_pretool_candidate(&input.payload, cwd)
                .detection_status
                == DestructiveDetectionStatus::Matched
        }
        _ => false,
    }
}

fn recovery_barrier_budget(
    configured: Duration,
    elapsed: Duration,
    cleanup_reserve: Duration,
) -> Option<Duration> {
    configured
        .checked_sub(elapsed)?
        .checked_sub(cleanup_reserve)
}

const fn observation_role(kind: HookEventKind) -> ObservationRole {
    match kind {
        HookEventKind::SessionStarted => ObservationRole::StateProbe,
        HookEventKind::InputSubmitted => ObservationRole::Message,
        HookEventKind::PreToolUse => ObservationRole::Intent,
        HookEventKind::PostToolUse => ObservationRole::Result,
        HookEventKind::SubagentStart
        | HookEventKind::SubagentTerminal
        | HookEventKind::Compact
        | HookEventKind::SourceClose
        | HookEventKind::ParentSessionEnd
        | HookEventKind::LivenessProbe => ObservationRole::Lifecycle,
    }
}

const fn source_role(kind: HookEventKind) -> SourceRole {
    match kind {
        HookEventKind::PreToolUse | HookEventKind::PostToolUse => SourceRole::Tool,
        HookEventKind::SessionStarted
        | HookEventKind::InputSubmitted
        | HookEventKind::SubagentStart
        | HookEventKind::SubagentTerminal
        | HookEventKind::Compact
        | HookEventKind::SourceClose
        | HookEventKind::ParentSessionEnd
        | HookEventKind::LivenessProbe => SourceRole::Host,
    }
}

const fn unsupported_classification(
    kind: HookEventKind,
    payload_length: usize,
) -> Option<UnsupportedRecordClassification> {
    if !matches!(kind, HookEventKind::InputSubmitted)
        && payload_length > evertrace_domain::evidence::MAX_EVIDENCE_SURFACE_BYTES
    {
        Some(UnsupportedRecordClassification::UnboundedToolOutput)
    } else {
        None
    }
}

#[cfg(test)]
mod budget_proof {
    use super::*;

    struct ProbeWriter {
        first_write: usize,
        fail_flush: bool,
        calls: usize,
    }

    impl Write for ProbeWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == 1 {
                Ok(self.first_write.min(bytes.len()))
            } else {
                Err(io::Error::other("probe"))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush {
                Err(io::Error::other("probe"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn native_session_start_is_a_source_only_state_probe() {
        let input = CaptureHookInput::from_session_start(
            NativeSessionStart {
                host_kind: NativeHostKind::Codex,
                cwd: "/workspace/project".into(),
                hook_event_name: "SessionStart".into(),
                model: "gpt-5".into(),
                permission_mode: evertrace_codex::binding::NativePermissionMode::Default,
                session_id: "session-a".into(),
                source: "startup".into(),
                transcript_path: Some("/home/test/.codex/sessions/session-a.jsonl".into()),
            },
            7,
        )
        .unwrap();
        assert_eq!(input.event_kind, HookEventKind::SessionStarted);
        assert_eq!(input.turn_id, None);
        assert_eq!(input.tool_use_id, None);
        assert_eq!(
            observation_role(input.event_kind),
            ObservationRole::StateProbe
        );
        assert_eq!(source_role(input.event_kind), SourceRole::Host);
        let request = source_observation_request(&input).unwrap();
        assert_eq!(request.session_id, "session-a");
        assert_eq!(
            request.transcript_path,
            "/home/test/.codex/sessions/session-a.jsonl"
        );
        assert_eq!(request.agent_id, None);
        assert!(!input.payload.contains("\"turn_id\""));
        assert!(!input.payload.contains("\"tool_use_id\""));
    }

    #[test]
    fn pi_session_start_and_stop_emit_pi_hook_observations() {
        let transcript = concat!(
            "/home/test/.pi/agent/sessions/--workspace-project--/",
            "2026-12-04T08-00-00-000Z_019d0000-0000-7000-8000-000000000001.jsonl"
        );
        let start = CaptureHookInput::from_session_start(
            NativeSessionStart {
                host_kind: NativeHostKind::Pi,
                cwd: "/workspace/project".into(),
                hook_event_name: "SessionStart".into(),
                model: "claude-sonnet-4-5".into(),
                permission_mode: evertrace_codex::binding::NativePermissionMode::Default,
                session_id: "019d0000-0000-7000-8000-000000000001".into(),
                source: "resume".into(),
                transcript_path: Some(transcript.into()),
            },
            7,
        )
        .unwrap();
        assert_eq!(start.source_kind, EvidenceSourceKind::PiHook);
        assert_eq!(start.identity_domain, "pi-hook-delivery-v1");
        assert_eq!(start.eligible_event_manifest_ref, "pi_host_events_v1");
        assert_eq!(
            source_observation_request(&start).unwrap().transcript_path,
            transcript
        );

        let stop = CaptureHookInput::from_stop(
            NativeStop {
                host_kind: NativeHostKind::Pi,
                cwd: "/workspace/project".into(),
                hook_event_name: "Stop".into(),
                model: "claude-sonnet-4-5".into(),
                permission_mode: evertrace_codex::binding::NativePermissionMode::Default,
                session_id: "019d0000-0000-7000-8000-000000000001".into(),
                turn_id: Some("turn-1".into()),
                transcript_path: Some(transcript.into()),
                reason: Some("agent_end".into()),
            },
            7,
        )
        .unwrap();
        assert_eq!(stop.source_kind, EvidenceSourceKind::PiHook);
        assert_eq!(stop.event_kind, HookEventKind::ParentSessionEnd);
        assert_eq!(
            source_observation_request(&stop).unwrap().transcript_path,
            transcript
        );
    }

    #[test]
    fn barrier_budget_is_bounded_without_sleeping() {
        assert_eq!(
            recovery_barrier_budget(
                Duration::from_secs(10),
                Duration::from_secs(3),
                Duration::from_millis(25),
            ),
            Some(Duration::from_millis(6_975))
        );
        assert_eq!(
            recovery_barrier_budget(
                Duration::from_secs(10),
                Duration::from_secs(10),
                Duration::from_millis(25),
            ),
            None
        );
    }

    #[test]
    fn recall_cue_is_the_fixed_native_additional_context_envelope() {
        let output = std::str::from_utf8(RECALL_CUE_CONTEXT).unwrap();
        assert_eq!(
            output,
            concat!(
                "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"additionalContext\":",
                "\"EverTrace recall is due. Call evertrace with action=search and input=@due before continuing.\"}}"
            )
        );
        assert!(!output.contains("recall_need"));
        let mut snapshot = RuntimeSnapshot::for_data_dir(
            Path::new("/tmp/evertrace-hook-cue-test"),
            3,
            evertrace_capture::SpoolLimits {
                high_watermark_bytes: 1024,
                low_watermark_bytes: 512,
                max_main_files: 4,
                emergency_slots: 2,
            },
            evertrace_capture::RecoverySnapshotSettings {
                gate: RecoveryGateMode::Disabled,
                preflight_timeout_ms: 100,
                effective_config_hash: [7; 32],
                adapter_manifest_id: None,
                classifier_revision: 1,
                max_bundle_bytes: 4096,
                max_untracked_file_bytes: 1024,
                max_untracked_total_bytes: 2048,
                recall_cue_gate: RecallCueGateMode::Active,
                recall_cue_adapter_manifest_id: Some("manifest:a".into()),
            },
        )
        .unwrap();
        snapshot.recall_cues.push(
            evertrace_domain::recall::RecallCueSnapshot {
                session_id: "session:a".into(),
                execution_lane_id: evertrace_domain::ids::ExecutionLaneId::new_v7(),
                host_lane_key: "lane:a".into(),
                adapter_manifest_id: "manifest:a".into(),
                runtime_generation: 3,
                recall_need_hash: [8; 32],
                presentation_attempt_id: evertrace_domain::ids::PresentationAttemptId::new_v7(),
                expires_at_us: i64::MAX,
                checksum: [0; 32],
            }
            .seal()
            .unwrap(),
        );
        assert!(
            select_recall_cue(
                &snapshot,
                NativeHostKind::Codex,
                "session:a",
                Some("lane:a"),
                "manifest:a",
                true
            )
            .is_some()
        );
        assert!(
            select_recall_cue(
                &snapshot,
                NativeHostKind::Pi,
                "session:a",
                Some("lane:a"),
                "manifest:a",
                true
            )
            .is_none()
        );
        assert!(
            select_recall_cue(
                &snapshot,
                NativeHostKind::Codex,
                "session:b",
                Some("lane:a"),
                "manifest:a",
                true
            )
            .is_none()
        );
        assert!(
            select_recall_cue(
                &snapshot,
                NativeHostKind::Codex,
                "session:a",
                Some("lane:b"),
                "manifest:a",
                true
            )
            .is_none()
        );
        assert!(
            select_recall_cue(
                &snapshot,
                NativeHostKind::Codex,
                "session:a",
                Some("lane:a"),
                "manifest:b",
                true
            )
            .is_none()
        );
        snapshot.recall_cue_gate = RecallCueGateMode::Disabled;
        assert!(
            select_recall_cue(
                &snapshot,
                NativeHostKind::Codex,
                "session:a",
                Some("lane:a"),
                "manifest:a",
                true
            )
            .is_none()
        );
        assert_eq!(
            emit_recall_context(ProbeWriter {
                first_write: 0,
                fail_flush: false,
                calls: 0,
            }),
            evertrace_domain::recall::PresentationAttemptState::FailedPreEmit
        );
        assert_eq!(
            emit_recall_context(ProbeWriter {
                first_write: 1,
                fail_flush: false,
                calls: 0,
            }),
            evertrace_domain::recall::PresentationAttemptState::PresentationUnknown
        );
        assert_eq!(
            emit_recall_context(ProbeWriter {
                first_write: RECALL_CUE_CONTEXT.len(),
                fail_flush: true,
                calls: 0,
            }),
            evertrace_domain::recall::PresentationAttemptState::PresentationUnknown
        );
    }
}

#[cfg(test)]
mod agy_hook_tests {
    use super::*;
    use std::{
        fs,
        os::unix::{fs::PermissionsExt, net::UnixListener},
        sync::{Arc, Mutex},
        thread,
    };

    use evertrace_capture::{DeviceKeyStore, RecoverySnapshotSettings, SpoolLimits};
    use evertrace_domain::{
        ids::{ExecutionLaneId, PresentationAttemptId, RecoveryBundleId},
        recall::{PresentationAttemptState, RecallCueSnapshot},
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
        let manifest = test_manifest_id();
        let snapshot = RuntimeSnapshot::for_data_dir(
            dir,
            7,
            SpoolLimits {
                high_watermark_bytes: 1024 * 1024,
                low_watermark_bytes: 512 * 1024,
                max_main_files: 4,
                emergency_slots: 2,
            },
            RecoverySnapshotSettings {
                gate: recovery_gate,
                preflight_timeout_ms: 500,
                effective_config_hash: [7; 32],
                adapter_manifest_id: (recovery_gate == RecoveryGateMode::Active)
                    .then(|| manifest.clone()),
                classifier_revision: 1,
                max_bundle_bytes: 4096,
                max_untracked_file_bytes: 1024,
                max_untracked_total_bytes: 2048,
                recall_cue_gate,
                recall_cue_adapter_manifest_id: (recall_cue_gate == RecallCueGateMode::Active)
                    .then_some(manifest),
            },
        )
        .unwrap();
        DeviceKeyStore::new(snapshot.device_key_dir.clone())
            .load_or_create()
            .unwrap();
        snapshot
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
                                "mock daemon timed out waiting for connection {idx}/{expected_conns}"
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

                loop {
                    let Ok(ClientEnvelope::Command(env)) =
                        read_frame_sync::<ClientEnvelope>(&mut stream, MAX_FRAME_SIZE)
                    else {
                        break;
                    };
                    let cmd = env.command.clone();
                    recorded_bg.lock().unwrap().push(cmd.clone());
                    let reply = responder(env.request_id, cmd);
                    write_frame_sync(&mut stream, &reply, MAX_FRAME_SIZE).unwrap();
                }
            }
        });
        (recorded, handle)
    }

    fn spawn_mock_daemon(
        socket_path: &Path,
        expected_conns: usize,
        barrier_status: RecoveryRequestStatus,
    ) -> (Arc<Mutex<Vec<Command>>>, thread::JoinHandle<()>) {
        spawn_mock_daemon_with(socket_path, expected_conns, move |request_id, cmd| {
            let response = match cmd {
                Command::IssueMcpBinding(_) => {
                    Response::McpBindingIssued(McpBindingIssuedResponse {
                        bound_workspace: BOUND_TOKEN.into(),
                        expires_at_us: i64::MAX,
                    })
                }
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
        })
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
        let full_transcript = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_ID}/.system_generated/logs/transcript_full.jsonl"
        );
        let expected_transcript = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_ID}/.system_generated/logs/transcript.jsonl"
        );

        let lazy = json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo-a",
            "transcriptPath": full_transcript,
            "stepIdx": 2,
            "toolCall": {
                "id": "call_lazy",
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "evertrace_memory",
                    "ToolName": "evertrace",
                    "Arguments": {
                        "action": "search",
                        "workspace": "@active",
                        "input": "hello"
                    }
                }
            }
        });
        let lazy_out = run_agy(snapshot.clone(), &lazy);
        assert_eq!(lazy_out["decision"], "allow");
        assert_eq!(lazy_out["overwrite"]["Arguments"]["workspace"], BOUND_TOKEN);
        assert_eq!(lazy_out["overwrite"]["Arguments"]["input"], "hello");

        let eager = json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo-b",
            "transcriptPath": full_transcript,
            "stepIdx": 3,
            "toolCall": {
                "id": "call_eager",
                "name": "mcp_evertrace_memory_evertrace",
                "args": {
                    "action": "search",
                    "workspace": "@active",
                    "input": "world",
                    "toolSummary": "Search EverTrace"
                }
            }
        });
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

        // Daemon unreachable fails closed for @active (preventing wrong-cwd MCP resolution),
        // while explicit workspaces still degrade cleanly to plain allow.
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
    fn agy_pretool_candidate_deduplicates_git_worktree_remove_targets() {
        use evertrace_domain::repository::DestructiveClass;
        use std::path::PathBuf;

        let same_cwd = json!({
            "cwd": "/repo",
            "toolCall": {
                "id": "c_wt_same",
                "name": "run_command",
                "args": {"CommandLine": "git worktree remove /repo"}
            }
        })
        .to_string();
        let res =
            evertrace_agy::recovery::classify_agy_pretool_candidate(&same_cwd, Path::new("/repo"));
        assert_eq!(res.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(
            res.destructive_class,
            Some(DestructiveClass::GitWorktreeRemove)
        );
        assert_eq!(res.target_worktree, Some(PathBuf::from("/repo")));

        let repeated = json!({
            "cwd": "/repo",
            "toolCall": {
                "id": "c_wt_rep",
                "name": "run_command",
                "args": {"CommandLine": "git worktree remove /wt && git worktree remove /wt"}
            }
        })
        .to_string();
        let rep_res =
            evertrace_agy::recovery::classify_agy_pretool_candidate(&repeated, Path::new("/repo"));
        assert_eq!(
            rep_res.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            rep_res.destructive_class,
            Some(DestructiveClass::GitWorktreeRemove)
        );
        assert_eq!(rep_res.target_worktree, Some(PathBuf::from("/wt")));
    }

    #[test]
    fn agy_recovery_barrier_fast_allows_readonly_and_enforces_complete_vs_failed() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = make_snapshot(
            dir.path(),
            RecoveryGateMode::Active,
            RecallCueGateMode::Disabled,
        );

        // Read-only tool and safe run_command fast-allow with zero daemon RPCs or spool writes.
        let read_only = json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "stepIdx": 0,
            "toolCall": {"id": "c_ro", "name": "read_file", "args": {"Path": "/work/repo/a.rs"}}
        });
        assert_eq!(
            run_agy(snapshot.clone(), &read_only),
            json!({"decision": "allow"})
        );
        let safe_cmd = json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "stepIdx": 1,
            "toolCall": {"id": "c_ls", "name": "run_command", "args": {"CommandLine": "git status"}}
        });
        assert_eq!(
            run_agy(snapshot.clone(), &safe_cmd),
            json!({"decision": "allow"})
        );
        assert!(!snapshot.spool_dir.exists());

        // Missing CommandLine fails closed under Active gate.
        let bad_cmd = json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "stepIdx": 2,
            "toolCall": {"id": "c_bad", "name": "run_command", "args": {}}
        });
        let bad_out = run_agy(snapshot.clone(), &bad_cmd);
        assert_eq!(bad_out["decision"], "deny");
        assert!(
            bad_out["reason"]
                .as_str()
                .unwrap()
                .contains("recovery barrier")
        );

        // Destructive run_command + edit_file succeed when daemon returns Complete.
        let (recorded, handle) = spawn_mock_daemon(
            &snapshot.recovery_socket_path,
            2,
            RecoveryRequestStatus::Complete,
        );
        let reset = json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "stepIdx": 3,
            "toolCall": {
                "id": "c_reset",
                "name": "run_command",
                "args": {"CommandLine": "git reset --hard HEAD~1"}
            }
        });
        assert_eq!(
            run_agy(snapshot.clone(), &reset),
            json!({"decision": "allow"})
        );
        let edit = json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/repo",
            "stepIdx": 4,
            "toolCall": {
                "id": "c_edit",
                "name": "edit_file",
                "args": {"Path": "/work/repo/src/lib.rs"}
            }
        });
        assert_eq!(
            run_agy(snapshot.clone(), &edit),
            json!({"decision": "allow"})
        );
        handle.join().unwrap();
        assert_eq!(recorded.lock().unwrap().len(), 2);

        // Failed barrier denies execution with explicit recovery barrier reason.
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
        assert_eq!(denied["decision"], "deny");
        assert!(
            denied["reason"]
                .as_str()
                .unwrap()
                .contains("recovery barrier")
        );

        // Blocking daemon errors (e.g. StoreCorrupt when commit_failed cannot record a failed capture)
        // must deny execution rather than falling open.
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
        assert_eq!(err_denied["decision"], "deny");
        assert!(
            err_denied["reason"]
                .as_str()
                .unwrap()
                .contains("recovery barrier")
        );
    }

    #[test]
    fn agy_pre_invocation_cue_only_fires_at_zero_and_lifecycle_hooks_canonicalize() {
        let dir = tempfile::tempdir().unwrap();
        let mut snapshot = make_snapshot(
            dir.path(),
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Active,
        );
        let cue = RecallCueSnapshot {
            session_id: CONV_ID.into(),
            execution_lane_id: ExecutionLaneId::new_v7(),
            host_lane_key: "lane:agy".into(),
            adapter_manifest_id: test_manifest_id(),
            runtime_generation: snapshot.generation,
            recall_need_hash: [9; 32],
            presentation_attempt_id: PresentationAttemptId::new_v7(),
            expires_at_us: i64::MAX,
            checksum: [0; 32],
        }
        .seal()
        .unwrap();
        snapshot.recall_cues.push(cue);

        // Multiple eligible cues for the same AGY session must select the earliest-expiring cue deterministically,
        // and if the daemon rejects the first cue, PreInvocation(0) retries the next eligible cue.
        let mut multi_snap = snapshot.clone();
        let later_cue = RecallCueSnapshot {
            session_id: CONV_ID.into(),
            execution_lane_id: ExecutionLaneId::new_v7(),
            host_lane_key: "lane:agy-2".into(),
            adapter_manifest_id: test_manifest_id(),
            runtime_generation: snapshot.generation,
            recall_need_hash: [10; 32],
            presentation_attempt_id: PresentationAttemptId::new_v7(),
            expires_at_us: i64::MAX - 1,
            checksum: [0; 32],
        }
        .seal()
        .unwrap();
        multi_snap.recall_cues.push(later_cue.clone());
        assert_eq!(
            select_agy_recall_cue(&multi_snap, CONV_ID),
            Some(later_cue.clone())
        );

        let retry_dir = tempfile::tempdir().unwrap();
        let mut retry_snap = make_snapshot(
            retry_dir.path(),
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Active,
        );
        retry_snap.recall_cues = multi_snap.recall_cues.clone();
        let rejected_attempt = later_cue.presentation_attempt_id;
        let (retry_recorded, retry_handle) = spawn_mock_daemon_with(
            &retry_snap.recovery_socket_path,
            3,
            move |request_id, cmd| match cmd {
                Command::RecallCue(RecallCueCommand::Authorize { snapshot })
                    if snapshot.presentation_attempt_id == rejected_attempt =>
                {
                    ServerEnvelope::Error(evertrace_protocol::error::WireError {
                        code: evertrace_domain::error::ErrorCode::Conflict,
                        request_id: Some(request_id),
                    })
                }
                Command::RecallCue(RecallCueCommand::Authorize { .. }) => {
                    ServerEnvelope::Response(ResponseEnvelope {
                        request_id,
                        response: Response::RecallCue(RecallCueResponse::Authorized),
                    })
                }
                Command::RecallCue(RecallCueCommand::Outcome { .. }) => {
                    ServerEnvelope::Response(ResponseEnvelope {
                        request_id,
                        response: Response::RecallCue(RecallCueResponse::OutcomeAccepted),
                    })
                }
                Command::ObserveSessionSource(_) => ServerEnvelope::Response(ResponseEnvelope {
                    request_id,
                    response: Response::SessionSourceObserved(SessionSourceObservedResponse {
                        changed: true,
                    }),
                }),
                other => panic!("unexpected retry command: {other:?}"),
            },
        );
        let retry_tx = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_ID}/.system_generated/logs/transcript.jsonl"
        );
        let retry_out = run_agy(
            retry_snap,
            &json!({
                "hookEventName": "PreInvocation",
                "conversationId": CONV_ID,
                "cwd": "/work/repo",
                "transcriptPath": retry_tx,
                "invocationNum": 0,
                "initialNumSteps": 1
            }),
        );
        retry_handle.join().unwrap();
        assert_eq!(
            retry_out,
            json!({
                "injectSteps": [{
                    "systemMessage": {
                        "systemMessage": RECALL_CUE_MESSAGE
                    }
                }]
            })
        );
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

        // Expect 5 connections: SessionStart(observe) + PreInvocation(0)(recall_cue + observe)
        // + PostToolUse(edit_file observe) + Stop(observe). PreInvocation(1) & PostToolUse(read_file)
        // must make 0 RPCs.
        let (recorded, handle) = spawn_mock_daemon(
            &snapshot.recovery_socket_path,
            5,
            RecoveryRequestStatus::Complete,
        );
        let full_transcript = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_ID}/.system_generated/logs/transcript_full.jsonl"
        );
        let expected_transcript = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_ID}/.system_generated/logs/transcript.jsonl"
        );

        assert_eq!(
            run_agy(
                snapshot.clone(),
                &json!({
                    "hookEventName": "SessionStart",
                    "conversationId": CONV_ID,
                    "cwd": "/work/repo",
                    "transcriptPath": full_transcript
                })
            ),
            json!({})
        );

        let pre0 = run_agy(
            snapshot.clone(),
            &json!({
                "hookEventName": "PreInvocation",
                "conversationId": CONV_ID,
                "cwd": "/work/repo",
                "transcriptPath": full_transcript,
                "invocationNum": 0,
                "initialNumSteps": 1
            }),
        );
        assert_eq!(
            pre0,
            json!({
                "injectSteps": [{
                    "systemMessage": {
                        "systemMessage": RECALL_CUE_MESSAGE
                    }
                }]
            })
        );

        let pre1 = run_agy(
            snapshot.clone(),
            &json!({
                "hookEventName": "PreInvocation",
                "conversationId": CONV_ID,
                "cwd": "/work/repo",
                "transcriptPath": full_transcript,
                "invocationNum": 1,
                "initialNumSteps": 2
            }),
        );
        assert_eq!(pre1, json!({}));

        assert_eq!(
            run_agy(
                snapshot.clone(),
                &json!({
                    "hookEventName": "PostToolUse",
                    "conversationId": CONV_ID,
                    "cwd": "/work/repo",
                    "transcriptPath": full_transcript,
                    "stepIdx": 2,
                    "toolCall": {"id": "c_ro", "name": "read_file", "args": {}}
                })
            ),
            json!({})
        );
        assert_eq!(
            run_agy(
                snapshot.clone(),
                &json!({
                    "hookEventName": "PostToolUse",
                    "conversationId": CONV_ID,
                    "cwd": "/work/repo",
                    "transcriptPath": full_transcript,
                    "stepIdx": 3,
                    "toolCall": {"id": "c_ed", "name": "edit_file", "args": {}}
                })
            ),
            json!({})
        );
        assert_eq!(
            run_agy(
                snapshot.clone(),
                &json!({
                    "hookEventName": "Stop",
                    "conversationId": CONV_ID,
                    "cwd": "/work/repo",
                    "transcriptPath": full_transcript,
                    "executionNum": 0,
                    "terminationReason": "NO_TOOL_CALL",
                    "fullyIdle": true
                })
            ),
            json!({"decision": ""})
        );

        handle.join().unwrap();
        let cmds = recorded.lock().unwrap();
        // 4 ObserveSessionSource + 1 Authorize + 1 Outcome(Emitted) = 6 commands across 5 conns.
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

        // freeze_native_namespace resolves sibling transcript.jsonl for AgyHook calls.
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
            let call = evertrace_domain::evidence::SourceLocalNativeCall {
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
        let child_tx = format!(
            "/home/u/.gemini/antigravity/brain/{child_id}/.system_generated/logs/transcript.jsonl"
        );
        let root_tx = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_ID}/.system_generated/logs/transcript.jsonl"
        );
        assert_eq!(
            run_agy(
                disabled.clone(),
                &json!({
                    "hookEventName": "SessionStart",
                    "conversationId": child_id,
                    "rootConversationId": CONV_ID,
                    "cwd": "/work/repo",
                    "transcriptPath": child_tx
                })
            ),
            json!({})
        );
        assert_eq!(
            run_agy(
                disabled.clone(),
                &json!({
                    "hookEventName": "SessionStart",
                    "conversationId": CONV_ID,
                    "rootConversationId": CONV_ID,
                    "cwd": "/work/repo",
                    "transcriptPath": root_tx
                })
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

        let dispatch_json = |snap: &RuntimeSnapshot, raw: &[u8], oversized: bool| -> Value {
            let mut out = Vec::new();
            dispatch_to(snap.clone(), raw, oversized, Instant::now(), &mut out).unwrap();
            serde_json::from_slice(&out).unwrap()
        };

        let oversized_prefix = format!(
            "{{\"conversationId\":\"{CONV_ID}\",\"hookEventName\":\"PreToolUse\",\"toolCall\":{{\"name\":\"write_file\",\"args\":{{\"Content\":\"{}",
            "x".repeat(64)
        );
        assert_eq!(
            dispatch_json(&active, oversized_prefix.as_bytes(), true)["decision"],
            "deny"
        );
        assert_eq!(
            dispatch_json(&disabled, oversized_prefix.as_bytes(), true)["decision"],
            "allow"
        );

        let invalid_pretool = serde_json::to_vec(&json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "relative/not-abs",
            "toolCall": {"id": "c1", "name": "write_file", "args": {}}
        }))
        .unwrap();
        assert_eq!(
            dispatch_json(&active, &invalid_pretool, false)["decision"],
            "deny"
        );
        assert_eq!(
            dispatch_json(&disabled, &invalid_pretool, false)["decision"],
            "allow"
        );

        // B4: Write failure during oversized PreToolUse denial must propagate Err(()).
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

        let invalid_stop = serde_json::to_vec(&json!({
            "hookEventName": "Stop",
            "conversationId": CONV_ID,
            "cwd": "relative/not-abs"
        }))
        .unwrap();
        assert_eq!(
            dispatch_json(&active, &invalid_stop, false),
            json!({"decision": ""})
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
