#![forbid(unsafe_code)]
#![deny(warnings)]

mod agy;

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

pub(crate) const CHILD_TIMEOUT: Duration = Duration::from_secs(2);
const RECOVERY_CLEANUP_RESERVE: Duration = Duration::from_millis(25);
pub(crate) const RECALL_CUE_MESSAGE: &str =
    "EverTrace recall is due. Call evertrace with action=search and input=@due before continuing.";
const RECALL_CUE_CONTEXT: &[u8] = concat!(
    "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"additionalContext\":",
    "\"EverTrace recall is due. Call evertrace with action=search and input=@due before continuing.\"}}"
)
.as_bytes();

#[derive(Clone, Copy, Eq, PartialEq)]
enum PretoolBudgetMode {
    KnownShell,
    KnownNonShell,
    RawPayload,
}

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

pub(crate) fn dispatch_to(
    snapshot: RuntimeSnapshot,
    bytes: &[u8],
    oversized: bool,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    if oversized {
        return agy::dispatch_agy_fallback(&snapshot, bytes, true, output).unwrap_or(Err(()));
    }
    match evertrace_agy::hook_protocol::parse_agy_hook_input(bytes) {
        Ok(agy_event) => {
            return agy::dispatch_agy(snapshot, agy_event, started, output);
        }
        Err(evertrace_agy::hook_protocol::AgyHookError::NotAgyEvent) => {}
        Err(_) => {
            return agy::dispatch_agy_fallback(&snapshot, bytes, false, output).unwrap_or(Err(()));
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
            binding_rewrite(&snapshot, bytes, started, output)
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

pub(crate) fn notify_session_source(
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

fn check_pretool_budget_or_block(
    host_kind: NativeHostKind,
    payload: &str,
    mode: PretoolBudgetMode,
    output: &mut impl Write,
) -> bool {
    use evertrace_agy::recovery::{
        AgyPretoolPayload, check_agy_run_command_budget, parse_agy_pretool_payload,
    };
    use evertrace_pi::recovery::{
        MAX_COMMAND_BYTES, PiBashInputCheck, PiPretoolPayload, check_pi_bash_command_budget,
        parse_pi_pretool_payload,
    };

    let check = match mode {
        PretoolBudgetMode::KnownShell => match host_kind {
            NativeHostKind::Agy => check_agy_run_command_budget(payload),
            _ => check_pi_bash_command_budget(payload),
        },
        PretoolBudgetMode::KnownNonShell => {
            if host_kind == NativeHostKind::Agy && parse_agy_pretool_payload(payload).is_none() {
                let reason = concat!(
                    "Blocked by EverTrace recovery barrier: ",
                    "invalid or untargeted file mutation payload"
                );
                let _ = emit_recovery_block(host_kind, output, reason);
                return false;
            }
            return true;
        }
        PretoolBudgetMode::RawPayload => {
            let shell_cmd = match host_kind {
                NativeHostKind::Pi => match parse_pi_pretool_payload(payload) {
                    Some(PiPretoolPayload::Bash { command, .. }) => Some(command),
                    _ => None,
                },
                NativeHostKind::Agy => match parse_agy_pretool_payload(payload) {
                    Some(AgyPretoolPayload::RunCommand { command, .. }) => Some(command),
                    _ => None,
                },
                NativeHostKind::Codex => None,
            };
            match shell_cmd {
                Some(cmd) if cmd.len() > MAX_COMMAND_BYTES => {
                    PiBashInputCheck::ExceedsClassifierBudget
                }
                _ => PiBashInputCheck::Classifiable,
            }
        }
    };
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

pub(crate) fn blocking_recovery_pretool(
    host_kind: NativeHostKind,
    snapshot: RuntimeSnapshot,
    normalized: CaptureHookInput,
    native_cwd: std::path::PathBuf,
    is_shell_tool: bool,
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    let mode = if is_shell_tool {
        PretoolBudgetMode::KnownShell
    } else {
        PretoolBudgetMode::KnownNonShell
    };
    if !check_pretool_budget_or_block(host_kind, &normalized.payload, mode, output) {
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

pub(crate) fn freeze_native_namespace(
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
        && !check_pretool_budget_or_block(
            cue_host_kind,
            &input.payload,
            PretoolBudgetMode::RawPayload,
            output,
        )
    {
        return Ok(());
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

pub(crate) fn eligible_recall_cues<'a>(
    snapshot: &'a RuntimeSnapshot,
    session_id: &'a str,
    required_manifest: Option<&'a str>,
) -> impl Iterator<Item = &'a evertrace_domain::recall::RecallCueSnapshot> {
    let valid = (snapshot.recall_cue_gate == RecallCueGateMode::Active)
        .then(|| {
            let manifest = snapshot.recall_cue_adapter_manifest_id.as_deref()?;
            if required_manifest.is_some_and(|expected| expected != manifest) {
                return None;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|value| i64::try_from(value.as_micros()).ok())?;
            Some((manifest, now))
        })
        .flatten();
    snapshot.recall_cues.iter().filter(move |cue| {
        valid.is_some_and(|(manifest, now)| {
            cue.session_id == session_id
                && cue.adapter_manifest_id == manifest
                && cue.runtime_generation == snapshot.generation
                && cue.expires_at_us > now
        })
    })
}

fn select_recall_cue(
    snapshot: &RuntimeSnapshot,
    host_kind: NativeHostKind,
    session_id: &str,
    host_lane_key: Option<&str>,
    adapter_manifest_id: &str,
    cue_boundary: bool,
) -> Option<evertrace_domain::recall::RecallCueSnapshot> {
    if host_kind != NativeHostKind::Codex || !cue_boundary {
        return None;
    }
    let required_lane = host_lane_key?;
    let mut matches = eligible_recall_cues(snapshot, session_id, Some(adapter_manifest_id))
        .filter(|cue| cue.host_lane_key == required_lane);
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

pub(crate) fn emit_recall_bytes(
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

pub(crate) fn emit_recovery_block(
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

fn binding_rewrite(
    snapshot: &RuntimeSnapshot,
    bytes: &[u8],
    started: Instant,
    output: &mut impl Write,
) -> Result<(), ()> {
    let mut native = NativeToolUse::<McpToolInput>::from_json(bytes).map_err(|_| ())?;
    native.validate_host_fields().map_err(|_| ())?;
    if !native.targets_evertrace() || !native.tool_input.validate() {
        return Ok(());
    }
    PublicWorkspace::parse(&native.tool_input.workspace).map_err(|_| ())?;
    let timeout = CHILD_TIMEOUT.saturating_sub(started.elapsed());
    if timeout < Duration::from_millis(1) {
        return Err(());
    }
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
        timeout,
    )
    .map_err(|_| ())?;
    native.tool_input.workspace =
        validated_bound_workspace(&original_call, &issued.bound_workspace).map_err(|_| ())?;
    let response = NativePreToolUseOutput {
        hook_specific_output: NativeHookSpecificOutput {
            hook_event_name: NativeToolUseEvent::PreToolUse,
            permission_decision: NativePermissionDecision::Allow,
            updated_input: native.tool_input,
        },
    };
    let rendered = response.to_json().map_err(|_| ())?;
    output.write_all(&rendered).map_err(|_| ())?;
    output.flush().map_err(|_| ())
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
pub(crate) mod test_support {
    use super::*;
    use evertrace_capture::{RecoverySnapshotSettings, SpoolLimits};
    use evertrace_domain::{
        ids::{ExecutionLaneId, PresentationAttemptId},
        recall::RecallCueSnapshot,
    };

    pub(crate) fn build_test_snapshot(
        dir: &Path,
        generation: u64,
        manifest: &str,
        recovery_gate: RecoveryGateMode,
        recall_cue_gate: RecallCueGateMode,
    ) -> RuntimeSnapshot {
        RuntimeSnapshot::for_data_dir(
            dir,
            generation,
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
                    .then(|| manifest.to_owned()),
                classifier_revision: 1,
                max_bundle_bytes: 4096,
                max_untracked_file_bytes: 1024,
                max_untracked_total_bytes: 2048,
                recall_cue_gate,
                recall_cue_adapter_manifest_id: (recall_cue_gate == RecallCueGateMode::Active)
                    .then(|| manifest.to_owned()),
            },
        )
        .unwrap()
    }

    pub(crate) fn make_recall_cue(
        session_id: &str,
        host_lane_key: &str,
        manifest: &str,
        generation: u64,
        hash_byte: u8,
        expires_at_us: i64,
    ) -> RecallCueSnapshot {
        RecallCueSnapshot {
            session_id: session_id.into(),
            execution_lane_id: ExecutionLaneId::new_v7(),
            host_lane_key: host_lane_key.into(),
            adapter_manifest_id: manifest.into(),
            runtime_generation: generation,
            recall_need_hash: [hash_byte; 32],
            presentation_attempt_id: PresentationAttemptId::new_v7(),
            expires_at_us,
            checksum: [0; 32],
        }
        .seal()
        .unwrap()
    }
}

#[cfg(test)]
mod budget_proof {
    use super::test_support::{build_test_snapshot, make_recall_cue};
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
        let mut snapshot = build_test_snapshot(
            Path::new("/tmp/evertrace-hook-cue-test"),
            3,
            "manifest:a",
            RecoveryGateMode::Disabled,
            RecallCueGateMode::Active,
        );
        snapshot.recall_cues.push(make_recall_cue(
            "session:a",
            "lane:a",
            "manifest:a",
            3,
            8,
            i64::MAX,
        ));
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
        for (host, session, lane, manifest) in [
            (
                NativeHostKind::Pi,
                "session:a",
                Some("lane:a"),
                "manifest:a",
            ),
            (
                NativeHostKind::Codex,
                "session:b",
                Some("lane:a"),
                "manifest:a",
            ),
            (
                NativeHostKind::Codex,
                "session:a",
                Some("lane:b"),
                "manifest:a",
            ),
            (
                NativeHostKind::Codex,
                "session:a",
                Some("lane:a"),
                "manifest:b",
            ),
        ] {
            assert!(select_recall_cue(&snapshot, host, session, lane, manifest, true).is_none());
        }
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
