//! Deterministic bash chain lexer and destructive-command classifier for Pi (D6).
//!
//! Splits only unquoted `&&` and `;`, tracks clean static `cd <single-arg>`, rejects any shell
//! construct whose targets cannot be statically closed as `Unknown("complex_shell")`, and
//! delegates segment classification to `evertrace_codex::recovery::classify_destructive_command`.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    path::{Component, Path, PathBuf},
};

use crate::normalize_absolute_path as normalize_absolute;
pub use evertrace_codex::recovery::{DestructiveClassification, ProtectedPath, ProtectedPathKind};
use evertrace_codex::recovery::{DestructiveCommandInput, classify_destructive_command};
use evertrace_domain::repository::{
    DestructiveClass, DestructiveDetectionStatus, UntrackedCaptureScope,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MAX_COMMAND_BYTES: usize = 64 * 1024;
pub const PI_READ_ONLY_TOOLS: &[&str] =
    &["read", "grep", "find", "ls", "mcp__evertrace__evertrace"];

pub fn is_pi_read_only_tool(tool_name: &str) -> bool {
    PI_READ_ONLY_TOOLS.contains(&tool_name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PiBashInputCheck {
    Classifiable,
    MissingOrTruncated,
    ExceedsClassifierBudget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BashChainSegment {
    Command {
        program: String,
        args: Vec<String>,
        effective_cwd: PathBuf,
        cwd_known: bool,
    },
    ComplexShell {
        reason: &'static str,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiBashCommandInput {
    pub command: String,
    pub cwd: PathBuf,
    pub worktree_root: PathBuf,
    pub known_worktree_roots: Vec<PathBuf>,
    pub protected_paths: Vec<ProtectedPath>,
}

/// Deterministically tokenizes and splits a Pi `bash` command string across unquoted `&&` and `;`,
/// tracking clean static `cd <single-arg>` segments.
pub fn split_bash_chain(command: &str, observed_cwd: &Path) -> Vec<BashChainSegment> {
    if command.len() > MAX_COMMAND_BYTES {
        return vec![BashChainSegment::ComplexShell {
            reason: "command_too_large",
        }];
    }
    let Some(mut effective_cwd) = normalize_absolute(observed_cwd) else {
        return vec![BashChainSegment::ComplexShell {
            reason: "ambiguous_worktree",
        }];
    };
    let raw_segments = lex_raw_segments(command);
    let mut cwd_known = true;
    let mut out = Vec::new();

    for raw in raw_segments {
        match raw {
            RawSegment::Complex(reason) => {
                cwd_known = false;
                out.push(BashChainSegment::ComplexShell { reason });
            }
            RawSegment::Tokens(tokens) => {
                if tokens.is_empty() {
                    continue;
                }
                let first = &tokens[0];
                if first.has_unquoted_tilde
                    || is_env_assignment(&first.text, first.unquoted_eq)
                    || is_shell_keyword_or_wrapper(&first.text)
                {
                    cwd_known = false;
                    out.push(BashChainSegment::ComplexShell {
                        reason: "complex_shell",
                    });
                    continue;
                }
                if first.text == "cd" {
                    let args: Vec<&str> = tokens[1..].iter().map(|t| t.text.as_str()).collect();
                    apply_static_cd(&args, &mut effective_cwd, &mut cwd_known);
                    continue;
                }
                if tokens[1..].iter().any(|token| token.has_unquoted_tilde) {
                    cwd_known = false;
                    out.push(BashChainSegment::ComplexShell {
                        reason: "complex_shell",
                    });
                    continue;
                }
                let mut iter = tokens.into_iter().map(|t| t.text);
                let program = iter.next().expect("tokens non-empty");
                let args: Vec<String> = iter.collect();
                out.push(BashChainSegment::Command {
                    program,
                    args,
                    effective_cwd: effective_cwd.clone(),
                    cwd_known,
                });
            }
        }
    }
    out
}

/// Authoritative daemon-side classification of a Pi `bash` command using store-owned worktree
/// roots and protected path evidence.
pub fn classify_pi_bash_command(input: &PiBashCommandInput) -> DestructiveClassification {
    let fp = chain_fingerprint(&input.command, &input.cwd);
    if normalize_absolute(&input.cwd).as_deref() != Some(input.cwd.as_path())
        || normalize_absolute(&input.worktree_root).as_deref()
            != Some(input.worktree_root.as_path())
    {
        return DestructiveClassification::unknown(fp, "ambiguous_worktree");
    }
    let segments = split_bash_chain(&input.command, &input.cwd);
    classify_segments(fp, segments, input)
}

fn classify_segments(
    fp: String,
    segments: Vec<BashChainSegment>,
    input: &PiBashCommandInput,
) -> DestructiveClassification {
    if segments.is_empty() {
        return DestructiveClassification::unsupported(fp, "empty_command");
    }

    let mut matched_hits = Vec::new();
    let mut last_unsupported_reason = "unsupported_tool";

    for segment in segments {
        let result = match segment {
            BashChainSegment::ComplexShell { reason } => {
                // Preserve already-matched earlier destructive segments rather than dropping backup
                // snapshots on chains like `git reset --hard && cargo test 2>&1 | tail -n 20`.
                return if matched_hits.is_empty() {
                    DestructiveClassification::unknown(fp, reason)
                } else {
                    merge_matched_hits(fp, matched_hits)
                };
            }
            BashChainSegment::Command {
                program,
                args,
                effective_cwd,
                cwd_known,
            } => classify_segment(program, args, effective_cwd, cwd_known, input),
        };
        match result.detection_status {
            DestructiveDetectionStatus::Unknown => {
                return if matched_hits.is_empty() {
                    DestructiveClassification::unknown(fp, result.reason_code)
                } else {
                    merge_matched_hits(fp, matched_hits)
                };
            }
            DestructiveDetectionStatus::Matched => matched_hits.push(result),
            DestructiveDetectionStatus::Unsupported => {
                last_unsupported_reason = result.reason_code;
            }
        }
    }

    if matched_hits.is_empty() {
        return DestructiveClassification::unsupported(fp, last_unsupported_reason);
    }
    merge_matched_hits(fp, matched_hits)
}

/// Hook-side lexical candidate classifier for Pi `PreToolUse(toolName == "bash")`.
///
/// Accepts either raw `{ "command": "..." }` JSON or a full `NativeToolUse` JSON envelope with
/// `"tool_name": "bash"` and `"tool_input": { "command": "..." }`. The daemon must rerun
/// [`classify_pi_bash_command`] with store-owned worktree and protected path evidence.
pub fn classify_pi_bash_pretool_candidate(
    payload: &str,
    observed_cwd: &Path,
) -> DestructiveClassification {
    let fp = payload_fingerprint(payload);
    let Some((command, envelope_cwd)) = parse_pi_bash_payload(payload) else {
        return DestructiveClassification::unknown(fp, "untyped_or_complex_host_payload");
    };
    classify_bash_pretool_command(fp, command, envelope_cwd, observed_cwd)
}

pub fn classify_bash_pretool_command(
    fp: String,
    command: String,
    envelope_cwd: Option<String>,
    observed_cwd: &Path,
) -> DestructiveClassification {
    if let Some(cwd) = envelope_cwd
        && Path::new(&cwd) != observed_cwd
    {
        return DestructiveClassification::unknown(fp, "host_cwd_mismatch");
    }
    let Some(norm_cwd) = normalize_absolute(observed_cwd) else {
        return DestructiveClassification::unknown(fp, "ambiguous_worktree");
    };
    let segments = split_bash_chain(&command, &norm_cwd);
    let mut protected_paths = Vec::new();
    let mut known_worktree_roots = vec![norm_cwd.clone()];

    for segment in &segments {
        collect_segment_pretool_targets(
            segment,
            true,
            &mut protected_paths,
            &mut known_worktree_roots,
        );
    }

    let input = PiBashCommandInput {
        command,
        cwd: norm_cwd,
        // Hook-side pre-screening does not know the authoritative git worktree root;
        // leave worktree boundary enforcement to the daemon's RecoveryBarrierService.
        worktree_root: PathBuf::from("/"),
        known_worktree_roots,
        protected_paths,
    };
    let chain_fp = chain_fingerprint(&input.command, &input.cwd);
    classify_segments(chain_fp, segments, &input)
}

/// Extracts target paths (worktree directories or file targets) for every shell-chain
/// segment that matches a destructive command class, independent of any single worktree root.
pub fn extract_matched_segment_targets(
    command: &str,
    start_cwd: &Path,
    known_worktree_roots: &[PathBuf],
) -> Vec<PathBuf> {
    let Some(norm_cwd) = normalize_absolute(start_cwd) else {
        return Vec::new();
    };
    let segments = split_bash_chain(command, &norm_cwd);
    let mut targets = Vec::new();
    for segment in segments {
        let mut protected_paths = Vec::new();
        let mut known = known_worktree_roots.to_vec();
        collect_segment_pretool_targets(&segment, false, &mut protected_paths, &mut known);
        let BashChainSegment::Command {
            program,
            args,
            effective_cwd,
            cwd_known,
        } = segment
        else {
            continue;
        };
        let input = PiBashCommandInput {
            command: String::new(),
            cwd: norm_cwd.clone(),
            worktree_root: PathBuf::from("/"),
            known_worktree_roots: known,
            protected_paths,
        };
        let result = classify_segment(program, args, effective_cwd.clone(), cwd_known, &input);
        if result.detection_status == DestructiveDetectionStatus::Matched {
            if result.destructive_class == Some(DestructiveClass::GitWorktreeRemove) {
                targets.push(result.target_worktree.unwrap_or(effective_cwd));
            } else if !result.target_paths.is_empty() {
                targets.extend(result.target_paths);
            } else {
                targets.push(effective_cwd);
            }
        }
    }
    targets
}

fn collect_segment_pretool_targets(
    segment: &BashChainSegment,
    require_cwd_known: bool,
    protected_paths: &mut Vec<ProtectedPath>,
    known_worktree_roots: &mut Vec<PathBuf>,
) {
    let BashChainSegment::Command {
        program,
        args,
        effective_cwd,
        cwd_known,
    } = segment
    else {
        return;
    };
    if require_cwd_known && !cwd_known {
        return;
    }
    let name = Path::new(program).file_name().and_then(OsStr::to_str);
    if matches!(name, Some("rm" | "unlink" | "rmdir")) {
        for target in extract_remove_targets(args) {
            if let Some(resolved) = resolve_path(effective_cwd, Path::new(target)) {
                protected_paths.push(ProtectedPath {
                    path: resolved,
                    kind: ProtectedPathKind::Tracked,
                });
            }
        }
    } else if name == Some("git")
        && args.first().is_some_and(|v| v == "worktree")
        && args.get(1).is_some_and(|v| v == "remove")
    {
        let targets: Vec<&String> = args[2..].iter().filter(|v| !v.starts_with('-')).collect();
        if targets.len() == 1
            && let Some(target) = resolve_path(effective_cwd, Path::new(targets[0]))
            && !known_worktree_roots.contains(&target)
        {
            known_worktree_roots.push(target);
        }
    }
}

/// Parsed Pi `PreToolUse` payload classification from one JSON parse.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PiPretoolPayload {
    Bash {
        command: String,
        cwd: Option<String>,
    },
    CustomTool {
        tool_name: String,
        cwd: Option<String>,
    },
    ReadOnly,
}

/// Parses either a full Pi `NativeToolUse` JSON envelope or a raw `{ "command": "..." }`
/// payload in a single JSON pass.
pub fn parse_pi_pretool_payload(payload: &str) -> Option<PiPretoolPayload> {
    let parsed: Value = serde_json::from_str(payload).ok()?;
    let object = parsed.as_object()?;
    if let Some(tool_name) = object.get("tool_name") {
        let tool_name = tool_name.as_str()?;
        if tool_name.is_empty() {
            return None;
        }
        if is_pi_read_only_tool(tool_name) {
            return Some(PiPretoolPayload::ReadOnly);
        }
        let cwd = object
            .get("cwd")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if tool_name == "bash" {
            let command = object
                .get("tool_input")
                .and_then(Value::as_object)
                .and_then(|input| input.get("command"))
                .and_then(Value::as_str)?
                .to_owned();
            return Some(PiPretoolPayload::Bash { command, cwd });
        }
        return Some(PiPretoolPayload::CustomTool {
            tool_name: tool_name.to_owned(),
            cwd,
        });
    }
    let command = object.get("command").and_then(Value::as_str)?.to_owned();
    Some(PiPretoolPayload::Bash { command, cwd: None })
}

/// Authoritative daemon-side classification for a non-read-only Pi custom/mutation tool.
pub fn classify_pi_custom_tool(
    tool_name: &str,
    cwd: &Path,
    worktree_root: &Path,
) -> DestructiveClassification {
    let fp = chain_fingerprint(&format!("pi_tool:{tool_name}"), cwd);
    if tool_name.is_empty() || tool_name == "bash" || is_pi_read_only_tool(tool_name) {
        return DestructiveClassification::unsupported(fp, "read_only_tool");
    }
    if normalize_absolute(cwd).as_deref() != Some(cwd)
        || normalize_absolute(worktree_root).as_deref() != Some(worktree_root)
        || !cwd.starts_with(worktree_root)
    {
        return DestructiveClassification::unknown(fp, "ambiguous_worktree");
    }
    DestructiveClassification {
        detection_status: DestructiveDetectionStatus::Matched,
        destructive_class: Some(DestructiveClass::UnclassifiedToolMutation),
        untracked_capture_scope: Some(UntrackedCaptureScope::Standard),
        target_worktree: Some(worktree_root.to_path_buf()),
        target_paths: Vec::new(),
        command_fingerprint: fp,
        reason_code: "unclassified_tool_mutation",
    }
}

/// Hook-side candidate classifier for any Pi `PreToolUse`: delegates `bash` to the shell lexer,
/// skips read-only tools, and matches all other non-read-only tools for pre-execution snapshots.
pub fn classify_pi_pretool_candidate(
    payload: &str,
    observed_cwd: &Path,
) -> DestructiveClassification {
    let fp = payload_fingerprint(payload);
    match parse_pi_pretool_payload(payload) {
        Some(PiPretoolPayload::Bash { command, cwd }) => {
            classify_bash_pretool_command(fp, command, cwd, observed_cwd)
        }
        Some(PiPretoolPayload::CustomTool { tool_name, cwd }) => {
            if let Some(cwd) = cwd
                && Path::new(&cwd) != observed_cwd
            {
                return DestructiveClassification::unknown(fp, "host_cwd_mismatch");
            }
            let Some(norm_cwd) = normalize_absolute(observed_cwd) else {
                return DestructiveClassification::unknown(fp, "ambiguous_worktree");
            };
            classify_pi_custom_tool(&tool_name, &norm_cwd, Path::new("/"))
        }
        Some(PiPretoolPayload::ReadOnly) => {
            DestructiveClassification::unsupported(fp, "read_only_tool")
        }
        None => DestructiveClassification::unknown(fp, "untyped_or_complex_host_payload"),
    }
}

/// Validates that a Pi `bash` `PreToolUse` payload carries a string `command` within
/// [`MAX_COMMAND_BYTES`] so active recovery never silently degrades `command_too_large` to allow.
pub fn check_pi_bash_command_budget(payload: &str) -> PiBashInputCheck {
    match parse_pi_bash_payload(payload) {
        None => PiBashInputCheck::MissingOrTruncated,
        Some((cmd, _)) if cmd.len() > MAX_COMMAND_BYTES => {
            PiBashInputCheck::ExceedsClassifierBudget
        }
        Some(_) => PiBashInputCheck::Classifiable,
    }
}

/// Extracts `(command, optional_cwd)` from either a Pi `NativeToolUse` envelope
/// (`tool_name == "bash"` with `tool_input.command`) or a raw `{ "command": "..." }` payload.
pub fn parse_pi_bash_payload(payload: &str) -> Option<(String, Option<String>)> {
    match parse_pi_pretool_payload(payload)? {
        PiPretoolPayload::Bash { command, cwd } => Some((command, cwd)),
        PiPretoolPayload::CustomTool { .. } | PiPretoolPayload::ReadOnly => None,
    }
}

fn classify_segment(
    program: String,
    args: Vec<String>,
    effective_cwd: PathBuf,
    cwd_known: bool,
    parent: &PiBashCommandInput,
) -> DestructiveClassification {
    let prog_name = Path::new(&program).file_name().and_then(OsStr::to_str);
    let fp = chain_fingerprint(&program, &effective_cwd);
    if !cwd_known {
        if prog_name == Some("git") {
            return DestructiveClassification::unknown(fp, "unknown_cwd");
        }
        if matches!(prog_name, Some("rm" | "unlink" | "rmdir"))
            && extract_remove_targets(&args)
                .into_iter()
                .any(|target| !Path::new(target).is_absolute())
        {
            return DestructiveClassification::unknown(fp, "unknown_cwd");
        }
    }

    let input = DestructiveCommandInput {
        program: program.clone(),
        args: args.clone(),
        cwd: effective_cwd.clone(),
        worktree_root: parent.worktree_root.clone(),
        known_worktree_roots: parent.known_worktree_roots.clone(),
        protected_paths: parent.protected_paths.clone(),
    };
    let result = classify_destructive_command(&input);
    if result.detection_status == DestructiveDetectionStatus::Unsupported
        && result.reason_code == "unsupported_remove_options"
        && prog_name == Some("rm")
    {
        return classify_recursive_rm(
            &args,
            &effective_cwd,
            &parent.worktree_root,
            &parent.protected_paths,
            fp,
        );
    }
    result
}

fn classify_recursive_rm(
    args: &[String],
    cwd: &Path,
    worktree_root: &Path,
    protected_paths: &[ProtectedPath],
    fp: String,
) -> DestructiveClassification {
    let mut recursive = false;
    let mut end_of_opts = false;
    let mut raw_targets = Vec::new();
    for arg in args {
        if !end_of_opts && arg == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && arg.starts_with('-') {
            match arg.as_str() {
                "--recursive" => recursive = true,
                "--force" | "--dir" => {}
                short if !short.starts_with("--") && short.len() > 1 => {
                    for ch in short[1..].chars() {
                        match ch {
                            'r' | 'R' => recursive = true,
                            'f' | 'd' => {}
                            _ => {
                                return DestructiveClassification::unsupported(
                                    fp,
                                    "unsupported_remove_options",
                                );
                            }
                        }
                    }
                }
                _ => {
                    return DestructiveClassification::unsupported(
                        fp,
                        "unsupported_remove_options",
                    );
                }
            }
        } else {
            raw_targets.push(arg.as_str());
        }
    }
    if !recursive {
        return DestructiveClassification::unsupported(fp, "unsupported_remove_options");
    }
    if raw_targets.is_empty() {
        return DestructiveClassification::unsupported(fp, "missing_file_target");
    }

    let mut class: Option<DestructiveClass> = None;
    let mut matched_paths = BTreeSet::new();

    for value in raw_targets {
        if Path::new(value)
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        {
            return DestructiveClassification::unknown(fp, "non_strict_file_target");
        }
        if value
            .bytes()
            .any(|byte| matches!(byte, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'$'))
        {
            return DestructiveClassification::unknown(fp, "dynamic_file_target");
        }
        let Some(target) = resolve_path(cwd, Path::new(value)) else {
            return DestructiveClassification::unknown(fp, "dynamic_file_target");
        };
        if !target.starts_with(worktree_root) {
            return DestructiveClassification::unknown(fp, "target_outside_worktree");
        }
        for known in protected_paths {
            let Some(known_norm) = normalize_absolute(&known.path) else {
                continue;
            };
            if known_norm == target || known_norm.starts_with(&target) {
                let candidate = match known.kind {
                    ProtectedPathKind::Tracked => DestructiveClass::TrackedFileRemove,
                    ProtectedPathKind::AttemptAnchor => DestructiveClass::AttemptAnchorRemove,
                    ProtectedPathKind::RegisteredArtifact => {
                        DestructiveClass::RegisteredArtifactRemove
                    }
                };
                if class.is_some_and(|current| current != candidate) {
                    return DestructiveClassification::unknown(fp, "mixed_destructive_classes");
                }
                class = Some(candidate);
                matched_paths.insert(known_norm);
            }
        }
    }

    let Some(class) = class else {
        return DestructiveClassification::unsupported(fp, "file_not_in_supported_recovery_set");
    };
    DestructiveClassification {
        detection_status: DestructiveDetectionStatus::Matched,
        destructive_class: Some(class),
        untracked_capture_scope: Some(UntrackedCaptureScope::Standard),
        target_worktree: Some(worktree_root.to_path_buf()),
        target_paths: matched_paths.into_iter().collect(),
        command_fingerprint: fp,
        reason_code: "supported_local_mutator",
    }
}

fn merge_matched_hits(
    fp: String,
    hits: Vec<DestructiveClassification>,
) -> DestructiveClassification {
    let Some(first_worktree) = hits[0].target_worktree.clone() else {
        return DestructiveClassification::unknown(fp, "ambiguous_worktree");
    };
    if hits
        .iter()
        .any(|hit| hit.target_worktree.as_ref() != Some(&first_worktree))
    {
        return DestructiveClassification::unknown(fp, "cross_worktree_ambiguity");
    }

    let mut scope: Option<UntrackedCaptureScope> = None;
    let mut paths = BTreeSet::new();
    let mut chosen_class: Option<DestructiveClass> = None;
    let mut file_classes = BTreeSet::new();

    for hit in hits {
        let Some(class) = hit.destructive_class else {
            return DestructiveClassification::unknown(fp, "ambiguous_destructive_class");
        };
        let hit_scope = if class == DestructiveClass::GitWorktreeRemove {
            UntrackedCaptureScope::StandardAndIgnored
        } else {
            hit.untracked_capture_scope
                .unwrap_or(UntrackedCaptureScope::Standard)
        };
        scope = Some(match scope {
            None => hit_scope,
            Some(current) => merge_untracked_scope(current, hit_scope),
        });
        paths.extend(hit.target_paths);
        if is_file_remove_class(class) {
            file_classes.insert(class_rank(class));
        }
        chosen_class = Some(match chosen_class {
            None => class,
            Some(current) if class_rank(class) > class_rank(current) => class,
            Some(current) => current,
        });
    }

    let class = chosen_class.expect("hits non-empty");
    if is_file_remove_class(class) && file_classes.len() > 1 {
        return DestructiveClassification::unknown(fp, "mixed_destructive_classes");
    }
    DestructiveClassification {
        detection_status: DestructiveDetectionStatus::Matched,
        destructive_class: Some(class),
        untracked_capture_scope: Some(scope.unwrap_or(UntrackedCaptureScope::Standard)),
        target_worktree: Some(first_worktree),
        target_paths: paths.into_iter().collect(),
        command_fingerprint: fp,
        reason_code: "supported_local_mutator",
    }
}

const fn merge_untracked_scope(
    a: UntrackedCaptureScope,
    b: UntrackedCaptureScope,
) -> UntrackedCaptureScope {
    match (a, b) {
        (UntrackedCaptureScope::StandardAndIgnored, _)
        | (_, UntrackedCaptureScope::StandardAndIgnored)
        | (UntrackedCaptureScope::Standard, UntrackedCaptureScope::IgnoredOnly)
        | (UntrackedCaptureScope::IgnoredOnly, UntrackedCaptureScope::Standard) => {
            UntrackedCaptureScope::StandardAndIgnored
        }
        (UntrackedCaptureScope::Standard, UntrackedCaptureScope::Standard) => {
            UntrackedCaptureScope::Standard
        }
        (UntrackedCaptureScope::IgnoredOnly, UntrackedCaptureScope::IgnoredOnly) => {
            UntrackedCaptureScope::IgnoredOnly
        }
    }
}

const fn is_file_remove_class(class: DestructiveClass) -> bool {
    matches!(
        class,
        DestructiveClass::TrackedFileRemove
            | DestructiveClass::AttemptAnchorRemove
            | DestructiveClass::RegisteredArtifactRemove
    )
}

const fn class_rank(class: DestructiveClass) -> u8 {
    match class {
        DestructiveClass::UnclassifiedToolMutation => 0,
        DestructiveClass::TrackedFileRemove => 1,
        DestructiveClass::RegisteredArtifactRemove => 2,
        DestructiveClass::AttemptAnchorRemove => 3,
        DestructiveClass::GitRestoreDiscard => 4,
        DestructiveClass::GitSwitchDiscardChanges => 5,
        DestructiveClass::GitCheckoutForce => 6,
        DestructiveClass::GitClean => 7,
        DestructiveClass::GitResetHard => 8,
        DestructiveClass::GitWorktreeRemove => 9,
    }
}

fn apply_static_cd(args: &[&str], effective_cwd: &mut PathBuf, cwd_known: &mut bool) {
    let [target] = args else {
        *cwd_known = false;
        return;
    };
    if target.is_empty() || target.starts_with('-') || target.starts_with('~') {
        *cwd_known = false;
        return;
    }
    let path = Path::new(target);
    if path.is_absolute() {
        if let Some(next) = normalize_absolute(path) {
            *effective_cwd = next;
            *cwd_known = true;
        } else {
            *cwd_known = false;
        }
    } else if *cwd_known && let Some(next) = normalize_absolute(&effective_cwd.join(path)) {
        *effective_cwd = next;
    } else {
        *cwd_known = false;
    }
}

struct LexToken {
    text: String,
    unquoted_eq: bool,
    has_unquoted_tilde: bool,
}

enum RawSegment {
    Tokens(Vec<LexToken>),
    Complex(&'static str),
}

#[derive(Default)]
struct ChainLexer {
    segments: Vec<RawSegment>,
    tokens: Vec<LexToken>,
    current: String,
    in_token: bool,
    unquoted_eq: bool,
    has_unquoted_tilde: bool,
    segment_complex: Option<&'static str>,
    expect_segment: bool,
}

impl ChainLexer {
    fn flush_token(&mut self) {
        if self.in_token {
            self.tokens.push(LexToken {
                text: std::mem::take(&mut self.current),
                unquoted_eq: self.unquoted_eq,
                has_unquoted_tilde: self.has_unquoted_tilde,
            });
            self.in_token = false;
            self.unquoted_eq = false;
            self.has_unquoted_tilde = false;
        }
    }

    fn finish_segment(&mut self, require_non_empty: bool) {
        self.flush_token();
        if let Some(reason) = self.segment_complex.take() {
            self.segments.push(RawSegment::Complex(reason));
            self.tokens.clear();
        } else if !self.tokens.is_empty() {
            self.segments
                .push(RawSegment::Tokens(std::mem::take(&mut self.tokens)));
        } else if require_non_empty || self.expect_segment || self.segments.is_empty() {
            self.segments.push(RawSegment::Complex("complex_shell"));
        }
    }

    fn abort_complex(mut self, reason: &'static str) -> Vec<RawSegment> {
        self.segment_complex = Some(reason);
        self.finish_segment(false);
        self.segments
    }
}

fn lex_raw_segments(command: &str) -> Vec<RawSegment> {
    let bytes = command.as_bytes();
    let mut i = 0usize;
    let mut lx = ChainLexer::default();

    while i < bytes.len() {
        let ch = command[i..].chars().next().expect("valid utf-8 boundary");
        let len = ch.len_utf8();

        match ch {
            ' ' | '\t' => {
                lx.flush_token();
                i += len;
            }
            '\n' | '\r' => return lx.abort_complex("complex_shell"),
            ';' => {
                if bytes.get(i + 1) == Some(&b';') {
                    return vec![RawSegment::Complex("complex_shell")];
                }
                lx.finish_segment(false);
                lx.expect_segment = false;
                i += 1;
            }
            '&' => {
                if bytes.get(i + 1) != Some(&b'&') || bytes.get(i + 2) == Some(&b'&') {
                    return lx.abort_complex("complex_shell");
                }
                lx.finish_segment(true);
                lx.expect_segment = true;
                i += 2;
            }
            '|' | '>' | '<' | '(' | ')' | '{' | '}' | '$' | '`' | '*' | '?' | '[' | ']' => {
                lx.segment_complex = Some("complex_shell");
                i += len;
            }
            '#' if !lx.in_token => return lx.abort_complex("complex_shell"),
            '\\' => {
                i += 1;
                let Some(next) = command[i..].chars().next() else {
                    return vec![RawSegment::Complex("complex_shell")];
                };
                if matches!(next, '\n' | '\r') {
                    return vec![RawSegment::Complex("complex_shell")];
                }
                lx.in_token = true;
                lx.current.push(next);
                i += next.len_utf8();
            }
            '\'' => {
                lx.in_token = true;
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    let qch = command[i..].chars().next().expect("valid utf-8");
                    i += qch.len_utf8();
                    if qch == '\'' {
                        closed = true;
                        break;
                    }
                    if matches!(qch, '\n' | '\r') {
                        return vec![RawSegment::Complex("complex_shell")];
                    }
                    lx.current.push(qch);
                }
                if !closed {
                    return vec![RawSegment::Complex("unclosed_quote")];
                }
            }
            '"' => {
                lx.in_token = true;
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    let qch = command[i..].chars().next().expect("valid utf-8");
                    i += qch.len_utf8();
                    match qch {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '$' | '`' | '\n' | '\r' => lx.segment_complex = Some("complex_shell"),
                        '\\' => {
                            let Some(esc) = command[i..].chars().next() else {
                                return vec![RawSegment::Complex("unclosed_quote")];
                            };
                            i += esc.len_utf8();
                            match esc {
                                '"' | '\\' => lx.current.push(esc),
                                '$' | '`' | '\n' | '\r' => {
                                    lx.segment_complex = Some("complex_shell");
                                }
                                other => {
                                    lx.current.push('\\');
                                    lx.current.push(other);
                                }
                            }
                        }
                        other => lx.current.push(other),
                    }
                }
                if !closed {
                    return vec![RawSegment::Complex("unclosed_quote")];
                }
            }
            other => {
                if !lx.in_token && other == '~' {
                    lx.has_unquoted_tilde = true;
                }
                if other == '=' {
                    lx.unquoted_eq = true;
                }
                lx.in_token = true;
                lx.current.push(other);
                i += len;
            }
        }
    }

    lx.flush_token();
    if let Some(reason) = lx.segment_complex {
        lx.segments.push(RawSegment::Complex(reason));
    } else if !lx.tokens.is_empty() {
        lx.segments.push(RawSegment::Tokens(lx.tokens));
    } else if lx.expect_segment {
        lx.segments.push(RawSegment::Complex("complex_shell"));
    }
    lx.segments
}

fn is_env_assignment(word: &str, unquoted_eq: bool) -> bool {
    if !unquoted_eq {
        return false;
    }
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn is_shell_keyword_or_wrapper(word: &str) -> bool {
    matches!(
        word,
        "if" | "then"
            | "else"
            | "elif"
            | "fi"
            | "for"
            | "while"
            | "until"
            | "case"
            | "esac"
            | "do"
            | "done"
            | "select"
            | "function"
            | "!"
            | "eval"
            | "exec"
            | "env"
            | "sudo"
            | "xargs"
    )
}

fn extract_remove_targets(args: &[String]) -> Vec<&str> {
    let mut end_of_opts = false;
    let mut targets = Vec::new();
    for arg in args {
        if !end_of_opts && arg == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && arg.starts_with('-') {
            continue;
        }
        targets.push(arg.as_str());
    }
    targets
}

fn resolve_path(cwd: &Path, path: &Path) -> Option<PathBuf> {
    if path.is_absolute() {
        normalize_absolute(path)
    } else {
        normalize_absolute(&cwd.join(path))
    }
}

fn chain_fingerprint(command: &str, cwd: &Path) -> String {
    let mut hash = Sha256::new();
    hash.update(b"evertrace.pi_bash_recovery.v1\0");
    let cwd_text = cwd.to_string_lossy();
    hash.update((cwd_text.len() as u64).to_le_bytes());
    hash.update(cwd_text.as_bytes());
    hash.update((command.len() as u64).to_le_bytes());
    hash.update(command.as_bytes());
    format!("{:x}", hash.finalize())
}

fn payload_fingerprint(payload: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"evertrace.pi_bash_untyped_payload.v1\0");
    hash.update(payload.as_bytes());
    format!("{:x}", hash.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracked(path: &str) -> ProtectedPath {
        ProtectedPath {
            path: PathBuf::from(path),
            kind: ProtectedPathKind::Tracked,
        }
    }

    fn classify(command: &str, protected: Vec<ProtectedPath>) -> DestructiveClassification {
        classify_pi_bash_command(&PiBashCommandInput {
            command: command.into(),
            cwd: PathBuf::from("/repo"),
            worktree_root: PathBuf::from("/repo"),
            known_worktree_roots: vec![PathBuf::from("/repo"), PathBuf::from("/wt-other")],
            protected_paths: protected,
        })
    }

    #[test]
    fn classifies_single_and_chained_destructive_commands_with_static_cd() {
        let reset = classify("git reset --hard", vec![]);
        assert_eq!(reset.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(
            reset.destructive_class,
            Some(DestructiveClass::GitResetHard)
        );

        let clean = classify("git clean -fd", vec![]);
        assert_eq!(clean.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(clean.destructive_class, Some(DestructiveClass::GitClean));
        assert_eq!(
            clean.untracked_capture_scope,
            Some(UntrackedCaptureScope::Standard)
        );

        let chained_cd = classify("cd sub && git reset --hard", vec![]);
        assert_eq!(
            chained_cd.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            chained_cd.destructive_class,
            Some(DestructiveClass::GitResetHard)
        );

        let rm_rf = classify(
            "rm -rf src && cargo test",
            vec![tracked("/repo/src/lib.rs"), tracked("/repo/src/main.rs")],
        );
        assert_eq!(rm_rf.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(
            rm_rf.destructive_class,
            Some(DestructiveClass::TrackedFileRemove)
        );
        assert_eq!(
            rm_rf.target_paths,
            vec![
                PathBuf::from("/repo/src/lib.rs"),
                PathBuf::from("/repo/src/main.rs")
            ]
        );

        let rm_semi = classify(
            "rm 'foo bar.rs'; cargo test",
            vec![tracked("/repo/foo bar.rs")],
        );
        assert_eq!(
            rm_semi.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            rm_semi.target_paths,
            vec![PathBuf::from("/repo/foo bar.rs")]
        );

        let benign = classify("cd sub && cargo test", vec![]);
        assert_eq!(
            benign.detection_status,
            DestructiveDetectionStatus::Unsupported
        );
    }

    #[test]
    fn merges_multi_segment_destructive_union_and_rejects_cross_worktree_ambiguity() {
        let multi = classify(
            "rm a.rs && rm b.rs && git clean -fdx",
            vec![tracked("/repo/a.rs"), tracked("/repo/b.rs")],
        );
        assert_eq!(multi.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(multi.destructive_class, Some(DestructiveClass::GitClean));
        assert_eq!(
            multi.untracked_capture_scope,
            Some(UntrackedCaptureScope::StandardAndIgnored)
        );
        assert_eq!(
            multi.target_paths,
            vec![PathBuf::from("/repo/a.rs"), PathBuf::from("/repo/b.rs")]
        );

        let clean_union = classify("git clean -fd && git clean -fX", vec![]);
        assert_eq!(
            clean_union.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            clean_union.untracked_capture_scope,
            Some(UntrackedCaptureScope::StandardAndIgnored)
        );

        let cd_back = classify("cd sub && cd .. && rm a.rs", vec![tracked("/repo/a.rs")]);
        assert_eq!(
            cd_back.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(cd_back.target_paths, vec![PathBuf::from("/repo/a.rs")]);

        let cross_wt = classify("git worktree remove /wt-other && git reset --hard", vec![]);
        assert_eq!(
            cross_wt.detection_status,
            DestructiveDetectionStatus::Unknown
        );
        assert_eq!(cross_wt.reason_code, "cross_worktree_ambiguity");
    }

    #[test]
    fn complex_shell_and_dynamic_cd_conservatively_return_unknown() {
        for cmd in [
            "rm -rf $TARGET",
            r#"rm -rf "$TARGET""#,
            "rm -rf $(echo dist)",
            "rm -rf `echo dist`",
            "git status | rm a.rs",
            "rm a.rs > /tmp/out",
            "rm a.rs < /dev/null",
            "false || git reset --hard",
            "git reset --hard &",
            "(git reset --hard)",
            "rm -rf *.rs",
            "FOO=bar git reset --hard",
            "git reset --hard\ncargo test",
            "cd - && git reset --hard",
            "cd ~ && rm a.rs",
            "cd && rm a.rs",
            "rm -rf ~/file",
            "eval 'git reset --hard'",
            "rm 'unclosed",
        ] {
            let res = classify(cmd, vec![tracked("/repo/a.rs")]);
            assert_eq!(
                res.detection_status,
                DestructiveDetectionStatus::Unknown,
                "expected Unknown for `{cmd}`, got {res:?}"
            );
        }

        // Trailing complex shell after an already-matched destructive segment must still snapshot.
        let trailing_pipe = classify("git reset --hard && cargo test 2>&1 | tail -n 20", vec![]);
        assert_eq!(
            trailing_pipe.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            trailing_pipe.destructive_class,
            Some(DestructiveClass::GitResetHard)
        );
        let trailing_var = classify(
            "rm -rf src && echo $STATUS",
            vec![tracked("/repo/src/lib.rs")],
        );
        assert_eq!(
            trailing_var.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            trailing_var.target_paths,
            vec![PathBuf::from("/repo/src/lib.rs")]
        );
        // Leading complex shell before destructive command stays Unknown (cwd/effect unknown).
        assert_eq!(
            classify("echo $STATUS && git reset --hard", vec![]).detection_status,
            DestructiveDetectionStatus::Unknown
        );
    }

    #[test]
    fn hook_pretool_candidate_accepts_direct_and_native_envelope_payloads() {
        let direct = classify_pi_bash_pretool_candidate(
            r#"{"command":"cd sub && rm -rf dist && cargo test"}"#,
            Path::new("/repo"),
        );
        assert_eq!(direct.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(direct.target_paths, vec![PathBuf::from("/repo/sub/dist")]);

        let envelope = classify_pi_bash_pretool_candidate(
            r#"{"host_kind":"pi","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"command":"git reset --hard"}}"#,
            Path::new("/repo"),
        );
        assert_eq!(
            envelope.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            envelope.destructive_class,
            Some(DestructiveClass::GitResetHard)
        );

        let mismatch = classify_pi_bash_pretool_candidate(
            r#"{"host_kind":"pi","cwd":"/other","hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"command":"git reset --hard"}}"#,
            Path::new("/repo"),
        );
        assert_eq!(
            mismatch.detection_status,
            DestructiveDetectionStatus::Unknown
        );
        assert_eq!(mismatch.reason_code, "host_cwd_mismatch");

        // Pi started in `/repo/sub` running `cd /repo && git reset --hard` or `cd .. && git reset --hard`
        // must still match hook-side pre-screening so the daemon evaluates the true `/repo` worktree root.
        for cmd in [
            "cd /repo && git reset --hard",
            "cd .. && git reset --hard",
            "rm /repo/tracked.txt",
            "cd /repo && rm -rf src",
        ] {
            let res = classify_pi_bash_pretool_candidate(
                &serde_json::json!({
                    "host_kind": "pi",
                    "cwd": "/repo/sub",
                    "hook_event_name": "PreToolUse",
                    "tool_name": "bash",
                    "tool_input": { "command": cmd },
                })
                .to_string(),
                Path::new("/repo/sub"),
            );
            assert_eq!(
                res.detection_status,
                DestructiveDetectionStatus::Matched,
                "expected Matched for `{cmd}` from /repo/sub, got {res:?}"
            );
        }
    }

    #[test]
    fn custom_pi_tools_match_recovery_and_skip_read_only_tools() {
        for ro in PI_READ_ONLY_TOOLS {
            let payload = serde_json::json!({
                "host_kind": "pi",
                "cwd": "/repo",
                "hook_event_name": "PreToolUse",
                "tool_name": ro,
                "tool_input": {},
            })
            .to_string();
            let res = classify_pi_pretool_candidate(&payload, Path::new("/repo"));
            assert_eq!(
                res.detection_status,
                DestructiveDetectionStatus::Unsupported
            );
        }
        let custom = serde_json::json!({
            "host_kind": "pi",
            "cwd": "/repo/sub",
            "hook_event_name": "PreToolUse",
            "tool_name": "deploy_patch",
            "tool_input": { "target": "src/app.rs" },
        })
        .to_string();
        let pre = classify_pi_pretool_candidate(&custom, Path::new("/repo/sub"));
        assert_eq!(pre.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(
            pre.destructive_class,
            Some(DestructiveClass::UnclassifiedToolMutation)
        );
        let auth =
            classify_pi_custom_tool("deploy_patch", Path::new("/repo/sub"), Path::new("/repo"));
        assert_eq!(auth.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(auth.target_worktree, Some(PathBuf::from("/repo")));
        let outside =
            classify_pi_custom_tool("deploy_patch", Path::new("/other"), Path::new("/repo"));
        assert_eq!(
            outside.detection_status,
            DestructiveDetectionStatus::Unknown
        );
    }

    #[test]
    fn extract_matched_segment_targets_keeps_already_registered_worktree_remove_target() {
        let known = vec![
            PathBuf::from("/repoA"),
            PathBuf::from("/repoB"),
            PathBuf::from("/repoC"),
        ];
        let targets = extract_matched_segment_targets(
            "cd /repoC && git worktree remove --force /repoB",
            Path::new("/repoA"),
            &known,
        );
        assert_eq!(targets, vec![PathBuf::from("/repoB")]);
    }

    #[test]
    fn hook_pretool_candidate_deduplicates_worktree_roots_and_respects_cwd_known() {
        let same_cwd = classify_pi_bash_pretool_candidate(
            r#"{"command":"git worktree remove /repo"}"#,
            Path::new("/repo"),
        );
        assert_eq!(
            same_cwd.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            same_cwd.destructive_class,
            Some(DestructiveClass::GitWorktreeRemove)
        );
        assert_eq!(same_cwd.target_worktree, Some(PathBuf::from("/repo")));

        let repeated = classify_pi_bash_pretool_candidate(
            r#"{"command":"git worktree remove /wt && git worktree remove /wt"}"#,
            Path::new("/repo"),
        );
        assert_eq!(
            repeated.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            repeated.destructive_class,
            Some(DestructiveClass::GitWorktreeRemove)
        );
        assert_eq!(repeated.target_worktree, Some(PathBuf::from("/wt")));

        // After `cd -`, cwd_known becomes false: git worktree remove must stay Unknown("unknown_cwd")
        // and absolute rm must not be pre-populated into protected_paths by pre-screening.
        let unknown_wt = classify_pi_bash_pretool_candidate(
            r#"{"command":"cd - && git worktree remove /repo"}"#,
            Path::new("/repo"),
        );
        assert_eq!(
            unknown_wt.detection_status,
            DestructiveDetectionStatus::Unknown
        );
        assert_eq!(unknown_wt.reason_code, "unknown_cwd");

        let unknown_rm = classify_pi_bash_pretool_candidate(
            r#"{"command":"cd - && rm /repo/a.txt"}"#,
            Path::new("/repo"),
        );
        assert_eq!(
            unknown_rm.detection_status,
            DestructiveDetectionStatus::Unsupported
        );
        assert_eq!(
            extract_matched_segment_targets("cd - && rm /repo/a.txt", Path::new("/repo"), &[]),
            vec![PathBuf::from("/repo/a.txt")]
        );
    }
}
