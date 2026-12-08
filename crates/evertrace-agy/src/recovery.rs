//! Destructive-tool classification for Antigravity (AGY) `PreToolUse` hooks.
//!
//! Strictly read-only AGY built-in tools and EverTrace MCP calls are allowlisted;
//! `run_command` delegates shell chain lexing and command classification directly
//! to `evertrace_pi::recovery`; `write_file`, `edit_file`, and all other non-read-only
//! tools classify as `DestructiveClass::UnclassifiedToolMutation`.

use std::path::{Path, PathBuf};

use evertrace_domain::repository::{
    DestructiveClass, DestructiveDetectionStatus, UntrackedCaptureScope,
};
use evertrace_pi::recovery::{
    DestructiveClassification, MAX_COMMAND_BYTES, PiBashInputCheck, classify_bash_pretool_command,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{hook_protocol::is_evertrace_mcp_tool_call, normalize_lexical_absolute};

/// Strictly read-only AGY built-in tools (conservative allowlist; excludes
/// `manage_task`, `write_file`, `edit_file`, `run_command`, `swarm`, `schedule`, etc.).
pub const AGY_READ_ONLY_TOOLS: &[&str] = &[
    "read_file",
    "search_web",
    "update_focus",
    "update_steps",
    "read_board",
    "ask_question",
    "list_resources",
    "read_resource",
    "list_plugin_accounts",
];

pub fn is_agy_read_only_tool(tool_name: &str, tool_args: Option<&Value>) -> bool {
    AGY_READ_ONLY_TOOLS.contains(&tool_name) || is_evertrace_mcp_tool_call(tool_name, tool_args)
}

/// Parsed AGY `PreToolUse` payload classification from one JSON parse.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgyPretoolPayload {
    RunCommand {
        command: String,
        cwd: Option<String>,
        command_cwd: Option<String>,
    },
    MutationTool {
        tool_name: String,
        cwd: Option<String>,
        target_path: Option<PathBuf>,
    },
    ReadOnly,
}

fn parse_optional_command_cwd(map: &serde_json::Map<String, Value>) -> Option<Option<String>> {
    match map.get("Cwd") {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(raw)) if raw.is_empty() => Some(None),
        Some(Value::String(raw)) => Some(Some(
            normalize_lexical_absolute(raw)?
                .to_string_lossy()
                .into_owned(),
        )),
        Some(_) => None,
    }
}

fn is_file_target_mutation_tool(tool_name: &str) -> bool {
    matches!(tool_name, "edit_file" | "write_file")
}

/// Parses an AGY camelCase `PreToolUse` payload, an EverTrace `NativeToolUse` snake_case
/// payload, or a raw `{"CommandLine": "..."}` object in a single JSON pass.
pub fn parse_agy_pretool_payload(payload: &str) -> Option<AgyPretoolPayload> {
    let parsed: Value = serde_json::from_str(payload).ok()?;
    let object = parsed.as_object()?;
    let cwd = object
        .get("cwd")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    if let Some(tool_call) = object.get("toolCall").and_then(Value::as_object) {
        let name = tool_call.get("name").and_then(Value::as_str)?;
        return classify_parsed_tool(name, tool_call.get("args"), cwd);
    }

    if let Some(name) = object.get("tool_name").and_then(Value::as_str) {
        return classify_parsed_tool(name, object.get("tool_input"), cwd);
    }

    let command = object
        .get("CommandLine")
        .and_then(Value::as_str)?
        .to_owned();
    let command_cwd = parse_optional_command_cwd(object)?;
    Some(AgyPretoolPayload::RunCommand {
        command,
        cwd,
        command_cwd,
    })
}

fn classify_parsed_tool(
    tool_name: &str,
    tool_args: Option<&Value>,
    cwd: Option<String>,
) -> Option<AgyPretoolPayload> {
    if tool_name.is_empty() {
        return None;
    }
    if is_agy_read_only_tool(tool_name, tool_args) {
        return Some(AgyPretoolPayload::ReadOnly);
    }
    if tool_name == "run_command" {
        let args = tool_args.and_then(Value::as_object)?;
        let command = args.get("CommandLine").and_then(Value::as_str)?.to_owned();
        let command_cwd = parse_optional_command_cwd(args)?;
        return Some(AgyPretoolPayload::RunCommand {
            command,
            cwd,
            command_cwd,
        });
    }
    let target_path = if is_file_target_mutation_tool(tool_name) {
        let raw_path = tool_args
            .and_then(Value::as_object)
            .and_then(|args| args.get("Path"))
            .and_then(Value::as_str)?;
        Some(normalize_lexical_absolute(raw_path)?)
    } else {
        None
    };
    Some(AgyPretoolPayload::MutationTool {
        tool_name: tool_name.to_owned(),
        cwd,
        target_path,
    })
}

/// Authoritative daemon-side classification for non-read-only AGY mutation tools
/// (`write_file`, `edit_file`, etc.). When `target_path` is provided (for file-editing
/// tools), `worktree_root` must cover `target_path` rather than merely `cwd`.
pub fn classify_agy_mutation_tool(
    tool_name: &str,
    cwd: &Path,
    target_path: Option<&Path>,
    worktree_root: &Path,
) -> DestructiveClassification {
    let fp = tool_fingerprint(tool_name, cwd, target_path);
    if tool_name.is_empty() || tool_name == "run_command" || is_agy_read_only_tool(tool_name, None)
    {
        return DestructiveClassification::unsupported(fp, "read_only_tool");
    }
    let effective_target = target_path.unwrap_or(cwd);
    if cwd.to_str().and_then(normalize_lexical_absolute).is_none()
        || effective_target
            .to_str()
            .and_then(normalize_lexical_absolute)
            .is_none()
        || worktree_root
            .to_str()
            .and_then(normalize_lexical_absolute)
            .is_none()
        || !effective_target.starts_with(worktree_root)
    {
        return DestructiveClassification::unknown(fp, "ambiguous_worktree");
    }
    DestructiveClassification {
        detection_status: DestructiveDetectionStatus::Matched,
        destructive_class: Some(DestructiveClass::UnclassifiedToolMutation),
        untracked_capture_scope: Some(UntrackedCaptureScope::Standard),
        target_worktree: Some(worktree_root.to_path_buf()),
        target_paths: target_path
            .map(|path| vec![path.to_path_buf()])
            .unwrap_or_default(),
        command_fingerprint: fp,
        reason_code: "unclassified_tool_mutation",
    }
}

/// Hook-side pre-screening candidate classifier for AGY `PreToolUse`.
pub fn classify_agy_pretool_candidate(
    payload: &str,
    observed_cwd: &Path,
) -> DestructiveClassification {
    let fp = payload_fingerprint(payload);
    let parsed = match parse_agy_pretool_payload(payload) {
        Some(AgyPretoolPayload::ReadOnly) => {
            return DestructiveClassification::unsupported(fp, "read_only_tool");
        }
        Some(parsed) => parsed,
        None => return DestructiveClassification::unknown(fp, "untyped_or_complex_host_payload"),
    };
    let envelope_cwd = match &parsed {
        AgyPretoolPayload::RunCommand { cwd, .. } | AgyPretoolPayload::MutationTool { cwd, .. } => {
            cwd.as_deref()
        }
        AgyPretoolPayload::ReadOnly => unreachable!(),
    };
    if envelope_cwd.is_some_and(|cwd| Path::new(cwd) != observed_cwd) {
        return DestructiveClassification::unknown(fp, "host_cwd_mismatch");
    }
    match parsed {
        AgyPretoolPayload::RunCommand {
            command,
            command_cwd,
            ..
        } => {
            let effective_cwd = command_cwd
                .as_deref()
                .map(Path::new)
                .unwrap_or(observed_cwd);
            classify_bash_pretool_command(fp, command, None, effective_cwd)
        }
        AgyPretoolPayload::MutationTool {
            tool_name,
            target_path,
            ..
        } => {
            let Some(norm_cwd) = observed_cwd.to_str().and_then(normalize_lexical_absolute) else {
                return DestructiveClassification::unknown(fp, "ambiguous_worktree");
            };
            classify_agy_mutation_tool(
                &tool_name,
                &norm_cwd,
                target_path.as_deref(),
                Path::new("/"),
            )
        }
        AgyPretoolPayload::ReadOnly => unreachable!(),
    }
}

/// Validates that an AGY `run_command` payload carries a `CommandLine` string within
/// [`MAX_COMMAND_BYTES`] so active recovery never degrades oversized commands to allow.
pub fn check_agy_run_command_budget(payload: &str) -> PiBashInputCheck {
    match parse_agy_pretool_payload(payload) {
        Some(AgyPretoolPayload::RunCommand { command, .. }) => {
            if command.len() > MAX_COMMAND_BYTES {
                PiBashInputCheck::ExceedsClassifierBudget
            } else {
                PiBashInputCheck::Classifiable
            }
        }
        _ => PiBashInputCheck::MissingOrTruncated,
    }
}

fn tool_fingerprint(tool_name: &str, cwd: &Path, target_path: Option<&Path>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agy-tool-v1\0");
    hasher.update(tool_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(cwd.to_string_lossy().as_bytes());
    if let Some(target) = target_path {
        hasher.update(b"\0");
        hasher.update(target.to_string_lossy().as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

fn payload_fingerprint(payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agy-payload-v1\0");
    hasher.update(payload.as_bytes());
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    #[test]
    fn allowlists_read_only_and_evertrace_mcp_but_blocks_mutators() {
        for tool in AGY_READ_ONLY_TOOLS {
            assert!(is_agy_read_only_tool(tool, None));
        }
        assert!(is_agy_read_only_tool(
            "call_mcp_tool",
            Some(&json!({"ServerName": "evertrace_memory", "ToolName": "evertrace"}))
        ));
        assert!(is_agy_read_only_tool(
            "mcp_evertrace_memory_evertrace",
            None
        ));
        assert!(!is_agy_read_only_tool(
            "call_mcp_tool",
            Some(&json!({"ServerName": "github", "ToolName": "delete_repo"}))
        ));
        for mutator in ["run_command", "write_file", "edit_file", "manage_task"] {
            assert!(!is_agy_read_only_tool(mutator, None));
        }
    }

    #[test]
    fn classifies_run_command_write_edit_and_rejects_cwd_mismatch() {
        let cwd = Path::new("/work/repo");

        let reset = json!({
            "cwd": "/work/repo",
            "toolCall": {
                "id": "c1",
                "name": "run_command",
                "args": {"CommandLine": "git reset --hard HEAD~1"}
            }
        })
        .to_string();
        let res = classify_agy_pretool_candidate(&reset, cwd);
        assert_eq!(res.detection_status, DestructiveDetectionStatus::Matched);
        assert_eq!(res.destructive_class, Some(DestructiveClass::GitResetHard));
        assert_eq!(
            check_agy_run_command_budget(&reset),
            PiBashInputCheck::Classifiable
        );

        let edit = json!({
            "cwd": "/work/repo",
            "tool_name": "edit_file",
            "tool_input": {"Path": "/work/repo/src/lib.rs"}
        })
        .to_string();
        let edit_res = classify_agy_pretool_candidate(&edit, cwd);
        assert_eq!(
            edit_res.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            edit_res.destructive_class,
            Some(DestructiveClass::UnclassifiedToolMutation)
        );

        let write_auth =
            classify_agy_mutation_tool("write_file", cwd, Some(Path::new("/work/repo/a.rs")), cwd);
        assert_eq!(
            write_auth.destructive_class,
            Some(DestructiveClass::UnclassifiedToolMutation)
        );
        assert_eq!(
            write_auth.target_worktree,
            Some(PathBuf::from("/work/repo"))
        );
        assert_eq!(
            write_auth.target_paths,
            vec![PathBuf::from("/work/repo/a.rs")]
        );
        // Cross-worktree edit: cwd is in repo A, Path is in repo B -> must match B and reject A.
        let cross_b = classify_agy_mutation_tool(
            "edit_file",
            Path::new("/work/repo-a"),
            Some(Path::new("/work/repo-b/src/lib.rs")),
            Path::new("/work/repo-b"),
        );
        assert_eq!(
            cross_b.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(cross_b.target_worktree, Some(PathBuf::from("/work/repo-b")));
        let cross_wrong_wt = classify_agy_mutation_tool(
            "edit_file",
            Path::new("/work/repo-a"),
            Some(Path::new("/work/repo-b/src/lib.rs")),
            Path::new("/work/repo-a"),
        );
        assert_eq!(
            cross_wrong_wt.detection_status,
            DestructiveDetectionStatus::Unknown
        );
        assert_eq!(
            classify_agy_mutation_tool("mcp_evertrace_memory_evertrace", cwd, None, cwd)
                .detection_status,
            DestructiveDetectionStatus::Unsupported
        );

        let mismatch = classify_agy_pretool_candidate(&reset, Path::new("/work/other"));
        assert_eq!(
            mismatch.detection_status,
            DestructiveDetectionStatus::Unknown
        );
        assert_eq!(mismatch.reason_code, "host_cwd_mismatch");

        let missing_cmd = json!({
            "cwd": "/work/repo",
            "toolCall": {"id": "c2", "name": "run_command", "args": {}}
        })
        .to_string();
        assert_eq!(
            check_agy_run_command_budget(&missing_cmd),
            PiBashInputCheck::MissingOrTruncated
        );

        let cross_cwd = json!({
            "cwd": "/work/repo-a",
            "toolCall": {
                "id": "c3",
                "name": "run_command",
                "args": {"CommandLine": "git reset --hard HEAD", "Cwd": "/work/repo-b"}
            }
        })
        .to_string();
        assert_eq!(
            parse_agy_pretool_payload(&cross_cwd),
            Some(AgyPretoolPayload::RunCommand {
                command: "git reset --hard HEAD".into(),
                cwd: Some("/work/repo-a".into()),
                command_cwd: Some("/work/repo-b".into()),
            })
        );
        let cross_res = classify_agy_pretool_candidate(&cross_cwd, Path::new("/work/repo-a"));
        assert_eq!(
            cross_res.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            cross_res.destructive_class,
            Some(DestructiveClass::GitResetHard)
        );
        // Invalid relative args.Cwd fails closed.
        let bad_cwd = json!({
            "cwd": "/work/repo-a",
            "toolCall": {
                "id": "c4",
                "name": "run_command",
                "args": {"CommandLine": "git reset --hard", "Cwd": "../repo-b"}
            }
        })
        .to_string();
        assert!(parse_agy_pretool_payload(&bad_cwd).is_none());
    }

    #[test]
    fn agy_pretool_candidate_deduplicates_git_worktree_remove_targets() {
        let same_cwd = json!({
            "cwd": "/repo",
            "toolCall": {
                "id": "c_wt_same",
                "name": "run_command",
                "args": {"CommandLine": "git worktree remove /repo"}
            }
        })
        .to_string();
        let res = classify_agy_pretool_candidate(&same_cwd, Path::new("/repo"));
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
        let rep_res = classify_agy_pretool_candidate(&repeated, Path::new("/repo"));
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
}
