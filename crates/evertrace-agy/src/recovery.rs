//! Destructive-tool classification for Antigravity (AGY) `PreToolUse` hooks.
//!
//! Strictly read-only AGY built-in tools and EverTrace MCP calls are allowlisted;
//! `run_command` delegates shell chain lexing and command classification directly
//! to `evertrace_pi::recovery`; `write_file`, `edit_file`, and all other non-read-only
//! tools classify as `DestructiveClass::UnclassifiedToolMutation`.

use std::path::Path;

use evertrace_domain::repository::{
    DestructiveClass, DestructiveDetectionStatus, UntrackedCaptureScope,
};
pub use evertrace_pi::recovery::{
    BashChainSegment, DestructiveClassification, MAX_COMMAND_BYTES, PiBashCommandInput,
    PiBashInputCheck, ProtectedPath, ProtectedPathKind, classify_pi_bash_command, split_bash_chain,
};
use serde_json::{Value, json};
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

pub fn is_agy_builtin_read_only_tool(tool_name: &str) -> bool {
    AGY_READ_ONLY_TOOLS.contains(&tool_name)
}

pub fn is_agy_read_only_tool(tool_name: &str, tool_args: Option<&Value>) -> bool {
    is_agy_builtin_read_only_tool(tool_name) || is_evertrace_mcp_tool_call(tool_name, tool_args)
}

/// Parsed AGY `PreToolUse` payload classification from one JSON parse.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgyPretoolPayload {
    RunCommand {
        command: String,
        cwd: Option<String>,
    },
    MutationTool {
        tool_name: String,
        cwd: Option<String>,
    },
    ReadOnly,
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
    Some(AgyPretoolPayload::RunCommand { command, cwd })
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
        let command = tool_args
            .and_then(Value::as_object)
            .and_then(|args| args.get("CommandLine"))
            .and_then(Value::as_str)?
            .to_owned();
        return Some(AgyPretoolPayload::RunCommand { command, cwd });
    }
    Some(AgyPretoolPayload::MutationTool {
        tool_name: tool_name.to_owned(),
        cwd,
    })
}

/// Authoritative daemon-side classification for AGY `run_command`, delegating directly
/// to `evertrace_pi::recovery::classify_pi_bash_command`.
pub fn classify_agy_run_command(input: &PiBashCommandInput) -> DestructiveClassification {
    classify_pi_bash_command(input)
}

/// Authoritative daemon-side classification for non-read-only AGY mutation tools
/// (`write_file`, `edit_file`, etc.).
pub fn classify_agy_mutation_tool(
    tool_name: &str,
    cwd: &Path,
    worktree_root: &Path,
) -> DestructiveClassification {
    let fp = tool_fingerprint(tool_name, cwd);
    if tool_name.is_empty() || tool_name == "run_command" || is_agy_read_only_tool(tool_name, None)
    {
        return unsupported(fp, "read_only_tool");
    }
    if cwd.to_str().and_then(normalize_lexical_absolute).as_deref() != Some(cwd)
        || worktree_root
            .to_str()
            .and_then(normalize_lexical_absolute)
            .as_deref()
            != Some(worktree_root)
        || !cwd.starts_with(worktree_root)
    {
        return unknown(fp, "ambiguous_worktree");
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

/// Hook-side pre-screening candidate classifier for AGY `PreToolUse`.
pub fn classify_agy_pretool_candidate(
    payload: &str,
    observed_cwd: &Path,
) -> DestructiveClassification {
    let fp = payload_fingerprint(payload);
    match parse_agy_pretool_payload(payload) {
        Some(AgyPretoolPayload::RunCommand { command, cwd }) => {
            if let Some(envelope_cwd) = cwd
                && Path::new(&envelope_cwd) != observed_cwd
            {
                return unknown(fp, "host_cwd_mismatch");
            }
            let wrapped = json!({ "command": command }).to_string();
            evertrace_pi::recovery::classify_pi_bash_pretool_candidate(&wrapped, observed_cwd)
        }
        Some(AgyPretoolPayload::MutationTool { tool_name, cwd }) => {
            if let Some(envelope_cwd) = cwd
                && Path::new(&envelope_cwd) != observed_cwd
            {
                return unknown(fp, "host_cwd_mismatch");
            }
            let Some(norm_cwd) = observed_cwd.to_str().and_then(normalize_lexical_absolute) else {
                return unknown(fp, "ambiguous_worktree");
            };
            classify_agy_mutation_tool(&tool_name, &norm_cwd, Path::new("/"))
        }
        Some(AgyPretoolPayload::ReadOnly) => unsupported(fp, "read_only_tool"),
        None => unknown(fp, "untyped_or_complex_host_payload"),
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

fn tool_fingerprint(tool_name: &str, cwd: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agy-tool-v1\0");
    hasher.update(tool_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(cwd.to_string_lossy().as_bytes());
    format!("{:x}", hasher.finalize())
}

fn payload_fingerprint(payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agy-payload-v1\0");
    hasher.update(payload.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn unknown(fp: String, reason_code: &'static str) -> DestructiveClassification {
    DestructiveClassification {
        detection_status: DestructiveDetectionStatus::Unknown,
        destructive_class: None,
        untracked_capture_scope: None,
        target_worktree: None,
        target_paths: Vec::new(),
        command_fingerprint: fp,
        reason_code,
    }
}

fn unsupported(fp: String, reason_code: &'static str) -> DestructiveClassification {
    DestructiveClassification {
        detection_status: DestructiveDetectionStatus::Unsupported,
        destructive_class: None,
        untracked_capture_scope: None,
        target_worktree: None,
        target_paths: Vec::new(),
        command_fingerprint: fp,
        reason_code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        // Non-EverTrace MCP and manage_task stay outside the read-only allowlist.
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

        let write_auth = classify_agy_mutation_tool("write_file", cwd, cwd);
        assert_eq!(
            write_auth.destructive_class,
            Some(DestructiveClass::UnclassifiedToolMutation)
        );
        assert_eq!(
            write_auth.target_worktree,
            Some(PathBuf::from("/work/repo"))
        );
        assert_eq!(
            classify_agy_mutation_tool("mcp_evertrace_memory_evertrace", cwd, cwd).detection_status,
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
    }
}
