//! Antigravity (AGY) camelCase hook protocol parser, EverTrace MCP call
//! extractor/rewriter (Lazy `call_mcp_tool` and Eager `mcp_<server>_evertrace`),
//! and stdout JSON response renderer.

use std::fmt;

use evertrace_codex::{
    binding::{
        CanonicalBindingCall, NativeHostKind, NativePermissionMode, NativeToolUse,
        NativeToolUseEvent, validated_bound_workspace,
    },
    hook_input::{MAX_CAPTURE_HOOK_INPUT, valid_ref, valid_tool_ref},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    AGY_MCP_SERVER_NAME, AGY_PLUGIN_NAME, non_empty, normalize_lexical_absolute,
    session_import::canonical_agy_transcript_path,
};

const AGY_MCP_SERVER_NAME_ALT: &str = "evertrace_evertrace";

const MAX_ID_BYTES: usize = 256;
const MAX_MODEL_BYTES: usize = 512;
const MAX_PATH_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgyHookError {
    /// Input is valid JSON (or not an AGY event) without AGY camelCase markers.
    NotAgyEvent,
    InvalidJson,
    UnsupportedEvent,
    InvalidField,
    InvalidMcpArguments,
    Oversize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgyHookCommon {
    pub hook_event_name: String,
    pub conversation_id: String,
    pub root_conversation_id: Option<String>,
    pub cwd: String,
    pub workspace_paths: Vec<String>,
    pub transcript_path: Option<String>,
    pub artifact_directory_path: Option<String>,
    pub model_name: Option<String>,
    pub last_user_input: Option<String>,
}

impl AgyHookCommon {
    /// Returns the sibling `transcript.jsonl` path when `transcript_path` points to
    /// an AGY `transcript_full.jsonl` or `transcript.jsonl` file.
    pub fn canonical_transcript_path(&self) -> Option<String> {
        let raw = self.transcript_path.as_deref()?;
        if let Ok(canonical) = canonical_agy_transcript_path(raw)
            && let Some(text) = canonical.to_str()
        {
            return Some(text.to_owned());
        }
        Some(raw.to_owned())
    }

    pub fn effective_model(&self) -> &str {
        self.model_name.as_deref().unwrap_or("unknown")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgyToolCall {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub args: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgyEvertraceCallMode {
    /// Default AGY Lazy mode: `call_mcp_tool({ServerName, ToolName, Arguments})`.
    Lazy,
    /// Eager mode: `mcp_<server>_evertrace({action, workspace, input, refs})`.
    Eager,
}

#[derive(Clone, Eq, PartialEq)]
pub struct AgyEvertraceCall {
    pub mode: AgyEvertraceCallMode,
    pub server_name: String,
    pub call: CanonicalBindingCall,
}

impl fmt::Debug for AgyEvertraceCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgyEvertraceCall")
            .field("mode", &self.mode)
            .field("server_name", &self.server_name)
            .field("action", &self.call.action)
            .field("workspace_redacted", &true)
            .field("input_bytes", &self.call.input.len())
            .field("refs_count", &self.call.refs.len())
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgyHookEvent {
    SessionStart {
        common: AgyHookCommon,
    },
    PreToolUse {
        common: AgyHookCommon,
        tool_call: AgyToolCall,
        step_idx: u64,
    },
    PostToolUse {
        common: AgyHookCommon,
        tool_call: AgyToolCall,
        step_idx: u64,
        error: Option<String>,
        result: Option<String>,
    },
    PreInvocation {
        common: AgyHookCommon,
        invocation_num: u64,
        initial_num_steps: u64,
    },
    PostInvocation {
        common: AgyHookCommon,
        invocation_num: u64,
        initial_num_steps: u64,
        final_num_steps: u64,
    },
    Stop {
        common: AgyHookCommon,
        execution_num: u64,
        termination_reason: Option<String>,
        fully_idle: bool,
        continuation_active: bool,
        error: Option<String>,
    },
}

impl AgyHookEvent {
    pub fn common(&self) -> &AgyHookCommon {
        match self {
            Self::SessionStart { common }
            | Self::PreToolUse { common, .. }
            | Self::PostToolUse { common, .. }
            | Self::PreInvocation { common, .. }
            | Self::PostInvocation { common, .. }
            | Self::Stop { common, .. } => common,
        }
    }

    /// Converts AGY `PreToolUse` / `PostToolUse` into EverTrace's canonical `NativeToolUse`.
    pub fn to_native_tool_use(&self) -> Option<NativeToolUse<Value>> {
        let (common, tool_call, step_idx, hook_event_name, tool_response) = match self {
            Self::PreToolUse {
                common,
                tool_call,
                step_idx,
            } => (
                common,
                tool_call,
                *step_idx,
                NativeToolUseEvent::PreToolUse,
                None,
            ),
            Self::PostToolUse {
                common,
                tool_call,
                step_idx,
                error,
                ..
            } => (
                common,
                tool_call,
                *step_idx,
                NativeToolUseEvent::PostToolUse,
                Some(json!({ "error": error })),
            ),
            _ => return None,
        };
        Some(NativeToolUse {
            host_kind: NativeHostKind::Agy,
            cwd: common.cwd.clone(),
            hook_event_name,
            model: common.effective_model().to_owned(),
            permission_mode: NativePermissionMode::Default,
            session_id: common.conversation_id.clone(),
            tool_input: tool_call.args.clone(),
            tool_response,
            tool_name: tool_call.name.clone(),
            tool_use_id: tool_call.id.clone(),
            transcript_path: common.transcript_path.clone(),
            turn_id: format!("step-{step_idx}"),
            agent_id: None,
            agent_type: None,
        })
    }
}

/// Closed exact match for EverTrace's AGY MCP server name (managed plugin server
/// `evertrace_memory`, standalone `evertrace`, or plugin fallback `evertrace_evertrace`).
pub fn is_evertrace_server_name(server_name: &str) -> bool {
    matches!(
        server_name,
        AGY_MCP_SERVER_NAME | AGY_PLUGIN_NAME | AGY_MCP_SERVER_NAME_ALT
    )
}

/// Extracts the EverTrace server name from an Eager AGY MCP tool name (`mcp_<server>_evertrace`).
pub fn eager_evertrace_server_name(tool_name: &str) -> Option<&str> {
    let server = tool_name
        .strip_prefix("mcp_")
        .and_then(|rest| rest.strip_suffix("_evertrace"))?;
    is_evertrace_server_name(server).then_some(server)
}

fn evertrace_lazy_server_name(args: &Value) -> Option<&str> {
    let obj = args.as_object()?;
    let server = obj.get("ServerName").and_then(Value::as_str)?;
    (is_evertrace_server_name(server)
        && obj.get("ToolName").and_then(Value::as_str) == Some("evertrace"))
    .then_some(server)
}

/// Fast check for whether a tool invocation targets EverTrace MCP (Lazy or Eager).
pub fn is_evertrace_mcp_tool_call(tool_name: &str, tool_args: Option<&Value>) -> bool {
    eager_evertrace_server_name(tool_name).is_some()
        || (tool_name == "call_mcp_tool"
            && tool_args.and_then(evertrace_lazy_server_name).is_some())
}

impl AgyToolCall {
    /// Extracts a validated EverTrace MCP call from either Lazy `call_mcp_tool` or
    /// Eager `mcp_<server>_evertrace`. Returns `Ok(None)` for non-EverTrace tools.
    pub fn extract_evertrace_call(&self) -> Result<Option<AgyEvertraceCall>, AgyHookError> {
        if self.name == "call_mcp_tool" {
            let Some(server) = evertrace_lazy_server_name(&self.args) else {
                return Ok(None);
            };
            let arguments = self
                .args
                .get("Arguments")
                .ok_or(AgyHookError::InvalidMcpArguments)?;
            let call = parse_canonical_binding_call(arguments, false)?;
            return Ok(Some(AgyEvertraceCall {
                mode: AgyEvertraceCallMode::Lazy,
                server_name: server.to_owned(),
                call,
            }));
        }

        if let Some(server) = eager_evertrace_server_name(&self.name) {
            let call = parse_canonical_binding_call(&self.args, true)?;
            return Ok(Some(AgyEvertraceCall {
                mode: AgyEvertraceCallMode::Eager,
                server_name: server.to_owned(),
                call,
            }));
        }

        Ok(None)
    }
}

fn parse_canonical_binding_call(
    value: &Value,
    strip_tool_summary: bool,
) -> Result<CanonicalBindingCall, AgyHookError> {
    let obj = value.as_object().ok_or(AgyHookError::InvalidMcpArguments)?;
    let parsed = if strip_tool_summary {
        let mut cleaned = obj.clone();
        // AGY injects `toolSummary` into Eager PreToolUse `toolCall.args` and strips it
        // before MCP `tools/call`. Accept and strip it while keeping other fields closed.
        if let Some(summary) = cleaned.remove("toolSummary")
            && !(summary.is_string() || summary.is_null())
        {
            return Err(AgyHookError::InvalidMcpArguments);
        }
        Value::Object(cleaned)
    } else {
        value.clone()
    };
    let call: CanonicalBindingCall =
        serde_json::from_value(parsed).map_err(|_| AgyHookError::InvalidMcpArguments)?;
    call.validate_transport()
        .map_err(|_| AgyHookError::InvalidMcpArguments)?;
    Ok(call)
}

/// Parses an AGY camelCase hook payload from stdin bytes.
///
/// Unknown top-level fields (such as future protojson fields) are tolerated; returns
/// `Err(AgyHookError::NotAgyEvent)` only for foreign (e.g. Codex/Pi snake_case)
/// payloads so callers can fall through to native parsers, while recognizable
/// malformed AGY envelopes return `Err(AgyHookError::InvalidField)` for AGY fallback.
pub fn parse_agy_hook_input(bytes: &[u8]) -> Result<AgyHookEvent, AgyHookError> {
    if bytes.len() > MAX_CAPTURE_HOOK_INPUT {
        return Err(AgyHookError::Oversize);
    }
    let Value::Object(mut map) =
        serde_json::from_slice::<Value>(bytes).map_err(|_| AgyHookError::InvalidJson)?
    else {
        return Err(AgyHookError::NotAgyEvent);
    };
    let has_explicit_agy_event = map.get("hookEventName").and_then(Value::as_str).is_some();
    if !has_explicit_agy_event && is_foreign_native_object(&map) {
        return Err(AgyHookError::NotAgyEvent);
    }
    if !map.contains_key("hookEventName")
        && !(map.contains_key("conversationId") && map.contains_key("toolCall"))
    {
        return Err(AgyHookError::NotAgyEvent);
    }
    let common = take_and_validate_common(&mut map)?;

    match common.hook_event_name.as_str() {
        "SessionStart" => Ok(AgyHookEvent::SessionStart { common }),
        "PreToolUse" => Ok(AgyHookEvent::PreToolUse {
            common,
            tool_call: take_tool_call(&mut map)?,
            step_idx: take_default_u64(&mut map, "stepIdx")?,
        }),
        "PostToolUse" => Ok(AgyHookEvent::PostToolUse {
            common,
            tool_call: take_tool_call(&mut map)?,
            step_idx: take_default_u64(&mut map, "stepIdx")?,
            error: take_optional_str(&mut map, "error")?,
            result: take_optional_str(&mut map, "result")?,
        }),
        "PreInvocation" => Ok(AgyHookEvent::PreInvocation {
            common,
            invocation_num: take_default_u64(&mut map, "invocationNum")?,
            initial_num_steps: take_default_u64(&mut map, "initialNumSteps")?,
        }),
        "PostInvocation" => Ok(AgyHookEvent::PostInvocation {
            common,
            invocation_num: take_default_u64(&mut map, "invocationNum")?,
            initial_num_steps: take_default_u64(&mut map, "initialNumSteps")?,
            final_num_steps: take_default_u64(&mut map, "finalNumSteps")?,
        }),
        "Stop" => Ok(AgyHookEvent::Stop {
            common,
            execution_num: take_default_u64(&mut map, "executionNum")?,
            termination_reason: take_optional_str(&mut map, "terminationReason")?,
            fully_idle: take_default_bool(&mut map, "fullyIdle")?,
            continuation_active: take_default_bool(&mut map, "continuationActive")?,
            error: take_optional_str(&mut map, "error")?,
        }),
        _ => Err(AgyHookError::UnsupportedEvent),
    }
}

/// Best-effort AGY camelCase event detector for oversized or field-invalid payloads,
/// allowing hook runners to emit contract-valid allow/deny JSON instead of empty stdout.
/// Inspects only top-level JSON keys (tracking nesting and string boundaries) without
/// allocating a full JSON DOM, returning `None` for non-AGY (Codex/Pi) inputs.
pub fn detect_agy_event_name(bytes: &[u8], oversized: bool) -> Option<&'static str> {
    let scan = scan_top_level_agy_fields(bytes);
    if let Some(event) = scan.hook_event_name.as_deref() {
        return Some(canonical_event_name(event));
    }
    if scan.has_tool_call_obj
        && (scan.has_agy_marker
            || scan.has_hook_event_key
            || (oversized && !scan.has_foreign_snake))
    {
        return Some(if scan.has_result {
            "PostToolUse"
        } else {
            "PreToolUse"
        });
    }
    if scan.has_hook_event_key
        || (scan.has_conversation_id && scan.has_artifact_dir)
        || (oversized && scan.has_agy_marker)
    {
        return Some("Unknown");
    }
    None
}

fn is_foreign_native_object(map: &Map<String, Value>) -> bool {
    map.contains_key("hook_event_name")
        || map.contains_key("event_kind")
        || map.contains_key("tool_name")
        || map.contains_key("tool_input")
        || map.contains_key("session_id")
}

fn canonical_event_name(name: &str) -> &'static str {
    match name {
        "PreToolUse" => "PreToolUse",
        "PostToolUse" => "PostToolUse",
        "SessionStart" => "SessionStart",
        "PreInvocation" => "PreInvocation",
        "PostInvocation" => "PostInvocation",
        "Stop" => "Stop",
        _ => "Unknown",
    }
}

#[derive(Default)]
struct TopLevelAgyScan {
    has_foreign_snake: bool,
    has_hook_event_key: bool,
    hook_event_name: Option<String>,
    has_tool_call_obj: bool,
    has_result: bool,
    has_agy_marker: bool,
    has_conversation_id: bool,
    has_artifact_dir: bool,
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn skip_json_string(bytes: &[u8], pos: &mut usize) -> Option<(usize, usize)> {
    if bytes.get(*pos) != Some(&b'"') {
        return None;
    }
    let start = *pos;
    *pos += 1;
    let mut escaped = false;
    while *pos < bytes.len() {
        let byte = bytes[*pos];
        *pos += 1;
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Some((start, *pos));
        }
    }
    None
}

fn scan_json_string(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let (start, end) = skip_json_string(bytes, pos)?;
    serde_json::from_slice::<String>(&bytes[start..end]).ok()
}

fn skip_json_value(bytes: &[u8], pos: &mut usize) {
    let Some(&first) = bytes.get(*pos) else {
        return;
    };
    match first {
        b'"' => {
            let _ = skip_json_string(bytes, pos);
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            while *pos < bytes.len() {
                match bytes[*pos] {
                    b'"' => {
                        if skip_json_string(bytes, pos).is_none() {
                            break;
                        }
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        *pos += 1;
                    }
                    b'}' | b']' => {
                        *pos += 1;
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => *pos += 1,
                }
            }
        }
        _ => {
            while *pos < bytes.len()
                && !matches!(bytes[*pos], b',' | b'}' | b']')
                && !bytes[*pos].is_ascii_whitespace()
            {
                *pos += 1;
            }
        }
    }
}

fn scan_top_level_agy_fields(bytes: &[u8]) -> TopLevelAgyScan {
    let mut scan = TopLevelAgyScan::default();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return scan;
    }
    pos += 1;
    while pos < bytes.len() {
        skip_ws(bytes, &mut pos);
        match bytes.get(pos) {
            Some(b'}') | None => break,
            Some(b',') => {
                pos += 1;
                skip_ws(bytes, &mut pos);
            }
            _ => {}
        }
        let Some(key) = scan_json_string(bytes, &mut pos) else {
            break;
        };
        skip_ws(bytes, &mut pos);
        if bytes.get(pos) != Some(&b':') {
            break;
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        match key.as_str() {
            "hook_event_name" | "event_kind" | "tool_name" | "tool_input" | "session_id" => {
                scan.has_foreign_snake = true;
                skip_json_value(bytes, &mut pos);
            }
            "hookEventName" => {
                scan.has_hook_event_key = true;
                if bytes.get(pos) == Some(&b'"') {
                    scan.hook_event_name = scan_json_string(bytes, &mut pos);
                } else {
                    skip_json_value(bytes, &mut pos);
                }
            }
            "toolCall" => {
                if bytes.get(pos) == Some(&b'{') {
                    scan.has_tool_call_obj = true;
                }
                skip_json_value(bytes, &mut pos);
            }
            "result" => {
                scan.has_result = true;
                skip_json_value(bytes, &mut pos);
            }
            "conversationId" => {
                scan.has_agy_marker = true;
                scan.has_conversation_id = true;
                skip_json_value(bytes, &mut pos);
            }
            "artifactDirectoryPath" => {
                scan.has_agy_marker = true;
                scan.has_artifact_dir = true;
                skip_json_value(bytes, &mut pos);
            }
            "workspacePaths" | "transcriptPath" | "lastUserInput" | "stepIdx" | "invocationNum"
            | "executionNum" => {
                scan.has_agy_marker = true;
                skip_json_value(bytes, &mut pos);
            }
            _ => skip_json_value(bytes, &mut pos),
        }
    }
    scan
}

fn take_required_str(map: &mut Map<String, Value>, key: &str) -> Result<String, AgyHookError> {
    match map.remove(key) {
        Some(Value::String(value)) => Ok(value),
        _ => Err(AgyHookError::InvalidField),
    }
}

fn take_optional_str(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<String>, AgyHookError> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(non_empty(Some(value))),
        Some(_) => Err(AgyHookError::InvalidField),
    }
}

fn take_optional_bounded_str(
    map: &mut Map<String, Value>,
    key: &str,
    max_bytes: usize,
) -> Result<Option<String>, AgyHookError> {
    let value = take_optional_str(map, key)?;
    if value
        .as_deref()
        .is_some_and(|text| !valid_bounded_text(text, max_bytes))
    {
        return Err(AgyHookError::InvalidField);
    }
    Ok(value)
}

fn take_default_u64(map: &mut Map<String, Value>, key: &str) -> Result<u64, AgyHookError> {
    match map.remove(key) {
        None => Ok(0),
        Some(value) => value.as_u64().ok_or(AgyHookError::InvalidField),
    }
}

fn take_default_bool(map: &mut Map<String, Value>, key: &str) -> Result<bool, AgyHookError> {
    match map.remove(key) {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or(AgyHookError::InvalidField),
    }
}

fn take_default_str_vec(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, AgyHookError> {
    match map.remove(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::String(s) => Ok(s),
                _ => Err(AgyHookError::InvalidField),
            })
            .collect(),
        Some(_) => Err(AgyHookError::InvalidField),
    }
}

fn take_tool_call(map: &mut Map<String, Value>) -> Result<AgyToolCall, AgyHookError> {
    let raw = map.remove("toolCall").ok_or(AgyHookError::InvalidField)?;
    let call: AgyToolCall = serde_json::from_value(raw).map_err(|_| AgyHookError::InvalidField)?;
    if !valid_tool_ref(&call.id) || !valid_bounded_text(&call.name, MAX_ID_BYTES) {
        return Err(AgyHookError::InvalidField);
    }
    Ok(call)
}

fn take_and_validate_common(map: &mut Map<String, Value>) -> Result<AgyHookCommon, AgyHookError> {
    let hook_event_name = take_required_str(map, "hookEventName")?;
    let conversation_id = take_required_str(map, "conversationId")?;
    if !valid_ref(&conversation_id) {
        return Err(AgyHookError::InvalidField);
    }
    let cwd_raw = take_required_str(map, "cwd")?;
    let norm_cwd = normalize_lexical_absolute(&cwd_raw).ok_or(AgyHookError::InvalidField)?;
    let root_conversation_id = take_optional_str(map, "rootConversationId")?;
    if root_conversation_id
        .as_deref()
        .is_some_and(|root_id| !valid_ref(root_id))
    {
        return Err(AgyHookError::InvalidField);
    }
    Ok(AgyHookCommon {
        hook_event_name,
        conversation_id,
        root_conversation_id,
        cwd: norm_cwd.to_string_lossy().into_owned(),
        workspace_paths: take_default_str_vec(map, "workspacePaths")?,
        transcript_path: take_optional_bounded_str(map, "transcriptPath", MAX_PATH_BYTES)?,
        artifact_directory_path: take_optional_bounded_str(
            map,
            "artifactDirectoryPath",
            MAX_PATH_BYTES,
        )?,
        model_name: take_optional_bounded_str(map, "modelName", MAX_MODEL_BYTES)?,
        last_user_input: take_optional_str(map, "lastUserInput")?,
    })
}

fn valid_bounded_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyPreToolUseDecision {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyPreToolUseOutput {
    pub decision: AgyPreToolUseDecision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overwrite: Option<Map<String, Value>>,
}

impl AgyPreToolUseOutput {
    pub fn allow() -> Self {
        Self {
            decision: AgyPreToolUseDecision::Allow,
            reason: None,
            overwrite: None,
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: AgyPreToolUseDecision::Deny,
            reason: Some(reason.into()),
            overwrite: None,
        }
    }

    /// Builds an `allow` output carrying AGY's top-level shallow-merge `overwrite`:
    /// - Lazy `call_mcp_tool`: replaces the entire `"Arguments"` object with rewritten `workspace`.
    /// - Eager `mcp_<server>_evertrace`: overwrites only `"workspace"`.
    pub fn allow_with_bound_workspace(
        call: &AgyEvertraceCall,
        issued_workspace: &str,
    ) -> Result<Self, AgyHookError> {
        let bound = validated_bound_workspace(&call.call, issued_workspace)
            .map_err(|_| AgyHookError::InvalidMcpArguments)?;
        let mut overwrite = Map::new();
        match call.mode {
            AgyEvertraceCallMode::Lazy => {
                let mut rewritten = call.call.clone();
                rewritten.workspace = bound;
                let value = serde_json::to_value(rewritten)
                    .map_err(|_| AgyHookError::InvalidMcpArguments)?;
                overwrite.insert("Arguments".into(), value);
            }
            AgyEvertraceCallMode::Eager => {
                overwrite.insert("workspace".into(), Value::String(bound));
            }
        }
        Ok(Self {
            decision: AgyPreToolUseDecision::Allow,
            reason: None,
            overwrite: Some(overwrite),
        })
    }

    pub fn to_json(&self) -> Result<Vec<u8>, AgyHookError> {
        serde_json::to_vec(self).map_err(|_| AgyHookError::InvalidJson)
    }
}

pub fn render_empty_output() -> Vec<u8> {
    b"{}".to_vec()
}

pub fn render_stop_output() -> Vec<u8> {
    br#"{"decision":""}"#.to_vec()
}

pub fn render_pre_invocation_output(system_message: Option<&str>) -> Result<Vec<u8>, AgyHookError> {
    match system_message {
        None | Some("") => Ok(render_empty_output()),
        Some(message) => serde_json::to_vec(&json!({
            "injectSteps": [{
                "systemMessage": {
                    "systemMessage": message
                }
            }]
        }))
        .map_err(|_| AgyHookError::InvalidJson),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONV_ID: &str = "1ef42da6-2578-4c43-856c-b2f85c301c23";
    const BOUND_TOKEN: &str = "@bound:v1:01234567890123456789012345678901";

    #[test]
    fn parses_lazy_and_eager_evertrace_calls_strips_tool_summary_and_renders_overwrite() {
        let lazy_raw = serde_json::to_vec(&json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "rootConversationId": CONV_ID,
            "cwd": "/work/evertrace",
            "transcriptPath": format!("/home/u/.gemini/antigravity/brain/{CONV_ID}/.system_generated/logs/transcript_full.jsonl"),
            "modelName": "gemini-4",
            "stepIdx": 3,
            "toolCall": {
                "id": "call_1",
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "evertrace_memory",
                    "ToolName": "evertrace",
                    "Arguments": {
                        "action": "search",
                        "workspace": "@active",
                        "input": "needle"
                    }
                }
            }
        }))
        .unwrap();
        let event = parse_agy_hook_input(&lazy_raw).unwrap();
        let AgyHookEvent::PreToolUse { tool_call, .. } = &event else {
            panic!("expected PreToolUse");
        };
        let extracted = tool_call.extract_evertrace_call().unwrap().unwrap();
        assert_eq!(extracted.mode, AgyEvertraceCallMode::Lazy);
        assert_eq!(extracted.server_name, "evertrace_memory");

        let out = AgyPreToolUseOutput::allow_with_bound_workspace(&extracted, BOUND_TOKEN).unwrap();
        let out_val: Value = serde_json::from_slice(&out.to_json().unwrap()).unwrap();
        assert_eq!(out_val["decision"], "allow");
        assert_eq!(out_val["overwrite"]["Arguments"]["workspace"], BOUND_TOKEN);
        assert_eq!(out_val["overwrite"]["Arguments"]["action"], "search");
        assert_eq!(out_val["overwrite"]["Arguments"]["input"], "needle");

        let native = event.to_native_tool_use().unwrap();
        assert_eq!(native.host_kind, NativeHostKind::Agy);
        assert_eq!(native.turn_id, "step-3");
        assert!(
            native
                .transcript_path
                .as_deref()
                .unwrap()
                .ends_with("/.system_generated/logs/transcript_full.jsonl")
        );
        assert!(
            event
                .common()
                .canonical_transcript_path()
                .as_deref()
                .unwrap()
                .ends_with("/.system_generated/logs/transcript.jsonl")
        );

        let eager_raw = serde_json::to_vec(&json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/evertrace",
            "stepIdx": 4,
            "toolCall": {
                "id": "call_2",
                "name": "mcp_evertrace_memory_evertrace",
                "args": {
                    "action": "search",
                    "workspace": "@active",
                    "input": "needle",
                    "toolSummary": "Search EverTrace memory"
                }
            }
        }))
        .unwrap();
        let eager_event = parse_agy_hook_input(&eager_raw).unwrap();
        let AgyHookEvent::PreToolUse { tool_call, .. } = &eager_event else {
            panic!("expected PreToolUse");
        };
        let eager_call = tool_call.extract_evertrace_call().unwrap().unwrap();
        assert_eq!(eager_call.mode, AgyEvertraceCallMode::Eager);
        let eager_out =
            AgyPreToolUseOutput::allow_with_bound_workspace(&eager_call, BOUND_TOKEN).unwrap();
        let eager_val: Value = serde_json::from_slice(&eager_out.to_json().unwrap()).unwrap();
        assert_eq!(
            eager_val,
            json!({"decision": "allow", "overwrite": {"workspace": BOUND_TOKEN}})
        );
    }

    #[test]
    fn rejects_foreign_mcp_servers_extra_args_and_non_agy_envelopes() {
        let codex = br#"{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/work"}"#;
        assert_eq!(parse_agy_hook_input(codex), Err(AgyHookError::NotAgyEvent));

        let other = AgyToolCall {
            id: "c1".into(),
            name: "call_mcp_tool".into(),
            args: json!({
                "ServerName": "other_evertrace",
                "ToolName": "evertrace",
                "Arguments": {"action": "search", "workspace": "@active", "input": "x"}
            }),
        };
        assert_eq!(other.extract_evertrace_call().unwrap(), None);
        assert!(!is_evertrace_mcp_tool_call(&other.name, Some(&other.args)));

        let extra = AgyToolCall {
            id: "c2".into(),
            name: "mcp_evertrace_memory_evertrace".into(),
            args: json!({
                "action": "search",
                "workspace": "@active",
                "input": "x",
                "unexpected": true
            }),
        };
        assert_eq!(
            extra.extract_evertrace_call(),
            Err(AgyHookError::InvalidMcpArguments)
        );

        let lazy_extra = AgyToolCall {
            id: "c3".into(),
            name: "call_mcp_tool".into(),
            args: json!({
                "ServerName": "evertrace_memory",
                "ToolName": "evertrace",
                "Arguments": {
                    "action": "search",
                    "workspace": "@active",
                    "input": "x",
                    "toolSummary": "not allowed inside lazy Arguments"
                }
            }),
        };
        assert_eq!(
            lazy_extra.extract_evertrace_call(),
            Err(AgyHookError::InvalidMcpArguments)
        );
        assert_eq!(
            AGY_MCP_SERVER_NAME,
            format!("{}_{}", crate::AGY_PLUGIN_NAME, crate::AGY_MCP_SERVER_KEY)
        );

        let malformed_agy = br#"{"hookEventName":"PreToolUse","conversationId":null,"toolCall":{"id":"c1","name":"write_file","args":{}}}"#;
        assert_eq!(
            parse_agy_hook_input(malformed_agy),
            Err(AgyHookError::InvalidField)
        );
        assert_eq!(
            detect_agy_event_name(malformed_agy, false),
            Some("PreToolUse")
        );

        let truncated_tool_call =
            br#"{"toolCall":{"id":"c1","name":"write_file","args":{"Content":"aaaa"#;
        assert_eq!(
            detect_agy_event_name(truncated_tool_call, true),
            Some("PreToolUse")
        );
        assert_eq!(detect_agy_event_name(br#"{"toolCall":{}}"#, false), None);

        let nested_in_pi = concat!(
            r#"{"hook_event_name":"PreToolUse","tool_input":{"content":"#,
            r#""\"hookEventName\":\"PreToolUse\"","nested":{"hookEventName":"PreToolUse"}}}"#
        )
        .as_bytes();
        assert_eq!(detect_agy_event_name(nested_in_pi, true), None);
        let nested_in_unknown =
            br#"{"cwd":"/work","payload":{"hookEventName":"PreToolUse","toolCall":{"name":"write_file"}}"#;
        assert_eq!(detect_agy_event_name(nested_in_unknown, true), None);

        let bad_tool_id = serde_json::to_vec(&json!({
            "hookEventName": "PreToolUse",
            "conversationId": CONV_ID,
            "cwd": "/work/evertrace",
            "toolCall": {"id": "call@bad 1", "name": "write_file", "args": {"Path": "/work/evertrace/a"}}
        }))
        .unwrap();
        assert_eq!(
            parse_agy_hook_input(&bad_tool_id),
            Err(AgyHookError::InvalidField)
        );

        let agy_with_extra_and_full = serde_json::to_vec(&json!({
            "hookEventName": "PreToolUse",
            "session_id": "ignored-extra-field",
            "conversationId": CONV_ID,
            "cwd": "/work/evertrace",
            "transcriptPath": "/home/u/.gemini/antigravity/brain/1ef42da6-2578-4c43-856c-b2f85c301c23/.system_generated/logs/transcript_full.jsonl",
            "toolCall": {"id": "call_ok|1+2=/3", "name": "write_file", "args": {"Path": "/work/evertrace/a"}}
        }))
        .unwrap();
        let parsed_event = parse_agy_hook_input(&agy_with_extra_and_full).unwrap();
        assert_eq!(
            detect_agy_event_name(&agy_with_extra_and_full, false),
            Some("PreToolUse")
        );
        assert_eq!(
            detect_agy_event_name(&agy_with_extra_and_full, true),
            Some("PreToolUse")
        );
        let truncated_agy_with_extra = concat!(
            r#"{"session_id":"ignored","conversationId":"1ef42da6-2578-4c43-856c-b2f85c301c23","#,
            r#""toolCall":{"id":"c1","name":"write_file","args":{"Content":"aaaa"#
        )
        .as_bytes();
        assert_eq!(
            detect_agy_event_name(truncated_agy_with_extra, true),
            Some("PreToolUse")
        );
        let truncated_agy_marker_with_extra =
            br#"{"session_id":"ignored","conversationId":"1ef42da6-2578-4c43-856c-b2f85c301c23","big":"aaaa"#;
        assert_eq!(
            detect_agy_event_name(truncated_agy_marker_with_extra, true),
            Some("Unknown")
        );
        let native = parsed_event.to_native_tool_use().unwrap();
        assert!(
            native
                .transcript_path
                .as_deref()
                .unwrap()
                .ends_with("/transcript_full.jsonl")
        );
        assert!(
            parsed_event
                .common()
                .canonical_transcript_path()
                .unwrap()
                .ends_with("/transcript.jsonl")
        );
    }

    #[test]
    fn renders_pre_invocation_stop_and_lifecycle_outputs() {
        assert_eq!(render_empty_output(), b"{}");
        assert_eq!(render_stop_output(), br#"{"decision":""}"#);
        assert_eq!(render_pre_invocation_output(None).unwrap(), b"{}");

        let injected: Value = serde_json::from_slice(
            &render_pre_invocation_output(Some("Recall due: call @due")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            injected,
            json!({"injectSteps": [{"systemMessage": {"systemMessage": "Recall due: call @due"}}]})
        );

        let stop_raw = serde_json::to_vec(&json!({
            "hookEventName": "Stop",
            "conversationId": CONV_ID,
            "cwd": "/work/evertrace",
            "executionNum": 0,
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true,
            "continuationActive": false,
            "error": ""
        }))
        .unwrap();
        let stop = parse_agy_hook_input(&stop_raw).unwrap();
        assert!(matches!(
            stop,
            AgyHookEvent::Stop {
                execution_num: 0,
                termination_reason: Some(ref reason),
                fully_idle: true,
                continuation_active: false,
                error: None,
                ..
            } if reason == "NO_TOOL_CALL"
        ));
    }
}
