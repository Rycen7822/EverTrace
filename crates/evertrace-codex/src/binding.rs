use std::{
    path::{Component, Path, PathBuf},
    str::FromStr,
};

use evertrace_domain::ids::{RepositoryId, WorktreeId};
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use thiserror::Error;

pub const BINDING_PROTOCOL_REVISION: u32 = 1;
pub const BOUND_WORKSPACE_PREFIX: &str = "@bound:v1:";
pub const CODEX_EVERTRACE_TOOL_NAME: &str = "mcp__evertrace__evertrace";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicWorkspace {
    Active,
    Repository(RepositoryId),
    Worktree(WorktreeId),
    PathHint(String),
}

pub fn default_workspace() -> String {
    "@active".into()
}

impl PublicWorkspace {
    pub fn parse(value: &str) -> Result<Self, BindingError> {
        if value == "@active" {
            return Ok(Self::Active);
        }
        if let Ok(id) = RepositoryId::from_str(value) {
            return Ok(Self::Repository(id));
        }
        if let Ok(id) = WorktreeId::from_str(value) {
            return Ok(Self::Worktree(id));
        }
        let path = value.strip_prefix("path_hint:").unwrap_or(value);
        if valid_lexical_absolute_path(path) {
            return Ok(Self::PathHint(path.into()));
        }
        Err(BindingError::InvalidWorkspace)
    }

    pub fn canonical(&self) -> String {
        match self {
            Self::Active => "@active".into(),
            Self::Repository(id) => id.to_string(),
            Self::Worktree(id) => id.to_string(),
            Self::PathHint(path) => format!("path_hint:{path}"),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum TransportWorkspace {
    Public(PublicWorkspace),
    BoundClaim(String),
}

impl TransportWorkspace {
    pub fn parse(value: &str) -> Result<Self, BindingError> {
        if let Some(token) = value.strip_prefix(BOUND_WORKSPACE_PREFIX) {
            if valid_opaque_token(token) {
                return Ok(Self::BoundClaim(token.into()));
            }
            return Err(BindingError::InvalidWorkspace);
        }
        PublicWorkspace::parse(value).map(Self::Public)
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalBindingCall {
    pub action: String,
    #[serde(default = "default_workspace")]
    pub workspace: String,
    pub input: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

impl CanonicalBindingCall {
    pub fn validate(&self) -> Result<(), BindingError> {
        if !matches!(self.action.as_str(), "search" | "get" | "add" | "organize")
            || PublicWorkspace::parse(&self.workspace).is_err()
            || self.input.is_empty()
            || self.input.len() > 4096
            || self.refs.len() > 32
            || self
                .refs
                .iter()
                .any(|value| value.is_empty() || value.len() > 512)
        {
            return Err(BindingError::InvalidCall);
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BindingError> {
        self.validate()?;
        let workspace = PublicWorkspace::parse(&self.workspace)?.canonical();
        #[derive(Serialize)]
        struct CanonicalRef<'a> {
            action: &'a str,
            workspace: &'a str,
            input: &'a str,
            refs: &'a [String],
        }
        serde_json::to_vec(&CanonicalRef {
            action: &self.action,
            workspace: &workspace,
            input: &self.input,
            refs: &self.refs,
        })
        .map_err(|_| BindingError::InvalidCall)
    }

    pub fn validate_transport(&self) -> Result<(), BindingError> {
        if !matches!(self.action.as_str(), "search" | "get" | "add" | "organize")
            || TransportWorkspace::parse(&self.workspace).is_err()
            || self.input.is_empty()
            || self.input.len() > 4096
            || self.refs.len() > 32
            || self
                .refs
                .iter()
                .any(|value| value.is_empty() || value.len() > 512)
        {
            Err(BindingError::InvalidCall)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BindingAnchor {
    pub session_id: String,
    pub turn_id: String,
    pub tool_use_id: String,
    pub agent_id: Option<String>,
}

impl BindingAnchor {
    pub fn validate(&self) -> Result<(), BindingError> {
        if [&self.session_id, &self.turn_id, &self.tool_use_id]
            .into_iter()
            .any(|value| {
                value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
            })
            || self.agent_id.as_deref().is_some_and(|value| {
                value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
            })
        {
            Err(BindingError::InvalidAnchor)
        } else {
            Ok(())
        }
    }
}

pub fn validated_bound_workspace(
    call: &CanonicalBindingCall,
    issued_workspace: &str,
) -> Result<String, BindingError> {
    if !matches!(
        TransportWorkspace::parse(issued_workspace),
        Ok(TransportWorkspace::BoundClaim(_))
    ) {
        return Err(BindingError::InvalidCall);
    }
    call.validate()?;
    Ok(issued_workspace.into())
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeHostKind {
    #[default]
    Codex,
    Pi,
    Agy,
}

impl NativeHostKind {
    pub const fn is_codex(&self) -> bool {
        matches!(self, Self::Codex)
    }

    pub fn from_host_config_path(path: &Path) -> Option<Self> {
        match path.file_name().and_then(|name| name.to_str()) {
            Some("config.toml") => Some(Self::Codex),
            Some("mcp.json") => Some(Self::Pi),
            Some("mcp_config.json") => Some(Self::Agy),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum NativePermissionMode {
    #[serde(rename = "default")]
    Default,
    #[serde(rename = "acceptEdits")]
    AcceptEdits,
    #[serde(rename = "plan")]
    Plan,
    #[serde(rename = "dontAsk")]
    DontAsk,
    #[serde(rename = "bypassPermissions")]
    BypassPermissions,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeToolUse<T> {
    #[serde(default, skip_serializing_if = "NativeHostKind::is_codex")]
    pub host_kind: NativeHostKind,
    pub cwd: String,
    pub hook_event_name: NativeToolUseEvent,
    pub model: String,
    pub permission_mode: NativePermissionMode,
    pub session_id: String,
    pub tool_input: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_response: Option<serde_json::Value>,
    pub tool_name: String,
    pub tool_use_id: String,
    pub transcript_path: Option<String>,
    pub turn_id: String,
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum NativeToolUseEvent {
    PreToolUse,
    PostToolUse,
}

/// Fixed external submission envelope. It makes no claim that the Host
/// accepted the input and carries no tool-call or submission identity.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInputSubmission {
    #[serde(default, skip_serializing_if = "NativeHostKind::is_codex")]
    pub host_kind: NativeHostKind,
    pub cwd: String,
    pub hook_event_name: NativeSubmissionEvent,
    pub model: String,
    pub permission_mode: NativePermissionMode,
    pub session_id: String,
    pub turn_id: String,
    pub transcript_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
    pub prompt: String,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub enum NativeSubmissionEvent {
    #[serde(rename = "UserPromptSubmit")]
    Submitted,
}

/// Fixed native SessionStart locator. It intentionally omits turn and tool
/// identities: SessionStart is an observation boundary, not a tool action.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSessionStart {
    #[serde(default, skip_serializing_if = "NativeHostKind::is_codex")]
    pub host_kind: NativeHostKind,
    pub cwd: String,
    pub hook_event_name: String,
    pub model: String,
    pub permission_mode: NativePermissionMode,
    pub session_id: String,
    pub source: String,
    pub transcript_path: Option<String>,
}

impl NativeSessionStart {
    pub fn from_json(bytes: &[u8]) -> Result<Self, BindingError> {
        let value: Self = serde_json::from_slice(bytes).map_err(|_| BindingError::InvalidCall)?;
        value.validate_host_fields()?;
        Ok(value)
    }

    pub fn validate_host_fields(&self) -> Result<(), BindingError> {
        let valid_source = match self.host_kind {
            NativeHostKind::Codex => self.source == "startup",
            NativeHostKind::Pi => matches!(
                self.source.as_str(),
                "startup" | "new" | "resume" | "fork" | "reload"
            ),
            NativeHostKind::Agy => {
                matches!(self.source.as_str(), "startup" | "new" | "resume" | "fork")
            }
        };
        if self.hook_event_name != "SessionStart"
            || !valid_source
            || !valid_lexical_absolute_path(&self.cwd)
            || [&self.model, &self.session_id].into_iter().any(|value| {
                value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
            })
            || self.transcript_path.as_deref().is_some_and(|value| {
                value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control)
            })
        {
            return Err(BindingError::InvalidAnchor);
        }
        Ok(())
    }
}

/// Fixed native Stop lifecycle signal. It prompts incremental session refresh
/// without claiming a tool action or user prompt submission.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeStop {
    #[serde(default, skip_serializing_if = "NativeHostKind::is_codex")]
    pub host_kind: NativeHostKind,
    pub cwd: String,
    pub hook_event_name: String,
    pub model: String,
    pub permission_mode: NativePermissionMode,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    pub transcript_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl NativeStop {
    pub fn from_json(bytes: &[u8]) -> Result<Self, BindingError> {
        let value: Self = serde_json::from_slice(bytes).map_err(|_| BindingError::InvalidCall)?;
        value.validate_host_fields()?;
        Ok(value)
    }

    pub fn validate_host_fields(&self) -> Result<(), BindingError> {
        if self.hook_event_name != "Stop"
            || !valid_lexical_absolute_path(&self.cwd)
            || [&self.model, &self.session_id].into_iter().any(|value| {
                value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
            })
            || self.turn_id.as_deref().is_some_and(|value| {
                value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
            })
            || self.transcript_path.as_deref().is_some_and(|value| {
                value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control)
            })
            || self.reason.as_deref().is_some_and(|value| {
                value.is_empty() || value.len() > 128 || value.chars().any(char::is_control)
            })
        {
            return Err(BindingError::InvalidAnchor);
        }
        Ok(())
    }
}

impl NativeInputSubmission {
    pub fn from_json(bytes: &[u8]) -> Result<Self, BindingError> {
        let value: Self = serde_json::from_slice(bytes).map_err(|_| BindingError::InvalidCall)?;
        value.validate_host_fields()?;
        Ok(value)
    }

    pub fn validate_host_fields(&self) -> Result<(), BindingError> {
        validate_native_host_fields(
            &self.cwd,
            &self.model,
            &self.session_id,
            &self.turn_id,
            self.transcript_path.as_deref(),
        )
    }
}

fn validate_native_host_fields(
    cwd: &str,
    model: &str,
    session: &str,
    turn: &str,
    transcript: Option<&str>,
) -> Result<(), BindingError> {
    if !valid_lexical_absolute_path(cwd)
        || [model, session, turn].into_iter().any(|value| {
            value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
        })
        || transcript.is_some_and(|value| {
            value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control)
        })
    {
        Err(BindingError::InvalidAnchor)
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeToolUseSummary {
    pub host_kind: NativeHostKind,
    pub cwd: String,
    pub hook_event_name: NativeToolUseEvent,
    pub model: String,
    pub permission_mode: NativePermissionMode,
    pub session_id: String,
    pub tool_name: String,
    pub tool_use_id: String,
    pub transcript_path: Option<String>,
    pub turn_id: String,
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "T: Deserialize<'de>, R: Deserialize<'de>")
)]
struct NativeToolUseWire<T, R> {
    #[serde(default)]
    host_kind: NativeHostKind,
    cwd: String,
    hook_event_name: NativeToolUseEvent,
    model: String,
    permission_mode: NativePermissionMode,
    session_id: String,
    tool_input: T,
    #[serde(default = "default_none", deserialize_with = "deserialize_present_opt")]
    tool_response: Option<R>,
    tool_name: String,
    tool_use_id: String,
    transcript_path: Option<String>,
    turn_id: String,
    agent_id: Option<String>,
    agent_type: Option<String>,
}

fn default_none<R>() -> Option<R> {
    None
}

fn deserialize_present_opt<'de, D, R>(deserializer: D) -> Result<Option<R>, D::Error>
where
    D: Deserializer<'de>,
    R: Deserialize<'de>,
{
    R::deserialize(deserializer).map(Some)
}

fn parse_native_tool_use_wire<T, R>(input: &[u8]) -> Result<NativeToolUseWire<T, R>, BindingError>
where
    T: for<'de> Deserialize<'de>,
    R: for<'de> Deserialize<'de>,
{
    let wire: NativeToolUseWire<T, R> =
        serde_json::from_slice(input).map_err(|_| BindingError::InvalidCall)?;
    if matches!(wire.hook_event_name, NativeToolUseEvent::PostToolUse)
        != wire.tool_response.is_some()
    {
        return Err(BindingError::InvalidCall);
    }
    Ok(wire)
}

fn validate_tool_use_fields(
    cwd: &str,
    model: &str,
    session_id: &str,
    turn_id: &str,
    transcript_path: Option<&str>,
    tool_use_id: &str,
) -> Result<(), BindingError> {
    validate_native_host_fields(cwd, model, session_id, turn_id, transcript_path)?;
    if tool_use_id.is_empty()
        || tool_use_id.len() > 512
        || tool_use_id.chars().any(char::is_control)
    {
        Err(BindingError::InvalidAnchor)
    } else {
        Ok(())
    }
}

impl NativeToolUseSummary {
    pub fn from_json(input: &[u8]) -> Result<Self, BindingError> {
        let (summary, _) = Self::from_json_with_input::<IgnoredAny>(input)?;
        Ok(summary)
    }

    pub fn from_json_with_input<T>(input: &[u8]) -> Result<(Self, T), BindingError>
    where
        T: for<'de> Deserialize<'de>,
    {
        let wire = parse_native_tool_use_wire::<T, IgnoredAny>(input)?;
        let summary = Self {
            host_kind: wire.host_kind,
            cwd: wire.cwd,
            hook_event_name: wire.hook_event_name,
            model: wire.model,
            permission_mode: wire.permission_mode,
            session_id: wire.session_id,
            tool_name: wire.tool_name,
            tool_use_id: wire.tool_use_id,
            transcript_path: wire.transcript_path,
            turn_id: wire.turn_id,
            agent_id: wire.agent_id,
            agent_type: wire.agent_type,
        };
        Ok((summary, wire.tool_input))
    }

    pub fn targets_evertrace(&self) -> bool {
        self.hook_event_name == NativeToolUseEvent::PreToolUse
            && self.tool_name == CODEX_EVERTRACE_TOOL_NAME
    }

    pub fn validate_host_fields(&self) -> Result<(), BindingError> {
        validate_tool_use_fields(
            &self.cwd,
            &self.model,
            &self.session_id,
            &self.turn_id,
            self.transcript_path.as_deref(),
            &self.tool_use_id,
        )
    }
}

impl<T> NativeToolUse<T>
where
    T: for<'de> Deserialize<'de>,
{
    pub fn from_json(input: &[u8]) -> Result<Self, BindingError> {
        let wire = parse_native_tool_use_wire::<T, serde_json::Value>(input)?;
        Ok(Self {
            host_kind: wire.host_kind,
            cwd: wire.cwd,
            hook_event_name: wire.hook_event_name,
            model: wire.model,
            permission_mode: wire.permission_mode,
            session_id: wire.session_id,
            tool_input: wire.tool_input,
            tool_response: wire.tool_response,
            tool_name: wire.tool_name,
            tool_use_id: wire.tool_use_id,
            transcript_path: wire.transcript_path,
            turn_id: wire.turn_id,
            agent_id: wire.agent_id,
            agent_type: wire.agent_type,
        })
    }

    pub fn targets_evertrace(&self) -> bool {
        self.hook_event_name == NativeToolUseEvent::PreToolUse
            && self.tool_name == CODEX_EVERTRACE_TOOL_NAME
    }

    pub fn validate_host_fields(&self) -> Result<(), BindingError> {
        validate_tool_use_fields(
            &self.cwd,
            &self.model,
            &self.session_id,
            &self.turn_id,
            self.transcript_path.as_deref(),
            &self.tool_use_id,
        )
    }
}

pub fn valid_lexical_absolute_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && !value.chars().any(char::is_control)
        && Path::new(value).is_absolute()
        && Path::new(value).components().all(|component| {
            matches!(
                component,
                Component::RootDir | Component::Prefix(_) | Component::Normal(_)
            )
        })
}

pub fn normalize_lexical_absolute(raw: &str) -> Option<PathBuf> {
    if !valid_lexical_absolute_path(raw)
        || raw.split('/').any(|segment| matches!(segment, "." | ".."))
    {
        return None;
    }
    let mut normalized = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
            Component::CurDir | Component::ParentDir => return None,
        }
    }
    Some(normalized)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativePreToolUseOutput<T> {
    pub hook_specific_output: NativeHookSpecificOutput<T>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeHookSpecificOutput<T> {
    pub hook_event_name: NativeToolUseEvent,
    pub permission_decision: NativePermissionDecision,
    pub updated_input: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NativePermissionDecision {
    Allow,
}

impl<T: Serialize> NativePreToolUseOutput<T> {
    pub fn to_json(&self) -> Result<Vec<u8>, BindingError> {
        if self.hook_specific_output.hook_event_name != NativeToolUseEvent::PreToolUse {
            return Err(BindingError::InvalidCall);
        }
        serde_json::to_vec(self).map_err(|_| BindingError::InvalidCall)
    }
}

fn valid_opaque_token(value: &str) -> bool {
    (32..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum BindingError {
    #[error("invalid public or internal workspace")]
    InvalidWorkspace,
    #[error("invalid canonical MCP call")]
    InvalidCall,
    #[error("invalid binding anchor")]
    InvalidAnchor,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct TestToolInput {
        action: String,
        workspace: String,
        input: String,
        refs: Vec<String>,
    }

    #[test]
    fn public_workspace_is_closed_and_internal_claim_is_not_public() {
        assert_eq!(
            PublicWorkspace::parse("@active").unwrap(),
            PublicWorkspace::Active
        );
        let repository = RepositoryId::new_v7();
        let worktree = WorktreeId::new_v7();
        assert_eq!(
            PublicWorkspace::parse(&repository.to_string()).unwrap(),
            PublicWorkspace::Repository(repository)
        );
        assert_eq!(
            PublicWorkspace::parse(&worktree.to_string()).unwrap(),
            PublicWorkspace::Worktree(worktree)
        );
        assert_eq!(
            PublicWorkspace::parse("path_hint:/workspace/project").unwrap(),
            PublicWorkspace::PathHint("/workspace/project".into())
        );
        assert_eq!(
            PublicWorkspace::parse("/workspace/project").unwrap(),
            PublicWorkspace::PathHint("/workspace/project".into())
        );
        assert!(PublicWorkspace::parse("@bound:v1:01234567890123456789012345678901").is_err());
        assert!(matches!(
            TransportWorkspace::parse("@bound:v1:01234567890123456789012345678901"),
            Ok(TransportWorkspace::BoundClaim(_))
        ));
        assert!(PublicWorkspace::parse("path_hint:relative").is_err());
        assert!(PublicWorkspace::parse("relative/path").is_err());
        assert!(PublicWorkspace::parse("/repo/../other").is_err());
        assert!(PublicWorkspace::parse("path_hint:/repo/../other").is_err());

        let bare = CanonicalBindingCall {
            action: "add".into(),
            workspace: "/workspace/project".into(),
            input: "pref".into(),
            refs: Vec::new(),
        };
        let prefixed = CanonicalBindingCall {
            workspace: "path_hint:/workspace/project".into(),
            ..bare.clone()
        };
        assert_eq!(
            bare.canonical_bytes().unwrap(),
            prefixed.canonical_bytes().unwrap()
        );
        let defaulted: CanonicalBindingCall =
            serde_json::from_str(r#"{"action":"search","input":"q"}"#).unwrap();
        assert_eq!(defaulted.workspace, "@active");
    }

    #[test]
    fn canonical_call_bytes_bind_ref_order_and_rewrite_preserves_other_fields() {
        let first = CanonicalBindingCall {
            action: "search".into(),
            workspace: "@active".into(),
            input: "needle".into(),
            refs: vec!["atom:a".into(), "atom:b".into()],
        };
        let mut reordered = first.clone();
        reordered.refs.reverse();
        assert_ne!(
            first.canonical_bytes().unwrap(),
            reordered.canonical_bytes().unwrap()
        );
        let workspace =
            validated_bound_workspace(&first, "@bound:v1:01234567890123456789012345678901")
                .unwrap();
        assert_eq!(workspace, "@bound:v1:01234567890123456789012345678901");
        assert!(validated_bound_workspace(&first, "@active").is_err());
        let mut transport = first.clone();
        transport.workspace = "@bound:v1:01234567890123456789012345678901".into();
        assert!(transport.validate_transport().is_ok());
        transport.input = "x".repeat(4097);
        assert!(transport.validate_transport().is_err());
    }

    #[test]
    fn native_pretooluse_is_closed_exact_and_serializes_host_output() {
        let raw = serde_json::json!({
            "cwd": "/workspace/project",
            "hook_event_name": "PreToolUse",
            "model": "gpt-5",
            "permission_mode": "acceptEdits",
            "session_id": "session-a",
            "tool_input": {"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},
            "tool_name": CODEX_EVERTRACE_TOOL_NAME,
            "tool_use_id": "tool-a",
            "transcript_path": "/tmp/transcript.jsonl",
            "turn_id": "turn-a"
        });
        let native =
            NativeToolUse::<TestToolInput>::from_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
        native.validate_host_fields().unwrap();
        assert!(native.targets_evertrace());
        assert_eq!(native.tool_input.action, "search");

        let mut null_transcript = raw.clone();
        null_transcript["transcript_path"] = serde_json::Value::Null;
        NativeToolUse::<TestToolInput>::from_json(&serde_json::to_vec(&null_transcript).unwrap())
            .unwrap()
            .validate_host_fields()
            .unwrap();

        let output = NativePreToolUseOutput {
            hook_specific_output: NativeHookSpecificOutput {
                hook_event_name: NativeToolUseEvent::PreToolUse,
                permission_decision: NativePermissionDecision::Allow,
                updated_input: native.tool_input,
            },
        };
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.to_json().unwrap()).unwrap(),
            serde_json::json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "updatedInput": {"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]}
                }
            })
        );

        let mut unknown = raw.clone();
        unknown["extra"] = serde_json::json!(true);
        assert!(
            NativeToolUse::<TestToolInput>::from_json(&serde_json::to_vec(&unknown).unwrap())
                .is_err()
        );
        let mut other = raw;
        other["tool_name"] = serde_json::json!("mcp__other__evertrace");
        assert!(
            !NativeToolUse::<TestToolInput>::from_json(&serde_json::to_vec(&other).unwrap())
                .unwrap()
                .targets_evertrace()
        );
    }

    #[test]
    fn pi_host_envelopes_allow_pi_sources_nested_ids_and_stop() {
        for source in ["startup", "new", "resume", "fork", "reload"] {
            let raw = serde_json::json!({
                "host_kind": "pi",
                "cwd": "/workspace/project",
                "hook_event_name": "SessionStart",
                "model": "claude-sonnet-4-5",
                "permission_mode": "default",
                "session_id": "019d0000-0000-7000-8000-000000000001",
                "source": source,
                "transcript_path": null
            });
            let parsed = NativeSessionStart::from_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
            assert_eq!(parsed.host_kind, NativeHostKind::Pi);
        }
        let codex_resume = serde_json::json!({
            "cwd": "/workspace/project",
            "hook_event_name": "SessionStart",
            "model": "gpt-5",
            "permission_mode": "default",
            "session_id": "session-a",
            "source": "resume",
            "transcript_path": null
        });
        assert!(
            NativeSessionStart::from_json(&serde_json::to_vec(&codex_resume).unwrap()).is_err()
        );

        let stop = NativeStop::from_json(
            &serde_json::to_vec(&serde_json::json!({
                "host_kind": "pi",
                "cwd": "/workspace/project",
                "hook_event_name": "Stop",
                "model": "claude-sonnet-4-5",
                "permission_mode": "default",
                "session_id": "019d0000-0000-7000-8000-000000000001",
                "turn_id": "turn-1",
                "transcript_path": "/tmp/sessions/--workspace-project--/2026-12-04T08-00-00-000Z_019d0000-0000-7000-8000-000000000001.jsonl",
                "reason": "agent_end"
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(stop.host_kind, NativeHostKind::Pi);
        assert_eq!(stop.reason.as_deref(), Some("agent_end"));

        let nested = NativeToolUse::<TestToolInput>::from_json(
            &serde_json::to_vec(&serde_json::json!({
                "host_kind": "pi",
                "cwd": "/workspace/project",
                "hook_event_name": "PreToolUse",
                "model": "claude-sonnet-4-5",
                "permission_mode": "default",
                "session_id": "019d0000-0000-7000-8000-000000000001",
                "tool_input": {"action":"search","workspace":"@active","input":"needle","refs":[]},
                "tool_name": CODEX_EVERTRACE_TOOL_NAME,
                "tool_use_id": "call_1/0",
                "transcript_path": null,
                "turn_id": "turn-1"
            }))
            .unwrap(),
        )
        .unwrap();
        nested.validate_host_fields().unwrap();
        assert_eq!(nested.host_kind, NativeHostKind::Pi);
        assert!(nested.targets_evertrace());
    }

    #[test]
    fn agy_host_envelopes_allow_agy_sources_and_stop() {
        assert_eq!(
            serde_json::to_string(&NativeHostKind::Agy).unwrap(),
            "\"agy\""
        );
        for source in ["startup", "new", "resume", "fork"] {
            let raw = serde_json::json!({
                "host_kind": "agy",
                "cwd": "/workspace/project",
                "hook_event_name": "SessionStart",
                "model": "gemini-2.5-pro",
                "permission_mode": "default",
                "session_id": "019d0000-0000-7000-8000-000000000002",
                "source": source,
                "transcript_path": null
            });
            let parsed = NativeSessionStart::from_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
            assert_eq!(parsed.host_kind, NativeHostKind::Agy);
        }
        let invalid_reload = serde_json::json!({
            "host_kind": "agy",
            "cwd": "/workspace/project",
            "hook_event_name": "SessionStart",
            "model": "gemini-2.5-pro",
            "permission_mode": "default",
            "session_id": "019d0000-0000-7000-8000-000000000002",
            "source": "reload",
            "transcript_path": null
        });
        assert!(
            NativeSessionStart::from_json(&serde_json::to_vec(&invalid_reload).unwrap()).is_err()
        );

        let stop = NativeStop::from_json(
            &serde_json::to_vec(&serde_json::json!({
                "host_kind": "agy",
                "cwd": "/workspace/project",
                "hook_event_name": "Stop",
                "model": "gemini-2.5-pro",
                "permission_mode": "default",
                "session_id": "019d0000-0000-7000-8000-000000000002",
                "turn_id": "step-3",
                "transcript_path": "/home/u/.gemini/antigravity/brain/019d0000-0000-7000-8000-000000000002/.system_generated/logs/transcript.jsonl",
                "reason": "completed"
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(stop.host_kind, NativeHostKind::Agy);
    }

    #[test]
    fn native_tool_use_summary_skips_tool_response_dom_and_enforces_presence_rules() {
        let post = serde_json::to_vec(&serde_json::json!({
            "host_kind": "pi",
            "cwd": "/workspace/project",
            "hook_event_name": "PostToolUse",
            "model": "claude-sonnet-4-5",
            "permission_mode": "default",
            "session_id": "019d0000-0000-7000-8000-000000000001",
            "tool_input": {"command": "cargo test", "nested": [1, 2, {"a": true}]},
            "tool_response": {"ok": true, "lines": ["a", "b"], "blob": "x".repeat(4096)},
            "tool_name": "bash",
            "tool_use_id": "call_1",
            "transcript_path": "/tmp/transcript.jsonl",
            "turn_id": "turn-1",
            "agent_id": "agent-1",
            "agent_type": null
        }))
        .unwrap();
        let summary = NativeToolUseSummary::from_json(&post).unwrap();
        summary.validate_host_fields().unwrap();
        assert_eq!(summary.host_kind, NativeHostKind::Pi);
        assert_eq!(summary.hook_event_name, NativeToolUseEvent::PostToolUse);
        assert_eq!(summary.agent_id.as_deref(), Some("agent-1"));

        let full = NativeToolUse::<serde_json::Value>::from_json(&post).unwrap();
        assert!(full.tool_response.is_some());

        // Null tool_response counts as present for PostToolUse and is forbidden on PreToolUse.
        let mut post_null = serde_json::from_slice::<serde_json::Value>(&post).unwrap();
        post_null["tool_response"] = serde_json::Value::Null;
        let post_null_bytes = serde_json::to_vec(&post_null).unwrap();
        assert!(NativeToolUseSummary::from_json(&post_null_bytes).is_ok());
        assert_eq!(
            NativeToolUse::<serde_json::Value>::from_json(&post_null_bytes)
                .unwrap()
                .tool_response,
            Some(serde_json::Value::Null)
        );

        let mut post_missing = serde_json::from_slice::<serde_json::Value>(&post).unwrap();
        post_missing
            .as_object_mut()
            .unwrap()
            .remove("tool_response");
        let post_missing_bytes = serde_json::to_vec(&post_missing).unwrap();
        assert!(NativeToolUseSummary::from_json(&post_missing_bytes).is_err());
        assert!(NativeToolUse::<serde_json::Value>::from_json(&post_missing_bytes).is_err());

        let mut pre_with_null_resp = post_null;
        pre_with_null_resp["hook_event_name"] = "PreToolUse".into();
        let pre_with_null_bytes = serde_json::to_vec(&pre_with_null_resp).unwrap();
        assert!(NativeToolUseSummary::from_json(&pre_with_null_bytes).is_err());
        assert!(NativeToolUse::<serde_json::Value>::from_json(&pre_with_null_bytes).is_err());

        // Single-pass summary + typed tool_input extraction.
        let mcp = serde_json::to_vec(&serde_json::json!({
            "cwd": "/workspace/project",
            "hook_event_name": "PreToolUse",
            "model": "gpt-5",
            "permission_mode": "default",
            "session_id": "session-a",
            "tool_input": {"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},
            "tool_name": CODEX_EVERTRACE_TOOL_NAME,
            "tool_use_id": "tool-a",
            "transcript_path": null,
            "turn_id": "turn-a"
        }))
        .unwrap();
        let (mcp_summary, input) =
            NativeToolUseSummary::from_json_with_input::<TestToolInput>(&mcp).unwrap();
        assert!(mcp_summary.targets_evertrace());
        assert_eq!(input.action, "search");
        assert_eq!(input.workspace, "@active");
    }
}
