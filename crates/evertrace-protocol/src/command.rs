use evertrace_domain::{
    ids::{RecoveryBundleId, RecoveryCaptureRequestId, RequestId, SourceObservationId, WorktreeId},
    recall::{PresentationAttemptState, RecallCueSnapshot},
    repository::RecoveryApplicationKind,
    revision::RevisionId,
};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

use crate::dto::HumanGovernanceRequest;
use crate::mcp::McpToolInput;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandEnvelope {
    pub request_id: RequestId,
    pub command: Command,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Health,
    ConfigReload,
    ConfigRead,
    ConfigWrite(ConfigWriteCommand),
    RunHostCanary(RunHostCanaryCommand),
    RunRegisteredHostCanary(RunRegisteredHostCanaryCommand),
    RunExecutionCanary(RunExecutionCanaryCommand),
    RunProcessCanary(RunProcessCanaryCommand),
    RecoveryBarrier(RecoveryBarrierLocator),
    RequestRecovery(RequestRecoveryCommand),
    IssueMcpBinding(McpBindingIssueCommand),
    ObserveSessionSource(ObserveSessionSourceCommand),
    /// Hook-only locator; the daemon observes state, never accepts snapshot facts.
    ObserveProcessSource {
        source_observation_id: SourceObservationId,
    },
    McpCall(McpCallCommand),
    /// Internal stdio transport receipt, not a public MCP action.
    McpReturned {
        request_id: RequestId,
    },
    RecallCue(RecallCueCommand),
    SessionImportAdmin(SessionImportAdminCommand),
    HumanGovernance(HumanGovernanceRequest),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigWriteCommand {
    pub source: String,
    pub expected_file_hash: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunHostCanaryCommand {
    pub host_executable: String,
    pub host_config: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunRegisteredHostCanaryCommand {
    pub host_id: String,
}

impl Command {
    pub fn is_durable_web_action(&self) -> bool {
        matches!(
            self,
            Self::SessionImportAdmin(_)
                | Self::ConfigWrite(_)
                | Self::ConfigReload
                | Self::RequestRecovery(_)
                | Self::RunRegisteredHostCanary(_)
                | Self::HumanGovernance(HumanGovernanceRequest::Export { .. })
        ) || matches!(self, Self::HumanGovernance(request) if request.is_web_action())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunExecutionCanaryCommand {
    pub source_endpoint: String,
    pub source_executable: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunProcessCanaryCommand {
    pub root_source: String,
    pub resumed_source: String,
    pub forked_source: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionImportAdminCommand {
    pub session_id: String,
    pub action: SessionImportAdminAction,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionImportAdminAction {
    QueueImport,
    RevokeAccess,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecallCueCommand {
    Authorize {
        snapshot: RecallCueSnapshot,
    },
    Outcome {
        snapshot: RecallCueSnapshot,
        outcome: PresentationAttemptState,
    },
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpBindingIssueCommand {
    pub session_id: String,
    pub turn_id: String,
    pub tool_use_id: String,
    pub agent_id: Option<String>,
    pub transcript_path: Option<String>,
    pub original_input: McpToolInput,
    pub launcher_protocol_revision: u32,
}

/// Internal Hook-only observation request. It carries only fields from the
/// native session locator; the daemon derives root, cut, trust, and S11 state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveSessionSourceCommand {
    pub session_id: String,
    pub transcript_path: String,
    pub agent_id: Option<String>,
}

impl ObserveSessionSourceCommand {
    pub fn validate(&self) -> bool {
        !self.session_id.is_empty()
            && self.session_id.len() <= 512
            && !self.session_id.chars().any(char::is_control)
            && self.transcript_path.len() <= 4096
            && Path::new(&self.transcript_path).is_absolute()
            && !Path::new(&self.transcript_path)
                .components()
                .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
            && !self.transcript_path.chars().any(char::is_control)
            && self.agent_id.as_deref().is_none_or(|value| {
                !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
            })
    }
}

impl std::fmt::Debug for McpBindingIssueCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpBindingIssueCommand")
            .field("binding_fields_redacted", &true)
            .field(
                "launcher_protocol_revision",
                &self.launcher_protocol_revision,
            )
            .finish()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpCallCommand {
    pub input: McpToolInput,
    pub client_cwd: String,
}

impl std::fmt::Debug for McpCallCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpCallCommand")
            .field("action", &self.input.action)
            .field("private_fields_redacted", &true)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRecoveryCommand {
    pub recovery_bundle_id: RecoveryBundleId,
    pub target_worktree_instance_id: WorktreeId,
    pub application_kind: RecoveryApplicationKind,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryBarrierLocator {
    pub spool_record_id: String,
    pub recovery_capture_request_id: RecoveryCaptureRequestId,
    pub pending_revision_id: RevisionId,
}

impl RecoveryBarrierLocator {
    pub fn validate(&self) -> bool {
        !self.spool_record_id.is_empty()
            && self.spool_record_id.len() <= 256
            && self.spool_record_id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.')
            })
    }
}
