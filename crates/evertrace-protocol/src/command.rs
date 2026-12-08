use evertrace_domain::{
    ids::{RecoveryBundleId, RecoveryCaptureRequestId, RepositoryId, RequestId, WorktreeId},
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
    RecoveryBarrier(RecoveryBarrierLocator),
    RequestRecovery(RequestRecoveryCommand),
    IssueMcpBinding(McpBindingIssueCommand),
    ObserveSessionSource(ObserveSessionSourceCommand),
    McpCall(McpCallCommand),
    /// Internal stdio transport receipt, not a public MCP action.
    McpReturned {
        request_id: RequestId,
    },
    RecallCue(RecallCueCommand),
    SessionImportAdmin(SessionImportAdminCommand),
    HumanGovernance(HumanGovernanceRequest),
    TriggerDeepDream {
        #[serde(default)]
        repository_id: Option<RepositoryId>,
    },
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_config: Option<String>,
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
                | Self::TriggerDeepDream { .. }
                | Self::HumanGovernance(HumanGovernanceRequest::Export { .. })
        ) || matches!(self, Self::HumanGovernance(request) if request.is_web_action())
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_cwd: Option<String>,
    pub original_input: McpToolInput,
    pub launcher_protocol_revision: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveSessionSourceCommand {
    pub session_id: String,
    pub transcript_path: String,
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_session_cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_parent_session: Option<bool>,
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
            && self.fresh_session_cwd.as_deref().is_none_or(|value| {
                !value.is_empty()
                    && value.len() <= 4096
                    && Path::new(value).is_absolute()
                    && !Path::new(value).components().any(|component| {
                        matches!(component, Component::CurDir | Component::ParentDir)
                    })
                    && !value.chars().any(char::is_control)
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

#[cfg(test)]
mod deep_dream_wire_tests {
    use super::*;
    use crate::response::{DeepDreamTriggerResponse, DeepDreamTriggerStatus, Response};
    use evertrace_domain::ids::{JobId, RepositoryId};

    #[test]
    fn trigger_deep_dream_command_and_response_wire_contract() {
        let repo = RepositoryId::new_v7();
        let cmd_repo = Command::TriggerDeepDream {
            repository_id: Some(repo),
        };
        assert!(cmd_repo.is_durable_web_action());
        let json = serde_json::to_value(&cmd_repo).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "trigger_deep_dream": { "repository_id": repo.to_string() } })
        );
        assert_eq!(serde_json::from_value::<Command>(json).unwrap(), cmd_repo);

        let cmd_all = Command::TriggerDeepDream {
            repository_id: None,
        };
        assert!(cmd_all.is_durable_web_action());
        let json_all = serde_json::to_value(&cmd_all).unwrap();
        assert_eq!(
            json_all,
            serde_json::json!({ "trigger_deep_dream": { "repository_id": null } })
        );
        let omitted: Command =
            serde_json::from_value(serde_json::json!({ "trigger_deep_dream": {} })).unwrap();
        assert_eq!(omitted, cmd_all);

        let job = JobId::new_v7();
        let resp = Response::DeepDreamTriggered(DeepDreamTriggerResponse {
            status: DeepDreamTriggerStatus::Queued,
            queued_job_ids: vec![job],
            skipped_repositories: 1,
        });
        let resp_json = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            resp_json,
            serde_json::json!({
                "deep_dream_triggered": {
                    "status": "queued",
                    "queued_job_ids": [job.to_string()],
                    "skipped_repositories": 1
                }
            })
        );
        assert_eq!(serde_json::from_value::<Response>(resp_json).unwrap(), resp);
    }

    #[test]
    fn mcp_binding_issue_command_bound_cwd_is_optional_and_backward_compatible() {
        let legacy = serde_json::json!({
            "session_id": "sess-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "agent_id": null,
            "transcript_path": null,
            "original_input": {
                "action": "search",
                "workspace": "@active",
                "input": "needle",
                "refs": []
            },
            "launcher_protocol_revision": 1
        });
        let parsed: McpBindingIssueCommand = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.bound_cwd, None);
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(serialized.get("bound_cwd").is_none());

        let mut with_cwd = parsed;
        with_cwd.bound_cwd = Some("/workspace/repo-a".into());
        let roundtrip: McpBindingIssueCommand =
            serde_json::from_value(serde_json::to_value(&with_cwd).unwrap()).unwrap();
        assert_eq!(roundtrip.bound_cwd.as_deref(), Some("/workspace/repo-a"));
    }
}
