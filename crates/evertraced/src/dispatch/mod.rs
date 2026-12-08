mod mcp;
mod ops;
mod web;

use std::{sync::Arc, time::Instant};

use evertrace_engine::{
    HostCanaryService, HumanGovernanceError, McpActionService, RecallCueService,
    RecoveryActionService, RecoveryBarrierService,
    session_import::{SessionCatalogService, SessionImportAdminService, SourceObservationPermit},
};
use evertrace_protocol::{
    command::Command as ProtocolCommand,
    dto::{ConnectionContext, RequestId},
    error::ErrorCode,
    response::Response,
};
use tokio::sync::watch;

use crate::server::DaemonServices;

pub(crate) struct RequestServices {
    pub services: Arc<DaemonServices>,
    pub config_snapshot: Arc<evertrace_engine::EffectiveConfig>,
    pub mcp_service: McpActionService,
    pub recovery_service: RecoveryBarrierService,
    pub recovery_action_service: RecoveryActionService,
    pub recall_cue_service: RecallCueService,
    pub session_import_admin: SessionImportAdminService,
    pub session_catalog: SessionCatalogService,
    pub host_canary: HostCanaryService,
    pub context: ConnectionContext,
    pub request_id: RequestId,
    pub verified_web: bool,
    pub observation_deadline: Option<Instant>,
    pub observation_permit: Option<SourceObservationPermit>,
}

pub(crate) async fn dispatch_command(
    req: RequestServices,
    command: ProtocolCommand,
) -> Result<Response, ErrorCode> {
    match command {
        ProtocolCommand::Health => ops::handle_health(req),
        ProtocolCommand::RunHostCanary(request) => ops::handle_run_host_canary(req, request).await,
        ProtocolCommand::RunRegisteredHostCanary(request) => {
            ops::handle_run_registered_host_canary(req, request).await
        }
        ProtocolCommand::RecoveryBarrier(locator) => {
            ops::handle_recovery_barrier(req, locator).await
        }
        ProtocolCommand::RequestRecovery(request) => {
            ops::handle_request_recovery(req, request).await
        }
        ProtocolCommand::ObserveSessionSource(observation) => {
            ops::handle_observe_session_source(req, observation).await
        }
        ProtocolCommand::ConfigRead => ops::handle_config_read(req),
        ProtocolCommand::ConfigWrite(write) => ops::handle_config_write(req, write).await,
        ProtocolCommand::ConfigReload => ops::handle_config_reload(req).await,
        ProtocolCommand::SessionImportAdmin(command) => {
            ops::handle_session_import_admin(req, command).await
        }
        ProtocolCommand::IssueMcpBinding(issue) => mcp::handle_issue_mcp_binding(req, issue).await,
        ProtocolCommand::McpCall(call) => mcp::handle_mcp_call(req, call).await,
        ProtocolCommand::McpReturned { request_id } => {
            mcp::handle_mcp_returned(req, request_id).await
        }
        ProtocolCommand::RecallCue(command) => mcp::handle_recall_cue(req, command).await,
        ProtocolCommand::HumanGovernance(command) => {
            web::handle_human_governance(req, command).await
        }
        ProtocolCommand::TriggerDeepDream { repository_id } => {
            ops::handle_trigger_deep_dream(req, repository_id).await
        }
    }
}

pub(crate) fn notify_session_import(wakeup: &watch::Sender<u64>) {
    let next = (*wakeup.borrow()).wrapping_add(1);
    wakeup.send_replace(next);
}

pub(super) fn merge_session_catalog_report(
    slot: &mut Option<evertrace_engine::CodexCapabilities>,
    incoming: evertrace_engine::CodexCapabilities,
) {
    if let Some(existing) = slot.as_mut() {
        for root in incoming.session_catalog_roots {
            existing.merge_session_root(root);
        }
        for root in incoming.verified_pi_config_roots {
            let _ = existing.merge_verified_pi_config_root(std::path::Path::new(&root));
        }
        for root in incoming.verified_agy_config_roots {
            let _ = existing.merge_verified_agy_config_root(std::path::Path::new(&root));
        }
    } else {
        *slot = Some(incoming);
    }
}

pub(crate) fn map_human_error(error: HumanGovernanceError) -> ErrorCode {
    match error {
        HumanGovernanceError::InvalidInput => ErrorCode::InvalidInput,
        HumanGovernanceError::Store => ErrorCode::Internal,
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}
