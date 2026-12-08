use std::sync::Arc;

use evertrace_engine::{
    McpBindingIssue, McpServiceAction, McpServiceRequest, RecallCueOutcome,
    repository::{
        NativeHostPeer, is_pi_transcript_path, observe_session_catalog_report,
        observe_verified_pi_hook_config_root,
    },
};
use evertrace_protocol::{
    command::{McpBindingIssueCommand, McpCallCommand, RecallCueCommand},
    dto::{ClientKind, RequestId},
    error::ErrorCode,
    mcp::McpAction,
    response::{McpBindingIssuedResponse, RecallCueResponse, Response},
};

use super::{RequestServices, notify_session_import};
use crate::mcp_output;

pub(super) async fn handle_issue_mcp_binding(
    req: RequestServices,
    issue: McpBindingIssueCommand,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Hook {
        return Err(ErrorCode::Untrusted);
    }
    let mut observed = observe_session_catalog_report(
        issue.transcript_path.as_deref(),
        &issue.session_id,
        &issue.tool_use_id,
        issue.agent_id.as_deref(),
    )
    .ok();
    if let (Some(report), Some(peer), Some(transcript)) = (
        observed.as_mut(),
        req.context.peer_credentials,
        issue.transcript_path.as_deref(),
    ) && is_pi_transcript_path(transcript)
        && let Some(agent_dir) = observe_verified_pi_hook_config_root(
            NativeHostPeer {
                pid: peer.pid,
                uid: peer.uid,
                gid: peer.gid,
            },
            &req.services.data_dir,
            &req.services.config_path,
            std::time::Instant::now() + std::time::Duration::from_millis(500),
        )
    {
        let _ = report.merge_verified_pi_config_root(&agent_dir);
    }
    let grant = req
        .services
        .mcp_bindings
        .issue_with_report(
            McpBindingIssue {
                session_id: issue.session_id,
                turn_id: issue.turn_id,
                tool_use_id: issue.tool_use_id,
                agent_id: issue.agent_id,
                bound_cwd: issue.bound_cwd,
                action: issue.original_input.action.as_str().into(),
                workspace: issue.original_input.workspace,
                input: issue.original_input.input,
                refs: issue.original_input.refs,
                launcher_protocol_revision: issue.launcher_protocol_revision,
            },
            observed.clone().map(Arc::new),
        )
        .map_err(|_| ErrorCode::Untrusted)?;
    if let Some(report) = observed {
        let mut slot = req.services.session_catalog_report.write().await;
        super::merge_session_catalog_report(&mut slot, report);
    }
    notify_session_import(&req.services.session_import_wakeup);
    Ok(Response::McpBindingIssued(McpBindingIssuedResponse {
        bound_workspace: grant.bound_workspace,
        expires_at_us: grant.expires_at_us,
    }))
}

pub(super) async fn handle_mcp_call(
    req: RequestServices,
    call: McpCallCommand,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Mcp {
        return Err(ErrorCode::Untrusted);
    }
    let output_action = call.input.action;
    let action = match output_action {
        McpAction::Search => McpServiceAction::Search,
        McpAction::Get => McpServiceAction::Get,
        McpAction::Add => McpServiceAction::Add,
        McpAction::Organize => McpServiceAction::Organize,
    };
    let result = req
        .mcp_service
        .for_native_peer(
            req.context
                .peer_credentials
                .map(|peer| evertrace_engine::repository::NativeHostPeer {
                    pid: peer.pid,
                    uid: peer.uid,
                    gid: peer.gid,
                }),
            Arc::downgrade(&req.context.connection_lifetime),
        )
        .handle(
            &req.context.connection_id,
            McpServiceRequest {
                request_id: req.request_id,
                action,
                workspace: call.input.workspace,
                input: call.input.input,
                refs: call.input.refs,
                client_cwd: call.client_cwd,
            },
        )
        .await
        .map_err(|_| ErrorCode::Internal)?;
    notify_session_import(&req.services.session_import_wakeup);
    let target_bytes = match output_action {
        McpAction::Search => req.config_snapshot.config().search.search_token_budget as usize * 4,
        McpAction::Get => req.config_snapshot.config().search.get_token_budget as usize * 4,
        _ => 2_400,
    };
    let result = mcp_output::present_result(result, output_action, target_bytes);
    Ok(Response::McpResult(Box::new(result)))
}

pub(super) async fn handle_mcp_returned(
    req: RequestServices,
    original_request: RequestId,
) -> Result<Response, ErrorCode> {
    let Some((expected, revisions)) = req.context.mcp_returned else {
        return Err(ErrorCode::Untrusted);
    };
    if req.context.client_kind != ClientKind::Mcp || expected != original_request {
        return Err(ErrorCode::Untrusted);
    }
    req.mcp_service
        .confirm_procedure_return(original_request, req.request_id, &revisions)
        .await
        .map_err(|_| ErrorCode::Internal)?;
    Ok(Response::McpReturned)
}

pub(super) async fn handle_recall_cue(
    req: RequestServices,
    command: RecallCueCommand,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Hook {
        return Err(ErrorCode::Untrusted);
    }
    let outcome = match command {
        RecallCueCommand::Authorize { snapshot } => {
            req.recall_cue_service.authorize(&snapshot).await
        }
        RecallCueCommand::Outcome { snapshot, outcome } => {
            req.recall_cue_service.outcome(&snapshot, outcome).await
        }
    }
    .map_err(|_| ErrorCode::Untrusted)?;
    Ok(Response::RecallCue(match outcome {
        RecallCueOutcome::Authorized => RecallCueResponse::Authorized,
        RecallCueOutcome::OutcomeAccepted => RecallCueResponse::OutcomeAccepted,
    }))
}
