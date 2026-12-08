use std::{path::Path, time::Duration};

use evertrace_domain::ids::{RepositoryId, RequestId};
use evertrace_protocol::{
    LocalClient,
    command::{Command, SessionImportAdminAction, SessionImportAdminCommand},
    dto::ClientKind,
    error::ProtocolError,
    request_health,
    response::{DeepDreamTriggerResponse, HealthResponse, Response, SessionImportAdminResponse},
};

pub async fn health(socket: &Path) -> Result<HealthResponse, ProtocolError> {
    request_health(socket, env!("CARGO_PKG_VERSION"), Duration::from_secs(2)).await
}

pub async fn system_diagnostics(
    socket: &Path,
) -> Result<
    (
        evertrace_protocol::dto::HumanDiagnostics,
        Vec<evertrace_protocol::dto::RegisteredHostInfo>,
    ),
    ProtocolError,
> {
    use evertrace_protocol::dto::{
        HumanGovernanceRequest, HumanGovernanceResponse, HumanReadRequest,
    };
    let mut client = LocalClient::connect(
        socket,
        env!("CARGO_PKG_VERSION"),
        ClientKind::Cli,
        Duration::from_secs(10),
    )
    .await?;
    match client
        .request(
            RequestId::new_v7(),
            Command::HumanGovernance(HumanGovernanceRequest::Read {
                request: HumanReadRequest::Diagnostics,
            }),
        )
        .await?
    {
        Response::HumanGovernance(HumanGovernanceResponse::Diagnostics {
            diagnostics,
            registered_hosts,
            ..
        }) if diagnostics.validate() => Ok((*diagnostics, registered_hosts)),
        _ => Err(ProtocolError::UnexpectedMessage),
    }
}

pub fn explain_host_check(simulated_local_smoke: bool) {
    if simulated_local_smoke {
        eprintln!(concat!(
            "Antigravity (AGY) host refresh runs a simulated local smoke test by invoking ",
            "evertrace-hook directly with synthetic AGY events and verifying MCP binding ",
            "round-trips; it does not start Antigravity or observe live plugin loading/delivery. ",
            "Start a new Antigravity session to verify actual host delivery."
        ));
    } else {
        eprintln!(concat!(
            "Live Host canary uses normal Host configuration/auth/provider and normal trust. ",
            "Existing third-party Hook/notify/MCP behavior is not guaranteed side-effect-free; ",
            "the fixed EverTrace task requests no business writes and changes no trust or installation."
        ));
    }
}

pub async fn run_host_canary(
    socket: &Path,
    host_executable: &Path,
    host_config: &Path,
) -> Result<evertrace_protocol::dto::HostCanaryDiagnostic, ProtocolError> {
    let mut client = LocalClient::connect(
        socket,
        env!("CARGO_PKG_VERSION"),
        ClientKind::Cli,
        Duration::from_secs(35),
    )
    .await?;
    match client
        .request(
            RequestId::new_v7(),
            Command::RunHostCanary(evertrace_protocol::command::RunHostCanaryCommand {
                host_executable: host_executable.to_string_lossy().into_owned(),
                host_config: host_config.to_string_lossy().into_owned(),
            }),
        )
        .await?
    {
        Response::HostCanary(result) if result.validate() => Ok(result),
        _ => Err(ProtocolError::UnexpectedMessage),
    }
}

pub async fn run_registered_host_canary(
    socket: &Path,
    host_id: &str,
    host_config: Option<&Path>,
) -> Result<evertrace_protocol::dto::HostCanaryDiagnostic, ProtocolError> {
    let mut client = LocalClient::connect(
        socket,
        env!("CARGO_PKG_VERSION"),
        ClientKind::Cli,
        Duration::from_secs(35),
    )
    .await?;
    match client
        .request(
            RequestId::new_v7(),
            Command::RunRegisteredHostCanary(
                evertrace_protocol::command::RunRegisteredHostCanaryCommand {
                    host_id: host_id.to_owned(),
                    host_config: host_config.map(|path| path.to_string_lossy().into_owned()),
                },
            ),
        )
        .await?
    {
        Response::HostCanary(result) if result.validate() => Ok(result),
        _ => Err(ProtocolError::UnexpectedMessage),
    }
}

pub async fn session_import_admin(
    socket: &Path,
    session_id: String,
    action: SessionImportAdminAction,
) -> Result<SessionImportAdminResponse, ProtocolError> {
    let mut client = LocalClient::connect(
        socket,
        env!("CARGO_PKG_VERSION"),
        ClientKind::Cli,
        Duration::from_secs(2),
    )
    .await?;
    let request_id = RequestId::new_v7();
    match client
        .request(
            request_id,
            Command::SessionImportAdmin(SessionImportAdminCommand { session_id, action }),
        )
        .await?
    {
        Response::SessionImportAdmin(response) => Ok(response),
        _ => Err(ProtocolError::UnexpectedMessage),
    }
}

pub async fn trigger_deep_dream(
    socket: &Path,
    repository_id: Option<RepositoryId>,
) -> Result<DeepDreamTriggerResponse, ProtocolError> {
    let mut client = LocalClient::connect(
        socket,
        env!("CARGO_PKG_VERSION"),
        ClientKind::Cli,
        Duration::from_secs(10),
    )
    .await?;
    let request_id = RequestId::new_v7();
    match client
        .request(request_id, Command::TriggerDeepDream { repository_id })
        .await?
    {
        Response::DeepDreamTriggered(response) => Ok(response),
        _ => Err(ProtocolError::UnexpectedMessage),
    }
}
