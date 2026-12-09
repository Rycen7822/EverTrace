use std::{
    env,
    error::Error,
    io::{self, BufRead, Write},
    path::PathBuf,
    time::Duration,
};

use evertrace_domain::ids::RequestId;
use evertrace_protocol::{
    LocalClient,
    command::{Command, McpCallCommand},
    dto::ClientKind,
    error::ProtocolError,
    mcp::{
        MCP_PROTOCOL_VERSION, MCP_STATIC_INSTRUCTIONS, MCP_TOOL_NAME, McpToolInput, tool_definition,
    },
    resolve_data_dir,
    response::Response,
};
use serde_json::{Value, json};

use crate::config_input as config;

const MCP_FRAME_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_MCP_BATCH_ITEMS: usize = 256;
const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &[
    MCP_PROTOCOL_VERSION,
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

fn negotiate_protocol_version(offered: &str) -> &'static str {
    SUPPORTED_MCP_PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|&supported| supported == offered)
        .unwrap_or(MCP_PROTOCOL_VERSION)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lifecycle {
    AwaitInitialize,
    AwaitInitialized,
    Ready,
}

pub async fn run(
    config_path: Option<PathBuf>,
    _host_locator: Option<(PathBuf, PathBuf)>,
) -> Result<(), Box<dyn Error>> {
    // Locators deliberately stay in the real process argv. The daemon obtains
    // them from the kernel peer and independently verifies owned wiring and the
    // direct Host parent; they never become caller-supplied wire authority.
    let effective = config::load(config_path)?;
    let home = env::var_os("HOME").map(PathBuf::from);
    let data_dir = resolve_data_dir(
        &effective.config().runtime.data_dir,
        home.as_deref(),
        |name| env::var_os(name),
    )?;
    let socket = data_dir.join("runtime/evertraced-v1.sock");
    let client_cwd = env::current_dir()?.to_string_lossy().into_owned();
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    let mut client = None;
    let mut lifecycle = Lifecycle::AwaitInitialize;
    let mut stdin_lock = stdin.lock();
    let mut line = String::with_capacity(1024);
    let mut out_buf = Vec::with_capacity(4096);
    loop {
        line.clear();
        if stdin_lock.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let mut returned = Vec::new();
        out_buf.clear();
        dispatch_line_fast(
            trimmed,
            &socket,
            &client_cwd,
            &mut lifecycle,
            &mut client,
            &mut returned,
            &mut out_buf,
        )
        .await?;
        if !out_buf.is_empty() {
            stdout.write_all(&out_buf)?;
            stdout.flush()?;
            ack_mcp_returns(&mut client, returned).await;
        }
    }
    Ok(())
}

async fn ack_mcp_returns(client: &mut Option<LocalClient>, returned: Vec<RequestId>) {
    for request_id in returned {
        let Some(connection) = client.as_mut() else {
            break;
        };
        match connection
            .request(RequestId::new_v7(), Command::McpReturned { request_id })
            .await
        {
            // A matched wire error leaves the UDS stream synchronized.
            Ok(Response::McpReturned) | Err(ProtocolError::Wire(_)) => {}
            // Output is already delivered. An unconfirmed receipt never
            // retransmits it or turns that successful write into an error.
            Ok(_) | Err(_) => {
                *client = None;
                break;
            }
        }
    }
}

async fn dispatch_line_fast(
    line: &str,
    socket: &std::path::Path,
    client_cwd: &str,
    lifecycle: &mut Lifecycle,
    client: &mut Option<LocalClient>,
    returned: &mut Vec<RequestId>,
    out_buf: &mut Vec<u8>,
) -> Result<(), Box<dyn Error>> {
    let payload: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => {
            serde_json::to_writer(
                &mut *out_buf,
                &error_response(Value::Null, -32700, "parse error"),
            )?;
            out_buf.push(b'\n');
            return Ok(());
        }
    };
    match payload {
        Value::Array(items) => {
            if let Some(response) =
                dispatch_batch(&items, socket, client_cwd, lifecycle, client, returned).await
            {
                serde_json::to_writer(&mut *out_buf, &response)?;
                out_buf.push(b'\n');
            }
        }
        other => {
            dispatch_single_fast(
                other, socket, client_cwd, lifecycle, client, returned, out_buf,
            )
            .await?;
        }
    }
    Ok(())
}

async fn dispatch_single_fast(
    mut request: Value,
    socket: &std::path::Path,
    client_cwd: &str,
    lifecycle: &mut Lifecycle,
    client: &mut Option<LocalClient>,
    returned: &mut Vec<RequestId>,
    out_buf: &mut Vec<u8>,
) -> Result<(), Box<dyn Error>> {
    let write_value = |buf: &mut Vec<u8>, val: &Value| -> Result<(), Box<dyn Error>> {
        serde_json::to_writer(&mut *buf, val)?;
        buf.push(b'\n');
        Ok(())
    };
    let is_tools_call = request.get("method").and_then(Value::as_str) == Some("tools/call")
        && request.get("jsonrpc") == Some(&Value::String("2.0".into()))
        && request.get("id").is_some();
    if !is_tools_call || *lifecycle != Lifecycle::Ready {
        if let Some(response) =
            dispatch_single(&request, socket, client_cwd, lifecycle, client, returned).await
        {
            write_value(out_buf, &response)?;
        }
        return Ok(());
    }
    let Some(obj) = request.as_object_mut() else {
        return write_value(
            out_buf,
            &error_response(Value::Null, -32600, "invalid request"),
        );
    };
    let id = obj.remove("id").unwrap_or(Value::Null);
    let mut params = obj.remove("params");
    let name_ok = params
        .as_ref()
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str);
    let Some(name) = name_ok else {
        return write_value(out_buf, &error_response(id, -32602, "invalid tool call"));
    };
    if name != MCP_TOOL_NAME {
        return write_value(out_buf, &error_response(id, -32602, "unknown tool"));
    }
    let Some(arguments) = params
        .as_mut()
        .and_then(Value::as_object_mut)
        .and_then(|map| map.remove("arguments"))
    else {
        return write_value(out_buf, &error_response(id, -32602, "missing arguments"));
    };
    let input: McpToolInput = match serde_json::from_value::<McpToolInput>(arguments) {
        Ok(input) if input.validate() => input,
        _ => return write_value(out_buf, &error_response(id, -32602, "invalid arguments")),
    };
    let search = input.action == evertrace_protocol::mcp::McpAction::Search;
    if search && returned.len() >= evertrace_protocol::MAX_PENDING_MCP_RETURNS {
        return write_value(
            out_buf,
            &error_response(id, -32600, "pending mcp return limit exceeded"),
        );
    }
    if client.is_none() {
        match LocalClient::connect(
            socket,
            env!("CARGO_PKG_VERSION"),
            ClientKind::Mcp,
            MCP_FRAME_TIMEOUT,
        )
        .await
        {
            Ok(connection) => *client = Some(connection),
            Err(_) => {
                return write_value(out_buf, &error_response(id, -32603, "daemon unavailable"));
            }
        }
    }
    let request_id = RequestId::new_v7();
    let response = client
        .as_mut()
        .expect("client was initialized")
        .request(
            request_id,
            Command::McpCall(McpCallCommand {
                input,
                client_cwd: client_cwd.into(),
            }),
        )
        .await;
    let Response::McpResult(envelope) = (match response {
        Ok(response) => response,
        Err(ProtocolError::Wire(_)) => {
            return write_value(
                out_buf,
                &error_response(id, -32603, "daemon request failed"),
            );
        }
        Err(_) => {
            *client = None;
            returned.clear();
            return write_value(
                out_buf,
                &error_response(id, -32603, "daemon request failed"),
            );
        }
    }) else {
        *client = None;
        returned.clear();
        return write_value(
            out_buf,
            &error_response(id, -32603, "unexpected daemon response"),
        );
    };
    let Ok(text) = serde_json::to_string(&envelope) else {
        return write_value(
            out_buf,
            &error_response(id, -32603, "failed to encode tool result"),
        );
    };
    if search && !envelope.items.procedures.is_empty() {
        returned.push(request_id);
    }
    out_buf.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    serde_json::to_writer(&mut *out_buf, &id)?;
    out_buf.extend_from_slice(br#","result":{"content":[{"type":"text","text":"#);
    serde_json::to_writer(&mut *out_buf, &text)?;
    out_buf.extend_from_slice(br#"}],"structuredContent":"#);
    out_buf.extend_from_slice(text.as_bytes());
    out_buf.extend_from_slice(br#","isError":false}}"#);
    out_buf.push(b'\n');
    Ok(())
}

async fn dispatch_batch(
    items: &[Value],
    socket: &std::path::Path,
    client_cwd: &str,
    lifecycle: &mut Lifecycle,
    client: &mut Option<LocalClient>,
    returned: &mut Vec<RequestId>,
) -> Option<Value> {
    if items.is_empty() {
        return Some(error_response(Value::Null, -32600, "invalid request"));
    }
    let mut responses = Vec::with_capacity(items.len().min(MAX_MCP_BATCH_ITEMS));
    for (index, item) in items.iter().enumerate() {
        if index >= MAX_MCP_BATCH_ITEMS {
            if let Some(error) = batch_overflow_error(item) {
                responses.push(error);
            }
            continue;
        }
        if let Some(response) =
            dispatch_single(item, socket, client_cwd, lifecycle, client, returned).await
        {
            responses.push(response);
        }
    }
    (!responses.is_empty()).then_some(Value::Array(responses))
}

#[cfg(test)]
async fn dispatch_line(
    line: &str,
    socket: &std::path::Path,
    client_cwd: &str,
    lifecycle: &mut Lifecycle,
    client: &mut Option<LocalClient>,
    returned: &mut Vec<RequestId>,
) -> Option<Value> {
    let payload: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => return Some(error_response(Value::Null, -32700, "parse error")),
    };
    match payload {
        Value::Array(items) => {
            dispatch_batch(&items, socket, client_cwd, lifecycle, client, returned).await
        }
        other => dispatch_single(&other, socket, client_cwd, lifecycle, client, returned).await,
    }
}

async fn dispatch_single(
    request: &Value,
    socket: &std::path::Path,
    client_cwd: &str,
    lifecycle: &mut Lifecycle,
    client: &mut Option<LocalClient>,
    returned: &mut Vec<RequestId>,
) -> Option<Value> {
    let (method, id) = match parse_jsonrpc_envelope(request) {
        Ok(envelope) => envelope,
        Err(error) => return Some(error),
    };
    let Some(id) = id else {
        if *lifecycle == Lifecycle::AwaitInitialized && method == "notifications/initialized" {
            *lifecycle = Lifecycle::Ready;
        }
        return None;
    };
    if *lifecycle == Lifecycle::AwaitInitialize && method != "initialize" {
        return Some(error_response(id, -32002, "server not initialized"));
    }
    if *lifecycle == Lifecycle::AwaitInitialized {
        return Some(error_response(
            id,
            -32002,
            "initialization notification required",
        ));
    }
    if *lifecycle == Lifecycle::Ready && method == "initialize" {
        return Some(error_response(id, -32600, "already initialized"));
    }
    match method {
        "initialize" => {
            let params = request.get("params");
            let Some(offered_version) = params
                .and_then(|value| value.get("protocolVersion"))
                .and_then(Value::as_str)
            else {
                return Some(error_response(id, -32602, "invalid initialize params"));
            };
            if params
                .and_then(|value| value.get("clientInfo"))
                .and_then(Value::as_object)
                .is_none_or(|info| {
                    info.get("name").and_then(Value::as_str).is_none()
                        || info.get("version").and_then(Value::as_str).is_none()
                })
                || params
                    .and_then(|value| value.get("capabilities"))
                    .and_then(Value::as_object)
                    .is_none()
            {
                return Some(error_response(id, -32602, "invalid initialize params"));
            }
            let protocol_version = negotiate_protocol_version(offered_version);
            *lifecycle = Lifecycle::AwaitInitialized;
            Some(success_response(
                id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "evertrace", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": MCP_STATIC_INSTRUCTIONS
                }),
            ))
        }
        "ping" => Some(success_response(id, json!({}))),
        "tools/list" => Some(success_response(id, json!({"tools": [tool_definition()]}))),
        "tools/call" => {
            let Some(name) = request.pointer("/params/name").and_then(Value::as_str) else {
                return Some(error_response(id, -32602, "invalid tool call"));
            };
            if name != MCP_TOOL_NAME {
                return Some(error_response(id, -32602, "unknown tool"));
            }
            let Some(arguments) = request.pointer("/params/arguments") else {
                return Some(error_response(id, -32602, "missing arguments"));
            };
            let input: McpToolInput =
                match serde_json::from_value::<McpToolInput>(arguments.clone()) {
                    Ok(input) if input.validate() => input,
                    _ => return Some(error_response(id, -32602, "invalid arguments")),
                };
            let search = input.action == evertrace_protocol::mcp::McpAction::Search;
            if search && returned.len() >= evertrace_protocol::MAX_PENDING_MCP_RETURNS {
                return Some(error_response(
                    id,
                    -32600,
                    "pending mcp return limit exceeded",
                ));
            }
            if client.is_none() {
                match LocalClient::connect(
                    socket,
                    env!("CARGO_PKG_VERSION"),
                    ClientKind::Mcp,
                    MCP_FRAME_TIMEOUT,
                )
                .await
                {
                    Ok(connection) => *client = Some(connection),
                    Err(_) => return Some(error_response(id, -32603, "daemon unavailable")),
                }
            }
            let request_id = RequestId::new_v7();
            let response = client
                .as_mut()
                .expect("client was initialized")
                .request(
                    request_id,
                    Command::McpCall(McpCallCommand {
                        input,
                        client_cwd: client_cwd.into(),
                    }),
                )
                .await;
            let Response::McpResult(envelope) = (match response {
                Ok(response) => response,
                Err(ProtocolError::Wire(_)) => {
                    return Some(error_response(id, -32603, "daemon request failed"));
                }
                Err(_) => {
                    *client = None;
                    returned.clear();
                    return Some(error_response(id, -32603, "daemon request failed"));
                }
            }) else {
                *client = None;
                returned.clear();
                return Some(error_response(id, -32603, "unexpected daemon response"));
            };
            let Ok(text) = serde_json::to_string(&envelope) else {
                return Some(error_response(id, -32603, "failed to encode tool result"));
            };
            if search && !envelope.items.procedures.is_empty() {
                returned.push(request_id);
            }
            Some(success_response(
                id,
                json!({
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": envelope,
                    "isError": false
                }),
            ))
        }
        _ => Some(error_response(id, -32601, "method not found")),
    }
}

fn parse_jsonrpc_envelope(request: &Value) -> Result<(&str, Option<Value>), Value> {
    if !request.is_object() {
        return Err(error_response(Value::Null, -32600, "invalid request"));
    }
    let id = request.get("id").cloned();
    if request.get("jsonrpc") != Some(&Value::String("2.0".into())) {
        return Err(error_response(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request",
        ));
    }
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return Err(error_response(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request",
        ));
    };
    Ok((method, id))
}

fn batch_overflow_error(request: &Value) -> Option<Value> {
    match parse_jsonrpc_envelope(request) {
        Ok((_, Some(id))) => Some(error_response(id, -32600, "batch limit exceeded")),
        Ok((_, None)) => None,
        Err(error) => Some(error),
    }
}

fn success_response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error_response(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_protocol::mcp::MCP_TOOL_DESCRIPTION;

    #[test]
    fn tool_definition_is_single_closed_and_small() {
        let definition = tool_definition();
        assert_eq!(definition["name"], MCP_TOOL_NAME);
        assert_eq!(definition["description"], MCP_TOOL_DESCRIPTION);
        assert_eq!(definition["inputSchema"]["additionalProperties"], false);
        assert!(serde_json::to_vec(&definition).unwrap().len() < 1_000);
    }

    #[test]
    fn protocol_version_negotiates_supported_versions_and_falls_back() {
        for version in ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] {
            assert_eq!(negotiate_protocol_version(version), version);
        }
        assert_eq!(
            negotiate_protocol_version("1900-01-01"),
            MCP_PROTOCOL_VERSION
        );
    }

    #[tokio::test]
    async fn dispatch_line_handles_empty_and_large_batches() {
        let socket = PathBuf::from("/tmp/unused-evertrace-mcp-test.sock");
        let mut lifecycle = Lifecycle::Ready;
        let mut client = None;
        let mut returned = Vec::new();
        let empty = dispatch_line(
            "[]",
            &socket,
            "/tmp",
            &mut lifecycle,
            &mut client,
            &mut returned,
        )
        .await
        .unwrap();
        assert_eq!(empty["id"], Value::Null);
        assert_eq!(empty["error"]["code"], -32600);

        let mut items: Vec<Value> = (0..MAX_MCP_BATCH_ITEMS + 2)
            .map(|idx| json!({"jsonrpc": "2.0", "id": idx, "method": "ping"}))
            .collect();
        items.push(json!({"jsonrpc": "2.0", "method": "notifications/ping"}));
        let line = serde_json::to_string(&items).unwrap();
        let response = dispatch_line(
            &line,
            &socket,
            "/tmp",
            &mut lifecycle,
            &mut client,
            &mut returned,
        )
        .await
        .unwrap();
        let array = response.as_array().unwrap();
        assert_eq!(array.len(), MAX_MCP_BATCH_ITEMS + 2);
        assert!(
            array[..MAX_MCP_BATCH_ITEMS]
                .iter()
                .all(|v| v["result"] == json!({}))
        );
        for (offset, entry) in array[MAX_MCP_BATCH_ITEMS..].iter().enumerate() {
            assert_eq!(entry["id"], MAX_MCP_BATCH_ITEMS + offset);
            assert_eq!(entry["error"]["code"], -32600);
        }
    }
}
