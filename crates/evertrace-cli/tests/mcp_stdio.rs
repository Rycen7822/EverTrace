#![forbid(unsafe_code)]

use std::{
    fs,
    future::Future,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use evertrace_domain::{
    evidence::{ContentTrust, InstructionAuthority},
    ids::RequestId,
};
use evertrace_protocol::{
    LocalServer, MAX_PENDING_MCP_RETURNS, ServerOptions,
    command::Command as ProtocolCommand,
    dto::{ClientKind, ConnectionContext},
    envelope::{McpItem, McpItems, McpResultEnvelope, McpStatus},
    error::ErrorCode,
    mcp::McpAction,
    response::Response,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::watch;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_evertrace");
const MCP_BIN: &str = env!("CARGO_BIN_EXE_evertrace-mcp");
const WS: &str = "repo:019c0000-0000-7000-8000-000000000001";
const REV_1: &str = "019c0000-0000-7000-8000-000000000001";
const REV_2: &str = "019c0000-0000-7000-8000-000000000002";
const PROC_REF: &str = "procedure:019c0000-0000-7000-8000-0000000000aa";

struct McpStdioHarness {
    temp: TempDir,
    config: PathBuf,
    data: PathBuf,
}

struct MockUdsServer {
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockUdsServer {
    async fn shutdown(self) {
        self.shutdown_tx.send(true).unwrap();
        self.task.await.unwrap();
    }
}

fn run_stdio_blocking(config: &Path, executable: &str, payload: &str) -> Vec<Value> {
    let mut child = Command::new(executable)
        .args(["--config", config.to_str().unwrap(), "--mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let bytes = payload.as_bytes().to_vec();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&bytes));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

impl McpStdioHarness {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let data = temp.path().join("data");
        let config = temp.path().join("config.toml");
        fs::write(
            &config,
            format!(
                "config_version = 1\n[runtime]\ndata_dir = {:?}\n",
                data.to_string_lossy()
            ),
        )
        .unwrap();
        Self { temp, config, data }
    }

    fn run_stdio(&self, executable: &str, payload: &str) -> Vec<Value> {
        run_stdio_blocking(&self.config, executable, payload)
    }

    async fn run_stdio_async(&self, executable: &str, payload: String) -> Vec<Value> {
        let executable = executable.to_owned();
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || run_stdio_blocking(&config, &executable, &payload))
            .await
            .unwrap()
    }

    fn spawn_uds<F, Fut>(&self, label: &str, handler: F) -> MockUdsServer
    where
        F: Fn(ConnectionContext, RequestId, ProtocolCommand) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response, ErrorCode>> + Send + 'static,
    {
        let server = LocalServer::bind(&self.data, ServerOptions::new(label)).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            server
                .run_dispatch_with_context(shutdown_rx, handler)
                .await
                .unwrap();
        });
        MockUdsServer { shutdown_tx, task }
    }
}

fn jsonrpc_init(version: &str, client: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "clientInfo": {"name": client, "version": "1"},
            "capabilities": {}
        }
    })
}

fn jsonrpc_initialized() -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
}

fn jsonrpc_tool_call(id: usize, action: &str, input: &str, refs: &[&str]) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "evertrace",
            "arguments": {"action": action, "workspace": WS, "input": input, "refs": refs}
        }
    })
}

fn rev_for_input(input: &str) -> &'static str {
    if input == "second" { REV_2 } else { REV_1 }
}

fn procedure_item(object_ref: Option<&str>, rev: &str, text: String) -> McpItem {
    McpItem {
        kind: "procedure_revision".into(),
        object_ref: object_ref.map(str::to_owned),
        object_revision_ref: Some(rev.into()),
        source_revision_ref: None,
        scope: None,
        applicability: Some("defer".into()),
        authority: Some("none".into()),
        text: Some(text),
        content_trust: ContentTrust::UntrustedSourceContent,
        capture_completeness: None,
        instruction_authority: InstructionAuthority::None,
    }
}

fn mcp_ok_envelope(
    request_id: RequestId,
    scope: String,
    procedures: Vec<McpItem>,
    evidence: Vec<McpItem>,
) -> McpResultEnvelope {
    McpResultEnvelope {
        schema_version: 1,
        request_id,
        status: McpStatus::Ok,
        scope,
        freshness: "current".into(),
        completeness: "complete".into(),
        items: McpItems {
            procedures,
            evidence,
            ..McpItems::default()
        },
        warnings: Vec::new(),
        truncated: false,
        next_refs: Vec::new(),
        audit_ref: None,
    }
}

fn format_lines(lines: &[Value]) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str(&line.to_string());
        out.push('\n');
    }
    out
}

#[test]
fn stdio_mcp_lifecycle_lists_exactly_one_tool_and_rejects_unknown() {
    for executable in [CLI_BIN, MCP_BIN] {
        let h = McpStdioHarness::new();
        let payload = format_lines(&[
            json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}),
            jsonrpc_init("1900-01-01", "test"),
            json!({"jsonrpc": "2.0", "id": 11, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "method": "unknown/notification"}),
            jsonrpc_initialized(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "resources/list"}),
        ]);
        let messages = h.run_stdio(executable, &payload);
        assert_eq!(messages.len(), 5);
        assert_eq!(messages[0]["error"]["code"], -32002);
        assert_eq!(messages[1]["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(messages[1]["result"]["capabilities"], json!({"tools": {}}));
        assert_eq!(messages[2]["error"]["code"], -32002);
        assert_eq!(messages[3]["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(messages[3]["result"]["tools"][0]["name"], "evertrace");
        assert_eq!(messages[4]["error"]["code"], -32601);
    }
}

#[test]
fn stdio_mcp_negotiates_supported_protocol_version() {
    let h = McpStdioHarness::new();
    let messages = h.run_stdio(MCP_BIN, &format!("{}\n", jsonrpc_init("2025-06-18", "agy")));
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["result"]["protocolVersion"], "2025-06-18");
}

#[test]
fn stdio_mcp_2025_03_26_supports_jsonrpc_batches() {
    let h = McpStdioHarness::new();
    let payload = format_lines(&[
        jsonrpc_init("2025-03-26", "agy"),
        json!([jsonrpc_initialized()]),
        json!([
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"}
        ]),
        json!([]),
        json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
    ]);
    let messages = h.run_stdio(MCP_BIN, &payload);
    assert_eq!(messages.len(), 4);
    assert_eq!(messages[0]["result"]["protocolVersion"], "2025-03-26");
    let batch = messages[1].as_array().expect("batch response array");
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0]["id"], 2);
    assert_eq!(batch[0]["result"]["tools"][0]["name"], "evertrace");
    assert_eq!(batch[1]["id"], 3);
    assert_eq!(batch[1]["result"], json!({}));
    assert_eq!(messages[2]["error"]["code"], -32600);
    assert_eq!(messages[3]["id"], 4);
    assert_eq!(messages[3]["result"], json!({}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_tool_call_uses_one_persistent_mcp_uds_connection() {
    for executable in [CLI_BIN, MCP_BIN] {
        tool_call_for_binary(executable).await;
    }
}

async fn tool_call_for_binary(executable: &str) {
    assert!(
        serde_json::from_value::<ProtocolCommand>(json!({
            "mcp_returned": {"request_id": RequestId::new_v7(), "revisions": []}
        }))
        .is_err(),
        "the receipt cannot supply its own returned revision set"
    );

    let h = McpStdioHarness::new();
    let connection_ids = Arc::new(Mutex::new(Vec::new()));
    let confirmations = Arc::new(Mutex::new(Vec::new()));
    let obs_conns = Arc::clone(&connection_ids);
    let obs_confirms = Arc::clone(&confirmations);
    let server = h.spawn_uds("s20-test", move |context, request_id, command| {
        let obs_conns = Arc::clone(&obs_conns);
        let obs_confirms = Arc::clone(&obs_confirms);
        async move {
            if context.client_kind != ClientKind::Mcp {
                return Err(ErrorCode::Untrusted);
            }
            match command {
                ProtocolCommand::McpCall(call) => {
                    assert!(std::path::Path::new(&call.client_cwd).is_absolute());
                    obs_conns.lock().unwrap().push(context.connection_id);
                    let historical = call.input.input == "second";
                    let mut procedures = vec![procedure_item(
                        None,
                        rev_for_input(&call.input.input),
                        "DEFER: insufficient context".into(),
                    )];
                    if !historical {
                        procedures.push(procedure_item(
                            None,
                            REV_2,
                            "DEFER: insufficient context".into(),
                        ));
                    }
                    let evidence = vec![McpItem {
                        kind: "evidence".into(),
                        object_ref: Some("atom:test".into()),
                        object_revision_ref: None,
                        source_revision_ref: None,
                        scope: None,
                        applicability: None,
                        authority: None,
                        text: Some(call.input.input.repeat(500)),
                        content_trust: ContentTrust::UntrustedSourceContent,
                        capture_completeness: None,
                        instruction_authority: InstructionAuthority::None,
                    }];
                    let envelope =
                        mcp_ok_envelope(request_id, call.input.workspace, procedures, evidence);
                    assert!(
                        (2_401..=4_800).contains(&serde_json::to_vec(&envelope).unwrap().len())
                    );
                    Ok(Response::McpResult(Box::new(envelope)))
                }
                ProtocolCommand::McpReturned { request_id } => {
                    let (expected, revisions) = context
                        .mcp_returned
                        .expect("server-owned response association");
                    assert_eq!(request_id, expected);
                    assert!((1..=2).contains(&revisions.len()));
                    if revisions.iter().all(|rev| rev.to_string() == REV_2) {
                        return Ok(Response::McpReturned);
                    }
                    obs_confirms
                        .lock()
                        .unwrap()
                        .push((context.connection_id, expected));
                    Ok(Response::McpReturned)
                }
                _ => Err(ErrorCode::InvalidInput),
            }
        }
    });

    let payload = format_lines(&[
        jsonrpc_init("2025-11-25", "test"),
        jsonrpc_initialized(),
        jsonrpc_tool_call(2, "search", "needle", &[]),
        jsonrpc_tool_call(3, "search", "second", &[]),
        jsonrpc_tool_call(4, "search", "second", &[]),
    ]);
    let messages = h.run_stdio_async(executable, payload).await;
    assert_eq!(messages.len(), 4);
    for (idx, expected_word) in [(1, "needle"), (2, "second")] {
        assert_eq!(
            messages[idx]["result"]["structuredContent"]["items"]["evidence"][0]["text"],
            expected_word.repeat(500)
        );
        assert_eq!(
            serde_json::from_str::<Value>(
                messages[idx]["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
            )
            .unwrap(),
            messages[idx]["result"]["structuredContent"]
        );
    }
    {
        let observed = connection_ids.lock().unwrap();
        assert_eq!(observed.len(), 3);
        assert_eq!(observed[0], observed[1]);
        assert_eq!(observed[1], observed[2]);
        let confirmed = confirmations.lock().unwrap();
        assert_eq!(
            confirmed.len(),
            1,
            "historical-only acknowledgements retain the connection without new confirmations"
        );
        assert_eq!(confirmed[0].0, observed[0]);
    }

    let failed_cfg = h.config.clone();
    let failed_exec = executable.to_owned();
    let failed = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(failed_exec)
            .args(["--config", failed_cfg.to_str().unwrap(), "--mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{}", jsonrpc_init("2025-11-25", "test")).unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut initialized = String::new();
        reader.read_line(&mut initialized).unwrap();
        assert!(!initialized.is_empty());
        drop(reader);
        writeln!(input, "{}", jsonrpc_initialized()).unwrap();
        writeln!(input, "{}", jsonrpc_tool_call(2, "search", "needle", &[])).unwrap();
        drop(input);
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(!failed.status.success());
    assert_eq!(connection_ids.lock().unwrap().len(), 4);
    assert_eq!(confirmations.lock().unwrap().len(), 1);

    let socket = h.data.join("runtime/evertraced-v1.sock");
    let timeout = std::time::Duration::from_secs(2);
    let mut first =
        evertrace_protocol::LocalClient::connect(&socket, "s25-return", ClientKind::Mcp, timeout)
            .await
            .unwrap();
    let sent_id = RequestId::new_v7();
    first
        .request(
            sent_id,
            ProtocolCommand::McpCall(evertrace_protocol::command::McpCallCommand {
                input: evertrace_protocol::mcp::McpToolInput {
                    action: McpAction::Search,
                    workspace: WS.into(),
                    input: "needle".into(),
                    refs: Vec::new(),
                },
                client_cwd: h.temp.path().to_string_lossy().into_owned(),
            }),
        )
        .await
        .unwrap();
    let mut other =
        evertrace_protocol::LocalClient::connect(&socket, "s25-return", ClientKind::Mcp, timeout)
            .await
            .unwrap();
    assert!(
        other
            .request(
                RequestId::new_v7(),
                ProtocolCommand::McpReturned {
                    request_id: sent_id
                }
            )
            .await
            .is_err()
    );
    assert!(
        first
            .request(
                RequestId::new_v7(),
                ProtocolCommand::McpReturned {
                    request_id: RequestId::new_v7()
                }
            )
            .await
            .is_err()
    );
    assert_eq!(confirmations.lock().unwrap().len(), 1);
    assert_eq!(
        first
            .request(
                RequestId::new_v7(),
                ProtocolCommand::McpReturned {
                    request_id: sent_id
                }
            )
            .await
            .unwrap(),
        Response::McpReturned
    );
    assert!(
        first
            .request(
                RequestId::new_v7(),
                ProtocolCommand::McpReturned {
                    request_id: sent_id
                }
            )
            .await
            .is_err()
    );
    assert_eq!(confirmations.lock().unwrap().len(), 2);

    drop(first);
    drop(other);
    server.shutdown().await;
}

async fn run_batch_confirm_case(
    label: &str,
    object_ref: Option<&'static str>,
    batch: Vec<Value>,
) -> Vec<(String, String)> {
    let h = McpStdioHarness::new();
    let confirmations = Arc::new(Mutex::new(Vec::new()));
    let obs = Arc::clone(&confirmations);
    let server = h.spawn_uds(label, move |context, request_id, command| {
        let obs = Arc::clone(&obs);
        async move {
            match command {
                ProtocolCommand::McpCall(call) => {
                    let procedures = if call.input.action == McpAction::Search {
                        let rev = rev_for_input(&call.input.input);
                        vec![procedure_item(object_ref, rev, call.input.input)]
                    } else {
                        Vec::new()
                    };
                    Ok(Response::McpResult(Box::new(mcp_ok_envelope(
                        request_id,
                        call.input.workspace,
                        procedures,
                        Vec::new(),
                    ))))
                }
                ProtocolCommand::McpReturned { request_id } => {
                    let (expected, revisions) = context
                        .mcp_returned
                        .expect("pending batch return must survive later tools/call");
                    assert_eq!(request_id, expected);
                    obs.lock()
                        .unwrap()
                        .push((context.connection_id, revisions[0].to_string()));
                    Ok(Response::McpReturned)
                }
                _ => Err(ErrorCode::InvalidInput),
            }
        }
    });
    let expected_batch_len = batch.len();
    let payload = format_lines(&[
        jsonrpc_init("2025-03-26", "agy"),
        jsonrpc_initialized(),
        Value::Array(batch),
    ]);
    let lines = h.run_stdio_async(MCP_BIN, payload).await;
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1].as_array().unwrap().len(), expected_batch_len);
    server.shutdown().await;
    confirmations.lock().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_mcp_batch_confirms_every_procedure_bearing_search() {
    let confirmed = run_batch_confirm_case(
        "batch-ack",
        None,
        vec![
            jsonrpc_tool_call(2, "search", "first", &[]),
            jsonrpc_tool_call(3, "get", "", &["atom:a"]),
            jsonrpc_tool_call(4, "search", "second", &[]),
        ],
    )
    .await;
    let revs: Vec<&str> = confirmed.iter().map(|(_, r)| r.as_str()).collect();
    assert_eq!(revs, vec![REV_1, REV_2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_mcp_batch_confirms_duplicate_procedure_with_different_revisions() {
    let confirmed = run_batch_confirm_case(
        "batch-revs",
        Some(PROC_REF),
        vec![
            jsonrpc_tool_call(2, "search", "first", &[]),
            jsonrpc_tool_call(3, "search", "second", &[]),
        ],
    )
    .await;
    assert_eq!(confirmed.len(), 2);
    assert_eq!(confirmed[0].0, confirmed[1].0);
    assert_eq!(confirmed[0].1, REV_1);
    assert_eq!(confirmed[1].1, REV_2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_mcp_batch_allows_more_than_64_non_search_calls_and_bounds_searches() {
    let h = McpStdioHarness::new();
    let search_calls = Arc::new(Mutex::new(0usize));
    let get_calls = Arc::new(Mutex::new(0usize));
    let confirmations = Arc::new(Mutex::new(0usize));
    let (obs_s, obs_g, obs_c) = (
        Arc::clone(&search_calls),
        Arc::clone(&get_calls),
        Arc::clone(&confirmations),
    );
    let server = h.spawn_uds("batch-bound", move |context, request_id, command| {
        let (obs_s, obs_g, obs_c) = (Arc::clone(&obs_s), Arc::clone(&obs_g), Arc::clone(&obs_c));
        async move {
            match command {
                ProtocolCommand::McpCall(call) => {
                    let procedures = if call.input.action == McpAction::Search {
                        *obs_s.lock().unwrap() += 1;
                        vec![procedure_item(None, REV_1, call.input.input)]
                    } else {
                        *obs_g.lock().unwrap() += 1;
                        Vec::new()
                    };
                    Ok(Response::McpResult(Box::new(mcp_ok_envelope(
                        request_id,
                        call.input.workspace,
                        procedures,
                        Vec::new(),
                    ))))
                }
                ProtocolCommand::McpReturned { request_id } => {
                    let (expected, _) = context
                        .mcp_returned
                        .expect("pending search return must exist");
                    assert_eq!(request_id, expected);
                    *obs_c.lock().unwrap() += 1;
                    Ok(Response::McpReturned)
                }
                _ => Err(ErrorCode::InvalidInput),
            }
        }
    });

    let non_search_batch: Vec<Value> = (0..MAX_PENDING_MCP_RETURNS + 5)
        .map(|idx| {
            if idx % 2 == 0 {
                json!({"jsonrpc": "2.0", "id": 100 + idx, "method": "ping"})
            } else {
                jsonrpc_tool_call(100 + idx, "get", "item", &["atom:a"])
            }
        })
        .collect();
    let mut search_batch: Vec<Value> = (0..MAX_PENDING_MCP_RETURNS + 2)
        .map(|idx| jsonrpc_tool_call(200 + idx, "search", &format!("q-{idx}"), &[]))
        .collect();
    search_batch.push(jsonrpc_tool_call(
        200 + MAX_PENDING_MCP_RETURNS + 2,
        "get",
        "tail",
        &["atom:a"],
    ));

    let payload = format_lines(&[
        jsonrpc_init("2025-03-26", "agy"),
        jsonrpc_initialized(),
        json!([]),
        Value::Array(non_search_batch),
        Value::Array(search_batch),
    ]);
    let lines = h.run_stdio_async(MCP_BIN, payload).await;
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[1]["id"], Value::Null);
    assert_eq!(lines[1]["error"]["code"], -32600);

    let non_search_resp = lines[2].as_array().expect("non-search batch array");
    assert_eq!(non_search_resp.len(), MAX_PENDING_MCP_RETURNS + 5);
    for (idx, item) in non_search_resp.iter().enumerate() {
        assert_eq!(item["id"], 100 + idx);
        assert!(
            item.get("result").is_some(),
            "unexpected error at {idx}: {item}"
        );
    }

    let search_resp = lines[3].as_array().expect("search batch array");
    assert_eq!(search_resp.len(), MAX_PENDING_MCP_RETURNS + 3);
    for (idx, item) in search_resp[..MAX_PENDING_MCP_RETURNS].iter().enumerate() {
        assert_eq!(item["id"], 200 + idx);
        assert_eq!(item["result"]["isError"], false);
    }
    for offset in 0..2 {
        let entry = &search_resp[MAX_PENDING_MCP_RETURNS + offset];
        assert_eq!(entry["id"], 200 + MAX_PENDING_MCP_RETURNS + offset);
        assert_eq!(entry["error"]["code"], -32600);
    }
    let tail_get = &search_resp[MAX_PENDING_MCP_RETURNS + 2];
    assert_eq!(tail_get["id"], 200 + MAX_PENDING_MCP_RETURNS + 2);
    assert_eq!(tail_get["result"]["isError"], false);

    assert_eq!(*search_calls.lock().unwrap(), MAX_PENDING_MCP_RETURNS);
    assert_eq!(
        *get_calls.lock().unwrap(),
        (MAX_PENDING_MCP_RETURNS + 5) / 2 + 1
    );
    assert_eq!(*confirmations.lock().unwrap(), MAX_PENDING_MCP_RETURNS);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_mcp_batch_wire_error_on_return_keeps_connection_and_confirms_next() {
    let h = McpStdioHarness::new();
    let call_conns = Arc::new(Mutex::new(Vec::new()));
    let return_attempts = Arc::new(Mutex::new(Vec::new()));
    let confirmations = Arc::new(Mutex::new(Vec::new()));
    let (obs_calls, obs_attempts, obs_confirms) = (
        Arc::clone(&call_conns),
        Arc::clone(&return_attempts),
        Arc::clone(&confirmations),
    );
    let server = h.spawn_uds("batch-wire", move |context, request_id, command| {
        let (obs_calls, obs_attempts, obs_confirms) = (
            Arc::clone(&obs_calls),
            Arc::clone(&obs_attempts),
            Arc::clone(&obs_confirms),
        );
        async move {
            match command {
                ProtocolCommand::McpCall(call) => {
                    obs_calls.lock().unwrap().push(context.connection_id);
                    let rev = rev_for_input(&call.input.input);
                    let procs = vec![procedure_item(Some(PROC_REF), rev, call.input.input)];
                    Ok(Response::McpResult(Box::new(mcp_ok_envelope(
                        request_id,
                        call.input.workspace,
                        procs,
                        Vec::new(),
                    ))))
                }
                ProtocolCommand::McpReturned { request_id } => {
                    let (expected, revisions) = context
                        .mcp_returned
                        .expect("pending batch return must exist");
                    assert_eq!(request_id, expected);
                    let rev = revisions[0].to_string();
                    obs_attempts
                        .lock()
                        .unwrap()
                        .push((context.connection_id.clone(), rev.clone()));
                    if rev == REV_1 {
                        return Err(ErrorCode::Internal);
                    }
                    obs_confirms
                        .lock()
                        .unwrap()
                        .push((context.connection_id, rev));
                    Ok(Response::McpReturned)
                }
                _ => Err(ErrorCode::InvalidInput),
            }
        }
    });

    let payload = format_lines(&[
        jsonrpc_init("2025-03-26", "agy"),
        jsonrpc_initialized(),
        json!([
            jsonrpc_tool_call(2, "search", "first", &[]),
            jsonrpc_tool_call(3, "search", "second", &[])
        ]),
        jsonrpc_tool_call(4, "search", "second", &[]),
    ]);
    let lines = h.run_stdio_async(MCP_BIN, payload).await;
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[1].as_array().unwrap().len(), 2);
    assert_eq!(lines[2]["id"], 4);
    assert_eq!(lines[2]["result"]["isError"], false);

    {
        let calls = call_conns.lock().unwrap();
        assert_eq!(calls.len(), 3);
        let conn_id = &calls[0];
        assert_eq!(&calls[1], conn_id);
        assert_eq!(&calls[2], conn_id);
        assert_eq!(
            *return_attempts.lock().unwrap(),
            vec![
                (conn_id.clone(), REV_1.to_string()),
                (conn_id.clone(), REV_2.to_string()),
                (conn_id.clone(), REV_2.to_string()),
            ]
        );
        assert_eq!(
            *confirmations.lock().unwrap(),
            vec![
                (conn_id.clone(), REV_2.to_string()),
                (conn_id.clone(), REV_2.to_string()),
            ]
        );
    }
    server.shutdown().await;
}
