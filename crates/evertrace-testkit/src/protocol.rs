use std::net::SocketAddr;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
};

pub struct ProviderStub {
    pub base_url: String,
    requests: oneshot::Receiver<Vec<Vec<u8>>>,
    task: tokio::task::JoinHandle<()>,
    received: std::sync::Arc<tokio::sync::Notify>,
}

enum StubBody {
    Repeat(Vec<u8>),
    Methods {
        source: Vec<u8>,
        review: Vec<u8>,
        summary: Vec<u8>,
    },
    Scripted {
        boundary: std::collections::VecDeque<Vec<u8>>,
        synthesis: std::collections::VecDeque<Vec<u8>>,
    },
}

impl ProviderStub {
    pub async fn once(status: u16, body: Vec<u8>) -> Self {
        Self::once_delayed(status, body, std::time::Duration::ZERO).await
    }

    pub async fn once_delayed(status: u16, body: Vec<u8>, delay: std::time::Duration) -> Self {
        Self::repeat_delayed(status, body, delay, 1).await
    }

    pub async fn once_paused(status: u16, body: Vec<u8>) -> (Self, oneshot::Sender<()>) {
        let (release, gate) = oneshot::channel();
        (
            Self::serve(
                status,
                StubBody::Repeat(body),
                std::time::Duration::ZERO,
                1,
                Some(gate),
                false,
            )
            .await,
            release,
        )
    }

    pub async fn wait_received(&self) {
        self.received.notified().await;
    }

    pub async fn repeat(status: u16, body: Vec<u8>, count: usize) -> Self {
        Self::repeat_delayed(status, body, std::time::Duration::ZERO, count).await
    }

    pub async fn recovering(body: Vec<u8>) -> Self {
        Self::serve(
            200,
            StubBody::Repeat(body),
            std::time::Duration::ZERO,
            2,
            None,
            true,
        )
        .await
    }

    pub async fn methods(source: Vec<u8>, review: Vec<u8>, summary: Vec<u8>, count: usize) -> Self {
        Self::serve(
            200,
            StubBody::Methods {
                source,
                review,
                summary,
            },
            std::time::Duration::ZERO,
            count,
            None,
            false,
        )
        .await
    }

    pub async fn methods_once_paused(
        source: Vec<u8>,
        review: Vec<u8>,
        summary: Vec<u8>,
        count: usize,
    ) -> (Self, oneshot::Sender<()>) {
        let (release, gate) = oneshot::channel();
        (
            Self::serve(
                200,
                StubBody::Methods {
                    source,
                    review,
                    summary,
                },
                std::time::Duration::ZERO,
                count,
                Some(gate),
                false,
            )
            .await,
            release,
        )
    }

    pub async fn scripted_session(boundary: Vec<Vec<u8>>, synthesis: Vec<Vec<u8>>) -> Self {
        let count = boundary.len() + synthesis.len();
        Self::serve(
            200,
            StubBody::Scripted {
                boundary: boundary.into(),
                synthesis: synthesis.into(),
            },
            std::time::Duration::ZERO,
            count,
            None,
            false,
        )
        .await
    }

    async fn repeat_delayed(
        status: u16,
        body: Vec<u8>,
        delay: std::time::Duration,
        count: usize,
    ) -> Self {
        Self::serve(status, StubBody::Repeat(body), delay, count, None, false).await
    }

    async fn serve(
        status: u16,
        body: StubBody,
        delay: std::time::Duration,
        count: usize,
        mut gate: Option<oneshot::Receiver<()>>,
        fail_first: bool,
    ) -> Self {
        assert!(count > 0);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (requests_tx, requests) = oneshot::channel();
        let received = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify = std::sync::Arc::clone(&received);
        let summary = serde_json::from_slice::<serde_json::Value>(match &body {
            StubBody::Repeat(body) => body,
            StubBody::Methods { .. } | StubBody::Scripted { .. } => &[],
        })
        .ok()
        .and_then(|envelope| {
            envelope["choices"][0]["message"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .and_then(|content| serde_json::from_str::<serde_json::Value>(&content).ok())
        .is_some_and(|content| {
            content.get("candidates").is_some() || content.get("completeness").is_some()
        });
        let mut body = body;
        let task = tokio::spawn(async move {
            let mut captured = Vec::with_capacity(count);
            let mut index = 0;
            while index < count {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let read = stream.read(&mut chunk).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                    let Some(header_end) = bytes.windows(4).position(|value| value == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&bytes[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            line.split_once(':').and_then(|(name, value)| {
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    if bytes.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&bytes);
                let asset_request = request.contains(
                    "Extract ONLY durable, cross-session reusable long-term memory candidates",
                );
                let reconcile_request = request
                    .contains("You are a memory reconciler for a long-term memory review queue");
                let distill_request =
                    request.contains("You distill abstract, reusable problem-solving Procedures");
                let review_request = request.contains("Review one Procedure");
                let boundary_request = request
                    .contains("partitioning the supplied chronological conversation messages");
                let auto_asset_no_op = (summary
                    && (asset_request || reconcile_request || distill_request))
                    || (matches!(body, StubBody::Scripted { .. })
                        && (asset_request
                            || reconcile_request
                            || distill_request
                            || review_request));
                let auto_boundary = summary && boundary_request;
                let auto_auxiliary = auto_asset_no_op || auto_boundary;
                let auto_boundary_body = auto_boundary.then(|| auto_boundary_response(&bytes));
                let scripted_body = match &mut body {
                    StubBody::Scripted {
                        boundary,
                        synthesis,
                    } if !auto_auxiliary => {
                        if boundary_request {
                            Some(boundary.pop_front().unwrap_or_else(|| {
                                panic!(
                                    "unexpected boundary request: {}",
                                    &request[..request.len().min(600)]
                                )
                            }))
                        } else {
                            Some(synthesis.pop_front().unwrap_or_else(|| {
                                panic!(
                                    "unexpected synthesis request: {}",
                                    &request[..request.len().min(600)]
                                )
                            }))
                        }
                    }
                    _ => None,
                };
                let selected_body: &[u8] = if let Some(ref dynamic) = auto_boundary_body {
                    dynamic.as_slice()
                } else if let Some(ref scripted) = scripted_body {
                    scripted.as_slice()
                } else {
                    match &body {
                        StubBody::Repeat(body) => body.as_slice(),
                        StubBody::Methods {
                            source,
                            review,
                            summary,
                        } => {
                            if asset_request {
                                source
                            } else if review_request {
                                review
                            } else {
                                summary
                            }
                        }
                        StubBody::Scripted { .. } => &[],
                    }
                };
                let notify_and_pause = !auto_auxiliary
                    && match &body {
                        StubBody::Repeat(_) | StubBody::Scripted { .. } => true,
                        StubBody::Methods { .. } => asset_request,
                    };
                captured.push(bytes);
                if notify_and_pause {
                    notify.notify_one();
                }
                if notify_and_pause && let Some(gate) = gate.take() {
                    let _ = gate.await;
                }
                tokio::time::sleep(delay).await;
                let status = if auto_auxiliary {
                    200
                } else if fail_first && index == 0 {
                    503
                } else {
                    status
                };
                let review_no_op = concat!(
                    r#"{"choices":[{"message":{"content":"{\"operation\":\"no_op\"}"}}],"#,
                    r#""usage":{"prompt_tokens":17,"completion_tokens":5}}"#,
                )
                .as_bytes();
                let asset_no_op = concat!(
                    r#"{"choices":[{"message":{"content":"{\"atoms\":[]}"}}],"#,
                    r#""usage":{"prompt_tokens":17,"completion_tokens":5}}"#,
                )
                .as_bytes();
                let reconcile_no_op = concat!(
                    r#"{"choices":[{"message":{"content":"{\"ops\":[]}"}}],"#,
                    r#""usage":{"prompt_tokens":17,"completion_tokens":5}}"#,
                )
                .as_bytes();
                let response_body = if auto_asset_no_op {
                    if asset_request {
                        asset_no_op
                    } else if reconcile_request || distill_request {
                        reconcile_no_op
                    } else {
                        review_no_op
                    }
                } else {
                    selected_body
                };
                let reason = if status == 200 { "OK" } else { "ERROR" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    response_body.len()
                );
                if stream.write_all(response.as_bytes()).await.is_ok() {
                    let _ = stream.write_all(response_body).await;
                    let _ = stream.shutdown().await;
                }
                if !auto_auxiliary {
                    index += 1;
                }
            }
            let _ = requests_tx.send(captured);
        });
        Self {
            base_url: endpoint_base(address),
            requests,
            task,
            received,
        }
    }

    pub async fn finish(self) -> Vec<u8> {
        let mut requests = self.requests.await.unwrap();
        self.task.await.unwrap();
        if requests.len() > 1 {
            requests.retain(|request| {
                let text = String::from_utf8_lossy(request);
                !text.contains(
                    "Extract ONLY durable, cross-session reusable long-term memory candidates",
                ) && !text
                    .contains("You are a memory reconciler for a long-term memory review queue")
                    && !text.contains("You distill abstract, reusable problem-solving Procedures")
                    && !text
                        .contains("partitioning the supplied chronological conversation messages")
            });
        }
        assert_eq!(requests.len(), 1);
        requests.remove(0)
    }

    pub async fn finish_all(self) -> Vec<Vec<u8>> {
        let requests = self.requests.await.unwrap();
        self.task.await.unwrap();
        requests
    }
}

fn auto_boundary_response(raw_request: &[u8]) -> Vec<u8> {
    let msg_count = raw_request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .and_then(|pos| serde_json::from_slice::<serde_json::Value>(&raw_request[pos + 4..]).ok())
        .and_then(|req| {
            req["messages"][1]["content"]
                .as_str()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        })
        .and_then(|input| input["messages"].as_array().map(Vec::len))
        .unwrap_or(1)
        .max(1);
    let content = serde_json::json!({
        "segments": [{
            "end_msg_idx": msg_count,
            "phase_kind": "implement",
            "phase_label": "session-segment",
            "local_goal": "Complete session segment"
        }],
        "tail_start_msg_idx": msg_count
    })
    .to_string();
    serde_json::to_vec(&serde_json::json!({
        "choices": [{"message": {"content": content}}],
        "usage": {"prompt_tokens": 17, "completion_tokens": 5}
    }))
    .unwrap()
}

fn endpoint_base(address: SocketAddr) -> String {
    format!("http://{address}/v1")
}

/// Captured OpenAI-compatible chat-completions request sent to [`DynamicProviderStub`].
#[derive(Clone, Debug)]
pub struct CapturedProviderCall {
    pub system_prompt: String,
    pub user_input: serde_json::Value,
}

/// Reusable local HTTP stub that handles 0..N requests via a closure and tracks exact calls.
pub struct DynamicProviderStub {
    pub base_url: String,
    calls: std::sync::Arc<std::sync::Mutex<Vec<CapturedProviderCall>>>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    paused: std::sync::Arc<tokio::sync::Notify>,
}

type PausePredicate = Box<dyn Fn(&CapturedProviderCall) -> bool + Send + 'static>;

impl DynamicProviderStub {
    pub async fn spawn<F>(handler: F) -> Self
    where
        F: FnMut(&CapturedProviderCall) -> serde_json::Value + Send + 'static,
    {
        Self::spawn_inner(handler, None, None).await
    }

    pub async fn spawn_paused<P, F>(pause_when: P, handler: F) -> (Self, oneshot::Sender<()>)
    where
        P: Fn(&CapturedProviderCall) -> bool + Send + 'static,
        F: FnMut(&CapturedProviderCall) -> serde_json::Value + Send + 'static,
    {
        let (release_tx, gate_rx) = oneshot::channel();
        let stub = Self::spawn_inner(handler, Some(Box::new(pause_when)), Some(gate_rx)).await;
        (stub, release_tx)
    }

    async fn spawn_inner<F>(
        mut handler: F,
        pause_when: Option<PausePredicate>,
        mut gate: Option<oneshot::Receiver<()>>,
    ) -> Self
    where
        F: FnMut(&CapturedProviderCall) -> serde_json::Value + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&calls);
        let paused = std::sync::Arc::new(tokio::sync::Notify::new());
        let paused_bg = std::sync::Arc::clone(&paused);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = &mut shutdown_rx => break,
                    conn = listener.accept() => conn,
                };
                let Ok((mut stream, _)) = accept else {
                    break;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0_u8; 4096];
                let header_end = loop {
                    let Ok(read) = stream.read(&mut chunk).await else {
                        break None;
                    };
                    if read == 0 {
                        break bytes.windows(4).position(|value| value == b"\r\n\r\n");
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                    let Some(pos) = bytes.windows(4).position(|value| value == b"\r\n\r\n") else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&bytes[..pos]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            line.split_once(':').and_then(|(name, value)| {
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    if bytes.len() >= pos + 4 + content_length {
                        break Some(pos);
                    }
                };
                let Some(pos) = header_end else {
                    continue;
                };
                let body: serde_json::Value =
                    serde_json::from_slice(&bytes[pos + 4..]).unwrap_or(serde_json::Value::Null);
                let system_prompt = body["messages"][0]["content"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let user_input = body["messages"][1]["content"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                    .unwrap_or(serde_json::Value::Null);
                let call = CapturedProviderCall {
                    system_prompt,
                    user_input,
                };
                recorded.lock().unwrap().push(call.clone());
                if pause_when.as_ref().is_some_and(|pred| pred(&call)) {
                    paused_bg.notify_one();
                    if let Some(gate_rx) = gate.take() {
                        let _ = gate_rx.await;
                    }
                }
                let content_json = handler(&call);
                let envelope = serde_json::to_vec(&serde_json::json!({
                    "choices": [{"message": {"content": content_json.to_string()}}],
                    "usage": {"prompt_tokens": 17, "completion_tokens": 5}
                }))
                .unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    envelope.len()
                );
                if stream.write_all(response.as_bytes()).await.is_ok() {
                    let _ = stream.write_all(&envelope).await;
                    let _ = stream.shutdown().await;
                }
            }
        });
        Self {
            base_url: endpoint_base(address),
            calls,
            shutdown: Some(shutdown_tx),
            task,
            paused,
        }
    }

    pub async fn wait_paused(&self) {
        self.paused.notified().await;
    }

    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    pub fn calls(&self) -> Vec<CapturedProviderCall> {
        self.calls.lock().unwrap().clone()
    }

    pub async fn shutdown(mut self) -> Vec<CapturedProviderCall> {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
        self.calls.lock().unwrap().clone()
    }
}
