use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use evertrace_capture::{DeviceKeyStore, RuntimeSnapshot};
use evertrace_domain::{
    config::{
        DreamingConfig, DurationValue, EffectiveConfig, EmbeddingConfig, LlmConfig, RerankConfig,
        SearchConfig, SessionSegmentationConfig, ValidatedBaseUrl,
    },
    ids::RequestId,
    query::{MetadataBatchQuery, MetadataReadOutcome, MetadataReadPage, MetadataReadQuery},
};
use evertrace_engine::{
    BackgroundScheduler, EngineService, HumanActionOutcome, HumanGovernanceService,
    McpActionService, McpBindingAuthority, McpServiceAction, McpServiceRequest, McpServiceStatus,
    SessionImportWorker, SynthesisPlanner, open_writer,
    repository::observe_session_catalog_report,
    session_import::{
        SessionCatalogService, SessionImportAdminAction, SessionImportAdminOutcome,
        SessionImportAdminService,
    },
    spawn_writer,
};
use evertrace_store::{
    JournalPayload, ScopePurgeCurrentView, SearchIndex, repository_scope_purge_preview,
    vector_index::{ZvecVectorIndex, vector_index_path},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::RwLock,
};

const DIMS: usize = 64;
const OOM_TAIL_MARKER: &str = "RuntimeError: CUDA out of memory at step 42 (peak 23.9GB)";

fn unit_vec(axis: usize) -> Vec<f32> {
    let mut v = vec![0.0_f32; DIMS];
    v[axis] = 1.0;
    v
}

#[derive(Default)]
struct StubCounters {
    fail_all: AtomicBool,
    tail_preserved_in_synthesis: AtomicBool,
    boundary_calls: AtomicUsize,
    synthesis_calls: AtomicUsize,
    deep_rewrite_calls: AtomicUsize,
    embed_calls: AtomicUsize,
    rerank_calls: AtomicUsize,
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> (String, String) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = socket.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let headers = String::from_utf8_lossy(&raw[..pos]);
            for line in headers.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end + content_len
        {
            break;
        }
    }
    let end = header_end.unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..end]);
    let path = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    let body = String::from_utf8_lossy(&raw[end..raw.len().min(end + content_len)]).into_owned();
    (path, body)
}

fn chat_completion_envelope(content_json: serde_json::Value) -> String {
    serde_json::json!({
        "choices": [{
            "message": {
                "content": content_json.to_string()
            }
        }],
        "usage": {
            "prompt_tokens": 120,
            "completion_tokens": 80
        }
    })
    .to_string()
}

fn handle_chat_completion(
    body: &str,
    session_a: &str,
    session_revoked: &str,
    counters: &StubCounters,
) -> String {
    assert!(
        !body.contains("FORBIDDEN_UNAPPROVED_SESSION"),
        "revoked/unapproved session leaked into LLM request"
    );
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
    let user_content = parsed["messages"][1]["content"].as_str().unwrap_or("");
    let user_json: serde_json::Value =
        serde_json::from_str(user_content).unwrap_or(serde_json::Value::Null);

    // 1. Deep search sufficiency & multi-query rewrite
    if user_json.get("round1_snippets").is_some() {
        counters.deep_rewrite_calls.fetch_add(1, Ordering::SeqCst);
        let query = user_json["query"].as_str().unwrap_or("");
        let decision = if query.contains("死锁") {
            serde_json::json!({
                "sufficient": false,
                "rewritten_queries": [
                    "canonical lock ordering deadlock fix",
                    "lock-free queue reverted"
                ]
            })
        } else {
            serde_json::json!({
                "sufficient": true,
                "rewritten_queries": []
            })
        };
        return chat_completion_envelope(decision);
    }

    // 2. Session boundary segmentation
    if user_json.get("messages").is_some() && user_json.get("is_final").is_some() {
        counters.boundary_calls.fetch_add(1, Ordering::SeqCst);
        let sid = user_json["session_id"].as_str().unwrap_or("");
        assert_ne!(
            sid, session_revoked,
            "revoked/unapproved session must never be segmented"
        );
        let msg_count = user_json["messages"].as_array().map_or(0, Vec::len) as u32;
        let decision = if sid == session_a && msg_count >= 8 {
            serde_json::json!({
                "segments": [
                    {
                        "end_msg_idx": 2,
                        "phase_kind": "diagnose",
                        "phase_label": "Reproduce deadlock and revert lock-free attempt",
                        "local_goal": "Diagnose mutex deadlock in crates/store/src/lock.rs"
                    },
                    {
                        "end_msg_idx": 4,
                        "phase_kind": "verify",
                        "phase_label": "Verified lock ordering fix and untested helper",
                        "local_goal": "Land verified lock ordering fix and note untested bench helper"
                    },
                    {
                        "end_msg_idx": 6,
                        "phase_kind": "execute",
                        "phase_label": "Exp1 degraded lr=1e-3 and scoreless CUDA OOM",
                        "local_goal": "Run training ablations and record degradation vs OOM crash"
                    },
                    {
                        "end_msg_idx": msg_count,
                        "phase_kind": "analyze",
                        "phase_label": "Exp2 improved eval_v1 and non-comparable eval_v2",
                        "local_goal": "Compare cosine warmup on eval_v1 and disclose eval_v2 shift"
                    }
                ],
                "tail_start_msg_idx": msg_count
            })
        } else {
            serde_json::json!({
                "segments": [{
                    "end_msg_idx": msg_count,
                    "phase_kind": "orient",
                    "phase_label": "Follow-up session orientation",
                    "local_goal": "Investigate prior GPU memory and deadlock history"
                }],
                "tail_start_msg_idx": msg_count
            })
        };
        return chat_completion_envelope(decision);
    }

    // 2b. Background asset extraction
    if user_json.get("digest").is_some() && user_json.get("allow_procedure").is_some() {
        return chat_completion_envelope(serde_json::json!({
            "atoms": [],
            "procedure": null
        }));
    }

    // 3. Episode semantic synthesis (trajectory summary v2)
    counters.synthesis_calls.fetch_add(1, Ordering::SeqCst);
    let trajectory = user_json["messages"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let combined_text = trajectory
        .iter()
        .filter_map(|item| item["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let app = if combined_text.contains("lock-free queue") {
        serde_json::json!({
            "progress_delta": [{
                "label": "deadlock_repro",
                "value": "Reproduced mutex deadlock in crates/store/src/lock.rs"
            }],
            "decision_delta": [],
            "failed_routes": [{
                "label": "reverted_lock_free_queue",
                "value": "Lock-free queue attempt in crates/store/src/lock.rs failed race test and was reverted"
            }],
            "resolved_items": [],
            "open_loops": [{
                "label": "deadlock_fix_pending",
                "value": "Need deterministic lock ordering fix for crates/store/src/lock.rs"
            }],
            "outcome_delta": [{
                "label": "race_test_fail",
                "value": "cargo test lock_race failed on lock-free queue (reverted)"
            }],
            "omissions": [],
            "approach": concat!(
                "1. Reproduced mutex deadlock in crates/store/src/lock.rs.\n",
                "2. Tried lock-free queue and reverted after cargo test lock_race failed."
            ),
            "key_insight": "Lock-free queue fails race test; deterministic lock ordering is needed.",
            "outcome_score": 30,
            "has_exploration": true,
            "has_user_correction": false,
            "completeness": "complete"
        })
    } else if combined_text.contains("canonical lock ordering") {
        serde_json::json!({
            "progress_delta": [{
                "label": "lock_ordering_landed",
                "value": "Implemented canonical lock ordering (lock_a before lock_b) in crates/store/src/lock.rs"
            }],
            "decision_delta": [{
                "label": "verified_lock_ordering_fix",
                "value": concat!(
                    "Adopted canonical lock ordering (lock_a before lock_b) ",
                    "in crates/store/src/lock.rs — verified-passing via cargo test lock_order"
                )
            }],
            "failed_routes": [],
            "resolved_items": [{
                "label": "deadlock_resolved",
                "value": "Mutex deadlock fixed and verified-passing with cargo test lock_order"
            }],
            "open_loops": [{
                "label": "untested_bench_helper",
                "value": "scripts/bench_helper.py written-untested; benchmark run still pending"
            }],
            "outcome_delta": [{
                "label": "cargo_test_lock_order_pass",
                "value": "cargo test lock_order verified-passing (0 failures); scripts/bench_helper.py written-untested"
            }],
            "omissions": [],
            "approach": concat!(
                "1. Enforced canonical lock ordering (lock_a before lock_b) in crates/store/src/lock.rs.\n",
                "2. Verified via cargo test lock_order (0 failures)."
            ),
            "key_insight": "Canonical lock ordering eliminates deadlock without race regressions.",
            "outcome_score": 85,
            "has_exploration": false,
            "has_user_correction": false,
            "completeness": "complete"
        })
    } else if combined_text.contains("batch_size=128") {
        if combined_text.contains(OOM_TAIL_MARKER) {
            counters
                .tail_preserved_in_synthesis
                .store(true, Ordering::SeqCst);
        }
        serde_json::json!({
            "progress_delta": [{
                "label": "exp1_runs",
                "value": "Ran autoresearch exp1 ablations on train.py (lr=1e-3 and batch_size=128)"
            }],
            "decision_delta": [],
            "failed_routes": [{
                "label": "oom_crash_batch128",
                "value": concat!(
                    "batch_size=128 hit scoreless CUDA out of memory crash at step 42 ",
                    "(peak 23.9GB) with no valid val_bpb — runtime failure, not hypothesis refutation"
                )
            }],
            "resolved_items": [],
            "open_loops": [{
                "label": "reduce_batch_size",
                "value": "Retry lower lr=3e-4 within 24GB VRAM budget"
            }],
            "outcome_delta": [{
                "label": "measured_degradation_vs_scoreless_oom",
                "value": concat!(
                    "lr=1e-3 on comparable eval_v1 showed measured degradation ",
                    "(val_bpb 1.210 -> 1.265); batch_size=128 ended in scoreless CUDA out of memory crash"
                )
            }],
            "omissions": [],
            "approach": "1. Tested lr=1e-3 on eval_v1 (val_bpb 1.210 -> 1.265).\n2. Tested batch_size=128 which hit CUDA OOM at step 42 (23.9GB).",
            "key_insight": "Separate measured lr=1e-3 degradation from scoreless CUDA OOM crash at batch_size=128.",
            "outcome_score": 35,
            "has_exploration": true,
            "has_user_correction": false,
            "completeness": "complete"
        })
    } else if combined_text.contains("eval_v2") {
        serde_json::json!({
            "progress_delta": [{
                "label": "exp2_cosine_warmup",
                "value": "Evaluated lr=3e-4 cosine warmup on eval_v1 and observed separate eval_v2 run"
            }],
            "decision_delta": [{
                "label": "adopt_lr_3e4_cosine",
                "value": "Selected lr=3e-4 with cosine warmup after comparable eval_v1 improvement (val_bpb 1.210 -> 1.178)"
            }],
            "failed_routes": [],
            "resolved_items": [{
                "label": "exp2_verified_improvement",
                "value": "val_bpb improved on comparable eval_v1 from 1.210 to 1.178"
            }],
            "open_loops": [],
            "outcome_delta": [{
                "label": "eval_v1_measured_gain",
                "value": "Comparable eval_v1 baseline 1.210 improved to 1.178; eval_v2 reported 1.120 under a changed dataset/eval protocol"
            }],
            "omissions": [{
                "category": "non_comparable_baseline",
                "reason": "eval_v2 dataset and evaluation protocol changed relative to eval_v1; comparison omitted with no percentage claim"
            }],
            "approach": concat!(
                "1. Evaluated lr=3e-4 cosine warmup on eval_v1 (1.210 -> 1.178).\n",
                "2. Recorded eval_v2 1.120 separately without cross-protocol percentage claim."
            ),
            "key_insight": "Keep eval_v1 comparisons strict; do not compare eval_v2 across changed eval protocol.",
            "outcome_score": 90,
            "has_exploration": false,
            "has_user_correction": false,
            "completeness": "complete"
        })
    } else {
        serde_json::json!({
            "progress_delta": [{
                "label": "session_b_orient",
                "value": "Started follow-up session to inspect GPU memory and lock contention history"
            }],
            "decision_delta": [],
            "failed_routes": [],
            "resolved_items": [],
            "open_loops": [],
            "outcome_delta": [],
            "omissions": [],
            "approach": "1. Reviewed prior GPU memory and lock contention history.",
            "key_insight": null,
            "outcome_score": 50,
            "has_exploration": false,
            "has_user_correction": false,
            "completeness": "complete"
        })
    };
    chat_completion_envelope(app)
}

async fn spawn_unified_stub(
    session_a: String,
    session_revoked: String,
) -> (u16, Arc<StubCounters>, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counters = Arc::new(StubCounters::default());
    let srv_counters = Arc::clone(&counters);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            let accept = tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut socket, _)) = accept else {
                break;
            };
            let (path, body) = read_http_request(&mut socket).await;
            let (status, resp_body) = if srv_counters.fail_all.load(Ordering::SeqCst) {
                (500u16, r#"{"error":"simulated_outage"}"#.to_owned())
            } else if path.ends_with("/chat/completions") {
                (
                    200u16,
                    handle_chat_completion(&body, &session_a, &session_revoked, &srv_counters),
                )
            } else if path.ends_with("/embeddings") {
                srv_counters.embed_calls.fetch_add(1, Ordering::SeqCst);
                assert!(
                    !body.contains("FORBIDDEN_UNAPPROVED_SESSION"),
                    "revoked/unapproved session leaked into embedding request"
                );
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
                let inputs = parsed["input"].as_array().cloned().unwrap_or_default();
                let data = inputs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        let text = val.as_str().unwrap_or("");
                        let vec = if text.contains("显存爆了")
                            || text.contains("CUDA out of memory")
                            || text.contains("batch_size=128")
                        {
                            unit_vec(0)
                        } else if text.contains("死锁")
                            || text.contains("deadlock")
                            || text.contains("lock ordering")
                            || text.contains("lock-free")
                        {
                            unit_vec(1)
                        } else if text.contains("eval_v2") || text.contains("non_comparable") {
                            unit_vec(2)
                        } else {
                            unit_vec(3)
                        };
                        serde_json::json!({"index": idx, "embedding": vec})
                    })
                    .collect::<Vec<_>>();
                (200u16, serde_json::json!({"data": data}).to_string())
            } else if path.ends_with("/rerank") {
                srv_counters.rerank_calls.fetch_add(1, Ordering::SeqCst);
                assert!(
                    !body.contains("FORBIDDEN_UNAPPROVED_SESSION"),
                    "revoked/unapproved session leaked into rerank request"
                );
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
                let query = parsed["query"].as_str().unwrap_or("");
                let docs = parsed["documents"].as_array().cloned().unwrap_or_default();
                let mut results = docs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        let text = val.as_str().unwrap_or("");
                        let score = if (query.contains("死锁") || query.contains("deadlock"))
                            && text.contains("canonical lock ordering")
                        {
                            0.99_f64
                        } else if (query.contains("死锁") || query.contains("deadlock"))
                            && text.contains("lock-free queue")
                        {
                            0.92_f64
                        } else if query.contains("显存爆了") && text.contains("CUDA out of memory")
                        {
                            0.98_f64
                        } else {
                            0.40 - (idx as f64) * 0.01
                        };
                        serde_json::json!({"index": idx, "relevance_score": score})
                    })
                    .collect::<Vec<_>>();
                results.sort_by(|a, b| {
                    b["relevance_score"]
                        .as_f64()
                        .unwrap()
                        .total_cmp(&a["relevance_score"].as_f64().unwrap())
                });
                (200u16, serde_json::json!({"results": results}).to_string())
            } else {
                (404u16, "{}".to_owned())
            };
            let reply = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = socket.write_all(reply.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    (port, counters, shutdown_tx)
}

fn runtime_snapshot(data_dir: &Path, config_hash: [u8; 32]) -> RuntimeSnapshot {
    evertrace_testkit::harness::runtime_snapshot_with_spool(data_dir, config_hash)
}

fn write_rollout_lines(path: &Path, lines: &[serde_json::Value]) {
    let mut text = String::new();
    for line in lines {
        text.push_str(&line.to_string());
        text.push('\n');
    }
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

fn msg_line(ts: &str, role: &str, text: &str) -> serde_json::Value {
    let event_type = if role == "user" {
        "user_message"
    } else {
        "agent_message"
    };
    serde_json::json!({
        "timestamp": ts,
        "type": "event_msg",
        "payload": {
            "type": event_type,
            "message": text
        }
    })
}

fn tool_output_line(ts: &str, output: &str) -> serde_json::Value {
    serde_json::json!({
        "timestamp": ts,
        "type": "response_item",
        "payload": {
            "type": "function_call_output",
            "call_id": "call-oom-1",
            "output": output
        }
    })
}

#[tokio::test]
async fn end_to_end_coding_and_autoresearch_six_decision_quality_criteria() {
    let temp = TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let workspace = temp.path().join("repo");
    let adapter = temp.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/11");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&dated).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Initialize a real git repository so SessionCatalogService resolves repo+worktree natively.
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&workspace)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "initial",
            ])
            .current_dir(&workspace)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap()
            .success()
    );
    let head = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&workspace)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(workspace.to_str().unwrap()).unwrap()
        ),
    )
    .unwrap();

    let session_a = "019d0000-0000-7000-8000-0000000003e1";
    let session_b = "019d0000-0000-7000-8000-0000000003e2";
    let session_revoked = "019d0000-0000-7000-8000-0000000003e3";

    // Build >6 KiB OOM tool output whose tail carries the exact CUDA OOM error (Criterion 3).
    let long_oom_log = format!(
        "Starting train.py batch_size=128 {} {OOM_TAIL_MARKER} — scoreless crash, no valid val_bpb",
        "step_warmup_progress_padding_0123456789 ".repeat(160)
    );
    assert!(long_oom_log.len() > 6_000);

    let transcript_a = dated.join(format!("rollout-2026-09-11T00-00-00-{session_a}.jsonl"));
    write_rollout_lines(
        &transcript_a,
        &[
            serde_json::json!({
                "timestamp": "2026-09-11T00:00:00Z",
                "type": "session_meta",
                "payload": {"id": session_a, "session_id": session_a, "cwd": workspace, "git": {"commit_hash": head}}
            }),
            msg_line(
                "2026-09-11T00:00:01Z",
                "user",
                "Reproduce mutex deadlock in crates/store/src/lock.rs and test a lock-free queue.",
            ),
            msg_line(
                "2026-09-11T00:00:02Z",
                "assistant",
                "Tried lock-free queue in crates/store/src/lock.rs; cargo test lock_race failed, reverted.",
            ),
            msg_line(
                "2026-09-11T00:00:03Z",
                "user",
                "Switch to canonical lock ordering (lock_a before lock_b) and draft scripts/bench_helper.py.",
            ),
            msg_line(
                "2026-09-11T00:00:04Z",
                "assistant",
                "Canonical lock ordering passed cargo test lock_order (verified-passing). scripts/bench_helper.py written-untested.",
            ),
            msg_line(
                "2026-09-11T00:00:05Z",
                "user",
                "Run autoresearch exp1: lr=1e-3 on eval_v1 and batch_size=128 throughput test.",
            ),
            tool_output_line("2026-09-11T00:00:06Z", &long_oom_log),
            msg_line(
                "2026-09-11T00:00:07Z",
                "assistant",
                &format!(
                    "lr=1e-3 degraded val_bpb from 1.210 to 1.265 on eval_v1; batch_size=128 crashed with scoreless OOM.\n{long_oom_log}"
                ),
            ),
            msg_line(
                "2026-09-11T00:00:08Z",
                "user",
                "Try lr=3e-4 cosine warmup on eval_v1 and compare against eval_v2 run (1.120).",
            ),
            msg_line(
                "2026-09-11T00:00:09Z",
                "assistant",
                "lr=3e-4 cosine warmup improved eval_v1 val_bpb 1.210 -> 1.178. eval_v2 changed dataset/eval protocol so not directly comparable.",
            ),
        ],
    );

    let transcript_b = dated.join(format!("rollout-2026-09-11T00-00-00-{session_b}.jsonl"));
    write_rollout_lines(
        &transcript_b,
        &[
            serde_json::json!({
                "timestamp": "2026-09-11T00:00:00Z",
                "type": "session_meta",
                "payload": {"id": session_b, "session_id": session_b, "cwd": workspace, "git": {"commit_hash": head}}
            }),
            msg_line(
                "2026-09-11T00:00:01Z",
                "user",
                "New session B: check prior GPU memory and lock history in this repository.",
            ),
            msg_line(
                "2026-09-11T00:00:02Z",
                "assistant",
                "Ready to query EverTrace memory for prior episodes.",
            ),
        ],
    );

    let transcript_revoked = dated.join(format!(
        "rollout-2026-09-11T00-20-00-{session_revoked}.jsonl"
    ));
    write_rollout_lines(
        &transcript_revoked,
        &[
            serde_json::json!({
                "timestamp": "2026-09-11T00:20:00Z",
                "type": "session_meta",
                "payload": {"id": session_revoked, "session_id": session_revoked, "cwd": workspace, "git": {"commit_hash": head}}
            }),
            msg_line(
                "2026-09-11T00:20:01Z",
                "user",
                "FORBIDDEN_UNAPPROVED_SESSION CUDA out of memory canonical lock ordering",
            ),
        ],
    );

    let (port, counters, shutdown_stub) =
        spawn_unified_stub(session_a.to_owned(), session_revoked.to_owned()).await;
    let base_url = ValidatedBaseUrl::parse(&format!("http://localhost:{port}/v1")).unwrap();
    let llm_cfg = LlmConfig {
        enabled: true,
        base_url: base_url.clone(),
        api_key_env: "PATH".into(),
        timeout: DurationValue::from_seconds(5).unwrap(),
        ..Default::default()
    };
    let embed_cfg = EmbeddingConfig {
        enabled: true,
        base_url: base_url.clone(),
        model: "mock-embed-v1".into(),
        api_key_env: "PATH".into(),
        dimensions: DIMS as u32,
        timeout: DurationValue::from_seconds(5).unwrap(),
        batch_size: 16,
        daily_call_budget: 100,
        ..Default::default()
    };
    let rerank_cfg = RerankConfig {
        enabled: true,
        base_url,
        model: "mock-rerank-v1".into(),
        api_key_env: "PATH".into(),
        timeout: DurationValue::from_seconds(5).unwrap(),
        top_n: 8,
        ..Default::default()
    };
    let search_cfg = SearchConfig {
        fast_candidate_limit: 4,
        deep_candidate_limit: 6,
        deep_max_rounds: 2,
        ..Default::default()
    };
    let seg_cfg = SessionSegmentationConfig {
        batch_messages: 4,
        quiet_window: DurationValue::from_seconds(60).unwrap(),
        max_buffer_messages: 16,
    };

    let mut cfg_file = EffectiveConfig::default().config().clone();
    cfg_file.llm = llm_cfg.clone();
    cfg_file.embedding = embed_cfg.clone();
    cfg_file.rerank = rerank_cfg;
    cfg_file.search = search_cfg;
    cfg_file.segmentation = seg_cfg.clone();
    let effective = EffectiveConfig::new(cfg_file).unwrap();
    let config_hash = effective.hash();

    let runtime = runtime_snapshot(&data_dir, config_hash);
    let key = DeviceKeyStore::new(&runtime.device_key_dir)
        .load_or_create()
        .unwrap();
    let writer = open_writer(&data_dir).await.unwrap();
    let (handle, writer_task) = spawn_writer(writer, 64).unwrap();

    let observed_report =
        observe_session_catalog_report(transcript_a.to_str(), session_a, "phase3-e2e", None)
            .unwrap();
    let report = Arc::new(RwLock::new(Some(observed_report.clone())));

    let source_a = format!("session-rollout:{session_a}:{session_a}");
    let source_b = format!("session-rollout:{session_b}:{session_b}");
    let observed_at_us = 1_789_084_800_000_000_i64;
    let evidence_sources = [source_a.clone(), source_b.clone()];
    let evidence = evertrace_engine::repository::probe_repository(
        &workspace,
        evertrace_engine::repository::HostTrustDecision::Trusted,
        &evidence_sources,
        observed_at_us,
        &evertrace_engine::repository::ProbeLimits::default(),
        &[],
        &[],
    )
    .unwrap();
    let repositories = evertrace_store::repository::RepositoryCurrentView::default();
    let registration = evertrace_engine::repository::resolve_repository(
        &evertrace_engine::repository::RepositoryResolveInput {
            view: &repositories,
            evidence: &evidence,
            derived_from_hint: None,
        },
    )
    .unwrap();
    handle
        .commit(
            registration
                .journal_command(observed_at_us, config_hash, "phase3-e2e")
                .unwrap()
                .unwrap(),
            observed_at_us,
        )
        .await
        .unwrap();

    let catalog = SessionCatalogService::new(handle.clone(), config_hash);
    assert_eq!(catalog.refresh(&observed_report).await.unwrap(), 3);
    let repo_id = handle
        .session_import_context(&source_a)
        .await
        .unwrap()
        .unwrap()
        .current
        .metadata
        .resolved_repository_instance_id
        .unwrap();

    // Approve session_a and session_b; explicitly Exclude session_revoked (Criterion 6).
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), config_hash);
    for sid in [session_a, session_b] {
        assert_eq!(
            admin
                .handle(
                    RequestId::new_v7(),
                    sid,
                    SessionImportAdminAction::QueueImport,
                    observed_at_us + 1,
                )
                .await
                .unwrap(),
            SessionImportAdminOutcome::Queued
        );
    }
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                session_revoked,
                SessionImportAdminAction::QueueImport,
                observed_at_us + 2,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                session_revoked,
                SessionImportAdminAction::RevokeAccess,
                observed_at_us + 3,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Revoked
    );

    let worker =
        SessionImportWorker::new(handle.clone(), runtime.clone(), Arc::clone(&report)).unwrap();
    let dreaming = DreamingConfig {
        idle_after: DurationValue::from_seconds(1).unwrap(),
        max_llm_tasks_per_run: 8,
        ..Default::default()
    };

    // Drive real BackgroundScheduler: session_import_v1 -> session segmentation -> synthesis -> Zvec backfill.
    let scheduler = BackgroundScheduler::new(
        handle.clone(),
        catalog,
        worker,
        Arc::clone(&report),
        runtime.clone(),
        SynthesisPlanner::new(llm_cfg),
        dreaming,
    )
    .with_segmentation(seg_cfg)
    .with_embedding(embed_cfg);

    // Phase A: complete queued session imports and initial segmentation.
    for tick in 0..24 {
        let progress = scheduler.run_once().await.unwrap_or_else(|err| {
            panic!(
                "run_once(import) failed on tick {tick}: {err:?} (boundary={}, synthesis={}, embed={})",
                counters.boundary_calls.load(Ordering::SeqCst),
                counters.synthesis_calls.load(Ordering::SeqCst),
                counters.embed_calls.load(Ordering::SeqCst),
            )
        });
        if progress.completed == 0 && !progress.retryable {
            break;
        }
    }
    // Cross the 1s idle_after threshold so Dreaming/Synthesis lane drains all episode digests and Zvec.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    for tick in 0..32 {
        let progress = scheduler.run_once().await.unwrap_or_else(|err| {
            panic!(
                "run_once(synthesis) failed on tick {tick}: {err:?} (boundary={}, synthesis={}, embed={})",
                counters.boundary_calls.load(Ordering::SeqCst),
                counters.synthesis_calls.load(Ordering::SeqCst),
                counters.embed_calls.load(Ordering::SeqCst),
            )
        });
        if progress.completed == 0 && !progress.retryable {
            break;
        }
    }

    // -------------------------------------------------------------------------
    // CRITERION 1: SessionEpisodes timeline + strict 1:1 session_id isolation
    // -------------------------------------------------------------------------
    let MetadataReadOutcome::Page(batch) = EngineService::read_metadata_batch(
        handle.clone(),
        Box::new(MetadataBatchQuery {
            expected_frontier: None,
            expected_data_identity: None,
            items: vec![
                MetadataReadQuery::SessionEpisodes {
                    session_id: session_a.to_owned(),
                    source_instance_id: Some(source_a.clone()),
                    limit: 20,
                    after: None,
                    descending: false,
                },
                MetadataReadQuery::SessionEpisodes {
                    session_id: session_b.to_owned(),
                    source_instance_id: Some(source_b.clone()),
                    limit: 20,
                    after: None,
                    descending: false,
                },
                MetadataReadQuery::SessionEpisodes {
                    session_id: session_revoked.to_owned(),
                    source_instance_id: None,
                    limit: 20,
                    after: None,
                    descending: false,
                },
            ],
        }),
        config_hash,
        &effective.config().llm,
        Arc::clone(&report),
    )
    .await
    .unwrap() else {
        panic!("expected MetadataReadOutcome::Page");
    };

    let extract_episodes = |item: &MetadataReadPage| match item {
        MetadataReadPage::SessionEpisodes { page } => page.episodes.clone(),
        other => panic!("unexpected SessionEpisodes page: {other:?}"),
    };
    let eps_a = extract_episodes(&batch.items[0]);
    let eps_b = extract_episodes(&batch.items[1]);
    let eps_revoked = extract_episodes(&batch.items[2]);

    assert_eq!(
        eps_a.len(),
        4,
        "session_a must auto-segment into 4 episodes: {eps_a:?}"
    );
    let ctx_b = handle.session_import_context(&source_b).await.unwrap();
    assert_eq!(
        eps_b.len(),
        1,
        "session_b must have 1 episode (boundary={}, synthesis={}, embed={}, ctx_b={:?}): {eps_b:?}",
        counters.boundary_calls.load(Ordering::SeqCst),
        counters.synthesis_calls.load(Ordering::SeqCst),
        counters.embed_calls.load(Ordering::SeqCst),
        ctx_b.map(|c| (
            c.current.body_state,
            c.current.metadata.resolved_repository_instance_id,
            c.watermark
        )),
    );
    assert!(
        eps_revoked.is_empty(),
        "excluded/revoked session must never get episodes"
    );
    for (idx, ep) in eps_a.iter().enumerate() {
        assert!(
            !ep.digests.is_empty(),
            "episode {idx} ({}) missing SemanticDigest (synthesis={}, boundary={}, embed={})",
            ep.phase_label,
            counters.synthesis_calls.load(Ordering::SeqCst),
            counters.boundary_calls.load(Ordering::SeqCst),
            counters.embed_calls.load(Ordering::SeqCst),
        );
    }
    let projected = handle.project().await.unwrap();
    let mut tasks_a = std::collections::BTreeSet::new();
    let mut streams_a = std::collections::BTreeSet::new();
    let mut tasks_b = std::collections::BTreeSet::new();
    let mut streams_b = std::collections::BTreeSet::new();
    for row in &projected.rows {
        if let Some(JournalPayload::WorkEpisodeRecorded(ep)) = row
            .payload_json
            .as_deref()
            .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
        {
            if ep.session_ids.iter().any(|sid| sid == session_a) {
                tasks_a.insert(ep.task_id);
                streams_a.insert(ep.workstream_id);
            }
            if ep.session_ids.iter().any(|sid| sid == session_b) {
                tasks_b.insert(ep.task_id);
                streams_b.insert(ep.workstream_id);
            }
        }
    }
    assert_eq!(
        tasks_a.len(),
        1,
        "session_a must own exactly 1 provisional Task"
    );
    assert_eq!(
        streams_a.len(),
        1,
        "session_a must own exactly 1 provisional Workstream"
    );
    assert_eq!(
        tasks_b.len(),
        1,
        "session_b must own exactly 1 provisional Task"
    );
    assert_eq!(
        streams_b.len(),
        1,
        "session_b must own exactly 1 provisional Workstream"
    );
    assert!(
        tasks_a.is_disjoint(&tasks_b),
        "session_a and session_b must maintain strictly isolated 1:1 Task ids"
    );
    assert!(
        streams_a.is_disjoint(&streams_b),
        "session_a and session_b must maintain strictly isolated 1:1 Workstream ids"
    );

    // -------------------------------------------------------------------------
    // CRITERION 3 (4 KiB tail preservation) & CRITERION 4 (non-comparable honesty)
    // -------------------------------------------------------------------------
    assert!(
        counters.tail_preserved_in_synthesis.load(Ordering::SeqCst),
        "4 KiB head+tail truncation must preserve >6 KiB OOM tail marker in synthesis input"
    );
    let ep3_digest = &eps_a[2].digests[0];
    assert!(
        ep3_digest
            .failed_routes
            .iter()
            .any(|d| d.value.contains("scoreless CUDA out of memory")),
        "ep3 must distinguish scoreless OOM crash in failed_routes: {ep3_digest:?}"
    );
    assert!(
        ep3_digest
            .outcome_delta
            .iter()
            .any(|d| d.value.contains("measured degradation") && d.value.contains("1.265")),
        "ep3 must distinguish measured degradation: {ep3_digest:?}"
    );
    let ep4_digest = &eps_a[3].digests[0];
    assert!(
        ep4_digest
            .omissions
            .iter()
            .any(|o| o.category == "non_comparable_baseline" && o.reason.contains("eval_v2")),
        "ep4 must honestly disclose non-comparable eval_v2 protocol shift: {ep4_digest:?}"
    );
    let ep4_json = serde_json::to_string(ep4_digest).unwrap();
    assert!(
        !ep4_json.contains('%'),
        "ep4 must not fabricate percentage improvements across non-comparable baselines: {ep4_json}"
    );

    // -------------------------------------------------------------------------
    // CRITERION 2 & CRITERION 5: Cross-session & cross-lingual Fast + Deep recall
    // -------------------------------------------------------------------------
    let mcp_base = McpActionService::open(
        McpBindingAuthority::new(key),
        &data_dir,
        handle.clone(),
        runtime.clone(),
    )
    .await
    .unwrap()
    .with_session_report(Arc::clone(&report));
    let mcp = mcp_base.for_config(&effective).unwrap();

    // Fast mode Chinese cross-lingual query ("显存爆了") -> recalls English CUDA OOM failed route!
    let fast_oom = mcp
        .handle(
            "conn-session-b",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_id.to_string(),
                input: "显存爆了".into(),
                refs: Vec::new(),
                client_cwd: workspace.display().to_string(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        fast_oom.status,
        McpServiceStatus::Ok | McpServiceStatus::Partial
    ));
    assert!(
        fast_oom.items.iter().any(|item| {
            item.text
                .as_deref()
                .is_some_and(|t| t.contains("CUDA out of memory") || t.contains("OOM"))
        }),
        "cross-lingual Fast search must recall session_a CUDA OOM episode/digest: {:?}",
        fast_oom.items
    );

    // Deep mode Chinese cross-session query ("上次那个死锁怎么修的; filter mode=deep") ->
    // triggers Round-1 -> LLM sufficiency rewrite -> Round-2 FTS5+Zvec -> post-gate Rerank!
    let deep_before = counters.deep_rewrite_calls.load(Ordering::SeqCst);
    let deep_deadlock = mcp
        .handle(
            "conn-session-b",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_id.to_string(),
                input: "上次那个死锁怎么修的; filter mode=deep".into(),
                refs: Vec::new(),
                client_cwd: workspace.display().to_string(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        deep_deadlock.status,
        McpServiceStatus::Ok | McpServiceStatus::Partial
    ));
    assert!(
        counters.deep_rewrite_calls.load(Ordering::SeqCst) > deep_before,
        "deep mode must invoke LLM sufficiency + rewrite step"
    );
    assert!(
        counters.rerank_calls.load(Ordering::SeqCst) > 0,
        "post-gate rerank must run on authorized candidates"
    );
    let deep_summaries = deep_deadlock
        .items
        .iter()
        .filter_map(|item| item.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        deep_summaries.contains("canonical lock ordering")
            && deep_summaries.contains("verified-passing"),
        "deep search must recall verified-passing canonical lock ordering fix (Criterion 2 & 5): {deep_summaries}"
    );
    assert!(
        deep_summaries.contains("written-untested"),
        "deep search must preserve written-untested distinction for bench_helper.py (Criterion 2): {deep_summaries}"
    );
    assert!(
        deep_summaries.contains("reverted") && deep_summaries.contains("lock-free queue"),
        "deep search must recall reverted lock-free queue failed route (Criterion 2 & 5): {deep_summaries}"
    );

    // -------------------------------------------------------------------------
    // CRITERION 6A: Silent fallback when LLM + Embedding + Rerank all return 500
    // -------------------------------------------------------------------------
    counters.fail_all.store(true, Ordering::SeqCst);
    let fallback_deep = mcp
        .handle(
            "conn-session-b",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_id.to_string(),
                input: "canonical lock ordering; filter mode=deep".into(),
                refs: Vec::new(),
                client_cwd: workspace.display().to_string(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        fallback_deep.status,
        McpServiceStatus::Ok | McpServiceStatus::Partial
    ));
    assert!(
        fallback_deep.items.iter().any(|item| {
            item.text
                .as_deref()
                .is_some_and(|t| t.contains("canonical lock ordering"))
        }),
        "Deep mode must silently fall back to FTS5 when LLM/Embedding/Rerank all return 500: {:?}",
        fallback_deep.items
    );

    // -------------------------------------------------------------------------
    // CRITERION 6B: Repository hard-purge leaves ZERO residual in SQLite + Zvec
    // -------------------------------------------------------------------------
    let search_index = SearchIndex::open_with_read_handle(&data_dir, handle.read_handle())
        .await
        .unwrap();
    let rows_before_purge = search_index.all().await.unwrap();
    let repo_row_ids = rows_before_purge
        .iter()
        .filter(|row| row.repository_id.as_deref() == Some(repo_id.to_string().as_str()))
        .map(|row| row.row_id.clone())
        .collect::<Vec<_>>();
    assert!(!repo_row_ids.is_empty());
    let hashes_before = handle
        .existing_vector_hashes(repo_row_ids.clone())
        .await
        .unwrap();
    assert!(
        !hashes_before.is_empty(),
        "approved session episodes/digests must be backfilled in Zvec before purge"
    );

    let zvec_dir = vector_index_path(&data_dir.join("store"));
    assert!(
        zvec_dir.exists(),
        "Zvec directory must exist on disk after background embedding backfill"
    );

    let gov = HumanGovernanceService::new(handle.clone(), config_hash)
        .with_session_report(Arc::clone(&report));
    let before_snap = handle.project().await.unwrap();
    let preview = repository_scope_purge_preview(&before_snap, repo_id, 1).unwrap();
    assert!(matches!(
        gov.purge_repository(
            RequestId::new_v7(),
            before_snap.frontier,
            repo_id,
            &repo_id.to_string(),
            1,
            preview.deletion_generation,
        )
        .await
        .unwrap(),
        HumanActionOutcome::Applied { .. }
    ));

    let purges = ScopePurgeCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert!(
        purges.events.contains_key(&repo_id),
        "repository scope purge must be recorded"
    );
    let rows_after_purge = search_index.all().await.unwrap();
    assert!(
        !rows_after_purge
            .iter()
            .any(|row| row.repository_id.as_deref() == Some(repo_id.to_string().as_str())),
        "SQLite search projection must retain 0 purged repository rows"
    );
    let hashes_after = handle
        .existing_vector_hashes(repo_row_ids.clone())
        .await
        .unwrap();
    assert!(
        hashes_after.is_empty(),
        "live Zvec index must retain 0 purged repository vectors: {hashes_after:?}"
    );
    let snap_after = handle.project().await.unwrap();
    assert!(
        !snap_after.rows.iter().any(|row| {
            matches!(
                row.payload_json
                    .as_deref()
                    .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok()),
                Some(JournalPayload::WorkEpisodeRecorded(ep))
                    if ep.session_ids.iter().any(|sid| sid == session_revoked)
            )
        }),
        "excluded/revoked session must never exist in work_episodes"
    );

    let _ = shutdown_stub.send(());
    drop((mcp, mcp_base, gov, scheduler, search_index));
    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();

    // Offline check confirms 0 purged vectors persisted on disk (either wiped clean or 0 matching hits).
    if zvec_dir.exists() {
        let offline = ZvecVectorIndex::open_read_only(&zvec_dir).unwrap();
        let model = offline.model().unwrap_or("").to_owned();
        let offline_hits = offline.search(&model, &unit_vec(0), None, 16).unwrap();
        assert!(
            !offline_hits
                .iter()
                .any(|hit| repo_row_ids.contains(&hit.row_id)),
            "offline Zvec reopen must retain 0 purged repository vectors: {offline_hits:?}"
        );
    }
}
