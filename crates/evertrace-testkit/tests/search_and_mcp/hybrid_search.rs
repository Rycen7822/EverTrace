use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use evertrace_capture::{CaptureRecordInput, CaptureRuntime, DeviceKeyStore, RuntimeSnapshot};
use evertrace_domain::{
    config::{DurationValue, EffectiveConfig, ValidatedBaseUrl},
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
        HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceInstanceId,
        SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole,
        source_observation_id,
    },
    ids::{CommandId, RepositoryId, RequestId, TaskId},
    query::{
        FacetParseStatus, HumanSearchQuery, LifecycleBoundary, MemoryScopeSelection, Polarity,
        QuantityConstraint, QueryFacetSet, StatementRole, TemporalMode,
    },
    repository::{FilesystemIdentity, GitObjectFormat, PathObservation, RepositoryInstance},
    revision::RevisionId,
    semantic::{
        ApplicabilityExpr, AtomDraft, AtomKind, AtomProvenance, AtomScope, AtomValue,
        ConstraintExpr, ConstraintField, EpistemicStatus, SemanticQualifier, ValidityInterval,
    },
    work::{Task, TaskIdentityConfidence, TaskLifecycle, TaskScopeMembership},
};
use evertrace_engine::{
    EvidenceIngestor, HumanGovernanceService, McpActionService, McpBindingAuthority,
    McpServiceAction, McpServiceRequest, McpServiceStatus, open_writer,
    semantic::{AtomAuthorityBasis, AtomMaterialization, materialize_atom},
    spawn_writer,
    work::{WorkCommandContext, task::create_task},
};
use evertrace_store::{JournalCommand, JournalEventDraft, JournalPayload, SearchIndex};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn runtime_snapshot(data_dir: &Path) -> RuntimeSnapshot {
    evertrace_testkit::harness::runtime_snapshot(data_dir, [0x3d; 32])
}

fn repository(id: RepositoryId, path: &str, inode: u64) -> RepositoryInstance {
    RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id: id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: path.into(),
        path_history: vec![PathObservation {
            path: path.into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["repo-evidence".into()],
        }],
        git_common_dir_path: Some(format!("{path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity { device: 1, inode }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repo-identity".into()],
        recorded_at_us: 1,
    }
}

fn task(id: TaskId, repository_id: RepositoryId) -> Task {
    Task {
        task_id: id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec!["request:3d".into()],
        canonical_goal: "hybrid retrieval task".into(),
        scope_memberships: vec![TaskScopeMembership {
            repository_instance_id: Some(repository_id),
            worktree_instance_ids: Vec::new(),
        }],
        identity_confidence: TaskIdentityConfidence::Explicit,
        lifecycle: TaskLifecycle::Active,
        continuation_of_task_id: None,
        split_from_task_id: None,
        split_into_task_ids: Vec::new(),
        merged_from_task_ids: Vec::new(),
        merged_into_task_id: None,
        created_at_us: 1,
        closed_at_us: None,
        source_watermark: 1,
    }
}

fn empty_facets(selection: MemoryScopeSelection, limit: u8) -> QueryFacetSet {
    QueryFacetSet {
        object_kind: None,
        record_states: None,
        capture_completeness: None,
        statement_role: StatementRole::Unknown,
        parse_status: FacetParseStatus::Complete,
        target_anchors: Vec::new(),
        exact_identifiers: Vec::new(),
        condition_literals: Vec::new(),
        relation_requirements: Vec::new(),
        polarity: Polarity::Positive,
        explicit_exclusions: Vec::new(),
        temporal_mode: TemporalMode::Current,
        temporal_qualifiers: Vec::new(),
        quantity_constraints: vec![QuantityConstraint::ResultLimit {
            limit: u32::from(limit),
        }],
        scope_boundary: selection.boundary(),
        source_boundary: None,
        answer_shape: None,
        lifecycle_boundary: LifecycleBoundary::Active,
    }
}

fn capture_input(
    record: &str,
    sequence: u64,
    repository_id: RepositoryId,
    text: &str,
    unapproved_session: bool,
) -> CaptureRecordInput {
    CaptureRecordInput {
        source_local_evidence: None,
        spool_record_id: Some(format!("3d-{record}")),
        source_observation_id_hint: None,
        source_instance_id: if unapproved_session {
            "session-rollout:019d0000-0000-7000-8000-0000000003d9:019d0000-0000-7000-8000-0000000003d9".into()
        } else {
            "source-3d".into()
        },
        source_revision: "revision-3d".into(),
        source_record_identity: Some(if unapproved_session {
            format!("bytes:0-{sequence}")
        } else {
            record.into()
        }),
        identity_strength: Some(IdentityStrength::StableNative),
        source_kind: if unapproved_session {
            EvidenceSourceKind::CodexSessionJsonl
        } else {
            EvidenceSourceKind::CodexHook
        },
        identity_domain: if unapproved_session {
            "codex-session-jsonl-v1".into()
        } else {
            "codex-hook-v1".into()
        },
        source_ref: if unapproved_session {
            "session-rollout:019d0000-0000-7000-8000-0000000003d9:019d0000-0000-7000-8000-0000000003d9".into()
        } else {
            "source-3d".into()
        },
        session_ref: if unapproved_session {
            "019d0000-0000-7000-8000-0000000003d9".into()
        } else {
            "session-3d".into()
        },
        turn_ref: Some(format!("turn-{sequence}")),
        tool_ref: None,
        source_sequence: sequence,
        source_sequence_origin: Some(1),
        task_id: None,
        repository_instance_id: Some(repository_id.to_string()),
        worktree_instance_id: None,
        source_byte_range: unapproved_session.then_some(
            evertrace_domain::evidence::EvidenceByteRange {
                start: 0,
                end: sequence,
            },
        ),
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: None,
        observation_role: if unapproved_session {
            ObservationRole::Message
        } else {
            ObservationRole::Result
        },
        correlation: HostCorrelationEvidence {
            occurrence_schema_version: 1,
            host_instance_id: None,
            host_trace_lineage_id: None,
            host_lane_key: None,
            canonical_event_family: None,
            native_request_id: None,
            physical_execution_ordinal: None,
            pairing_role: if unapproved_session {
                ObservationRole::Message
            } else {
                ObservationRole::Result
            },
            field_provenance: Vec::new(),
            adapter_manifest_ref: "adapter-3d".into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
        lifecycle: None,
        unsupported_record_classification: None,
        source_role: SourceRole::User,
        content_trust: ContentTrust::UserStatement,
        capture_completeness: CaptureCompleteness::Complete,
        surface_eligible: true,
        adapter_revision: 1,
        adapter_manifest_ref: "adapter-3d".into(),
        eligible_event_manifest_ref: "eligible-3d".into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        event_time_us: Some(i64::try_from(sequence).unwrap()),
        event_time_provenance: None,
        raw_payload: text.as_bytes().to_vec(),
    }
}

fn atom_command(
    source_instance: &str,
    record: &str,
    text: &str,
    scope: AtomScope,
    occurred_at_us: i64,
) -> (JournalCommand, RevisionId) {
    let observation = source_observation_id(
        &SourceInstanceId::parse(source_instance).unwrap(),
        &SourceRevision::parse("revision-3d").unwrap(),
        &SourceRecordIdentity::parse(record).unwrap(),
    )
    .unwrap();
    let atom = materialize_atom(
        AtomMaterialization {
            draft: AtomDraft {
                kind: AtomKind::Claim,
                epistemic_status: EpistemicStatus::Unverified,
                value: AtomValue {
                    text: text.into(),
                    subject: "gpu training".into(),
                    predicate: "notes".into(),
                    object: None,
                    qualifiers: vec![SemanticQualifier {
                        name: "suite".into(),
                        value: "3d".into(),
                    }],
                    critical_revision_refs: Vec::new(),
                },
                scope,
                applicability_expr: ApplicabilityExpr::Constraint(ConstraintExpr::Exists {
                    field: ConstraintField::Phase,
                }),
                future_cue_lifecycle_exprs: None,
                validity_interval: ValidityInterval {
                    valid_from_us: 1,
                    valid_until_us: None,
                },
                provenance: vec![AtomProvenance::AgentClaimed],
                source_observation_refs: vec![observation],
                evidence_refs: vec![observation.to_string()],
                supersedes_revision_refs: Vec::new(),
                supports_revision_refs: Vec::new(),
                contradicts_revision_refs: Vec::new(),
            },
            authority_basis: AtomAuthorityBasis::AgentInferred,
            accepted_proposal_id: None,
            accepted_proposal_revision_id: None,
            created_at_us: occurred_at_us,
        },
        None,
    )
    .unwrap();
    let revision = atom.revision_id;
    (
        JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                occurred_at_us,
                [0x3d; 32],
                "s3d-test-v1",
                JournalPayload::AtomRecorded(Box::new(atom)),
            )],
        )
        .unwrap(),
        revision,
    )
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> (String, String) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = socket.read(&mut buf).await.unwrap();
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

const TEST_DIMS: usize = 64;

fn unit_vec(axis: usize) -> Vec<f32> {
    let mut v = vec![0.0_f32; TEST_DIMS];
    v[axis] = 1.0;
    v
}

async fn spawn_hybrid_stub(
    fail_all: bool,
) -> (
    u16,
    Arc<Mutex<Vec<String>>>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let rerank_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&rerank_bodies);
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
            let (status, resp_body) = if fail_all {
                (500u16, r#"{"error":"simulated_outage"}"#.to_owned())
            } else if path.ends_with("/embeddings") {
                let parsed: serde_json::Value =
                    serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                let inputs = parsed["input"].as_array().cloned().unwrap_or_default();
                let data = inputs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        let text = val.as_str().unwrap_or_default();
                        let vec = if text.contains("显存爆了")
                            || text.contains("CUDA out of memory")
                        {
                            unit_vec(0)
                        } else {
                            unit_vec(1)
                        };
                        serde_json::json!({"index": idx, "embedding": vec})
                    })
                    .collect::<Vec<_>>();
                (200u16, serde_json::json!({"data": data}).to_string())
            } else if path.ends_with("/rerank") {
                captured.lock().unwrap().push(body.clone());
                let parsed: serde_json::Value =
                    serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                let docs = parsed["documents"].as_array().cloned().unwrap_or_default();
                // Rank doc containing "WINNER_RERANK_SIGNAL" strictly highest.
                let mut results = docs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        let text = val.as_str().unwrap_or_default();
                        let score = if text.contains("WINNER_RERANK_SIGNAL") {
                            0.99_f64
                        } else {
                            0.50 - (idx as f64) * 0.01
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
    (port, rerank_bodies, shutdown_tx)
}

fn hybrid_config(port: u16, fast_limit: u8, rerank_enabled: bool) -> EffectiveConfig {
    let mut cfg = EffectiveConfig::default().config().clone();
    let base = ValidatedBaseUrl::parse(&format!("http://localhost:{port}/v1")).unwrap();
    cfg.embedding.enabled = true;
    cfg.embedding.base_url = base.clone();
    cfg.embedding.api_key_env = "PATH".into();
    cfg.embedding.dimensions = TEST_DIMS as u32;
    cfg.embedding.timeout = DurationValue::from_seconds(2).unwrap();
    cfg.rerank.enabled = rerank_enabled;
    cfg.rerank.base_url = base;
    cfg.rerank.api_key_env = "PATH".into();
    cfg.rerank.top_n = 8;
    cfg.rerank.timeout = DurationValue::from_seconds(2).unwrap();
    cfg.search.fast_candidate_limit = fast_limit;
    EffectiveConfig::new(cfg).unwrap()
}

#[tokio::test]
async fn hybrid_cross_lingual_zvec_post_gate_rerank_limits_and_silent_fallback() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let repo_ok_path = temp.path().join("repo-ok").display().to_string();
    let repo_denied_path = temp.path().join("repo-denied").display().to_string();
    std::fs::create_dir(&repo_ok_path).unwrap();
    std::fs::create_dir(&repo_denied_path).unwrap();

    let adapter = temp.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/10");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-0000000003d1";
    let transcript = dated.join(format!("rollout-2026-09-10T00-00-00-{session}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal":0,"timestamp":"2026-09-10T00:00:00Z","type":"session_meta",
                "payload":{"id":session,"session_id":session,"cwd":repo_ok_path,
                "originator":"codex_cli_rs","model_provider":"test","git":null}
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n[projects.{}]\ntrust_level = \"untrusted\"\n",
            serde_json::to_string(&repo_ok_path).unwrap(),
            serde_json::to_string(&repo_denied_path).unwrap()
        ),
    )
    .unwrap();
    let report = evertrace_engine::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "tool",
        None,
    )
    .unwrap();

    let runtime = runtime_snapshot(&data_dir);
    let key = DeviceKeyStore::new(&runtime.device_key_dir)
        .load_or_create()
        .unwrap();
    let writer = open_writer(&data_dir).await.unwrap();
    let (handle, writer_task) = spawn_writer(writer, 16).unwrap();

    let repo_ok = RepositoryId::new_v7();
    let repo_denied = RepositoryId::new_v7();
    let task_ok = TaskId::new_v7();
    for (seq, payload) in [
        (
            1,
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                repo_ok,
                &repo_ok_path,
                1,
            ))),
        ),
        (
            2,
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                repo_denied,
                &repo_denied_path,
                2,
            ))),
        ),
    ] {
        handle
            .commit(
                JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(seq, [0x3d; 32], "s3d", payload)],
                )
                .unwrap(),
                seq,
            )
            .await
            .unwrap();
    }
    handle
        .commit(
            create_task(
                WorkCommandContext {
                    command_id: CommandId::new_v7(),
                    occurred_at_us: 3,
                    effective_config_hash: [0x3d; 32],
                    algorithm_revision: "s3d",
                },
                task(task_ok, repo_ok),
            )
            .unwrap(),
            3,
        )
        .await
        .unwrap();

    // Capture 6 source observations (5 authorized + 1 in disabled repo).
    let records = [
        ("oom", repo_ok, "CUDA out of memory during batch_size=64"),
        ("tune-1", repo_ok, "gpu memory tuning baseline batch 32"),
        ("tune-2", repo_ok, "gpu memory tuning checkpoint grad"),
        ("tune-3", repo_ok, "gpu memory tuning fp16 cast"),
        (
            "tune-4",
            repo_ok,
            "gpu memory tuning WINNER_RERANK_SIGNAL batch 16 passes",
        ),
        (
            "denied",
            repo_ok,
            "gpu memory tuning SECRET_FORBIDDEN_ROW CUDA out of memory",
        ),
    ];
    let mut capture = CaptureRuntime::open(runtime.clone()).unwrap();
    for (idx, (rec, repo, text)) in records.iter().enumerate() {
        let unapproved = *rec == "denied";
        let seq = if unapproved { 1 } else { (idx + 1) as u64 };
        capture
            .capture(capture_input(rec, seq, *repo, text, unapproved))
            .unwrap();
    }
    drop(capture);
    assert_eq!(
        EvidenceIngestor::new(runtime.clone(), handle.clone(), [0x3d; 32], "s3d")
            .unwrap()
            .drain_once()
            .await
            .unwrap()
            .committed_frames,
        6
    );

    let mut rev_by_rec = std::collections::BTreeMap::new();
    let mut seq = 10i64;
    for (rec, _repo, text) in records {
        if rec == "denied" {
            continue;
        }
        let scope = AtomScope::Repository {
            repository_instance_id: repo_ok,
        };
        let (cmd, rev) = atom_command("source-3d", rec, text, scope, seq);
        handle.commit(cmd, seq).await.unwrap();
        rev_by_rec.insert(rec, rev);
        seq += 1;
    }

    // Populate Zvec directly with deterministic vectors matching the stub, including the
    // unapproved session's evidence_surface row so it enters found.candidates before auth.
    let search_index = SearchIndex::open_with_read_handle(&data_dir, handle.read_handle())
        .await
        .unwrap();
    let rows = search_index.all().await.unwrap();
    let mut denied_surface_id = None;
    let mut vec_entries = Vec::new();
    for row in &rows {
        let Some(cid) = row.candidate_id.as_deref() else {
            continue;
        };
        let vec = if row.text.contains("SECRET_FORBIDDEN_ROW") {
            denied_surface_id = Some(cid.to_owned());
            unit_vec(0)
        } else if cid == rev_by_rec["oom"].to_string() {
            unit_vec(0)
        } else if rev_by_rec.values().any(|r| r.to_string() == cid) {
            unit_vec(1)
        } else {
            continue;
        };
        vec_entries.push(evertrace_store::vector_index::VectorUpsertEntry {
            row_id: row.row_id.clone(),
            content_hash: format!("hash:{cid}"),
            object_kind: row.object_kind.clone().unwrap_or_default(),
            repository_id: row.repository_id.clone().unwrap_or_default(),
            worktree_id: row.worktree_id.clone().unwrap_or_default(),
            task_id: row.task_id.clone().unwrap_or_default(),
            vector: vec,
        });
    }
    let denied_rev = denied_surface_id.expect("unapproved session surface row indexed");
    let frontier = handle.sync_frontier().await.unwrap();
    let default_embed_model = EffectiveConfig::default().config().embedding.model.clone();
    handle
        .upsert_vectors(frontier, default_embed_model, TEST_DIMS as u32, vec_entries)
        .await
        .unwrap();

    let (port, rerank_bodies, shutdown_ok) = spawn_hybrid_stub(false).await;
    let cfg_fast4 = hybrid_config(port, 4, true);
    let mcp_base = McpActionService::open(
        McpBindingAuthority::new(key),
        &data_dir,
        handle.clone(),
        runtime.clone(),
    )
    .await
    .unwrap()
    .with_session_report(Arc::new(tokio::sync::RwLock::new(Some(report.clone()))));
    let mcp = mcp_base.for_config(&cfg_fast4).unwrap();

    let gov_base = HumanGovernanceService::new(handle.clone(), [0x3d; 32])
        .with_session_report(Arc::new(tokio::sync::RwLock::new(Some(report))));
    let gov = gov_base.for_config(&cfg_fast4).unwrap();

    // 1. Cross-lingual recall ("显存爆了" -> English "CUDA out of memory") via MCP & WebUI.
    let mcp_zh = mcp
        .handle(
            "conn-3d",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_ok.to_string(),
                input: "显存爆了".into(),
                refs: Vec::new(),
                client_cwd: repo_ok_path.clone(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        mcp_zh.status,
        McpServiceStatus::Ok | McpServiceStatus::Partial
    ));
    let oom_rev = rev_by_rec["oom"].to_string();
    assert!(
        mcp_zh
            .items
            .iter()
            .any(|item| item.object_revision_ref.as_deref() == Some(oom_rev.as_str())),
        "expected cross-lingual Zvec hit {oom_rev}, got {:?}",
        mcp_zh.items
    );
    assert!(
        !mcp_zh
            .items
            .iter()
            .any(|item| item.object_revision_ref.as_deref() == Some(denied_rev.as_str())),
        "denied repository row must never be returned"
    );

    let repo_sel = MemoryScopeSelection::Repository {
        repository_id: repo_ok,
    };
    let gov_zh = gov
        .search(HumanSearchQuery {
            text: "显存爆了".into(),
            selection: repo_sel,
            facets: empty_facets(repo_sel, 8),
            limit: 8,
            paging: None,
        })
        .await
        .unwrap();
    assert!(
        gov_zh
            .result
            .candidates
            .iter()
            .any(|c| c.candidate_id == oom_rev),
        "HumanGovernanceService must recall cross-lingual Zvec hit"
    );

    // 2. Strictly post-gate Rerank + fast_candidate_limit=4 (and 2).
    rerank_bodies.lock().unwrap().clear();
    let mcp_rerank = mcp
        .handle(
            "conn-3d",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_ok.to_string(),
                input: "gpu memory tuning".into(),
                refs: Vec::new(),
                client_cwd: repo_ok_path.clone(),
            },
        )
        .await
        .unwrap();
    let winner_rev = rev_by_rec["tune-4"].to_string();
    assert_eq!(
        mcp_rerank.items.len(),
        4,
        "must honor fast_candidate_limit=4, got {:?}",
        mcp_rerank.items
    );
    assert_eq!(
        mcp_rerank.items[0].object_revision_ref.as_deref(),
        Some(winner_rev.as_str()),
        "rerank winner must be promoted to rank 0"
    );
    let captured_mcp = rerank_bodies.lock().unwrap().clone();
    assert!(!captured_mcp.is_empty(), "rerank endpoint must be called");
    for body in &captured_mcp {
        assert!(
            !body.contains("SECRET_FORBIDDEN_ROW"),
            "denied row leaked to rerank provider: {body}"
        );
    }

    // Verify Repository WebUI search ALSO strips denied row strictly before rerank.
    rerank_bodies.lock().unwrap().clear();
    let gov_repo = gov
        .search(HumanSearchQuery {
            text: "gpu memory tuning".into(),
            selection: repo_sel,
            facets: empty_facets(repo_sel, 8),
            limit: 8,
            paging: None,
        })
        .await
        .unwrap();
    assert!(
        !gov_repo
            .result
            .candidates
            .iter()
            .any(|c| c.candidate_id == denied_rev),
        "row backed by disabled repo must be blocked before rerank"
    );
    assert_eq!(
        gov_repo
            .result
            .candidates
            .first()
            .map(|c| c.candidate_id.as_str()),
        Some(winner_rev.as_str()),
        "WebUI search must promote rerank winner to rank 0"
    );
    let captured_gov = rerank_bodies.lock().unwrap().clone();
    assert!(
        !captured_gov.is_empty(),
        "WebUI search must invoke rerank on authorized candidates"
    );
    for body in &captured_gov {
        assert!(
            !body.contains("SECRET_FORBIDDEN_ROW"),
            "WebUI search leaked denied row to rerank provider: {body}"
        );
    }

    // Verify smaller fast_candidate_limit=2 via hot-reloaded config.
    let cfg_fast2 = hybrid_config(port, 2, true);
    let mcp_fast2 = mcp_base.for_config(&cfg_fast2).unwrap();
    let limited = mcp_fast2
        .handle(
            "conn-3d",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_ok.to_string(),
                input: "gpu memory tuning".into(),
                refs: Vec::new(),
                client_cwd: repo_ok_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(limited.items.len(), 2);
    let _ = shutdown_ok.send(());

    // 3. Silent fallback to FTS5 when both embedding and rerank fail with HTTP 500.
    let (fail_port, _, shutdown_fail) = spawn_hybrid_stub(true).await;
    let cfg_fail = hybrid_config(fail_port, 3, true);
    let mcp_fail = mcp_base.for_config(&cfg_fail).unwrap();
    let gov_fail = gov_base.for_config(&cfg_fail).unwrap();

    let fallback_mcp = mcp_fail
        .handle(
            "conn-3d",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_ok.to_string(),
                input: "CUDA out of memory".into(),
                refs: Vec::new(),
                client_cwd: repo_ok_path,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        fallback_mcp.status,
        McpServiceStatus::Ok | McpServiceStatus::Partial
    ));
    assert!(
        fallback_mcp
            .items
            .iter()
            .any(|item| item.object_revision_ref.as_deref() == Some(oom_rev.as_str())),
        "FTS5 fallback must still recall English atom when embedding+rerank return 500"
    );

    let fallback_gov = gov_fail
        .search(HumanSearchQuery {
            text: "CUDA out of memory".into(),
            selection: repo_sel,
            facets: empty_facets(repo_sel, 8),
            limit: 8,
            paging: None,
        })
        .await
        .unwrap();
    assert!(
        fallback_gov
            .result
            .candidates
            .iter()
            .any(|c| c.candidate_id == oom_rev),
        "HumanGovernanceService must silently fall back to FTS5 on provider HTTP 500"
    );

    let _ = shutdown_fail.send(());
    drop(mcp);
    drop(mcp_base);
    drop(mcp_fast2);
    drop(mcp_fail);
    drop(gov);
    drop(gov_base);
    drop(gov_fail);
    drop(handle);
    writer_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn hanging_embedding_preserves_fts5_fallback_and_round2_timeout_keeps_round1_hits() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let temp = TempDir::new().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let repo_ok_path = temp.path().join("repo-ok").display().to_string();
    std::fs::create_dir(&repo_ok_path).unwrap();

    let adapter = temp.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/12");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-0000000003e9";
    let transcript = dated.join(format!("rollout-2026-09-12T00-00-00-{session}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal":0,"timestamp":"2026-09-12T00:00:00Z","type":"session_meta",
                "payload":{"id":session,"session_id":session,"cwd":repo_ok_path,
                "originator":"codex_cli_rs","model_provider":"test","git":null}
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(&repo_ok_path).unwrap()
        ),
    )
    .unwrap();
    let report = evertrace_engine::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "tool",
        None,
    )
    .unwrap();

    let runtime = runtime_snapshot(&data_dir);
    let key = DeviceKeyStore::new(&runtime.device_key_dir)
        .load_or_create()
        .unwrap();
    let writer = open_writer(&data_dir).await.unwrap();
    let (handle, writer_task) = spawn_writer(writer, 16).unwrap();

    let repo_ok = RepositoryId::new_v7();
    let task_ok = TaskId::new_v7();
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    1,
                    [0x3d; 32],
                    "s3d-hang",
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                        repo_ok,
                        &repo_ok_path,
                        1,
                    ))),
                )],
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();
    handle
        .commit(
            create_task(
                WorkCommandContext {
                    command_id: CommandId::new_v7(),
                    occurred_at_us: 2,
                    effective_config_hash: [0x3d; 32],
                    algorithm_revision: "s3d-hang",
                },
                task(task_ok, repo_ok),
            )
            .unwrap(),
            2,
        )
        .await
        .unwrap();

    let mut capture = CaptureRuntime::open(runtime.clone()).unwrap();
    capture
        .capture(capture_input(
            "oom",
            1,
            repo_ok,
            "CUDA out of memory during batch_size=64",
            false,
        ))
        .unwrap();
    drop(capture);
    assert_eq!(
        EvidenceIngestor::new(runtime.clone(), handle.clone(), [0x3d; 32], "s3d-hang")
            .unwrap()
            .drain_once()
            .await
            .unwrap()
            .committed_frames,
        1
    );
    let (cmd, oom_rev) = atom_command(
        "source-3d",
        "oom",
        "CUDA out of memory during batch_size=64",
        AtomScope::Repository {
            repository_instance_id: repo_ok,
        },
        5,
    );
    handle.commit(cmd, 5).await.unwrap();
    let oom_rev_str = oom_rev.to_string();

    // Stub 1: always hangs /embeddings for 12s (far exceeding both 750ms MCP and 5s WebUI deadlines).
    let hang_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let hang_server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = hang_listener.accept().await {
            tokio::spawn(async move {
                let _ = read_http_request(&mut socket).await;
                tokio::time::sleep(Duration::from_secs(12)).await;
            });
        }
    });

    let mut hang_cfg_file = EffectiveConfig::default().config().clone();
    let hang_base = ValidatedBaseUrl::parse(&format!("http://localhost:{hang_port}/v1")).unwrap();
    hang_cfg_file.embedding.enabled = true;
    hang_cfg_file.embedding.base_url = hang_base;
    hang_cfg_file.embedding.api_key_env = "PATH".into();
    hang_cfg_file.embedding.dimensions = TEST_DIMS as u32;
    hang_cfg_file.embedding.timeout = DurationValue::from_seconds(15).unwrap();
    hang_cfg_file.rerank.enabled = false;
    let hang_cfg = EffectiveConfig::new(hang_cfg_file).unwrap();

    let mcp_base = McpActionService::open(
        McpBindingAuthority::new(key),
        &data_dir,
        handle.clone(),
        runtime.clone(),
    )
    .await
    .unwrap()
    .with_session_report(Arc::new(tokio::sync::RwLock::new(Some(report.clone()))));
    let mcp_hang = mcp_base.for_config(&hang_cfg).unwrap();

    // Case A: MCP Fast search (750ms deadline, 15s embedding timeout) silently falls back to FTS5.
    let mcp_res = mcp_hang
        .handle(
            "conn-hang",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_ok.to_string(),
                input: "CUDA out of memory".into(),
                refs: Vec::new(),
                client_cwd: repo_ok_path.clone(),
            },
        )
        .await
        .unwrap();
    assert!(
        mcp_res
            .items
            .iter()
            .any(|item| item.object_revision_ref.as_deref() == Some(oom_rev_str.as_str())),
        "hanging embedding must still return FTS5 hit via MCP: {mcp_res:?}"
    );
    assert!(
        !mcp_res
            .warnings
            .iter()
            .any(|w| w == "source_read_restricted"),
        "hanging embedding must not starve auth deadline into source_read_restricted: {:?}",
        mcp_res.warnings
    );

    // Case B: WebUI HumanGovernanceService (5s deadline, 15s embedding timeout) falls back to FTS5.
    let gov_base = HumanGovernanceService::new(handle.clone(), [0x3d; 32])
        .with_session_report(Arc::new(tokio::sync::RwLock::new(Some(report))));
    let gov_hang = gov_base.for_config(&hang_cfg).unwrap();
    let repo_sel = MemoryScopeSelection::Repository {
        repository_id: repo_ok,
    };
    let gov_res = gov_hang
        .search(HumanSearchQuery {
            text: "CUDA out of memory".into(),
            selection: repo_sel,
            facets: empty_facets(repo_sel, 8),
            limit: 8,
            paging: None,
        })
        .await
        .unwrap();
    assert!(
        gov_res
            .result
            .candidates
            .iter()
            .any(|c| c.candidate_id == oom_rev_str),
        "hanging embedding must still return FTS5 hit via WebUI: {:?}",
        gov_res.result
    );
    assert!(
        !gov_res
            .result
            .degraded_reasons
            .contains("source_read_restricted"),
        "hanging embedding must not cause WebUI source_read_restricted: {:?}",
        gov_res.result.degraded_reasons
    );
    hang_server.abort();

    // Case C: Deep Mode with realistic >750ms LLM rewrite latency (900ms) + hanging Round-2 embedding
    // must (1) survive past Fast's 750ms deadline to invoke LLM rewrite and (2) preserve authorized
    // Round-1 hits without retroactive stripping or spurious source_read_restricted.
    let deep_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let deep_port = deep_listener.local_addr().unwrap().port();
    let llm_calls = Arc::new(AtomicUsize::new(0));
    let llm_calls_srv = Arc::clone(&llm_calls);
    let deep_server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = deep_listener.accept().await {
            let calls = Arc::clone(&llm_calls_srv);
            tokio::spawn(async move {
                let (path, body) = read_http_request(&mut socket).await;
                if path.ends_with("/chat/completions") {
                    calls.fetch_add(1, Ordering::SeqCst);
                    // Simulate realistic 900ms network LLM latency (> Fast's 750ms ceiling).
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    let resp = serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": r#"{"sufficient":false,"rewritten_queries":["CUDA out of memory batch_size"]}"#
                            }
                        }],
                        "usage": {"prompt_tokens": 25, "completion_tokens": 14}
                    })
                    .to_string();
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                        resp.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                } else if path.ends_with("/embeddings") {
                    if body.contains("batch_size") {
                        // Round-2 embedding hangs past Deep Mode's configured 2s deadline.
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    } else {
                        let resp = serde_json::json!({
                            "data": [{"index": 0, "embedding": unit_vec(0)}]
                        })
                        .to_string();
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                            resp.len()
                        );
                        let _ = socket.write_all(reply.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    }
                }
            });
        }
    });

    let mut deep_cfg_file = EffectiveConfig::default().config().clone();
    let deep_base = ValidatedBaseUrl::parse(&format!("http://localhost:{deep_port}/v1")).unwrap();
    deep_cfg_file.llm.enabled = true;
    deep_cfg_file.llm.base_url = deep_base.clone();
    deep_cfg_file.llm.api_key_env = "PATH".into();
    deep_cfg_file.llm.timeout = DurationValue::from_seconds(2).unwrap();
    deep_cfg_file.embedding.enabled = true;
    deep_cfg_file.embedding.base_url = deep_base;
    deep_cfg_file.embedding.api_key_env = "PATH".into();
    deep_cfg_file.embedding.dimensions = TEST_DIMS as u32;
    deep_cfg_file.embedding.timeout = DurationValue::from_seconds(1).unwrap();
    deep_cfg_file.rerank.enabled = false;
    let deep_cfg = EffectiveConfig::new(deep_cfg_file).unwrap();
    let mcp_deep = mcp_base.for_config(&deep_cfg).unwrap();

    let deep_res = mcp_deep
        .handle(
            "conn-deep-timeout",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: repo_ok.to_string(),
                input: "CUDA out of memory; filter mode=deep".into(),
                refs: Vec::new(),
                client_cwd: repo_ok_path,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        llm_calls.load(Ordering::SeqCst),
        1,
        "deep mode must get realistic >750ms budget so 900ms LLM rewrite executes"
    );
    assert!(
        deep_res
            .items
            .iter()
            .any(|item| item.object_revision_ref.as_deref() == Some(oom_rev_str.as_str())),
        "Round-2 embedding hang/timeout must preserve authorized Round-1 hit: {deep_res:?}"
    );
    assert!(
        !deep_res
            .warnings
            .iter()
            .any(|w| w == "source_read_restricted"),
        "Round-2 timeout must never retroactively flag source_read_restricted: {:?}",
        deep_res.warnings
    );

    deep_server.abort();
    drop((mcp_hang, mcp_deep, mcp_base, gov_hang, gov_base, handle));
    writer_task.await.unwrap().unwrap();
}
