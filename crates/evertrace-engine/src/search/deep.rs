use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use evertrace_capture::DeviceKey;
use evertrace_domain::{
    config::{LlmConfig, SearchConfig},
    query::{SearchCandidate, SearchContext},
    semantic::DerivationQuotaUsage,
};

use crate::{
    WriterHandle,
    provider::{
        DEEP_SEARCH_MAX_OUTPUT_TOKENS, DEEP_SEARCH_MAX_REWRITES, DEEP_SEARCH_SNIPPET_MAX_BYTES,
        DeepSearchRewriteInput, DeepSearchSnippet, SemanticProvider,
    },
};

const DEEP_REWRITE_SAFETY_MARGIN: Duration = Duration::from_millis(500);
const DEEP_RRF_K: f32 = 60.0;

fn current_utc_us() -> Option<i64> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(duration.as_micros()).ok()
}

/// Evaluates whether authorized Round-1 snippets already answer `protected_query` and, when
/// insufficient within the remaining deadline and shared daily LLM budget, returns up to 3
/// rewritten search queries. Any disablement, budget shortage, provider error, or timeout
/// falls back silently.
pub(crate) async fn rewrite_deep_queries(
    llm_cfg: &LlmConfig,
    search_cfg: &SearchConfig,
    writer: Option<&WriterHandle>,
    protected_query: &str,
    authorized_r1: &[SearchCandidate],
    deadline: Instant,
) -> Vec<String> {
    let query = protected_query.trim();
    if !llm_cfg.enabled || search_cfg.deep_max_rounds < 2 || query.is_empty() {
        return Vec::new();
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let Some(llm_wall) = remaining.checked_sub(DEEP_REWRITE_SAFETY_MARGIN) else {
        return Vec::new();
    };
    if llm_wall.is_zero() {
        return Vec::new();
    }
    let provider_result = match writer {
        Some(handle) => SemanticProvider::with_concurrency(
            llm_cfg,
            handle.llm_concurrency(llm_cfg.max_concurrency),
        ),
        None => SemanticProvider::new(llm_cfg),
    };
    let Ok(provider) = provider_result else {
        return Vec::new();
    };
    let max_snippets = usize::from(search_cfg.deep_candidate_limit.clamp(1, 16));
    let round1_snippets = authorized_r1
        .iter()
        .take(max_snippets)
        .map(|candidate| {
            let end = candidate
                .text
                .floor_char_boundary(DEEP_SEARCH_SNIPPET_MAX_BYTES.min(candidate.text.len()));
            DeepSearchSnippet {
                candidate_id: candidate.candidate_id.clone(),
                object_kind: candidate.object_kind.clone(),
                text: candidate.text[..end].to_owned(),
            }
        })
        .collect::<Vec<_>>();
    let input = DeepSearchRewriteInput {
        query: query.to_owned(),
        round1_snippets,
    };
    let max_output_tokens = llm_cfg
        .daily_output_token_budget
        .clamp(1, DEEP_SEARCH_MAX_OUTPUT_TOKENS);
    let input_bytes = serde_json::to_vec(&input)
        .map(|bytes| bytes.len())
        .unwrap_or(query.len());
    let reserve_deadline = deadline.checked_sub(DEEP_REWRITE_SAFETY_MARGIN);
    let base_input_tokens = u64::try_from(input_bytes.div_ceil(4))
        .unwrap_or(u64::MAX)
        .max(1);
    // Acquire the durable quota reservation inside the provider admission hook (after pre-send
    // secret/size checks and after obtaining the shared concurrency permit, all bounded by
    // `llm_wall`) so requests that fail pre-send or time out waiting for permits/admission are
    // never charged and never overrun the Deep-search deadline.
    let reservation_slot = std::sync::Mutex::new(None);
    let admission = || async {
        let Some(fresh_wall) = reserve_deadline
            .and_then(|limit| limit.checked_duration_since(Instant::now()))
            .filter(|duration| !duration.is_zero())
        else {
            return Err(crate::provider::ProviderError::Timeout);
        };
        let Some(writer) = writer else {
            return Ok(());
        };
        let Some(now_us) = current_utc_us() else {
            return Err(crate::provider::ProviderError::Disabled);
        };
        let reserve = DerivationQuotaUsage {
            input_tokens: base_input_tokens,
            output_tokens: max_output_tokens,
            calls: 1,
            wall_time_us: u64::try_from(
                fresh_wall
                    .min(Duration::from_secs(llm_cfg.timeout.seconds()))
                    .as_micros(),
            )
            .unwrap_or(u64::MAX),
        };
        match writer
            .try_reserve_deep_search_llm(now_us, llm_cfg, reserve, reserve_deadline)
            .await
        {
            Ok(Some(reservation)) => {
                *reservation_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reservation);
                Ok(())
            }
            Ok(None) | Err(_) => Err(crate::provider::ProviderError::Disabled),
        }
    };
    let Ok(outcome) = provider
        .evaluate_deep_search(&input, max_output_tokens, llm_wall, &admission)
        .await
    else {
        return Vec::new();
    };
    if let Some(reservation) = reservation_slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
    {
        reservation.finish(
            outcome.input_tokens,
            outcome.output_tokens,
            outcome.wall_time_us,
        );
    }
    let Ok(decision) = outcome.decision else {
        return Vec::new();
    };
    if decision.sufficient {
        return Vec::new();
    }
    let mut seen = BTreeSet::from([query.to_ascii_lowercase()]);
    let mut queries = Vec::with_capacity(decision.rewritten_queries.len());
    for rewritten in decision.rewritten_queries {
        let trimmed = rewritten.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            queries.push(trimmed.to_owned());
            if queries.len() >= DEEP_SEARCH_MAX_REWRITES {
                break;
            }
        }
    }
    queries
}

/// Builds a secret-protected Round-2 `SearchContext` inheriting every scope, filter, temporal,
/// and suppression boundary from Round 1.
pub(crate) fn prepare_round2_context(
    base: &SearchContext,
    rewritten_query: &str,
    key: &DeviceKey,
    remaining_latency_us: u64,
) -> Option<SearchContext> {
    let trimmed = rewritten_query.trim();
    if trimmed.is_empty() || remaining_latency_us == 0 {
        return None;
    }
    let mut facets = base.query_facets.clone();
    facets.exact_identifiers.clear();
    facets.target_anchors.clear();
    let prepared = crate::search::protection::prepare(trimmed, &facets, key).ok()?;
    let mut next = base.clone();
    next.raw_query = trimmed.to_owned();
    next.protected_query = prepared.text;
    next.protected_facets = prepared.protected_facets;
    next.query_facets = prepared.facets;
    next.budget.latency_us_remaining = remaining_latency_us;
    Some(next)
}

/// Deterministically deduplicates and fuses authorized Round-1 and Round-2 candidate batches via
/// Reciprocal Rank Fusion while strictly keeping exact-ID hits ahead of non-exact hits.
pub(crate) fn fuse_round_candidates(
    round1: Vec<SearchCandidate>,
    round2_batches: Vec<Vec<SearchCandidate>>,
) -> Vec<SearchCandidate> {
    struct Entry {
        candidate: SearchCandidate,
        is_exact: bool,
        exact_rank: usize,
        rrf_score: f32,
        first_order: usize,
    }

    let is_exact_candidate = |candidate: &SearchCandidate| {
        candidate.retrieval_origins.contains("exact")
            || candidate.retrieval_origins.contains("evidence_exact")
    };

    let mut entries = BTreeMap::<String, Entry>::new();
    let mut order_counter = 0usize;
    let mut insert_batch = |batch: Vec<SearchCandidate>, mark_deep_rewrite: bool| {
        for (rank, mut candidate) in batch.into_iter().enumerate() {
            if mark_deep_rewrite {
                candidate.retrieval_origins.insert("deep_rewrite".into());
            }
            let exact = is_exact_candidate(&candidate);
            let score = 1.0 / (DEEP_RRF_K + (rank as f32) + 1.0);
            let id = candidate.candidate_id.clone();
            entries
                .entry(id)
                .and_modify(|entry| {
                    if exact {
                        entry.is_exact = true;
                        entry.exact_rank = entry.exact_rank.min(rank);
                    }
                    entry.rrf_score += score;
                    entry
                        .candidate
                        .retrieval_origins
                        .extend(candidate.retrieval_origins.iter().cloned());
                    entry.candidate.conflicted |= candidate.conflicted;
                    if entry.candidate.semantic_resolution.is_none() {
                        entry.candidate.semantic_resolution = candidate.semantic_resolution;
                    }
                })
                .or_insert_with(|| {
                    let first_order = order_counter;
                    order_counter += 1;
                    Entry {
                        candidate,
                        is_exact: exact,
                        exact_rank: if exact { rank } else { usize::MAX },
                        rrf_score: score,
                        first_order,
                    }
                });
        }
    };

    insert_batch(round1, false);
    for batch in round2_batches {
        insert_batch(batch, true);
    }

    let mut fused = entries.into_values().collect::<Vec<_>>();
    fused.sort_by(|a, b| {
        b.is_exact
            .cmp(&a.is_exact)
            .then_with(|| a.exact_rank.cmp(&b.exact_rank))
            .then_with(|| {
                b.rrf_score
                    .partial_cmp(&a.rrf_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.first_order.cmp(&b.first_order))
    });
    fused.into_iter().map(|entry| entry.candidate).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::{
        config::{DurationValue, ValidatedBaseUrl},
        query::{
            FacetParseStatus, LifecycleBoundary, Polarity, QueryAnchor, QueryFacetSet,
            RetrievalBudget, SearchCandidateVariant, SearchCurrentness, SearchIntent,
            StatementRole, SuppressionSnapshot, TemporalMode,
        },
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_candidate(id: &str, text: &str, origins: &[&str]) -> SearchCandidate {
        SearchCandidate {
            candidate_id: id.into(),
            source_sequence: None,
            source_time: None,
            validity_interval: None,
            revision_order: None,
            source_ref: id.into(),
            row_variant: SearchCandidateVariant::Object,
            currentness: Some(SearchCurrentness::Current),
            object_kind: Some("work_episode".into()),
            text: text.into(),
            source_role: None,
            content_trust: None,
            capture_completeness: None,
            retrieval_origins: origins.iter().map(|s| (*s).to_owned()).collect(),
            instruction_authority: "none".into(),
            conflicted: false,
            semantic_resolution: None,
        }
    }

    #[test]
    fn fuse_round_candidates_preserves_exact_merges_origins_and_corroborates() {
        let r1 = vec![
            make_candidate("exact-1", "exact", &["exact"]),
            make_candidate("r1-only", "r1 only", &["fts"]),
            make_candidate("shared", "corroborated", &["fts"]),
        ];
        let r2 = vec![
            vec![
                make_candidate("shared", "corroborated", &["vector"]),
                make_candidate("r2-new", "new from rewrite", &["fts"]),
            ],
            vec![make_candidate("r2-new", "new from rewrite", &["vector"])],
        ];
        let fused = fuse_round_candidates(r1, r2);
        let ids = fused
            .iter()
            .map(|c| c.candidate_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids[0], "exact-1");
        assert_eq!(ids[1], "r2-new");
        assert_eq!(ids[2], "shared");
        assert_eq!(ids[3], "r1-only");
        assert!(fused[1].retrieval_origins.contains("fts"));
        assert!(fused[1].retrieval_origins.contains("vector"));
        assert!(fused[1].retrieval_origins.contains("deep_rewrite"));
        assert!(fused[2].retrieval_origins.contains("fts"));
        assert!(fused[2].retrieval_origins.contains("vector"));
        assert!(fused[2].retrieval_origins.contains("deep_rewrite"));
    }

    #[tokio::test]
    async fn rewrite_deep_queries_handles_insufficient_sufficient_error_and_tight_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let responses = [
                (
                    200u16,
                    serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": r#"{"sufficient":false,"rewritten_queries":["CUDA out of memory","batch_size OOM","CUDA out of memory"]}"#
                            }
                        }],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 12}
                    })
                    .to_string(),
                ),
                (
                    200u16,
                    serde_json::json!({
                        "choices": [{
                            "message": {"content": r#"{"sufficient":true,"rewritten_queries":[]}"#}
                        }],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 8}
                    })
                    .to_string(),
                ),
                (500u16, "{}".to_owned()),
            ];
            for (status, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
                let _ = socket.shutdown().await;
            }
        });

        let llm_cfg = LlmConfig {
            enabled: true,
            base_url: ValidatedBaseUrl::parse(&format!("http://localhost:{port}/v1")).unwrap(),
            api_key_env: "PATH".into(),
            timeout: DurationValue::from_seconds(2).unwrap(),
            ..Default::default()
        };
        let search_cfg = SearchConfig::default();
        let r1 = vec![make_candidate("c1", "partial snippet", &["fts"])];

        // 1. Insufficient -> deduplicated rewritten queries returned.
        let rewritten = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            None,
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(rewritten, vec!["CUDA out of memory", "batch_size OOM"]);

        // 2. Sufficient -> empty list.
        let suff = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            None,
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(suff.is_empty());

        // 3. HTTP 500 -> silent fallback to empty list.
        let err = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            None,
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(err.is_empty());

        // 4. Deadline below 500ms safety margin -> skipped without HTTP call.
        let tight = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            None,
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_millis(200),
        )
        .await;
        assert!(tight.is_empty());

        server.await.unwrap();
    }

    #[test]
    fn prepare_round2_context_redacts_secrets_in_rewritten_query() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "evertrace-deep-key-test-{}",
            evertrace_domain::ids::CommandId::new_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = evertrace_capture::DeviceKeyStore::new(&dir)
            .load_or_create()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let base = SearchContext {
            query_anchor: QueryAnchor::unavailable(),
            execution: None,
            intent: SearchIntent::StageAssistance,
            raw_query: "initial".into(),
            protected_query: "initial".into(),
            protected_facets: BTreeSet::new(),
            query_facets: QueryFacetSet {
                object_kind: None,
                record_states: None,
                capture_completeness: None,
                statement_role: StatementRole::Unknown,
                parse_status: FacetParseStatus::Complete,
                target_anchors: vec!["task:1".into()],
                exact_identifiers: vec!["exact-a".into()],
                condition_literals: Vec::new(),
                relation_requirements: Vec::new(),
                polarity: Polarity::Positive,
                explicit_exclusions: Vec::new(),
                temporal_mode: TemporalMode::Current,
                temporal_qualifiers: Vec::new(),
                quantity_constraints: Vec::new(),
                scope_boundary: None,
                source_boundary: None,
                answer_shape: None,
                lifecycle_boundary: LifecycleBoundary::Active,
            },
            task_id: None,
            repository_id: None,
            worktree_id: None,
            suppression: SuppressionSnapshot::Current {
                generation: 0,
                ref_hashes: BTreeSet::new(),
            },
            budget: RetrievalBudget {
                candidates_remaining: 6,
                tokens_remaining: 2_400,
                latency_us_remaining: 2_000_000,
                hops_remaining: 1,
                follow_ups_remaining: 0,
            },
        };
        let r2 = prepare_round2_context(
            &base,
            "deadlock Authorization: Bearer secret-token-value-1234567890",
            &key,
            1_000_000,
        )
        .unwrap();
        assert!(!r2.protected_query.contains("secret-token-value-1234567890"));
        assert!(r2.protected_query.contains("deadlock"));
        assert!(r2.query_facets.exact_identifiers.is_empty());
        assert_eq!(r2.budget.latency_us_remaining, 1_000_000);
    }

    #[tokio::test]
    async fn rewrite_deep_queries_enforces_and_charges_shared_daily_llm_budget() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let root = std::env::temp_dir().join(format!(
            "evertrace-deep-budget-test-{}",
            evertrace_domain::ids::CommandId::new_v7()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let raw_writer = evertrace_store::JournalWriter::open(&root).await.unwrap();
        let (writer, writer_task) = crate::spawn_writer(raw_writer, 16).unwrap();
        writer.sync_frontier().await.unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let captured_max_tokens = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
        let captured_clone = Arc::clone(&captured_max_tokens);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let responses = [
                serde_json::json!({
                    "choices": [{
                        "message": {"content": "not-valid-json"}
                    }],
                    "usage": {"prompt_tokens": 25, "completion_tokens": 15}
                })
                .to_string(),
                serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": r#"{"sufficient":false,"rewritten_queries":["CUDA out of memory"]}"#
                        }
                    }],
                    "usage": {"prompt_tokens": 30, "completion_tokens": 10}
                })
                .to_string(),
            ];
            for body in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let body_start = loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                if let Some(start) = body_start {
                    let headers = String::from_utf8_lossy(&buf[..start]);
                    let content_len = headers
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < start + content_len {
                        let n = socket.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&buf[start..])
                        && let Some(mt) = val
                            .get("max_output_tokens")
                            .or_else(|| val.get("max_tokens"))
                            .and_then(|v| v.as_u64())
                    {
                        captured_clone.lock().unwrap().push(mt);
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
                let _ = socket.shutdown().await;
            }
        });

        let llm_cfg = LlmConfig {
            enabled: true,
            base_url: ValidatedBaseUrl::parse(&format!("http://localhost:{port}/v1")).unwrap(),
            api_key_env: "PATH".into(),
            timeout: DurationValue::from_seconds(2).unwrap(),
            daily_call_budget: 2,
            ..Default::default()
        };
        let search_cfg = SearchConfig::default();
        let r1 = vec![make_candidate("c1", "partial snippet", &["fts"])];
        let frontier = writer.sync_frontier().await.unwrap();
        let now_us = current_utc_us().unwrap();

        // 0. Pre-send failure (MissingSecret) must NOT consume daily quota.
        let missing_key_cfg = LlmConfig {
            api_key_env: "EVERTRACE_UNSET_DEEP_SEARCH_KEY_FOR_TEST".into(),
            ..llm_cfg.clone()
        };
        let pre_send = rewrite_deep_queries(
            &missing_key_cfg,
            &search_cfg,
            Some(&writer),
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(pre_send.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let after_pre_send = writer.llm_daily_usage(now_us, frontier, &[]).await.unwrap();
        assert_eq!(after_pre_send.calls, 0);
        assert_eq!(after_pre_send.input_tokens, 0);
        assert_eq!(after_pre_send.output_tokens, 0);

        // 0b. Queue timeout waiting for shared concurrency permit must NOT consume daily quota.
        {
            let pool = writer.llm_concurrency(1);
            let _held = pool.acquire().await;
            let queued_cfg = LlmConfig {
                max_concurrency: 1,
                ..llm_cfg.clone()
            };
            let queued_timeout = rewrite_deep_queries(
                &queued_cfg,
                &search_cfg,
                Some(&writer),
                "显存爆了",
                &r1,
                Instant::now() + Duration::from_millis(650),
            )
            .await;
            assert!(queued_timeout.is_empty());
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let after_queue_timeout = writer.llm_daily_usage(now_us, frontier, &[]).await.unwrap();
        assert_eq!(after_queue_timeout.calls, 0);
        assert_eq!(after_queue_timeout.input_tokens, 0);
        assert_eq!(after_queue_timeout.output_tokens, 0);

        // 0c. Contended quota admission mutex must be bounded by the Deep-search deadline and charge 0.
        {
            let _admission_gate = writer.lock_llm_admission().await;
            let started = Instant::now();
            let admission_timeout = rewrite_deep_queries(
                &llm_cfg,
                &search_cfg,
                Some(&writer),
                "显存爆了",
                &r1,
                Instant::now() + Duration::from_millis(650),
            )
            .await;
            assert!(admission_timeout.is_empty());
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "quota admission should abort before the Deep-search deadline safety margin"
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let after_admission_timeout = writer.llm_daily_usage(now_us, frontier, &[]).await.unwrap();
        assert_eq!(after_admission_timeout.calls, 0);
        assert_eq!(after_admission_timeout.input_tokens, 0);
        assert_eq!(after_admission_timeout.output_tokens, 0);

        // 1. Invalid schema response still settles provider-reported tokens and uses strict 512 cap.
        let bad = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            Some(&writer),
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(bad.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let after_bad = writer.llm_daily_usage(now_us, frontier, &[]).await.unwrap();
        assert_eq!(after_bad.calls, 1);
        assert_eq!(after_bad.input_tokens, 25);
        assert_eq!(after_bad.output_tokens, 15);

        // 2. Second call succeeds and exhausts daily_call_budget = 2.
        let second = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            Some(&writer),
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(second, vec!["CUDA out of memory"]);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(*captured_max_tokens.lock().unwrap(), vec![512, 512]);

        let usage = writer.llm_daily_usage(now_us, frontier, &[]).await.unwrap();
        assert_eq!(usage.calls, 2);
        assert_eq!(usage.input_tokens, 55);
        assert_eq!(usage.output_tokens, 25);

        // 3. Third call is denied with 0 HTTP calls.
        let third = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            Some(&writer),
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(third.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // 4. Restart writer on the same data_dir and UTC day: persisted quota still blocks Deep search.
        writer.shutdown().await.unwrap();
        writer_task.await.unwrap().unwrap();
        let reopened_raw = evertrace_store::JournalWriter::open(&root).await.unwrap();
        let (reopened_writer, reopened_task) = crate::spawn_writer(reopened_raw, 16).unwrap();
        let reopened_frontier = reopened_writer.sync_frontier().await.unwrap();
        let persisted_usage = reopened_writer
            .llm_daily_usage(now_us, reopened_frontier, &[])
            .await
            .unwrap();
        assert_eq!(persisted_usage.calls, 2);
        assert_eq!(persisted_usage.input_tokens, 55);
        assert_eq!(persisted_usage.output_tokens, 25);
        let after_restart = rewrite_deep_queries(
            &llm_cfg,
            &search_cfg,
            Some(&reopened_writer),
            "显存爆了",
            &r1,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(after_restart.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        server.await.unwrap();
        reopened_writer.shutdown().await.unwrap();
        reopened_task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
