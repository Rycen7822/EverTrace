use std::{collections::BTreeMap, future::Future, pin::Pin};

use evertrace_domain::{
    evidence::EvidenceSurface,
    ids::RepositoryId,
    query::{ScopeBoundary, SearchCandidate, SearchCandidateVariant},
};

use crate::search::detail::SearchReadAccess;

use super::*;

const FAST_SEARCH_DEADLINE: std::time::Duration = std::time::Duration::from_millis(750);
const DEEP_SEARCH_MAX_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
const MCP_GET_EVIDENCE_WINDOW_RADIUS: u64 = 1;
const MCP_GET_MAX_EVIDENCE_ITEMS: usize = 4;
const MCP_GET_EVIDENCE_SNIPPET_BYTES: usize = 800;
const MCP_GET_MAX_NEXT_REFS: usize = 8;

impl McpActionService {
    pub(super) fn normal_search_deadline_budget(
        &self,
        declared_mode: Option<evertrace_domain::config::SearchMode>,
    ) -> std::time::Duration {
        let (default_mode, llm_secs, embed_secs, rerank_secs) =
            match self.operation_config.as_deref() {
                Some(effective) => {
                    let cfg = effective.config();
                    (
                        cfg.search.default_mode,
                        if cfg.llm.enabled {
                            cfg.llm.timeout.seconds()
                        } else {
                            0
                        },
                        if cfg.embedding.enabled {
                            cfg.embedding.timeout.seconds()
                        } else {
                            0
                        },
                        if cfg.rerank.enabled {
                            cfg.rerank.timeout.seconds()
                        } else {
                            0
                        },
                    )
                }
                None => (evertrace_domain::config::SearchMode::Fast, 0, 0, 0),
            };
        let mode = declared_mode.unwrap_or(default_mode);
        if mode != evertrace_domain::config::SearchMode::Deep {
            return FAST_SEARCH_DEADLINE;
        }
        let configured = std::time::Duration::from_secs(
            llm_secs
                .saturating_add(embed_secs)
                .saturating_add(rerank_secs),
        );
        configured.clamp(FAST_SEARCH_DEADLINE, DEEP_SEARCH_MAX_DEADLINE)
    }

    fn protect_search_context(&self, context: &mut SearchContext) -> Result<(), McpServiceError> {
        let key =
            evertrace_capture::DeviceKeyStore::new(self.runtime_snapshot.device_key_dir.clone())
                .load()
                .map_err(|_| McpServiceError::Store)?;
        let protected =
            crate::search::protection::prepare(&context.raw_query, &context.query_facets, &key)
                .map_err(|_| McpServiceError::Store)?;
        context.protected_query = protected.text;
        context.protected_facets = protected.protected_facets;
        context.query_facets = protected.facets;
        Ok(())
    }

    fn verify_protected_filters(
        &self,
        raw_input: &str,
        declared: Option<crate::search::ExplicitSearchFilters>,
    ) -> Result<bool, McpServiceError> {
        let Some(expected) = declared else {
            return Ok(true);
        };
        let key =
            evertrace_capture::DeviceKeyStore::new(self.runtime_snapshot.device_key_dir.clone())
                .load()
                .map_err(|_| McpServiceError::Store)?;
        let protected = evertrace_capture::protect(raw_input.as_bytes(), &key)
            .map_err(|_| McpServiceError::Store)?;
        let Ok(protected_text) = std::str::from_utf8(protected.protected_bytes()) else {
            return Ok(false);
        };
        Ok(crate::search::explicit_search_filters(protected_text)
            .is_ok_and(|(_, parsed)| parsed == Some(expected)))
    }

    async fn load_normal_search_candidate_rows(
        &self,
        scope: &NormalSearchScope,
        candidates: &[SearchCandidate],
    ) -> Result<(u64, Vec<ObjectRow>), McpServiceError> {
        if candidates.is_empty() {
            return Ok((scope.context.frontier, Vec::new()));
        }
        let mut seen = BTreeSet::new();
        let mut identifiers = Vec::with_capacity(candidates.len());
        let mut include_procedure_route = false;
        let mut include_derived_candidate_rows = false;
        for candidate in candidates {
            if candidate.object_kind.as_deref() == Some("procedure_revision") {
                include_procedure_route = true;
            }
            if matches!(
                candidate.object_kind.as_deref(),
                Some("operation" | "scope_effect" | "work_binding" | "attempt" | "result_evidence")
            ) {
                include_derived_candidate_rows = true;
            }
            let identifier = match candidate.row_variant {
                SearchCandidateVariant::EvidenceSurface => candidate.source_ref.as_str(),
                SearchCandidateVariant::Object => candidate.candidate_id.as_str(),
            };
            if !identifier.is_empty() && seen.insert(identifier) {
                identifiers.push(identifier.to_owned());
            }
        }
        if identifiers.is_empty() || identifiers.len() > 65 {
            let object_snapshot = self
                .writer
                .project_objects()
                .await
                .map_err(|_| McpServiceError::Store)?;
            return Ok((object_snapshot.frontier, object_snapshot.rows));
        }
        let mut scope_request = evertrace_store::ScopeCurrentRequest {
            session: scope
                .binding
                .anchor
                .as_ref()
                .map(|anchor| anchor.session_id.clone()),
            agent: scope
                .binding
                .anchor
                .as_ref()
                .and_then(|anchor| anchor.agent_id.clone()),
            ..Default::default()
        };
        match &scope.binding.workspace {
            evertrace_codex::binding::PublicWorkspace::Repository(id) => {
                scope_request.repository = Some(*id);
            }
            evertrace_codex::binding::PublicWorkspace::Worktree(id) => {
                scope_request.worktree = Some(*id);
            }
            evertrace_codex::binding::PublicWorkspace::PathHint(path) => {
                scope_request.paths.push(path.clone());
            }
            evertrace_codex::binding::PublicWorkspace::Active => {}
        }
        let request = evertrace_store::NormalSearchCandidateRequest {
            identifiers,
            task_id: scope.anchor.task_id,
            repository_id: scope.anchor.repository_id,
            worktree_id: scope.anchor.worktree_id,
            include_procedure_route,
            include_derived_candidate_rows,
        };
        self.writer
            .normal_search_candidate_context(&scope_request, &request)
            .await
            .map(|ctx| (ctx.frontier, ctx.rows))
            .map_err(|_| McpServiceError::Store)
    }

    #[allow(clippy::too_many_arguments)]
    async fn expand_deep_round2(
        &self,
        scope: &NormalSearchScope,
        search: &ProductionSearch,
        context: &SearchContext,
        llm_cfg: &evertrace_domain::config::LlmConfig,
        search_cfg: &evertrace_domain::config::SearchConfig,
        embedding_cfg: &evertrace_domain::config::EmbeddingConfig,
        repository_report: Option<&evertrace_codex::CodexCapabilities>,
        rows: &mut Vec<ObjectRow>,
        repository_context: Option<RepositoryId>,
        deadline: std::time::Instant,
        authorized_candidates: Vec<SearchCandidate>,
        completeness: &mut evertrace_domain::query::RetrievalCompleteness,
        found_omitted_refs: &mut BTreeSet<String>,
        classification_omitted: &mut BTreeSet<String>,
        blocked_candidates: &mut BTreeSet<String>,
    ) -> Vec<SearchCandidate> {
        let rewritten_queries = crate::search::deep::rewrite_deep_queries(
            llm_cfg,
            search_cfg,
            Some(&self.writer),
            &context.protected_query,
            &authorized_candidates,
            deadline,
        )
        .await;
        if rewritten_queries.is_empty() {
            return authorized_candidates;
        }
        let Ok(device_key) =
            evertrace_capture::DeviceKeyStore::new(self.runtime_snapshot.device_key_dir.clone())
                .load()
        else {
            return authorized_candidates;
        };
        let r1_authorized_ids = authorized_candidates
            .iter()
            .map(|c| c.candidate_id.clone())
            .collect::<BTreeSet<_>>();
        let mut round2_batches = Vec::with_capacity(rewritten_queries.len());
        for rewritten in &rewritten_queries {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining <= crate::search::query::LOCAL_FALLBACK_RESERVE {
                break;
            }
            let remaining_us = u64::try_from(remaining.as_micros()).unwrap_or(u64::MAX);
            let Some(mut r2_ctx) = crate::search::deep::prepare_round2_context(
                context,
                rewritten,
                &device_key,
                remaining_us,
            ) else {
                continue;
            };
            let r2_embedding = crate::search::query::embed_search_query(
                embedding_cfg,
                &r2_ctx.protected_query,
                deadline,
            )
            .await;
            let r2_remaining_us = u64::try_from(
                deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .as_micros(),
            )
            .unwrap_or(u64::MAX);
            if r2_remaining_us == 0 {
                break;
            }
            r2_ctx.budget.latency_us_remaining = r2_remaining_us;
            let Ok(r2_found) = search
                .search_with_embedding(
                    r2_ctx,
                    r2_embedding
                        .as_deref()
                        .map(|vec| (embedding_cfg.model.as_str(), vec)),
                )
                .await
            else {
                continue;
            };
            if r2_found.completeness == evertrace_domain::query::RetrievalCompleteness::Unknown {
                continue;
            }
            let mut r2_omitted = BTreeSet::new();
            let mut r2_blocked = BTreeSet::new();
            if let Ok((_, r2_rows)) = self
                .load_normal_search_candidate_rows(scope, &r2_found.candidates)
                .await
            {
                let mut seen_ids = rows
                    .iter()
                    .map(|row| row.row_id.clone())
                    .collect::<BTreeSet<_>>();
                for row in r2_rows {
                    if seen_ids.insert(row.row_id.clone()) {
                        rows.push(row);
                    }
                }
            }
            let Ok(r2_authorized) = self
                .authorize_search_candidates(
                    repository_report,
                    rows,
                    repository_context,
                    deadline,
                    r2_found.candidates,
                    &mut r2_omitted,
                    &mut r2_blocked,
                )
                .await
            else {
                continue;
            };
            if std::time::Instant::now() >= deadline {
                // Never let an expired Round-2 timeout strip authorized Round-1 hits.
                break;
            }
            for id in r2_omitted {
                if !r1_authorized_ids.contains(&id) {
                    classification_omitted.insert(id);
                }
            }
            for id in r2_blocked {
                if !r1_authorized_ids.contains(&id) {
                    blocked_candidates.insert(id);
                }
            }
            found_omitted_refs.extend(r2_found.omitted_refs);
            if !r2_authorized.is_empty() {
                if r2_found.completeness
                    == evertrace_domain::query::RetrievalCompleteness::Conflicted
                    || r2_authorized.iter().any(|candidate| candidate.conflicted)
                {
                    *completeness = evertrace_domain::query::RetrievalCompleteness::Conflicted;
                }
                round2_batches.push(r2_authorized);
            }
        }
        if round2_batches.is_empty() {
            authorized_candidates
        } else {
            crate::search::deep::fuse_round_candidates(authorized_candidates, round2_batches)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn authorize_search_candidates(
        &self,
        repository_report: Option<&evertrace_codex::CodexCapabilities>,
        rows: &[ObjectRow],
        repository_context: Option<RepositoryId>,
        deadline: std::time::Instant,
        candidates: Vec<SearchCandidate>,
        classification_omitted: &mut BTreeSet<String>,
        blocked_candidates: &mut BTreeSet<String>,
    ) -> Result<Vec<SearchCandidate>, McpServiceError> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let matched = candidates
            .iter()
            .filter_map(|candidate| {
                rows.iter()
                    .find(|row| normal_search_candidate_matches_row(candidate, row))
                    .map(|row| (candidate.candidate_id.clone(), row))
            })
            .collect::<BTreeMap<_, _>>();
        let row_refs = matched.values().copied().collect::<Vec<_>>();
        let blocked_rows = self
            .blocked_read_rows_from_rows(
                repository_report,
                rows,
                &row_refs,
                repository_context,
                Some(deadline),
            )
            .await?;
        let mut authorized = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let Some(row) = matched.get(&candidate.candidate_id) else {
                classification_omitted.insert(candidate.candidate_id);
                continue;
            };
            if blocked_rows.contains(&row.row_id) {
                blocked_candidates.insert(candidate.candidate_id);
                continue;
            }
            authorized.push(candidate);
        }
        Ok(authorized)
    }

    pub(super) async fn blocked_read_rows(
        &self,
        report: Option<&evertrace_codex::CodexCapabilities>,
        snapshot: &ProjectionSnapshot,
        rows: &[&ObjectRow],
        repository_context: Option<evertrace_domain::ids::RepositoryId>,
    ) -> Result<BTreeSet<String>, McpServiceError> {
        self.blocked_read_rows_from_rows(report, &snapshot.rows, rows, repository_context, None)
            .await
    }

    async fn blocked_read_rows_from_rows(
        &self,
        report: Option<&evertrace_codex::CodexCapabilities>,
        all_rows: &[ObjectRow],
        rows: &[&ObjectRow],
        repository_context: Option<evertrace_domain::ids::RepositoryId>,
        deadline: Option<std::time::Instant>,
    ) -> Result<BTreeSet<String>, McpServiceError> {
        let lookup = all_rows
            .iter()
            .map(|row| (row.row_id.as_str(), row))
            .collect::<BTreeMap<_, _>>();
        let mut blocked = crate::session_import::blocked_source_rows_from_rows_before(
            &self.writer,
            report,
            all_rows,
            rows,
            self.runtime_snapshot.effective_config_hash,
            Some(&lookup),
            deadline,
        )
        .await
        .map_err(|_| McpServiceError::Store)?;
        let scopes = crate::repository::row_repository_contexts_from_scopes(all_rows.iter(), rows)
            .map_err(|_| McpServiceError::Store)?;
        let mut ids = scopes.values().flatten().copied().collect::<BTreeSet<_>>();
        ids.extend(repository_context);
        let repositories = match deadline {
            Some(deadline) => {
                crate::repository::blocked_repositories_before(
                    &self.writer,
                    ids,
                    report,
                    self.runtime_snapshot.effective_config_hash,
                    deadline,
                )
                .await
            }
            None => {
                crate::repository::blocked_repositories(
                    &self.writer,
                    ids,
                    report,
                    self.runtime_snapshot.effective_config_hash,
                )
                .await
            }
        }
        .map_err(|_| McpServiceError::Store)?;
        if repository_context.is_some_and(|id| repositories.contains(&id)) {
            blocked.extend(rows.iter().map(|row| row.row_id.clone()));
            return Ok(blocked);
        }
        blocked.extend(
            scopes
                .into_iter()
                .filter(|(_, ids)| !ids.is_disjoint(&repositories))
                .map(|(row, _)| row.to_owned()),
        );
        Ok(blocked)
    }

    pub(super) async fn rejected_passive_search_scope(
        &self,
        request_id: RequestId,
        binding: &McpResolvedScope,
        anchor: Option<&McpQueryAnchor>,
        deadline: std::time::Instant,
    ) -> Result<Option<McpServiceResult>, McpServiceError> {
        if binding.workspace == evertrace_codex::binding::PublicWorkspace::Active {
            return Ok(None);
        }
        let Some(anchor) = anchor.filter(|_| binding.mechanism == McpScopeMechanism::ExactClaim)
        else {
            return Ok(Some(scope_unresolved(request_id)));
        };
        let Some(repository) = anchor.repository_id else {
            return Ok(Some(scope_unresolved(request_id)));
        };
        self.rejected_search_shard(
            request_id,
            &scope_label_for_binding(binding, Some(anchor)),
            repository,
            binding.repository_report.as_deref(),
            deadline,
        )
        .await
    }

    async fn rejected_search_shard(
        &self,
        request_id: RequestId,
        scope_label: &str,
        repository: RepositoryId,
        report: Option<&evertrace_codex::CodexCapabilities>,
        deadline: std::time::Instant,
    ) -> Result<Option<McpServiceResult>, McpServiceError> {
        let expires = tokio::time::Instant::from_std(deadline);
        let check = crate::repository::blocked_repositories_before(
            &self.writer,
            BTreeSet::from([repository]),
            report,
            self.runtime_snapshot.effective_config_hash,
            deadline,
        );
        let outcome = tokio::time::timeout_at(expires, Box::pin(check)).await;
        let (status, completeness, reason) = match outcome {
            Ok(result) if tokio::time::Instant::now() < expires => {
                if result.map_err(|_| McpServiceError::Store)?.is_empty() {
                    return Ok(None);
                }
                (
                    McpServiceStatus::Untrusted,
                    "unknown",
                    "repository_read_restricted",
                )
            }
            _ => (
                McpServiceStatus::Partial,
                "partial",
                "search_deadline_exhausted",
            ),
        };
        Ok(Some(empty_result(
            request_id,
            status,
            scope_label,
            completeness,
            [reason],
        )))
    }

    pub(super) fn normal_search(
        &self,
        request_id: RequestId,
        scope: NormalSearchScope,
        query: String,
    ) -> Pin<Box<dyn Future<Output = Result<McpServiceResult, McpServiceError>> + Send + '_>> {
        Box::pin(async move { self.normal_search_inner(request_id, scope, &query).await })
    }

    async fn normal_search_inner(
        &self,
        request_id: RequestId,
        scope: NormalSearchScope,
        input: &str,
    ) -> Result<McpServiceResult, McpServiceError> {
        let now = unix_time_us_for_mcp();
        let label = scope_label_for_binding(&scope.binding, Some(&scope.anchor));
        let remaining = scope
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        let latency_us = u64::try_from(remaining.as_micros()).unwrap_or(u64::MAX);
        if latency_us == 0 {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::Partial,
                &label,
                "partial",
                ["search_deadline_exhausted"],
            ));
        }

        let Ok((query_text, declared_filters)) = crate::search::explicit_search_filters(input)
        else {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::InvalidInput,
                &label,
                "unknown",
                ["invalid_search_filter"],
            ));
        };
        let filters = declared_filters.unwrap_or_default();
        let scope_boundary = filters.scope.or_else(|| {
            if scope.anchor.task_id.is_some() {
                None
            } else if let Some(worktree_id) = scope.anchor.worktree_id {
                Some(ScopeBoundary::Worktree { worktree_id })
            } else {
                scope
                    .anchor
                    .repository_id
                    .map(|repository_id| ScopeBoundary::Repository { repository_id })
            }
        });
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        let repository_report = scope
            .binding
            .repository_report
            .as_deref()
            .or(report.as_ref());

        let scoped_repo = match scope_boundary {
            Some(ScopeBoundary::Repository { repository_id }) => Some(repository_id),
            _ => scope.anchor.repository_id,
        };
        if let Some(repository_id) = scoped_repo
            && let Some(rejected) = self
                .rejected_search_shard(
                    request_id,
                    &label,
                    repository_id,
                    repository_report,
                    scope.deadline,
                )
                .await?
        {
            return Ok(rejected);
        }

        let mut relation_requirements = Vec::new();
        if let Some((kind, _)) =
            crate::search::explicit_atom_relation(query_text, &scope.target_anchors)
        {
            relation_requirements.push(kind.to_owned());
        } else if let Some(work_rel) = scope.work_relation {
            relation_requirements.extend(work_rel.kinds().iter().map(|k| (*k).to_owned()));
        }
        let exact_slots = crate::search::explicit_exact_slots(query_text, &scope.target_anchors)
            .unwrap_or_default();
        let mut exact_identifiers = scope.target_anchors.clone();
        for slot in exact_slots {
            if !exact_identifiers.contains(&slot) {
                exact_identifiers.push(slot);
            }
        }
        let (search_cfg, embedding_cfg, rerank_cfg, llm_cfg) =
            match self.operation_config.as_deref() {
                Some(effective) => (
                    effective.config().search.clone(),
                    effective.config().embedding.clone(),
                    effective.config().rerank.clone(),
                    effective.config().llm.clone(),
                ),
                None => (
                    evertrace_domain::config::SearchConfig::default(),
                    evertrace_domain::config::EmbeddingConfig::default(),
                    evertrace_domain::config::RerankConfig::default(),
                    evertrace_domain::config::LlmConfig::default(),
                ),
            };
        let effective_mode = filters.mode.unwrap_or(search_cfg.default_mode);
        let final_limit = match effective_mode {
            evertrace_domain::config::SearchMode::Fast => {
                u32::from(search_cfg.fast_candidate_limit.clamp(1, 10))
            }
            evertrace_domain::config::SearchMode::Deep => {
                u32::from(search_cfg.deep_candidate_limit.clamp(1, 16))
            }
        };
        let retrieval_pool_limit = if rerank_cfg.enabled {
            final_limit.max(u32::from(rerank_cfg.top_n)).min(32)
        } else {
            final_limit
        };
        let base_token_budget = match effective_mode {
            evertrace_domain::config::SearchMode::Fast => 1_200_u32,
            evertrace_domain::config::SearchMode::Deep => 2_400_u32,
        };
        let retrieval_token_budget = base_token_budget
            .saturating_mul(retrieval_pool_limit)
            .div_ceil(final_limit.max(1))
            .min(8_192);

        let temporal = scope.temporal;
        let mut quantity = vec![QuantityConstraint::ResultLimit {
            limit: retrieval_pool_limit,
        }];
        if let Some(unit) = scope.count_unit {
            quantity.push(QuantityConstraint::DistinctCount { unit });
        }

        let mut context = SearchContext {
            query_anchor: scope.anchor.search_anchor(),
            execution: scope
                .anchor
                .execution_context(scope.context.frontier, &scope.context.scope),
            intent: SearchIntent::StageAssistance,
            raw_query: query_text.to_owned(),
            protected_query: query_text.to_owned(),
            protected_facets: BTreeSet::new(),
            query_facets: QueryFacetSet {
                object_kind: None,
                record_states: None,
                capture_completeness: filters.capture_completeness,
                statement_role: evertrace_domain::query::StatementRole::Unknown,
                parse_status: FacetParseStatus::Complete,
                target_anchors: scope.target_anchors.clone(),
                exact_identifiers,
                condition_literals: Vec::new(),
                relation_requirements,
                polarity: Polarity::Positive,
                explicit_exclusions: Vec::new(),
                temporal_mode: temporal.map_or(TemporalMode::Current, |(_, mode, _)| mode),
                temporal_qualifiers: temporal
                    .into_iter()
                    .map(|(_, _, qualifier)| qualifier)
                    .collect(),
                quantity_constraints: quantity,
                scope_boundary,
                source_boundary: filters.source,
                answer_shape: temporal.map(|(shape, _, _)| shape),
                lifecycle_boundary: filters.lifecycle.unwrap_or(LifecycleBoundary::Active),
            },
            task_id: scope.anchor.task_id,
            repository_id: scope.anchor.repository_id,
            worktree_id: scope.anchor.worktree_id,
            suppression: deletion_suppression_rows(scope.context.frontier, &scope.context.rows)?,
            budget: RetrievalBudget {
                candidates_remaining: retrieval_pool_limit,
                tokens_remaining: retrieval_token_budget,
                latency_us_remaining: latency_us,
                hops_remaining: if scope.work_relation.is_some() { 2 } else { 1 },
                follow_ups_remaining: 0,
            },
        };
        self.protect_search_context(&mut context)?;
        if !self.verify_protected_filters(input, declared_filters)? {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::Partial,
                &label,
                "unknown",
                ["protected_facet_unverifiable"],
            ));
        }

        let include_probationary = self.operation_config.as_ref().map_or_else(
            || evertrace_domain::config::ProcedureConfig::default().include_probationary,
            |config| config.config().procedure.include_probationary,
        );
        let procedures = crate::procedure::ProcedureUsageCurrentView::from_promotion_rows(
            scope.context.frontier,
            &scope.context.rows,
        )
        .map_err(|_| McpServiceError::Store)?
        .searchable_procedure_revisions(include_probationary);
        let methods = crate::procedure::readable_revisions_from_rows(
            &self.writer,
            &scope.context.rows,
            repository_report,
            self.runtime_snapshot.effective_config_hash,
            (scope.anchor.repository_id, scope.anchor.worktree_id),
            None,
            scope.deadline,
        )
        .await
        .map_err(|_| McpServiceError::Store)?;

        let read_access = SearchReadAccess {
            writer: &self.writer,
            authority: crate::repository::RepositoryReadAuthority::retained(repository_report)
                .with_policy(
                    self.operation_config
                        .as_deref()
                        .map(|cfg| &cfg.config().session_import),
                ),
            selected_task: scope.anchor.task_id,
            frontier: scope.context.frontier,
            config_hash: self.runtime_snapshot.effective_config_hash,
            deadline: scope.deadline,
        };
        let active_workspace =
            scope.binding.workspace == evertrace_codex::binding::PublicWorkspace::Active;
        let rule_context = Box::pin(crate::search::execution::current_rule_context(
            &read_access,
            &context,
            active_workspace,
            now,
        ))
        .await;
        let active_rules = if !filters.has_narrowing_filters()
            && context.query_facets.target_anchors.is_empty()
            && !evertrace_domain::query::valid_target_reference(query_text.trim())
        {
            Box::pin(crate::search::scoped_rule_semantics(
                &self.search_index,
                &read_access,
                &rule_context,
                &mut context.budget,
                self.session_report.as_deref(),
            ))
            .await
            .active_references()
            .into_iter()
            .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::new()
        };

        let query_embedding = crate::search::query::embed_search_query(
            &embedding_cfg,
            &context.protected_query,
            scope.deadline,
        )
        .await;
        let remaining_after_embed = scope
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        context.budget.latency_us_remaining = u64::try_from(remaining_after_embed.as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        let vitality_overlay = self.vitality.as_ref().map(|store| store.overlay());
        let authorized_procedures = procedures.clone();
        let mut search = ProductionSearch::new(self.search_index.clone())
            .with_validated_frontier(scope.context.frontier)
            .with_raw_sources(true)
            .with_procedure_revisions(procedures)
            .with_method_proposal_revisions(methods)
            .with_active_rule_revisions(active_rules);
        if let Some(overlay) = vitality_overlay
            .as_ref()
            .filter(|o| !o.dormant_ids.is_empty() || !o.fade_bps.is_empty())
        {
            search = search.with_vitality_overlay(crate::search::query::VitalitySearchOverlay {
                mode: crate::search::query::VitalitySearchMode::ExcludeDormant,
                overlay: overlay.clone(),
            });
        }
        let mut found = search
            .search_with_embedding(
                context.clone(),
                query_embedding
                    .as_deref()
                    .map(|vec| (embedding_cfg.model.as_str(), vec)),
            )
            .await
            .map_err(|_| McpServiceError::Store)?;

        let mut items = Vec::new();
        let mut classification_omitted = BTreeSet::new();
        let mut blocked_candidates = BTreeSet::new();
        let deep_allowed = effective_mode == evertrace_domain::config::SearchMode::Deep
            && found.completeness != evertrace_domain::query::RetrievalCompleteness::Unknown;

        if !found.candidates.is_empty() || deep_allowed {
            let (frontier, mut rows_vec) = self
                .load_normal_search_candidate_rows(&scope, &found.candidates)
                .await?;

            // Strictly authorize Round-1 candidates before any external LLM rewrite or rerank call.
            let round1_candidates = std::mem::take(&mut found.candidates);
            let mut authorized_candidates = self
                .authorize_search_candidates(
                    repository_report,
                    &rows_vec,
                    scope.anchor.repository_id,
                    scope.deadline,
                    round1_candidates,
                    &mut classification_omitted,
                    &mut blocked_candidates,
                )
                .await?;

            if deep_allowed {
                authorized_candidates = self
                    .expand_deep_round2(
                        &scope,
                        &search,
                        &context,
                        &llm_cfg,
                        &search_cfg,
                        &embedding_cfg,
                        repository_report,
                        &mut rows_vec,
                        scope.anchor.repository_id,
                        scope.deadline,
                        authorized_candidates,
                        &mut found.completeness,
                        &mut found.omitted_refs,
                        &mut classification_omitted,
                        &mut blocked_candidates,
                    )
                    .await;
            }
            let rows = &rows_vec;

            crate::search::query::rerank_authorized_candidates(
                &rerank_cfg,
                &context.protected_query,
                &mut authorized_candidates,
                scope.deadline,
            )
            .await;
            let keep = usize::try_from(final_limit).unwrap_or(3);
            trim_authorized_bucketed(&mut authorized_candidates, keep, &mut found.omitted_refs);
            for surviving in &authorized_candidates {
                found.omitted_refs.remove(&surviving.candidate_id);
            }
            found.candidates = authorized_candidates;

            let mut procedure_revisions = BTreeSet::new();
            let mut digest_bridge_refs = BTreeSet::new();
            for candidate in &found.candidates {
                if candidate.object_kind.as_deref() == Some("procedure_revision") {
                    procedure_revisions.insert(candidate.candidate_id.clone());
                    continue;
                }
                if candidate.object_kind.as_deref() == Some("semantic_digest")
                    && let Ok(Some((row, _))) =
                        select_object_row_rows(rows, &candidate.candidate_id)
                    && let Ok(Some(digest)) = super::work::semantic_digest(row)
                {
                    digest_bridge_refs.insert(digest.semantic_digest_id.to_string());
                    for r in digest.selected_direct_refs.iter().take(12) {
                        digest_bridge_refs.insert(r.clone());
                    }
                }
                if let Some(item) = classify_search_candidate_rows(rows, &label, candidate, now) {
                    items.push(item);
                } else {
                    classification_omitted.insert(candidate.candidate_id.clone());
                }
            }

            let needs_bridge = !digest_bridge_refs.is_empty()
                && procedure_revisions.len() < 2
                && !authorized_procedures.is_empty();
            if !procedure_revisions.is_empty() || needs_bridge {
                let procedure_view =
                    crate::procedure::ProcedureUsageCurrentView::from_rows(frontier, rows)
                        .map_err(|_| McpServiceError::Store)?;
                if needs_bridge {
                    let room = 2_usize.saturating_sub(procedure_revisions.len());
                    for rev_id in procedure_view.bridged_procedure_revisions(
                        &authorized_procedures,
                        &digest_bridge_refs,
                        room,
                    ) {
                        procedure_revisions.insert(rev_id);
                    }
                }
                let revision_list = procedure_revisions.iter().cloned().collect::<Vec<_>>();
                classification_omitted.extend(procedure_revisions);
                if revision_list.is_empty() {
                    // Nothing to route or emit.
                } else if let (Some(workstream), Some(episode)) =
                    (scope.anchor.workstream_id, scope.anchor.episode_revision_id)
                {
                    let routed = procedure_view
                        .route_search_rows(rows, &scope.anchor, &context, &revision_list)
                        .map_err(|_| McpServiceError::Store)?;
                    let command_id = CommandId::from_uuid(request_id.as_uuid())
                        .map_err(|_| McpServiceError::Store)?;
                    let mut route_events = Vec::new();
                    for item in routed.items {
                        let route_context = ProposalCommandContext {
                            command_id,
                            occurred_at_us: now,
                            effective_config_hash: self.runtime_snapshot.effective_config_hash,
                            algorithm_revision: "s34-mcp-procedure-route-v1".into(),
                        };
                        let resolution = crate::procedure::begin_procedure_usage(
                            &procedure_view,
                            route_context.clone(),
                            &item,
                            workstream,
                            episode,
                        )
                        .map_err(|_| McpServiceError::Store)?;
                        match resolution {
                            crate::procedure::ProcedureUsageResolution::Command {
                                command, ..
                            } => route_events.extend_from_slice(command.events()),
                            crate::procedure::ProcedureUsageResolution::NoDelta(usage)
                                if usage.stage
                                    == evertrace_domain::procedure::ProcedureUsageStage::Routed =>
                            {
                                let command = procedure_view
                                    .reroute_pending_usage(route_context, &usage)
                                    .map_err(|_| McpServiceError::Store)?;
                                route_events.extend_from_slice(command.events());
                            }
                            _ => {}
                        }
                        let apply = item.decision == crate::procedure::ProcedureDecision::Apply;
                        let guardrail_only =
                            item.mode == crate::procedure::ProcedureGuidanceMode::GuardrailOnly;
                        let rev = procedure_view.current_procedure_by_revision(item.revision_id);
                        let presentation = format_procedure_presentation(
                            rev.map(|r| &r.draft),
                            rev.map(|r| r.created_at_us),
                            ProcedurePresentationMeta {
                                decision: if apply { "APPLY" } else { "DEFER" },
                                reason: item.reason,
                                guardrail_only,
                                usage_tracked: true,
                            },
                            (&item.avoid, &item.excludes, &item.pitfalls),
                            (apply && !guardrail_only)
                                .then_some(&item.actions)
                                .and_then(Option::as_ref),
                            (apply && !guardrail_only)
                                .then_some(&item.done)
                                .and_then(Option::as_ref),
                        )
                        .map_err(|_| McpServiceError::Store)?;
                        let text = serde_json::to_string(&presentation)
                            .map_err(|_| McpServiceError::Store)?;
                        classification_omitted.remove(&item.revision_id.to_string());
                        items.push(procedure_mcp_item(
                            item.procedure_id.to_string(),
                            item.revision_id.to_string(),
                            label.clone(),
                            if apply { "apply" } else { "defer" },
                            text,
                        ));
                    }
                    if !route_events.is_empty() {
                        let command = JournalCommand::new(command_id, route_events)
                            .map_err(|_| McpServiceError::Store)?;
                        self.writer
                            .commit_if_frontier(command, now, frontier)
                            .await
                            .map_err(|_| McpServiceError::Store)?;
                    }
                } else {
                    for rev in procedure_view.untracked_search_revisions(&context, &revision_list) {
                        let presentation = format_draft_procedure_presentation(
                            &rev.draft,
                            rev.created_at_us,
                            "scope_matched_untracked",
                        )
                        .map_err(|_| McpServiceError::Store)?;
                        let text = serde_json::to_string(&presentation)
                            .map_err(|_| McpServiceError::Store)?;
                        classification_omitted.remove(&rev.revision_id.to_string());
                        items.push(procedure_mcp_item(
                            rev.procedure_id.to_string(),
                            rev.revision_id.to_string(),
                            label.clone(),
                            "apply",
                            text,
                        ));
                    }
                }
            }
            if !blocked_candidates.is_empty() {
                found
                    .degraded_reasons
                    .insert("source_read_restricted".into());
                found
                    .candidates
                    .retain(|c| !blocked_candidates.contains(&c.candidate_id));
            }
        }

        // Zero-hit dormant fallback: only check cold pool when active search returned 0 items.
        let mut dormant_fallback = false;
        if items.is_empty()
            && let Some(overlay) = vitality_overlay
                .as_ref()
                .filter(|o| !o.dormant_ids.is_empty())
            && std::time::Instant::now() < scope.deadline
        {
            let remaining = scope
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            let mut fallback_ctx = context.clone();
            fallback_ctx.budget.latency_us_remaining = u64::try_from(remaining.as_micros())
                .unwrap_or(u64::MAX)
                .max(1);
            let fallback_search = search
                .clone()
                .with_raw_sources(false)
                .with_vitality_overlay(crate::search::query::VitalitySearchOverlay {
                    mode: crate::search::query::VitalitySearchMode::OnlyDormant,
                    overlay: overlay.clone(),
                });
            if let Ok(fallback_found) = fallback_search
                .search_with_embedding(
                    fallback_ctx,
                    query_embedding
                        .as_deref()
                        .map(|vec| (embedding_cfg.model.as_str(), vec)),
                )
                .await
                && !fallback_found.candidates.is_empty()
            {
                let (_, fallback_rows) = self
                    .load_normal_search_candidate_rows(&scope, &fallback_found.candidates)
                    .await?;
                let mut fb_omitted = BTreeSet::new();
                let mut fb_blocked = BTreeSet::new();
                let mut authorized = self
                    .authorize_search_candidates(
                        repository_report,
                        &fallback_rows,
                        scope.anchor.repository_id,
                        scope.deadline,
                        fallback_found.candidates,
                        &mut fb_omitted,
                        &mut fb_blocked,
                    )
                    .await?;
                let fb_keep = usize::try_from(final_limit).unwrap_or(3).min(3);
                authorized.truncate(fb_keep);
                for candidate in &authorized {
                    if let Some(mut item) =
                        classify_search_candidate_rows(&fallback_rows, &label, candidate, now)
                    {
                        item.applicability = Some("dormant_fallback".into());
                        items.push(item);
                    }
                }
                if !items.is_empty() {
                    found.candidates = authorized;
                    dormant_fallback = true;
                }
            }
        }

        if !dormant_fallback && let Some(vitality) = &self.vitality {
            let max_streak = self.operation_config.as_deref().map_or_else(
                || {
                    evertrace_domain::config::DreamingConfig::default()
                        .forgetting_weak_refresh_max_streak
                },
                |cfg| cfg.config().dreaming.forgetting_weak_refresh_max_streak,
            );
            let weak_keys = items
                .iter()
                .take(3)
                .filter_map(|item| {
                    let kind = match item.kind.as_str() {
                        "atom_revision" => evertrace_store::VitalityObjectKind::Atom,
                        "procedure_revision" => evertrace_store::VitalityObjectKind::Procedure,
                        _ => return None,
                    };
                    item.object_ref.clone().map(|id| (kind, id))
                })
                .collect::<Vec<_>>();
            if !weak_keys.is_empty() {
                vitality.record_weak_hits(weak_keys, max_streak, now);
            }
        }

        let cwd_only = scope.binding.mechanism == McpScopeMechanism::CwdOnly;
        Ok(Self::search_result_from_review(
            request_id,
            label,
            cwd_only,
            dormant_fallback,
            found,
            items,
            classification_omitted,
            blocked_candidates,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn search_result_from_review(
        request_id: RequestId,
        label: String,
        cwd_only: bool,
        dormant_fallback: bool,
        mut found: evertrace_domain::query::SearchResult,
        items: Vec<McpServiceItem>,
        classification_omitted: BTreeSet<String>,
        blocked_candidates: BTreeSet<String>,
    ) -> McpServiceResult {
        if items.iter().any(|item| {
            item.authority.as_deref() == Some("project_policy")
                && item.applicability.as_deref() == Some("support_unavailable")
        }) {
            found
                .degraded_reasons
                .insert("project_policy_support_unavailable".into());
        }
        let trimmed = [
            "search_access_window_exhausted",
            "evidence_channel_budget_exhausted",
            "retrieval_budget_exhausted",
            "relation_candidate_budget_exhausted",
            "relation_fanout_truncated",
        ]
        .iter()
        .any(|reason| found.degraded_reasons.contains(*reason));
        let unproven = trimmed
            || found.completeness == RetrievalCompleteness::Unknown
            || found.budget.latency_us_remaining == 0
            || [
                "search_target_unresolved",
                "search_relation_unresolved",
                "descriptive_conflict_unresolved",
                "normative_supersession_unresolved",
                "normative_cohort_unresolved",
                "normative_resolution_incomplete",
                "search_exact_request_partial",
                "search_entity_list_partial",
                "search_bounded_operator_partial",
                "source_sequence_coverage_unverified",
                "search_access_unavailable",
                "search_deadline_exhausted",
                "source_read_restricted",
                "project_policy_support_unavailable",
            ]
            .iter()
            .any(|reason| found.degraded_reasons.contains(*reason))
            || found
                .degraded_reasons
                .contains("read_access_frontier_changed")
            || found.projection_frontier < found.authoritative_frontier;
        let mut omitted_refs = found.omitted_refs;
        omitted_refs.extend(classification_omitted);
        omitted_refs.retain(|reference| !blocked_candidates.contains(reference.as_str()));
        let index_failed = [
            "fts_unavailable",
            "evidence_fts_unavailable",
            "evidence_structured_unavailable",
            "structured_channel_unavailable",
            "normative_channel_unavailable",
            "recall_source_channel_unavailable",
            "target_anchor_channel_unavailable",
            "relation_target_channel_unavailable",
            "relation_channel_unavailable",
            "named_gap_channel_unavailable",
        ]
        .iter()
        .any(|reason| found.degraded_reasons.contains(*reason));
        let status = if unproven || !omitted_refs.is_empty() {
            McpServiceStatus::Partial
        } else if found.completeness == RetrievalCompleteness::Conflicted
            && !found.candidates.is_empty()
        {
            McpServiceStatus::Conflict
        } else if index_failed {
            McpServiceStatus::DegradedIndex
        } else if !found.degraded_reasons.is_empty() {
            McpServiceStatus::Partial
        } else if found.candidates.is_empty() {
            McpServiceStatus::NoMatch
        } else {
            McpServiceStatus::Ok
        };
        let completeness = match (found.completeness, status) {
            (
                RetrievalCompleteness::Complete,
                McpServiceStatus::Partial | McpServiceStatus::DegradedIndex,
            )
            | (RetrievalCompleteness::Partial, _) => "partial",
            (RetrievalCompleteness::Complete, _) => "complete",
            (RetrievalCompleteness::Conflicted, _) => "conflicted",
            (RetrievalCompleteness::Unknown, _) => "unknown",
        };
        McpServiceResult {
            request_id,
            status,
            scope: label,
            freshness: if found.projection_frontier == found.authoritative_frontier {
                "current".into()
            } else {
                "stale".into()
            },
            completeness: completeness.into(),
            items,
            warnings: {
                let mut warnings = found.degraded_reasons.into_iter().collect::<Vec<_>>();
                if cwd_only {
                    warnings.push("cwd_only_scope".into());
                }
                if dormant_fallback {
                    warnings.push("dormant_fallback_results".into());
                }
                warnings
            },
            truncated: trimmed || !omitted_refs.is_empty(),
            next_refs: omitted_refs.into_iter().take(32).collect(),
        }
    }

    pub(super) async fn search_due(
        &self,
        request_id: RequestId,
        mut scope: McpRequestScope,
    ) -> Result<McpServiceResult, McpServiceError> {
        if !matches!(
            scope.anchor.mechanism,
            McpScopeMechanism::ExactClaim | McpScopeMechanism::ConnectionScoped
        ) || scope.anchor.session_id.is_none()
            || scope.anchor.execution_lane_id.is_none()
            || scope.anchor.episode_revision_id.is_none()
        {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::ScopeUnresolved,
                &scope_label(&scope),
                "unknown",
                ["scope_unresolved"],
            ));
        }
        let blocked = crate::repository::blocked_repositories(
            &self.writer,
            scope.anchor.repository_id.into_iter().collect(),
            scope.binding.repository_report.as_deref(),
            self.runtime_snapshot.effective_config_hash,
        )
        .await
        .map_err(|_| McpServiceError::Store)?;
        if !blocked.is_empty() {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::NoMatch,
                &scope_label(&scope),
                "current",
                ["repository_read_restricted"],
            ));
        }
        let now = unix_time_us_for_mcp();
        let request_ref = request_id.to_string();
        let mut stale_retries = 0;
        for _ in 0..3 {
            let matching = scope
                .snapshot
                .data_rows()
                .filter(|row| {
                    row.object_kind.as_deref() == Some("recall_need")
                        && row.session_id.as_deref() == scope.anchor.session_id.as_deref()
                })
                .map(evertrace_store::projections::recall_need)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| McpServiceError::Store)?
                .into_iter()
                .flatten()
                .filter(|need| {
                    Some(need.session_id.as_str()) == scope.anchor.session_id.as_deref()
                        && Some(need.execution_lane_id) == scope.anchor.execution_lane_id
                        && Some(need.episode_revision_id) == scope.anchor.episode_revision_id
                        && need.obligation_state == RecallObligationState::Active
                        && need
                            .obligation_expires_at_us
                            .is_none_or(|expiry| expiry > now)
                        && (need.agent_response == RecallAgentResponse::NotRetrieved
                            || need.active_retrieval_request_id.as_deref()
                                == Some(request_ref.as_str())
                                && matches!(
                                    need.agent_response,
                                    RecallAgentResponse::RetrievalClaimed
                                        | RecallAgentResponse::RetrievalReturned
                                ))
                })
                .take(3)
                .collect::<Vec<_>>();
            let Some(need) = (matching.len() == 1).then(|| matching[0].clone()) else {
                return Ok(if matching.is_empty() {
                    empty_result(
                        request_id,
                        McpServiceStatus::NoRecallNeeded,
                        &scope_label(&scope),
                        "current",
                        [],
                    )
                } else {
                    empty_result(
                        request_id,
                        McpServiceStatus::ScopeUnresolved,
                        &scope_label(&scope),
                        "current",
                        ["ambiguous_recall_need"],
                    )
                });
            };
            let access = crate::recall::recall_read_access(
                &self.writer,
                scope.binding.repository_report.as_deref(),
                need.task_id,
                scope.snapshot.frontier,
                self.runtime_snapshot.effective_config_hash,
            );
            match Box::pin(crate::recall::revalidate_need_for_delivery(
                &scope.snapshot,
                &need,
                &access,
                now,
            ))
            .await
            .map_err(|_| McpServiceError::Store)?
            {
                crate::recall::RecallNeedValidity::Valid => {}
                crate::recall::RecallNeedValidity::Unavailable => {
                    return Ok(empty_result(
                        request_id,
                        McpServiceStatus::NoRecallNeeded,
                        &scope_label(&scope),
                        "current",
                        ["recall_need_not_current"],
                    ));
                }
                crate::recall::RecallNeedValidity::Terminal(state) => {
                    let event = crate::recall::terminal_need_event(&need, state)
                        .map_err(|_| McpServiceError::Store)?;
                    let command = recall_ledger_command(
                        event,
                        now,
                        self.runtime_snapshot.effective_config_hash,
                    )?;
                    match self
                        .writer
                        .commit_if_frontier(command, now, scope.snapshot.frontier)
                        .await
                    {
                        Ok(_) => {
                            return Ok(empty_result(
                                request_id,
                                McpServiceStatus::NoRecallNeeded,
                                &scope_label(&scope),
                                "current",
                                [],
                            ));
                        }
                        Err(WriterActorError::StaleFrontier) if stale_retries == 0 => {
                            stale_retries += 1;
                            scope.snapshot = self
                                .writer
                                .project()
                                .await
                                .map_err(|_| McpServiceError::Store)?;
                            continue;
                        }
                        Err(_) => return Err(McpServiceError::Store),
                    }
                }
            }
            if need.active_retrieval_request_id.as_deref() == Some(request_ref.as_str()) {
                if need.agent_response == RecallAgentResponse::RetrievalReturned {
                    return self.due_result(request_id, &scope, need).await;
                }
                let result = match self.due_result(request_id, &scope, need.clone()).await {
                    Ok(value) => value,
                    Err(error) => {
                        let unknown = evertrace_domain::recall::RecallRetrievalOutcome {
                            request_id: request_ref.clone(),
                            recall_need_id: need.recall_need_id,
                            recall_need_hash: need.recall_need_hash,
                            state: RetrievalOutcomeState::Unknown,
                            occurred_at_us: now,
                        };
                        if let Ok(command) = recall_retrieval_command(
                            unknown,
                            now,
                            self.runtime_snapshot.effective_config_hash,
                        ) {
                            let _ = self
                                .writer
                                .commit_if_frontier(command, now, scope.snapshot.frontier)
                                .await;
                        }
                        return Err(error);
                    }
                };
                let returned = evertrace_domain::recall::RecallRetrievalOutcome {
                    request_id: request_ref.clone(),
                    recall_need_id: need.recall_need_id,
                    recall_need_hash: need.recall_need_hash,
                    state: RetrievalOutcomeState::Returned,
                    occurred_at_us: now,
                };
                let command = recall_retrieval_command(
                    returned,
                    now,
                    self.runtime_snapshot.effective_config_hash,
                )?;
                match self
                    .writer
                    .commit_if_frontier(command, now, scope.snapshot.frontier)
                    .await
                {
                    Ok(_) => return Ok(result),
                    Err(WriterActorError::StaleFrontier) if stale_retries == 0 => {
                        stale_retries += 1;
                        scope.snapshot = self
                            .writer
                            .project()
                            .await
                            .map_err(|_| McpServiceError::Store)?;
                        continue;
                    }
                    Err(_) => return Err(McpServiceError::Store),
                }
            }
            let outcome = evertrace_domain::recall::RecallRetrievalOutcome {
                request_id: request_ref.clone(),
                recall_need_id: need.recall_need_id,
                recall_need_hash: need.recall_need_hash,
                state: RetrievalOutcomeState::Claimed,
                occurred_at_us: now,
            };
            let command = recall_retrieval_command(
                outcome,
                now,
                self.runtime_snapshot.effective_config_hash,
            )?;
            match self
                .writer
                .commit_if_frontier(command, now, scope.snapshot.frontier)
                .await
            {
                Ok(_) => {
                    scope.snapshot = self
                        .writer
                        .project()
                        .await
                        .map_err(|_| McpServiceError::Store)?;
                }
                Err(WriterActorError::StaleFrontier) if stale_retries == 0 => {
                    stale_retries += 1;
                    scope.snapshot = self
                        .writer
                        .project()
                        .await
                        .map_err(|_| McpServiceError::Store)?;
                }
                Err(_) => return Err(McpServiceError::Store),
            }
        }
        Err(McpServiceError::Store)
    }

    pub(super) async fn get(
        &self,
        request_id: RequestId,
        mut scope: McpRequestScope,
        identifier: String,
    ) -> Result<McpServiceResult, McpServiceError> {
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        if let Some(file_query) = identifier.strip_prefix("history:").map(str::trim) {
            return self
                .get_code_evolution_chain(request_id, scope, report.as_ref(), file_query)
                .await;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_micros(750_000);
        let mut attempt = 0_u8;
        let (row, is_current) = loop {
            let selected = select_object_row(&scope.snapshot, &identifier);
            let Some((row, is_current)) = (match selected {
                Ok(value) => value,
                Err(_) => {
                    return Ok(empty_result(
                        request_id,
                        McpServiceStatus::InvalidInput,
                        &scope_label(&scope),
                        "unknown",
                        ["ambiguous_identifier"],
                    ));
                }
            }) else {
                return Ok(empty_result(
                    request_id,
                    McpServiceStatus::NotFound,
                    &scope_label(&scope),
                    "current",
                    [],
                ));
            };
            let repository_report = scope
                .binding
                .repository_report
                .as_deref()
                .or(report.as_ref());
            if row.object_kind.as_deref() == Some("revision_proposal_revision") {
                let selected = row.current_revision_id.iter().cloned().collect();
                let fresh = self
                    .writer
                    .project()
                    .await
                    .map_err(|_| McpServiceError::Store)?;
                let methods = crate::procedure::readable_revisions(
                    &self.writer,
                    &fresh,
                    repository_report,
                    self.runtime_snapshot.effective_config_hash,
                    (scope.anchor.repository_id, scope.anchor.worktree_id),
                    Some(&selected),
                    deadline,
                )
                .await
                .map_err(|_| McpServiceError::Store)?;
                if !is_current
                    || !row
                        .current_revision_id
                        .as_ref()
                        .is_some_and(|id| methods.contains(id))
                {
                    return Ok(empty_result(
                        request_id,
                        McpServiceStatus::NotFound,
                        &scope_label(&scope),
                        "current",
                        [],
                    ));
                }
            }
            let restricted = !self
                .blocked_read_rows(
                    repository_report,
                    &scope.snapshot,
                    &[row],
                    scope.anchor.repository_id,
                )
                .await?
                .is_empty();
            let read_access = SearchReadAccess {
                writer: &self.writer,
                authority: crate::repository::RepositoryReadAuthority::observed(repository_report)
                    .with_policy(
                        self.operation_config
                            .as_deref()
                            .map(|cfg| &cfg.config().session_import),
                    ),
                selected_task: None,
                frontier: scope.snapshot.frontier,
                config_hash: self.runtime_snapshot.effective_config_hash,
                deadline,
            };
            let field_check = if restricted {
                Err(evertrace_domain::error::ErrorCode::Untrusted)
            } else if let Some(
                kind @ ("atom_revision"
                | "procedure_revision"
                | "revision_proposal_revision"
                | "semantic_digest"),
            ) = row.object_kind.as_deref()
            {
                let revision = row
                    .current_revision_id
                    .as_deref()
                    .ok_or(McpServiceError::Store)?;
                let key = row.object_id.as_deref().ok_or(McpServiceError::Store)?;
                match kind {
                    "atom_revision" => read_access.check_revision(revision).await,
                    "procedure_revision" if !is_current => {
                        read_access.check_procedure_revision(key, revision).await
                    }
                    _ => read_access.check_current(key, revision, kind).await,
                }
            } else {
                Ok(())
            };
            if matches!(
                field_check,
                Err(evertrace_domain::error::ErrorCode::Conflict)
            ) && attempt < 2
                && std::time::Instant::now() < deadline
            {
                attempt += 1;
                scope.snapshot = self
                    .writer
                    .project()
                    .await
                    .map_err(|_| McpServiceError::Store)?;
                continue;
            }
            if field_check.is_err() {
                return Ok(empty_result(
                    request_id,
                    McpServiceStatus::NotFound,
                    &scope_label(&scope),
                    "current",
                    ["source_read_restricted"],
                ));
            }
            break (row.clone(), is_current);
        };
        let mut payload_omitted = false;
        let payload = if row.object_kind.as_deref() == Some("source_receipt") {
            let receipt = match row
                .payload_json
                .as_deref()
                .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok())
            {
                Some(JournalPayload::SourceReceiptRecorded(receipt)) => receipt,
                _ => return Err(McpServiceError::Store),
            };
            receipt.validate().map_err(|_| McpServiceError::Store)?;
            Some(
                serde_json::to_string(&serde_json::json!({
                    "cas_ref": receipt.cas_ref,
                    "original_length": receipt.original_length,
                    "protected_length": receipt.protected_length,
                    "protected_presentation": receipt.protected_presentation,
                }))
                .map_err(|_| McpServiceError::Store)?,
            )
        } else if row.object_kind.as_deref() == Some("semantic_digest") {
            let digest = match row
                .payload_json
                .as_deref()
                .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok())
            {
                Some(JournalPayload::SemanticDigestRecorded(digest)) => digest,
                _ => return Err(McpServiceError::Store),
            };
            let (formatted, truncated) =
                format_semantic_digest_for_mcp(&digest, MCP_DIGEST_GET_MAX_BYTES);
            payload_omitted = truncated;
            Some(formatted)
        } else {
            let raw = row
                .payload_json
                .as_ref()
                .filter(|payload| payload.len() <= 8_192)
                .map(|payload| payload.to_owned_string());
            payload_omitted = raw.is_none();
            raw
        };
        let retained_forgotten_source = retained_forgotten_source(&scope.snapshot, &row)?;
        let mut warnings = payload_omitted
            .then_some("payload_available_by_local_object_ref".into())
            .into_iter()
            .collect::<Vec<_>>();
        if retained_forgotten_source {
            warnings.push("source_retained_object_forgotten".into());
        }
        let now = unix_time_us_for_mcp();
        if !retained_forgotten_source
            && let Some(vitality) = &self.vitality
            && let Some(object_id) = row.object_id.as_deref()
        {
            let kind = match row.object_kind.as_deref() {
                Some("atom_revision") => Some(evertrace_store::VitalityObjectKind::Atom),
                Some("procedure_revision") => Some(evertrace_store::VitalityObjectKind::Procedure),
                _ => None,
            };
            if let Some(kind) = kind {
                vitality.record_strong_use(kind, object_id.to_owned(), true, true, now);
            }
        }
        let mut items = vec![classify_object_row(&row, payload, is_current, now)];
        let mut next_refs = Vec::new();
        if !retained_forgotten_source
            && matches!(
                row.object_kind.as_deref(),
                Some("atom_revision" | "semantic_digest")
            )
        {
            let repository_report = scope
                .binding
                .repository_report
                .as_deref()
                .or(report.as_ref());
            let (window_items, overflow_refs) = self
                .expand_grounded_evidence_window(&scope, repository_report, &row, now)
                .await?;
            items.extend(window_items);
            next_refs = overflow_refs;
        }
        Ok(McpServiceResult {
            request_id,
            status: McpServiceStatus::Ok,
            scope: scope_label(&scope),
            freshness: "current".into(),
            completeness: "complete".into(),
            items,
            warnings,
            truncated: payload_omitted,
            next_refs,
        })
    }

    async fn get_code_evolution_chain(
        &self,
        request_id: RequestId,
        scope: McpRequestScope,
        report: Option<&evertrace_codex::CodexCapabilities>,
        file_query: &str,
    ) -> Result<McpServiceResult, McpServiceError> {
        let label = scope_label(&scope);
        if file_query.is_empty() || file_query.len() > 256 {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::InvalidInput,
                &label,
                "current",
                ["invalid_history_query"],
            ));
        }
        let repo_report = scope.binding.repository_report.as_deref().or(report);
        let ev_rows: Vec<&ObjectRow> = scope
            .snapshot
            .rows
            .iter()
            .filter(|r| r.object_kind.as_deref() == Some("evidence_surface"))
            .collect();
        let blocked = self
            .blocked_read_rows(
                repo_report,
                &scope.snapshot,
                &ev_rows,
                scope.anchor.repository_id,
            )
            .await?;
        let steps = collect_code_evolution_chain(
            &scope.snapshot.rows,
            scope.anchor.repository_id,
            file_query,
            &blocked,
            12,
        );
        if steps.is_empty() {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::NoMatch,
                &label,
                "current",
                [],
            ));
        }
        let next_refs: Vec<String> = steps
            .iter()
            .rev()
            .take(8)
            .map(|s| s.obs_ref.clone())
            .collect();
        let text = serde_json::to_string(&serde_json::json!({
            "file_query": file_query,
            "step_count": steps.len(),
            "steps": steps,
        }))
        .map_err(|_| McpServiceError::Store)?;
        Ok(McpServiceResult {
            request_id,
            status: McpServiceStatus::Ok,
            scope: label.clone(),
            freshness: "current".into(),
            completeness: "complete".into(),
            items: vec![McpServiceItem {
                partition: McpItemPartition::Evidence,
                kind: "code_evolution_chain".into(),
                object_ref: Some(format!("history:{file_query}")),
                object_revision_ref: None,
                source_revision_ref: next_refs.first().cloned(),
                scope: Some(label),
                applicability: None,
                authority: None,
                content_trust: ContentTrust::Observed,
                capture_completeness: Some("complete".into()),
                instruction_authority: InstructionAuthority::None,
                text: Some(text),
            }],
            warnings: Vec::new(),
            truncated: false,
            next_refs,
        })
    }

    async fn expand_grounded_evidence_window(
        &self,
        scope: &McpRequestScope,
        repository_report: Option<&evertrace_codex::CodexCapabilities>,
        row: &ObjectRow,
        now: i64,
    ) -> Result<(Vec<McpServiceItem>, Vec<String>), McpServiceError> {
        let (anchor_obs, mut extra_refs) = extract_row_anchor_obs(row);
        if anchor_obs.is_empty() || scope.anchor.repository_id.is_none() {
            return Ok((Vec::new(), finalize_extra_refs(extra_refs, None)));
        }

        let anchor_set: std::collections::BTreeSet<evertrace_domain::ids::SourceObservationId> =
            anchor_obs.iter().copied().collect();
        let mut target_slots: std::collections::BTreeSet<(String, String, u64)> =
            std::collections::BTreeSet::new();
        let mut message_receipts = Vec::new();
        let mut surfaces_by_obs: BTreeMap<
            evertrace_domain::ids::SourceObservationId,
            (&ObjectRow, Box<EvidenceSurface>),
        > = BTreeMap::new();

        for candidate in scope.snapshot.data_rows() {
            match candidate.object_kind.as_deref() {
                Some("source_receipt") => {
                    if let Some(JournalPayload::SourceReceiptRecorded(receipt)) = candidate
                        .payload_json
                        .as_deref()
                        .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
                    {
                        if anchor_set.contains(&receipt.source_observation_id) {
                            let inst = receipt.source_instance_id.as_str().to_owned();
                            let rev = receipt.source_revision.as_str().to_owned();
                            let seq = receipt.source_sequence;
                            for s in seq.saturating_sub(MCP_GET_EVIDENCE_WINDOW_RADIUS)
                                ..=seq.saturating_add(MCP_GET_EVIDENCE_WINDOW_RADIUS)
                            {
                                target_slots.insert((inst.clone(), rev.clone(), s));
                            }
                        }
                        if receipt.observation_role
                            == evertrace_domain::evidence::ObservationRole::Message
                        {
                            message_receipts.push(receipt);
                        }
                    }
                }
                Some("evidence_surface") => {
                    if let Some(JournalPayload::EvidenceSurfaceRecorded(surface)) = candidate
                        .payload_json
                        .as_deref()
                        .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
                        && surface.repository_instance_id == scope.anchor.repository_id
                        && surface.validate().is_ok()
                    {
                        surfaces_by_obs.insert(
                            surface.source_observation_revision_ref,
                            (candidate, surface),
                        );
                    }
                }
                _ => {}
            }
        }

        // Order: exact anchors first (in caller order), then adjacent +-1 message turns by sequence.
        let mut ordered_obs: Vec<evertrace_domain::ids::SourceObservationId> = Vec::new();
        let mut seen_obs = std::collections::BTreeSet::new();
        for obs in &anchor_obs {
            if surfaces_by_obs.contains_key(obs) && seen_obs.insert(*obs) {
                ordered_obs.push(*obs);
            }
        }
        if !target_slots.is_empty() {
            let mut neighbors: Vec<(u64, evertrace_domain::ids::SourceObservationId)> = Vec::new();
            for receipt in &message_receipts {
                let obs = receipt.source_observation_id;
                if seen_obs.contains(&obs) || !surfaces_by_obs.contains_key(&obs) {
                    continue;
                }
                let key = (
                    receipt.source_instance_id.as_str().to_owned(),
                    receipt.source_revision.as_str().to_owned(),
                    receipt.source_sequence,
                );
                if target_slots.contains(&key) {
                    neighbors.push((receipt.source_sequence, obs));
                }
            }
            neighbors.sort_by_key(|(seq, obs)| (*seq, *obs));
            for (_, obs) in neighbors {
                if seen_obs.insert(obs) {
                    ordered_obs.push(obs);
                }
            }
        }

        let candidate_rows: Vec<&ObjectRow> = ordered_obs
            .iter()
            .filter_map(|obs| surfaces_by_obs.get(obs).map(|(r, _)| *r))
            .collect();
        let blocked = self
            .blocked_read_rows(
                repository_report,
                &scope.snapshot,
                &candidate_rows,
                scope.anchor.repository_id,
            )
            .await?;

        let mut items = Vec::new();
        let mut inlined = std::collections::BTreeSet::new();
        for obs in ordered_obs {
            let Some((cand_row, surface)) = surfaces_by_obs.get(&obs) else {
                continue;
            };
            if blocked.contains(&cand_row.row_id)
                || retained_forgotten_source(&scope.snapshot, cand_row)?
            {
                continue;
            }
            let obs_str = obs.to_string();
            if items.len() < MCP_GET_MAX_EVIDENCE_ITEMS {
                let snippet =
                    truncate_utf8_snippet(&surface.protected_text, MCP_GET_EVIDENCE_SNIPPET_BYTES);
                if !snippet.is_empty() {
                    items.push(classify_object_row(cand_row, Some(snippet), true, now));
                    inlined.insert(obs_str);
                    continue;
                }
            }
            extra_refs.push(obs_str);
        }

        Ok((items, finalize_extra_refs(extra_refs, Some(&inlined))))
    }
}

fn finalize_extra_refs(
    mut extra_refs: Vec<String>,
    inlined: Option<&std::collections::BTreeSet<String>>,
) -> Vec<String> {
    if let Some(inlined) = inlined {
        extra_refs.retain(|r| !inlined.contains(r));
    }
    extra_refs.sort();
    extra_refs.dedup();
    extra_refs.truncate(MCP_GET_MAX_NEXT_REFS);
    extra_refs
}

fn truncate_utf8_snippet(text: &str, max_bytes: usize) -> String {
    let trimmed = text.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let end = trimmed.floor_char_boundary(max_bytes);
    format!("{}...", trimmed[..end].trim_end())
}

fn extract_row_anchor_obs(
    row: &ObjectRow,
) -> (Vec<evertrace_domain::ids::SourceObservationId>, Vec<String>) {
    let mut obs_ids = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut extra = Vec::new();
    let mut push_ref = |raw: &str| {
        if let Ok(obs) = raw.parse::<evertrace_domain::ids::SourceObservationId>() {
            if seen.insert(obs) {
                obs_ids.push(obs);
            }
        } else if raw.starts_with("sdig:") || raw.starts_with("obs:") {
            extra.push(raw.to_owned());
        }
    };
    let Some(payload) = row
        .payload_json
        .as_deref()
        .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
    else {
        return (obs_ids, extra);
    };
    match payload {
        JournalPayload::AtomRecorded(atom) => {
            for &obs in &atom.source_observation_refs {
                push_ref(&obs.to_string());
            }
            for r in &atom.evidence_refs {
                push_ref(r);
            }
        }
        JournalPayload::SemanticDigestRecorded(digest) => {
            let app = &digest.application;
            for delta in app
                .decision_delta
                .iter()
                .chain(&app.failed_routes)
                .chain(&app.outcome_delta)
                .chain(&app.resolved_items)
                .chain(&app.open_loops)
                .chain(&app.progress_delta)
            {
                for r in &delta.direct_refs {
                    push_ref(r);
                }
            }
            for r in digest.selected_direct_refs.iter().take(8) {
                push_ref(r);
            }
        }
        _ => {}
    }
    (obs_ids, extra)
}

pub(super) fn retained_forgotten_source(
    snapshot: &ProjectionSnapshot,
    row: &ObjectRow,
) -> Result<bool, McpServiceError> {
    let observation_id = match row.object_kind.as_deref() {
        Some("evidence_surface") => row
            .payload_json
            .as_deref()
            .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok())
            .and_then(|payload| match payload {
                JournalPayload::EvidenceSurfaceRecorded(surface) => {
                    Some(surface.source_observation_revision_ref)
                }
                _ => None,
            }),
        Some("source_observation") => row
            .object_id
            .as_deref()
            .and_then(|value| value.parse().ok()),
        Some("source_receipt") => row
            .payload_json
            .as_deref()
            .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok())
            .and_then(|payload| match payload {
                JournalPayload::SourceReceiptRecorded(receipt) => {
                    Some(receipt.source_observation_id)
                }
                _ => None,
            }),
        _ => None,
    };
    let Some(observation_id) = observation_id else {
        return Ok(false);
    };
    let mut surface = None;
    let mut observation = None;
    let mut receipt = None;
    let observation_text =
        serde_json::to_string(&observation_id).map_err(|_| McpServiceError::Store)?;
    for candidate in snapshot.data_rows() {
        if !matches!(
            candidate.object_kind.as_deref(),
            Some("evidence_surface" | "source_observation" | "source_receipt")
        ) {
            continue;
        }
        if candidate
            .payload_json
            .as_deref()
            .is_none_or(|json| !json.contains(&observation_text))
        {
            continue;
        }
        let payload = match candidate.payload_json.as_deref() {
            Some(value) => {
                serde_json::from_str::<JournalPayload>(value).map_err(|_| McpServiceError::Store)?
            }
            None => continue,
        };
        match payload {
            JournalPayload::EvidenceSurfaceRecorded(value)
                if value.source_observation_revision_ref == observation_id =>
            {
                surface = Some(*value);
            }
            JournalPayload::SourceObservationRecorded(value)
                if value.source_observation_id == observation_id =>
            {
                observation = Some(*value);
            }
            JournalPayload::SourceReceiptRecorded(value)
                if value.source_observation_id == observation_id =>
            {
                receipt = Some(*value);
            }
            _ => {}
        }
    }
    let (Some(surface), Some(observation), Some(receipt)) = (surface, observation, receipt) else {
        return Ok(false);
    };
    if observation.source_receipt_ref != receipt.source_receipt_id {
        return Err(McpServiceError::Store);
    }
    let suppressed = ObjectDeletionCurrentView::from_snapshot(snapshot)
        .map_err(|_| McpServiceError::Store)?
        .suppression_ref_hashes();
    let reference = evertrace_store::default_retrieval_suppression_ref_hash(
        &surface,
        &receipt,
        evertrace_store::DefaultRetrievalSuppressionGeneration::ContentSpanV2,
    )
    .map_err(|_| McpServiceError::Store)?;
    Ok(suppressed.contains(&reference))
}

impl McpActionService {
    async fn due_result(
        &self,
        request_id: RequestId,
        scope: &McpRequestScope,
        need: evertrace_domain::recall::RecallNeed,
    ) -> Result<McpServiceResult, McpServiceError> {
        let plan_text =
            serde_json::to_string(&need.recall_plan).map_err(|_| McpServiceError::Store)?;
        let mut items = vec![McpServiceItem {
            partition: McpItemPartition::Evidence,
            kind: "recall_brief".into(),
            object_ref: Some(need.recall_need_id.to_string()),
            object_revision_ref: Some(need.revision_id.to_string()),
            source_revision_ref: need.source_revision_ids.first().map(ToString::to_string),
            scope: Some(scope_label(scope)),
            applicability: Some("revalidated_current".into()),
            authority: Some("derived_runtime_ledger".into()),
            content_trust: ContentTrust::Observed,
            capture_completeness: Some("complete".into()),
            instruction_authority: InstructionAuthority::None,
            text: Some(plan_text),
        }];
        let exact_identifiers = need
            .source_revision_ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let query = exact_identifiers.join(" ");
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        let supplemental = ProductionSearch::new(self.search_index.clone())
            .with_validated_frontier(scope.snapshot.frontier)
            .with_procedure_revisions(BTreeSet::new())
            .search(SearchContext {
                query_anchor: scope.anchor.search_anchor(),
                intent: SearchIntent::FailureRecovery,
                protected_query: query.clone(),
                protected_facets: BTreeSet::new(),
                raw_query: query,
                execution: None,
                query_facets: QueryFacetSet {
                    object_kind: None,
                    record_states: None,
                    capture_completeness: None,
                    statement_role: evertrace_domain::query::StatementRole::Unknown,
                    parse_status: FacetParseStatus::Complete,
                    target_anchors: Vec::new(),
                    exact_identifiers,
                    condition_literals: Vec::new(),
                    relation_requirements: Vec::new(),
                    polarity: Polarity::Positive,
                    explicit_exclusions: Vec::new(),
                    temporal_mode: TemporalMode::Current,
                    temporal_qualifiers: Vec::new(),
                    quantity_constraints: vec![QuantityConstraint::ResultLimit { limit: 2 }],
                    scope_boundary: None,
                    source_boundary: None,
                    answer_shape: None,
                    lifecycle_boundary: LifecycleBoundary::Active,
                },
                task_id: scope.anchor.task_id,
                repository_id: scope.anchor.repository_id,
                worktree_id: scope.anchor.worktree_id,
                suppression: deletion_suppression(&scope.snapshot)?,
                budget: RetrievalBudget {
                    candidates_remaining: 2,
                    tokens_remaining: 600,
                    latency_us_remaining: 250_000,
                    hops_remaining: 0,
                    follow_ups_remaining: 0,
                },
            })
            .await;
        let mut warnings = Vec::new();
        let mut next_refs = need.recall_plan.supporting_evidence_refs;
        let mut completeness = "complete";
        match supplemental {
            Ok(found)
                if found.projection_frontier == scope.snapshot.frontier
                    && found.authoritative_frontier == scope.snapshot.frontier =>
            {
                let mut candidates = Vec::new();
                for candidate in found.candidates.iter().take(2) {
                    let mut matching = scope
                        .snapshot
                        .data_rows()
                        .filter(|row| normal_search_candidate_matches_row(candidate, row));
                    if let Some(row) = matching.next()
                        && matching.next().is_none()
                    {
                        candidates.push((candidate, row));
                    } else {
                        completeness = "partial";
                    }
                }
                if !candidates.is_empty() {
                    let rows = candidates.iter().map(|(_, row)| *row).collect::<Vec<_>>();
                    let report = match &self.session_report {
                        Some(report) => report.read().await.clone(),
                        None => None,
                    };
                    let bound_report = scope
                        .binding
                        .repository_report
                        .as_deref()
                        .or(report.as_ref());
                    let blocked = self
                        .blocked_read_rows_from_rows(
                            bound_report,
                            &scope.snapshot.rows,
                            &rows,
                            scope.anchor.repository_id,
                            Some(deadline),
                        )
                        .await;
                    let now = unix_time_us_for_mcp();
                    let label = scope_label(scope);
                    for (candidate, row) in candidates {
                        if std::time::Instant::now() < deadline
                            && blocked
                                .as_ref()
                                .is_ok_and(|refs| !refs.contains(&row.row_id))
                            && let Some(item) = classify_search_candidate_rows(
                                &scope.snapshot.rows,
                                &label,
                                candidate,
                                now,
                            )
                        {
                            items.push(item);
                        } else {
                            completeness = "partial";
                        }
                    }
                }
                // Unreviewed supplement references must not leave through continuation hints.
                if !found.degraded_reasons.is_empty() || !found.omitted_refs.is_empty() {
                    completeness = "partial";
                }
                warnings.extend(found.degraded_reasons);
            }
            _ => {
                completeness = "partial";
                warnings.push("recall_supplement_unavailable".into());
            }
        }
        next_refs.sort();
        next_refs.dedup();
        Ok(McpServiceResult {
            request_id,
            status: if completeness == "complete" {
                McpServiceStatus::Ok
            } else {
                McpServiceStatus::Partial
            },
            scope: scope_label(scope),
            freshness: "current".into(),
            completeness: completeness.into(),
            items,
            warnings,
            truncated: !next_refs.is_empty(),
            next_refs,
        })
    }
}

fn deletion_suppression(
    snapshot: &ProjectionSnapshot,
) -> Result<SuppressionSnapshot, McpServiceError> {
    deletion_suppression_rows(snapshot.frontier, &snapshot.rows)
}

fn deletion_suppression_rows(
    frontier: u64,
    rows: &[ObjectRow],
) -> Result<SuppressionSnapshot, McpServiceError> {
    let ledger = ObjectDeletionCurrentView::from_rows(frontier, rows.iter())
        .map_err(|_| McpServiceError::Store)?;
    Ok(SuppressionSnapshot::Current {
        generation: ledger.generation,
        ref_hashes: ledger.suppression_ref_hashes(),
    })
}

fn recall_retrieval_command(
    outcome: evertrace_domain::recall::RecallRetrievalOutcome,
    now: i64,
    config_hash: [u8; 32],
) -> Result<JournalCommand, McpServiceError> {
    recall_ledger_command(
        RecallLedgerEvent::RetrievalOutcome { outcome },
        now,
        config_hash,
    )
}

fn recall_ledger_command(
    event: RecallLedgerEvent,
    now: i64,
    config_hash: [u8; 32],
) -> Result<JournalCommand, McpServiceError> {
    JournalCommand::new(
        CommandId::new_v7(),
        vec![JournalEventDraft::runtime(
            now,
            config_hash,
            "s22-recall-v1",
            JournalPayload::RecallLedgerRecorded(Box::new(event)),
        )],
    )
    .map_err(|_| McpServiceError::Store)
}

fn normal_search_candidate_matches_row(candidate: &SearchCandidate, row: &ObjectRow) -> bool {
    match candidate.row_variant {
        SearchCandidateVariant::Object => {
            row.row_id == candidate.candidate_id
                || row.object_id.as_deref() == Some(candidate.candidate_id.as_str())
                || row.current_revision_id.as_deref() == Some(candidate.candidate_id.as_str())
        }
        SearchCandidateVariant::EvidenceSurface => {
            search_surface(row, &candidate.source_ref, &candidate.candidate_id).is_some()
        }
    }
}

fn search_surface(row: &ObjectRow, source: &str, reference: &str) -> Option<Box<EvidenceSurface>> {
    if row.object_kind.as_deref() != Some("evidence_surface")
        || row.current_revision_id.as_deref() != Some(source)
    {
        return None;
    }
    let JournalPayload::EvidenceSurfaceRecorded(surface) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    (surface.candidate_ref() == reference).then_some(surface)
}

fn episode_search_prefix(rows: &[ObjectRow], row: &ObjectRow) -> Option<String> {
    use evertrace_domain::{repository::WorktreeLifecycle, work::EpisodeLifecycle};

    let JournalPayload::WorkEpisodeRecorded(episode) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    if episode.lifecycle_status != EpisodeLifecycle::Closed {
        return Some(String::new());
    }
    let label = "[CLOSED EPISODE]";
    let Some(worktree_id) = &row.worktree_id else {
        return Some(format!("{label} "));
    };
    let tree = rows.iter().find(|tree| {
        tree.object_kind.as_deref() == Some("worktree")
            && tree.object_id.as_ref() == Some(worktree_id)
    })?;
    let JournalPayload::WorktreeInstanceRecorded(tree) =
        serde_json::from_str(tree.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    let snapshot = episode
        .exit_worktree_snapshot_id
        .or(episode.entry_worktree_snapshot_id);
    if let Some(snapshot) = snapshot {
        Some(format!(
            "{label} [WORKTREE {:?}; SNAPSHOT {snapshot}] ",
            tree.lifecycle
        ))
    } else {
        (tree.lifecycle == WorktreeLifecycle::Active).then(|| format!("{label} "))
    }
}

fn classify_search_candidate_rows(
    rows: &[ObjectRow],
    scope: &str,
    candidate: &evertrace_domain::query::SearchCandidate,
    now: i64,
) -> Option<McpServiceItem> {
    match candidate.row_variant {
        evertrace_domain::query::SearchCandidateVariant::Object => {
            let (row, is_current) = select_object_row_rows(rows, &candidate.candidate_id)
                .ok()
                .flatten()?;
            if row.object_kind.as_deref() == Some("procedure_revision") {
                return None;
            }
            let text = if candidate.object_kind.as_deref() == Some("work_episode") {
                let prefix = episode_search_prefix(rows, row)?;
                format!("{prefix}{}", candidate.text)
            } else {
                candidate.text.clone()
            };
            Some(classify_object_row(row, Some(text), is_current, now))
        }
        evertrace_domain::query::SearchCandidateVariant::EvidenceSurface => {
            let content_trust = match candidate.content_trust.as_deref()? {
                "user_statement" => ContentTrust::UserStatement,
                "observed" => ContentTrust::Observed,
                "agent_claim" => ContentTrust::AgentClaim,
                "imported_claim" => ContentTrust::ImportedClaim,
                "untrusted_source_content" => ContentTrust::UntrustedSourceContent,
                _ => return None,
            };
            let completeness = match candidate.capture_completeness.as_deref()? {
                "complete" | "partial" | "opaque" => candidate.capture_completeness.clone(),
                _ => return None,
            };
            (candidate.instruction_authority == "none").then(|| McpServiceItem {
                partition: McpItemPartition::Evidence,
                kind: "evidence_surface".into(),
                object_ref: Some(candidate.source_ref.clone()),
                object_revision_ref: Some(candidate.candidate_id.clone()),
                source_revision_ref: Some(candidate.source_ref.clone()),
                scope: Some(scope.into()),
                applicability: None,
                authority: None,
                content_trust,
                capture_completeness: completeness,
                instruction_authority: InstructionAuthority::None,
                text: Some(candidate.text.clone()),
            })
        }
    }
}

fn trim_authorized_bucketed(
    authorized: &mut Vec<evertrace_domain::query::SearchCandidate>,
    keep: usize,
    omitted_refs: &mut BTreeSet<String>,
) {
    if authorized.len() <= keep {
        return;
    }
    let mut picked = Vec::with_capacity(keep);
    let mut seen = vec![false; authorized.len()];
    let mut reserve = |pred: &dyn Fn(&evertrace_domain::query::SearchCandidate) -> bool| {
        if picked.len() < keep
            && let Some(i) = authorized
                .iter()
                .enumerate()
                .find_map(|(i, c)| (!seen[i] && pred(c)).then_some(i))
        {
            seen[i] = true;
            picked.push(i);
        }
    };
    reserve(&|c| {
        c.retrieval_origins.contains("exact") || c.retrieval_origins.contains("evidence_exact")
    });
    reserve(&|c| c.object_kind.as_deref() == Some("atom_revision"));
    reserve(&|c| c.object_kind.as_deref() == Some("procedure_revision"));
    for (i, used) in seen.iter().enumerate() {
        if picked.len() >= keep {
            break;
        }
        if !used {
            picked.push(i);
        }
    }
    picked.sort_unstable();
    let keep_set: BTreeSet<usize> = picked.into_iter().collect();
    let mut kept = Vec::with_capacity(keep);
    for (i, c) in authorized.drain(..).enumerate() {
        if keep_set.contains(&i) {
            kept.push(c);
        } else {
            omitted_refs.insert(c.candidate_id);
        }
    }
    *authorized = kept;
}

pub(super) struct ProcedurePresentationMeta<'a> {
    pub decision: &'a str,
    pub reason: &'a str,
    pub guardrail_only: bool,
    pub usage_tracked: bool,
}

pub(super) fn format_draft_procedure_presentation(
    draft: &evertrace_domain::procedure::ProcedureDraft,
    updated_at_us: i64,
    reason: &str,
) -> Result<serde_json::Value, serde_json::Error> {
    format_procedure_presentation(
        Some(draft),
        Some(updated_at_us),
        ProcedurePresentationMeta {
            decision: "APPLY",
            reason,
            guardrail_only: false,
            usage_tracked: false,
        },
        (&draft.actions.avoid, &draft.when.excludes, &draft.pitfalls),
        Some(&draft.actions),
        Some(&draft.done),
    )
}

pub(super) fn format_procedure_presentation(
    draft: Option<&evertrace_domain::procedure::ProcedureDraft>,
    updated_at_us: Option<i64>,
    meta: ProcedurePresentationMeta<'_>,
    (avoid, excludes, pitfalls): (&[String], &[String], &[String]),
    actions: Option<&evertrace_domain::procedure::ProcedureActions>,
    done: Option<&evertrace_domain::procedure::ProcedureDone>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut presentation = serde_json::Map::new();
    if let Some(d) = draft {
        presentation.insert("title".into(), serde_json::json!(d.title));
        presentation.insert("description".into(), serde_json::json!(d.summary));
        presentation.insert("kind".into(), serde_json::to_value(d.kind)?);
        if let Some(ts) = updated_at_us.filter(|&v| v > 0) {
            presentation.insert(
                "updated_at".into(),
                serde_json::json!(crate::provider::format_prompt_timestamp(ts)),
            );
        }
        let mut when = serde_json::Map::new();
        if !d.when.stage.is_empty() {
            when.insert("stage".into(), serde_json::json!(d.when.stage));
        }
        for (k, v) in [
            ("goals", &d.when.goals),
            ("signals", &d.when.signals),
            ("targets", &d.when.targets),
            ("requires", &d.when.requires),
            ("excludes", &d.when.excludes),
        ] {
            if !v.is_empty() {
                when.insert(k.into(), serde_json::to_value(v)?);
            }
        }
        if !when.is_empty() {
            presentation.insert("when".into(), serde_json::Value::Object(when));
        }
    }
    presentation.insert("decision".into(), serde_json::json!(meta.decision));
    presentation.insert("reason".into(), serde_json::json!(meta.reason));
    presentation.insert(
        "guardrail_only".into(),
        serde_json::json!(meta.guardrail_only),
    );
    presentation.insert(
        "usage_tracked".into(),
        serde_json::json!(meta.usage_tracked),
    );
    presentation.insert("avoid".into(), serde_json::to_value(avoid)?);
    presentation.insert("excludes".into(), serde_json::to_value(excludes)?);
    presentation.insert("pitfalls".into(), serde_json::to_value(pitfalls)?);
    if let Some(actions) = actions {
        presentation.insert("actions".into(), serde_json::to_value(actions)?);
    }
    if let Some(done) = done {
        presentation.insert("done".into(), serde_json::to_value(done)?);
    }
    Ok(serde_json::Value::Object(presentation))
}

fn procedure_mcp_item(
    procedure_id: String,
    revision_id: String,
    scope: String,
    applicability: &str,
    text: String,
) -> McpServiceItem {
    McpServiceItem {
        partition: McpItemPartition::Procedure,
        kind: "procedure_revision".into(),
        object_ref: Some(procedure_id),
        object_revision_ref: Some(revision_id),
        source_revision_ref: None,
        scope: Some(scope),
        applicability: Some(applicability.into()),
        authority: Some("none".into()),
        content_trust: ContentTrust::UntrustedSourceContent,
        capture_completeness: None,
        instruction_authority: InstructionAuthority::None,
        text: Some(text),
    }
}

#[derive(Clone, Debug, serde::Serialize)]
struct CodeEvolutionStep {
    step: usize,
    occurred_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree_id: Option<String>,
    obs_ref: String,
    snippet: String,
}

fn is_successful_edit_surface(text: &str, file_query_lower: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if !lower.contains(file_query_lower) {
        return false;
    }
    const EDIT_MARKERS: &[&str] = &[
        "edit_file",
        "write_file",
        "apply_patch",
        "replace_file_content",
        "multi_replace_file_content",
        "diff --git",
        "+++ b/",
        "*** update file:",
        "*** add file:",
    ];
    const FAILURE_MARKERS: &[&str] = &[
        "not found in the file",
        "no edits were applied",
        "failed to apply",
        "exit code 1",
        "command exited with code 1",
        "permission denied",
        "patch failed",
        "tool error",
    ];
    EDIT_MARKERS.iter().any(|m| lower.contains(m))
        && !FAILURE_MARKERS.iter().any(|m| lower.contains(m))
}

fn collect_code_evolution_chain(
    rows: &[ObjectRow],
    repository_id: Option<evertrace_domain::ids::RepositoryId>,
    file_query: &str,
    blocked_row_ids: &BTreeSet<String>,
    limit: usize,
) -> Vec<CodeEvolutionStep> {
    let query_lower = file_query.trim().to_ascii_lowercase();
    if query_lower.is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut raw: Vec<(i64, u64, Option<String>, String, String)> = Vec::new();
    for row in rows {
        if row.object_kind.as_deref() != Some("evidence_surface")
            || blocked_row_ids.contains(&row.row_id)
        {
            continue;
        }
        let Some(JournalPayload::EvidenceSurfaceRecorded(surface)) = row
            .payload_json
            .as_deref()
            .and_then(|v| serde_json::from_str::<JournalPayload>(v).ok())
        else {
            continue;
        };
        if repository_id.is_some() && surface.repository_instance_id != repository_id {
            continue;
        }
        if !is_successful_edit_surface(&surface.protected_text, &query_lower) {
            continue;
        }
        raw.push((
            surface.event_time_us,
            surface.source_sequence,
            surface.worktree_instance_id.map(|id| id.to_string()),
            surface.source_observation_revision_ref.to_string(),
            truncate_utf8_snippet(&surface.protected_text, 280),
        ));
    }
    raw.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.cmp(&b.3))
    });
    let start = raw.len().saturating_sub(limit);
    raw.into_iter()
        .skip(start)
        .enumerate()
        .map(
            |(i, (ts, _, worktree_id, obs_ref, snippet))| CodeEvolutionStep {
                step: i + 1,
                occurred_at: crate::provider::format_prompt_timestamp(ts),
                worktree_id,
                obs_ref,
                snippet,
            },
        )
        .collect()
}

#[cfg(test)]
mod grounded_window_tests {
    use super::*;

    #[test]
    fn extract_row_anchor_obs_prioritizes_atom_observations_and_keeps_digest_refs() {
        let obs_a = evertrace_domain::ids::SourceObservationId::from_digest([0x01; 32]);
        let obs_b = evertrace_domain::ids::SourceObservationId::from_digest([0x02; 32]);
        let atom = evertrace_domain::semantic::Atom {
            atom_id: evertrace_domain::ids::AtomId::new_v7(),
            revision_id: evertrace_domain::revision::RevisionId::new_v7(),
            parent_revision_id: None,
            kind: evertrace_domain::semantic::AtomKind::Fact,
            authority: evertrace_domain::semantic::AtomAuthority::AgentInferred,
            epistemic_status: evertrace_domain::semantic::EpistemicStatus::Supported,
            lifecycle_status: evertrace_domain::semantic::AtomLifecycleStatus::Active,
            value: evertrace_domain::semantic::AtomValue {
                subject: "EverTrace".into(),
                predicate: "uses".into(),
                object: Some("FULL".into()),
                text: "EverTrace keeps synchronous=FULL.".into(),
                qualifiers: Vec::new(),
                critical_revision_refs: Vec::new(),
            },
            scope: evertrace_domain::semantic::AtomScope::Global,
            condition_ir_version: 1,
            applicability_expr: evertrace_domain::semantic::ApplicabilityExpr::Always,
            future_cue_lifecycle_exprs: None,
            validity_interval: evertrace_domain::semantic::ValidityInterval {
                valid_from_us: 1,
                valid_until_us: None,
            },
            provenance: vec![evertrace_domain::semantic::AtomProvenance::LlmDerived],
            user_authorization_provenance: None,
            policy_authority_provenance: None,
            source_observation_refs: vec![obs_a],
            evidence_refs: vec![
                "sdig:019d0000-0000-7000-8000-000000000001".into(),
                obs_b.to_string(),
            ],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
            accepted_proposal_id: None,
            accepted_proposal_revision_id: None,
            created_at_us: 1,
        };
        let row = ObjectRow {
            row_id: atom.revision_id.to_string(),
            row_class: None,
            object_family: None,
            object_kind: Some("atom_revision".into()),
            object_id: Some(atom.atom_id.to_string()),
            current_revision_id: Some(atom.revision_id.to_string()),
            lifecycle: Some("active".into()),
            epistemic: None,
            authority: None,
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: None,
            workstream_id: None,
            session_id: None,
            source_event_seq: 1,
            projection_generation: 1,
            payload_json: Some(
                serde_json::to_string(&JournalPayload::AtomRecorded(Box::new(atom)))
                    .unwrap()
                    .into(),
            ),
        };
        let (anchors, extra) = extract_row_anchor_obs(&row);
        assert_eq!(anchors, vec![obs_a, obs_b]);
        assert_eq!(extra, vec!["sdig:019d0000-0000-7000-8000-000000000001"]);
        assert_eq!(truncate_utf8_snippet("中文测试截断", 6), "中文...");
    }

    #[test]
    fn untracked_procedure_search_exposes_title_description_and_when_fields() {
        use evertrace_domain::{
            ids::{ProcedureId, RepositoryId},
            procedure::{
                ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind,
                ProcedurePublicationState, ProcedureRevision, ProcedureScope, ProcedureStateEvent,
                ProcedureStateReason, ProcedureWhen,
            },
            query::{SearchContext, SearchIntent},
            revision::RevisionId,
        };
        let repo = RepositoryId::new_v7();
        let proc_id = ProcedureId::new_v7();
        let rev_id = RevisionId::new_v7();
        let draft = ProcedureDraft {
            scope: ProcedureScope::Repository {
                repository_id: repo,
            },
            title: "EverTrace local release deploy".into(),
            summary: "Use when deploying evertraced locally; do not use for test-only builds."
                .into(),
            kind: ProcedureKind::Workflow,
            when: ProcedureWhen {
                goals: vec!["deploy evertraced".into()],
                targets: vec!["crates/evertraced".into()],
                signals: vec!["config reload required".into()],
                stage: "deliver".into(),
                requires: vec!["cargo +1.97.1".into()],
                excludes: vec!["dry-run tests".into()],
            },
            condition_ir_version: 1,
            applicability_expr: crate::jobs::asset_extraction::default_procedure_constraint_expr(
                true,
            ),
            avoid_expr: crate::jobs::asset_extraction::default_procedure_constraint_expr(false),
            completion_expr: crate::jobs::asset_extraction::default_procedure_constraint_expr(
                false,
            ),
            stage_alignment: None,
            actions: ProcedureActions {
                stages: vec!["cargo +1.97.1 build --release".into()],
                branches: Vec::new(),
                avoid: vec!["overwrite running bin directly".into()],
            },
            done: ProcedureDone {
                success: vec!["evertrace --doctor healthy".into()],
                abort: Vec::new(),
                verify: vec!["evertrace --doctor".into()],
            },
            pitfalls: vec!["missing restart leaves old binary running".into()],
            evidence_refs: vec!["obs:1".into()],
            support_revision_refs: Vec::new(),
        };
        let rev = ProcedureRevision {
            procedure_id: proc_id,
            revision_id: rev_id,
            parent_revision_id: None,
            revision_generation: 1,
            draft: draft.clone(),
            source_watermark: 1,
            created_at_us: 100,
        };
        let pub_event = ProcedureStateEvent {
            state_event_id: RevisionId::new_v7(),
            procedure_revision_id: rev_id,
            from_state: None,
            to_state: ProcedurePublicationState::ActiveProbationary,
            reason: ProcedureStateReason::Accepted,
            resume_state: None,
            evidence_refs: vec!["obs:1".into()],
            created_at_us: 100,
        };
        let rows = vec![
            ObjectRow {
                row_id: format!("object:procedure:{rev_id}"),
                object_kind: Some("procedure_revision".into()),
                object_id: Some(proc_id.to_string()),
                current_revision_id: Some(rev_id.to_string()),
                repository_id: Some(repo.to_string()),
                source_event_seq: 1,
                projection_generation: 1,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::ProcedureRevisionRecorded(Box::new(
                        rev,
                    )))
                    .unwrap()
                    .into(),
                ),
                ..ObjectRow::default()
            },
            ObjectRow {
                row_id: format!("object:procedure_state:{}", pub_event.state_event_id),
                object_kind: Some("procedure_state_event".into()),
                object_id: Some(proc_id.to_string()),
                current_revision_id: Some(rev_id.to_string()),
                repository_id: Some(repo.to_string()),
                source_event_seq: 2,
                projection_generation: 1,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::ProcedureStateRecorded(Box::new(
                        pub_event,
                    )))
                    .unwrap()
                    .into(),
                ),
                ..ObjectRow::default()
            },
        ];
        let view = crate::procedure::ProcedureUsageCurrentView::from_rows(2, &rows).unwrap();
        let ctx = SearchContext {
            query_anchor: evertrace_domain::query::QueryAnchor::unavailable(),
            execution: None,
            intent: SearchIntent::StageAssistance,
            raw_query: "deploy evertraced".into(),
            protected_query: "deploy evertraced".into(),
            protected_facets: BTreeSet::new(),
            query_facets: evertrace_domain::query::QueryFacetSet {
                object_kind: None,
                record_states: None,
                capture_completeness: None,
                statement_role: evertrace_domain::query::StatementRole::Unknown,
                parse_status: evertrace_domain::query::FacetParseStatus::Complete,
                target_anchors: Vec::new(),
                exact_identifiers: Vec::new(),
                condition_literals: Vec::new(),
                relation_requirements: Vec::new(),
                polarity: evertrace_domain::query::Polarity::Positive,
                explicit_exclusions: Vec::new(),
                temporal_mode: evertrace_domain::query::TemporalMode::Current,
                temporal_qualifiers: Vec::new(),
                quantity_constraints: Vec::new(),
                scope_boundary: None,
                source_boundary: None,
                answer_shape: None,
                lifecycle_boundary: evertrace_domain::query::LifecycleBoundary::Active,
            },
            task_id: None,
            repository_id: Some(repo),
            worktree_id: None,
            suppression: evertrace_domain::query::SuppressionSnapshot::Current {
                generation: 2,
                ref_hashes: BTreeSet::new(),
            },
            budget: evertrace_domain::query::RetrievalBudget {
                candidates_remaining: 8,
                tokens_remaining: 2_000,
                latency_us_remaining: 2_000_000,
                hops_remaining: 1,
                follow_ups_remaining: 0,
            },
        };
        let matched = view.untracked_search_revisions(&ctx, &[rev_id.to_string()]);
        assert_eq!(matched.len(), 1);
        let json = format_draft_procedure_presentation(
            &matched[0].draft,
            matched[0].created_at_us,
            "scope_matched_untracked",
        )
        .unwrap();
        assert_eq!(json["title"], "EverTrace local release deploy");
        assert_eq!(json["description"], draft.summary);
        assert_eq!(json["usage_tracked"], false);
        assert_eq!(json["when"]["stage"], "deliver");
        assert_eq!(json["when"]["excludes"][0], "dry-run tests");
    }

    #[test]
    fn code_evolution_chain_orders_successful_edits_filters_failures_and_honors_blocks() {
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, EvidenceSurface, InstructionAuthority,
                SourceRole,
            },
            ids::{RepositoryId, SourceObservationId},
        };
        let repo = RepositoryId::new_v7();
        let other_repo = RepositoryId::new_v7();
        let mk_ev = |id_byte: u8, r: RepositoryId, ts: i64, seq: u64, text: &str| {
            let obs = SourceObservationId::from_digest([id_byte; 32]);
            let hash = evertrace_domain::evidence::evidence_span_hash(obs, 1, text).unwrap();
            let surface = EvidenceSurface {
                source_observation_revision_ref: obs,
                source_role: SourceRole::Tool,
                content_trust: ContentTrust::Observed,
                instruction_authority: InstructionAuthority::None,
                task_id: None,
                repository_instance_id: Some(r),
                worktree_instance_id: None,
                event_time_us: ts,
                recorded_at_us: ts,
                source_sequence: seq,
                capture_completeness: CaptureCompleteness::Complete,
                canonicalization_version: 1,
                span_hash: hash.iter().map(|b| format!("{b:02x}")).collect(),
                projection_generation: 1,
                protected_text: text.into(),
            };
            ObjectRow {
                row_id: format!("ev:{id_byte}"),
                object_kind: Some("evidence_surface".into()),
                current_revision_id: Some(obs.to_string()),
                repository_id: Some(r.to_string()),
                source_event_seq: seq,
                projection_generation: 1,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::EvidenceSurfaceRecorded(Box::new(
                        surface,
                    )))
                    .unwrap()
                    .into(),
                ),
                ..ObjectRow::default()
            }
        };
        let rows = vec![
            mk_ev(
                2,
                repo,
                2_000,
                2,
                "edit_file crates/engine/src/query.rs updated bucket order",
            ),
            mk_ev(
                1,
                repo,
                1_000,
                1,
                "edit_file crates/engine/src/query.rs added initial helper",
            ),
            mk_ev(
                3,
                repo,
                3_000,
                3,
                "edit_file crates/engine/src/query.rs failed: target not found in the file",
            ),
            mk_ev(
                4,
                other_repo,
                4_000,
                4,
                "edit_file crates/engine/src/query.rs other repo",
            ),
            mk_ev(
                5,
                repo,
                5_000,
                5,
                "edit_file crates/engine/src/query.rs blocked deleted edit",
            ),
        ];
        let blocked = BTreeSet::from(["ev:5".to_owned()]);
        let steps = collect_code_evolution_chain(&rows, Some(repo), "src/query.rs", &blocked, 12);
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].step, 1);
        assert!(steps[0].snippet.contains("initial helper"));
        assert_eq!(steps[1].step, 2);
        assert!(steps[1].snippet.contains("bucket order"));
    }
}
