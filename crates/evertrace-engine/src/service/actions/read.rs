use std::{collections::BTreeMap, future::Future, pin::Pin};

use evertrace_domain::{
    error::ErrorCode,
    evidence::EvidenceSurface,
    ids::RepositoryId,
    query::{
        ScopeBoundary, SearchCandidate, SearchCandidateVariant, TemporalOrdering, TemporalQualifier,
    },
    semantic::NormativeResolutionState,
};

use crate::search::read_context::{
    RelationArchiveBudget, SearchReadAccess, is_work_search_member_kind,
};

use super::*;

struct SearchCandidateReview {
    items: Vec<McpServiceItem>,
    omitted: BTreeSet<String>,
    unreadable_methods: BTreeSet<String>,
}

enum NormalSearchAttempt {
    Done(McpServiceResult),
    Retry(Box<NormalSearchScope>),
}

// Candidate review uses the request's scope and pinned frontier; callers only supply the selected rows.
struct SearchCandidateReviewInput<'a> {
    request_id: &'a RequestId,
    label: &'a str,
    anchor: &'a McpQueryAnchor,
    frontier: u64,
    now: i64,
    rows: &'a [ObjectRow],
    context: &'a SearchContext,
    candidates: &'a [evertrace_domain::query::SearchCandidate],
    methods: &'a BTreeSet<String>,
    blocked_candidates: &'a BTreeSet<String>,
    unavailable_current: &'a BTreeSet<String>,
    normative_states: &'a BTreeMap<String, crate::search::CurrentRule>,
}

impl McpActionService {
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

    pub(super) async fn blocked_read_rows(
        &self,
        report: Option<&evertrace_codex::HostProbeReport>,
        snapshot: &ProjectionSnapshot,
        rows: &[&ObjectRow],
        repository_context: Option<evertrace_domain::ids::RepositoryId>,
    ) -> Result<BTreeSet<String>, McpServiceError> {
        self.blocked_read_rows_from_rows(report, &snapshot.rows, rows, repository_context, None)
            .await
    }

    async fn blocked_read_rows_from_rows(
        &self,
        report: Option<&evertrace_codex::HostProbeReport>,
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
        // A named scope remains in force even without an active Work binding.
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
        report: Option<&evertrace_codex::HostProbeReport>,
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
        mut scope: NormalSearchScope,
        query: String,
    ) -> Pin<Box<dyn Future<Output = Result<McpServiceResult, McpServiceError>> + Send + '_>> {
        const MAX_NORMAL_SEARCH_RETRIES: u8 = 4;
        Box::pin(async move {
            let mut remaining_retries = MAX_NORMAL_SEARCH_RETRIES;
            loop {
                // Drop the first read future before retrying against the same deadline on the refreshed scope.
                match Box::pin(self.normal_search_inner(
                    request_id,
                    scope,
                    &query,
                    remaining_retries > 0,
                ))
                .await?
                {
                    NormalSearchAttempt::Done(result) => return Ok(result),
                    NormalSearchAttempt::Retry(next) => {
                        scope = *next;
                        remaining_retries -= 1;
                    }
                }
            }
        })
    }

    async fn normal_search_inner(
        &self,
        request_id: RequestId,
        scope: NormalSearchScope,
        query: &str,
        can_retry: bool,
    ) -> Result<NormalSearchAttempt, McpServiceError> {
        let ready = |result| Ok(NormalSearchAttempt::Done(result));
        let now = unix_time_us_for_mcp();
        let label = scope_label_for_binding(&scope.binding, Some(&scope.anchor));
        let remaining = scope
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        let latency_us = u64::try_from(remaining.as_micros()).unwrap_or(u64::MAX);
        if latency_us == 0 {
            return ready(empty_result(
                request_id,
                McpServiceStatus::Partial,
                &label,
                "partial",
                ["search_deadline_exhausted"],
            ));
        }
        let input = query;
        let Ok((query, declared_filters)) = crate::search::explicit_search_filters(input) else {
            return ready(empty_result(
                request_id,
                McpServiceStatus::InvalidInput,
                &label,
                "unknown",
                ["invalid_search_filter"],
            ));
        };
        let filters = declared_filters.unwrap_or_default();
        if declared_filters.is_some() && query.trim() == "@due" {
            return ready(empty_result(
                request_id,
                McpServiceStatus::InvalidInput,
                &label,
                "unknown",
                ["invalid_search_filter"],
            ));
        }
        // A textual filter may narrow, but not replace, the selected workspace.
        let named_worktree = match scope.binding.workspace {
            PublicWorkspace::Worktree(_) | PublicWorkspace::PathHint(_) => scope.anchor.worktree_id,
            _ => None,
        };
        let within_workspace = filters.scope.is_none_or(|boundary| match boundary {
            ScopeBoundary::Task { task_id } => {
                !scope.anchor.cwd_only
                    && scope.anchor.task_id == Some(task_id)
                    && scope.binding.workspace == evertrace_codex::binding::PublicWorkspace::Active
            }
            ScopeBoundary::Repository { repository_id } => {
                scope.anchor.repository_id == Some(repository_id)
            }
            ScopeBoundary::Worktree { worktree_id } => {
                // The selector can independently resolve a Worktree without providing Work context.
                scope.anchor.worktree_id == Some(worktree_id)
                    && (!scope.anchor.cwd_only || named_worktree.is_some())
            }
        });
        if !within_workspace {
            return ready(scope_unresolved(request_id));
        }
        let relation = crate::search::explicit_atom_relation(query, &scope.target_anchors);
        let atom_relation = relation.is_some();
        let atom_history = relation.is_some_and(|(operand, kind)| {
            kind == crate::search::ATOM_SUPERSEDES
                || (kind == "atom_contradicts" && operand.parse::<RevisionId>().is_ok())
        });
        use crate::search::WorkRelation;
        let work_relation = scope.work_relation;
        let physical_scope_relation = matches!(
            work_relation,
            Some(
                WorkRelation::Transition { .. }
                    | WorkRelation::SnapshotVerification { .. }
                    | WorkRelation::OperationEffects(..)
                    | WorkRelation::OperationBinding(_)
                    | WorkRelation::Research(_)
                    | WorkRelation::ProcedureUsage(..)
            )
        );
        let exact_work_relation = matches!(
            work_relation,
            Some(
                WorkRelation::Transition {
                    version: Some(_),
                    ..
                } | WorkRelation::OperationEffects(_, Some(_), _)
                    | WorkRelation::ProcedureUsage(..)
            )
        ) || matches!(work_relation, Some(WorkRelation::Research(relation)) if relation.is_recorded());
        let scope_boundary = if let Some(WorkRelation::TaskWorkstream(task_id)) = work_relation {
            let requested = ScopeBoundary::Task { task_id };
            if scope.anchor.task_id != Some(task_id)
                || scope.anchor.cwd_only
                || scope.binding.workspace != evertrace_codex::binding::PublicWorkspace::Active
                || filters.scope.is_some_and(|boundary| boundary != requested)
            {
                return ready(scope_unresolved(request_id));
            }
            Some(requested)
        } else {
            match (filters.scope, named_worktree) {
                (Some(ScopeBoundary::Repository { .. }), Some(worktree_id)) => {
                    Some(ScopeBoundary::Worktree { worktree_id })
                }
                _ => filters.scope,
            }
        };
        let mut relation_requirements: Vec<String> =
            relation.map(|(_, kind)| kind.into()).into_iter().collect();
        if let Some(work_relation) = work_relation {
            relation_requirements.extend(work_relation.kinds().iter().map(|kind| (*kind).into()));
        }
        let support = crate::search::explicit_global_support(query, &scope.target_anchors);
        if support.is_some() {
            use evertrace_domain::query::{SUCCESSOR_SUPPORT_CONTRACT, SUPPORT_CONTRACT_EVIDENCE};
            relation_requirements.extend([
                SUCCESSOR_SUPPORT_CONTRACT.into(),
                SUPPORT_CONTRACT_EVIDENCE.into(),
            ]);
        }
        let explicit_relation = atom_relation || support.is_some() || work_relation.is_some();
        if declared_filters.is_some() && (support.is_some() || physical_scope_relation) {
            return ready(empty_result(
                request_id,
                McpServiceStatus::InvalidInput,
                &label,
                "unknown",
                ["unsupported_filtered_relation"],
            ));
        }
        let temporal = scope.temporal;
        let atom_time = temporal.is_some_and(|(_, _, qualifier)| {
            crate::search::mcp_atom_temporal(&[qualifier], &scope.target_anchors)
        });
        let source_sequence =
            temporal.is_some_and(|(_, _, qualifier)| qualifier.source_sequence_ref().is_some());
        let source_predicate =
            source_sequence || temporal.is_some_and(|(_, _, qualifier)| qualifier.is_event_time());
        let supersession = temporal.is_some_and(|(_, _, qualifier)| {
            matches!(
                qualifier,
                TemporalQualifier::OrderBy {
                    domain: TemporalOrdering::Supersession
                }
            )
        });
        let source_bridge = supersession
            && !atom_time
            && temporal.is_some_and(|(shape, _, _)| {
                shape == evertrace_domain::query::AnswerShape::TemporalComparison
            });
        let atom_revision_history = atom_history || atom_time;
        let count_unit = scope.count_unit;
        let exact_shape = temporal.is_some() || count_unit.is_some();
        let entity_list = crate::search::entity_list_topic(query).is_some();
        let exact_slots = if entity_list {
            None
        } else {
            crate::search::explicit_exact_slots(query, &scope.target_anchors)
        };
        let explicit_exact = exact_slots.is_some();
        let explicit_view = explicit_relation || exact_shape || explicit_exact;
        // A typed Episode target asks for stored work evidence, not stage guidance. Do not infer that intent from prose.
        let episode = (!explicit_view && !entity_list)
            .then(|| match scope.target_anchors.as_slice() {
                [] => query.trim(),
                [target] => target.as_str(),
                _ => "",
            })
            .and_then(|reference| {
                reference
                    .parse::<evertrace_domain::ids::WorkEpisodeId>()
                    .ok()
            });
        let episode_history = episode.is_some();
        let mut quantity = vec![QuantityConstraint::ResultLimit { limit: 3 }];
        if let Some(unit) = count_unit {
            quantity.push(QuantityConstraint::DistinctCount { unit });
        }
        let mut context = SearchContext {
            query_anchor: scope.anchor.search_anchor(),
            intent: if episode_history || atom_revision_history || exact_work_relation {
                SearchIntent::HistoryLookup
            } else {
                SearchIntent::StageAssistance
            },
            raw_query: input.to_owned(),
            protected_query: String::new(),
            protected_facets: BTreeSet::new(),
            execution: scope
                .anchor
                .execution_context(scope.context.frontier, &scope.context.scope),
            query_facets: QueryFacetSet {
                object_kind: None,
                record_states: None,
                capture_completeness: filters.capture_completeness,
                statement_role: filters
                    .statement
                    .unwrap_or(evertrace_domain::query::StatementRole::Unknown),
                parse_status: if explicit_relation || exact_shape || episode_history {
                    FacetParseStatus::Complete
                } else if declared_filters.is_some() {
                    FacetParseStatus::Partial
                } else {
                    FacetParseStatus::Unknown
                },
                target_anchors: relation.map_or_else(
                    || {
                        episode
                            .map_or_else(|| scope.target_anchors.clone(), |id| vec![id.to_string()])
                    },
                    |(target, _)| vec![target.into()],
                ),
                exact_identifiers: support.map_or_else(
                    || {
                        if work_relation.is_some() {
                            scope.target_anchors.clone()
                        } else {
                            exact_slots.unwrap_or_default()
                        }
                    },
                    |id| vec![id.to_string()],
                ),
                condition_literals: Vec::new(),
                relation_requirements,
                polarity: Polarity::Positive,
                explicit_exclusions: Vec::new(),
                temporal_mode: temporal.map_or(
                    if atom_history || exact_work_relation {
                        TemporalMode::Any
                    } else {
                        TemporalMode::Current
                    },
                    |(_, mode, _)| mode,
                ),
                temporal_qualifiers: temporal
                    .into_iter()
                    .map(|(_, _, qualifier)| qualifier)
                    .collect(),
                quantity_constraints: quantity,
                scope_boundary,
                source_boundary: filters.source,
                answer_shape: if let Some((shape, _, _)) = temporal {
                    Some(shape)
                } else if count_unit.is_some() {
                    Some(evertrace_domain::query::AnswerShape::Count)
                } else if entity_list {
                    Some(evertrace_domain::query::AnswerShape::EntityList)
                } else {
                    explicit_relation.then_some(evertrace_domain::query::AnswerShape::SourceSnippet)
                },
                lifecycle_boundary: filters.lifecycle.unwrap_or(
                    if atom_revision_history
                        || exact_work_relation
                        || matches!(
                            work_relation,
                            Some(
                                WorkRelation::Research(_)
                                    | WorkRelation::SnapshotVerification { .. }
                            )
                        )
                    {
                        LifecycleBoundary::Any
                    } else if episode_history {
                        LifecycleBoundary::Terminal
                    } else {
                        LifecycleBoundary::Active
                    },
                ),
            },
            task_id: scope.anchor.task_id,
            repository_id: scope.anchor.repository_id,
            worktree_id: scope.anchor.worktree_id,
            suppression: deletion_suppression_rows(scope.context.frontier, &scope.context.rows)?,
            budget: RetrievalBudget {
                candidates_remaining: 3,
                tokens_remaining: 1_200,
                latency_us_remaining: latency_us,
                hops_remaining: if let Some(work_relation) = work_relation {
                    work_relation.hops()
                } else if explicit_relation || supersession {
                    2
                } else {
                    if !explicit_view && !entity_list && !episode_history {
                        2
                    } else {
                        0
                    }
                },
                follow_ups_remaining: u8::from(explicit_exact || source_bridge),
            },
        };
        self.protect_search_context(&mut context)?;
        if ((atom_time || source_predicate) && context.raw_query != context.protected_query)
            || (physical_scope_relation && !context.protected_facets.is_empty())
            || (declared_filters.is_some()
                && !crate::search::explicit_search_filters(&context.protected_query)
                    .is_ok_and(|(_, protected)| protected == declared_filters))
        {
            return ready(empty_result(
                request_id,
                McpServiceStatus::Partial,
                &label,
                "unknown",
                ["protected_facet_unverifiable"],
            ));
        }
        context.budget.latency_us_remaining = u64::try_from(
            scope
                .deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_micros(),
        )
        .unwrap_or(u64::MAX);
        if context.budget.latency_us_remaining == 0 {
            return ready(empty_result(
                request_id,
                McpServiceStatus::Partial,
                &label,
                "partial",
                ["search_deadline_exhausted"],
            ));
        }
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        let method_deadline = scope.deadline;
        let repository_report = scope
            .binding
            .repository_report
            .as_deref()
            .or(report.as_ref());
        let active_workspace =
            scope.binding.workspace == evertrace_codex::binding::PublicWorkspace::Active;
        let explicit_shard = !active_workspace
            || matches!(
                filters.scope,
                Some(ScopeBoundary::Repository { .. } | ScopeBoundary::Worktree { .. })
            );
        if explicit_shard
            && let Some(repository) = scope.anchor.repository_id
            && let Some(rejected) = Box::pin(self.rejected_search_shard(
                request_id,
                &label,
                repository,
                repository_report,
                method_deadline,
            ))
            .await?
        {
            return ready(rejected);
        }
        let read_access = SearchReadAccess {
            writer: &self.writer,
            authority: crate::repository::RepositoryReadAuthority::observed(repository_report),
            selected_task: match scope_boundary {
                Some(ScopeBoundary::Task { task_id }) => Some(task_id),
                _ => None,
            },
            frontier: scope.context.frontier,
            config_hash: self.runtime_snapshot.effective_config_hash,
            deadline: method_deadline,
        };
        let mut search = ProductionSearch::new(self.search_index.clone())
            .with_validated_frontier(scope.context.frontier);
        if let Some(successor) = support {
            return Box::pin(self.global_support_search(
                request_id,
                &scope,
                &read_access,
                successor,
                search,
                context,
            ))
            .await
            .map(NormalSearchAttempt::Done);
        }
        if let Some(work_relation) = work_relation {
            return Box::pin(self.work_relation_search(
                request_id,
                &scope,
                &read_access,
                work_relation,
                search,
                context,
            ))
            .await
            .map(NormalSearchAttempt::Done);
        }
        if atom_time {
            search = search.with_exact_object_kind("atom_revision");
        } else if episode_history {
            search = search.with_exact_object_kind("work_episode");
        } else if !atom_relation
            && !supersession
            && !source_predicate
            && context.query_facets.lifecycle_boundary != LifecycleBoundary::Terminal
            // Methods and Procedures have neither Task coordinates nor a source authority.
            && filters.source.is_none()
            && !matches!(filters.scope, Some(ScopeBoundary::Task { .. }))
        {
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
            let methods = crate::jobs::procedure::readable_revisions_from_rows(
                &self.writer,
                &scope.context.rows,
                repository_report,
                self.runtime_snapshot.effective_config_hash,
                (scope.anchor.repository_id, scope.anchor.worktree_id),
                None,
                method_deadline,
            )
            .await
            .map_err(|_| McpServiceError::Store)?;
            search = search
                .with_method_proposals(methods)
                .with_procedure_revisions(procedures);
        }
        let rule_context = Box::pin(crate::search::execution::current_rule_context(
            &read_access,
            &context,
            active_workspace,
            now,
        ))
        .await;
        let mut scoped_rules = None;
        let mut rules_incomplete = false;
        if !explicit_view
            && !episode_history
            && !entity_list
            && declared_filters.is_none()
            && context.query_facets.target_anchors.is_empty()
            && !evertrace_domain::query::valid_target_reference(query.trim())
        {
            let semantics = Box::pin(crate::search::scoped_rule_semantics(
                &self.search_index,
                &read_access,
                &rule_context,
                &mut context.budget,
                self.session_report.as_deref(),
            ))
            .await;
            if context.budget.candidates_remaining == 0 || context.budget.tokens_remaining == 0 {
                return ready(empty_result(
                    request_id,
                    McpServiceStatus::Partial,
                    &label,
                    "partial",
                    ["normative_resolution_incomplete"],
                ));
            }
            rules_incomplete = semantics.incomplete;
            if !semantics.states.is_empty() {
                let semantics = std::sync::Arc::new(semantics);
                search = search.with_semantic_resolution(std::sync::Arc::clone(&semantics));
                scoped_rules = Some(semantics);
            }
        }
        // Keep nested archive and relation readers off the dispatch stack.
        let mut archive_budget = RelationArchiveBudget::default();
        let (page, temporal_operands) = Box::pin(search.search_with_access(
            context.clone(),
            &read_access,
            now,
            &mut archive_budget,
        ))
        .await
        .map_err(|_| McpServiceError::Store)?;
        let mut found = page.result;
        // Only the sole admitted exact-gap delta may quote a different span of its protected source.
        let follow_up = page.grounded_view.as_ref().and_then(|view| {
            let gap = view.follow_up_gap.as_ref()?;
            let added = &view.candidate_set.added_candidate_refs;
            (view.candidate_set.generation == 2
                && added.len() == 1
                && gap.kind == evertrace_domain::query::NamedGapKind::ExactIdentifier)
                .then_some((added.first()?.as_str(), gap.identifier.as_str()))
        });
        let quote_facets = page.grounded_view.as_ref().map(|_| &context.query_facets);
        // No proof at a lagging projection is not a stale grant; preserve the ordinary revalidated read.
        if rules_incomplete {
            found
                .degraded_reasons
                .insert("normative_resolution_incomplete".into());
            if found.completeness == RetrievalCompleteness::Complete {
                found.completeness = RetrievalCompleteness::Partial;
            }
        }
        let selected_candidates = found.candidates.iter().take(3).collect::<Vec<_>>();
        let candidate_ids = selected_candidates
            .iter()
            .map(|candidate| candidate.candidate_id.clone())
            .collect::<BTreeSet<_>>();
        // Recheck at most one continuation per answer slot, under the original deadline.
        let continuation_refs = found
            .omitted_refs
            .iter()
            .filter(|reference| {
                !candidate_ids.contains(*reference)
                    && (reference.parse::<RevisionId>().is_ok()
                        || EvidenceSurface::parse_candidate_ref(reference).is_some())
            })
            .take(3)
            .cloned()
            .collect::<Vec<_>>();
        let mut candidate_references = candidate_ids.clone();
        candidate_references.extend(
            selected_candidates
                .iter()
                .map(|candidate| candidate.source_ref.clone()),
        );
        candidate_references.extend(continuation_refs.iter().map(|reference| {
            crate::search::source_target_observation(reference)
                .map_or_else(|| reference.clone(), |source| source.to_string())
        }));
        let has_procedure = selected_candidates
            .iter()
            .any(|candidate| candidate.object_kind.as_deref() == Some("procedure_revision"));
        let changed_frontier = [
            "execution_context_frontier_changed",
            "read_access_frontier_changed",
            "canonical_frontier_changed",
        ]
        .into_iter()
        .find(|reason| found.degraded_reasons.contains(*reason));
        let candidate_context = if changed_frontier.is_some() {
            Some(
                self.writer
                    .normal_search_current_context(scope.request.clone())
                    .await
                    .map_err(|_| McpServiceError::Store)?,
            )
        } else if candidate_references.is_empty() {
            None
        } else {
            Some(
                self.writer
                    .normal_search_candidate_context(
                        scope.request.clone(),
                        evertrace_store::NormalSearchCandidateRequest {
                            identifiers: candidate_references.iter().cloned().collect(),
                            task_id: scope.anchor.task_id,
                            repository_id: scope.anchor.repository_id,
                            worktree_id: scope.anchor.worktree_id,
                            include_procedure_route: has_procedure,
                            include_derived_candidate_rows: selected_candidates.iter().any(
                                |candidate| {
                                    matches!(
                                        candidate.object_kind.as_deref(),
                                        Some(
                                            "scenario"
                                                | "core_membership"
                                                | "global_support_contract"
                                                | "global_support_validation"
                                                | "wiki_projection"
                                        )
                                    )
                                },
                            ),
                        },
                    )
                    .await
                    .map_err(|_| McpServiceError::Store)?,
            )
        };
        if let Some(fresh) = &candidate_context {
            let fresh_anchor = super::super::scope::resolve_search_anchor(
                &fresh.scope,
                &scope.binding,
                &scope.client_cwd,
            );
            let changed_frontier = changed_frontier.or_else(|| {
                ((atom_time || source_sequence) && fresh.frontier != read_access.frontier)
                    .then_some("read_access_frontier_changed")
            });
            if fresh_anchor.as_ref() != Some(&scope.anchor) || changed_frontier.is_some() {
                if can_retry && let Some(anchor) = fresh_anchor {
                    return Ok(NormalSearchAttempt::Retry(Box::new(NormalSearchScope {
                        anchor,
                        context: candidate_context.expect("checked above"),
                        ..scope
                    })));
                }
                if let Some(reason) = changed_frontier {
                    return ready(empty_result(
                        request_id,
                        McpServiceStatus::Partial,
                        &label,
                        "partial",
                        [reason],
                    ));
                }
                return ready(scope_unresolved(request_id));
            }
        }
        let unavailable =
            |rows: &[ObjectRow], candidate: &evertrace_domain::query::SearchCandidate| {
                candidate.row_variant == evertrace_domain::query::SearchCandidateVariant::Object
                    && !select_object_row_rows(rows, &candidate.candidate_id)
                        .ok()
                        .flatten()
                        .is_some_and(|(row, current)| {
                            current
                                || (atom_revision_history
                                    && row.object_kind.as_deref() == Some("atom_revision"))
                        })
            };
        let stale_candidate = candidate_context.as_ref().is_some_and(|fresh| {
            found
                .candidates
                .iter()
                .take(3)
                .any(|candidate| unavailable(&fresh.rows, candidate))
        });
        if stale_candidate && can_retry {
            return Ok(NormalSearchAttempt::Retry(Box::new(NormalSearchScope {
                context: candidate_context.expect("checked above"),
                ..scope
            })));
        }
        let mut blocked_candidates = BTreeSet::new();
        let mut methods = BTreeSet::new();
        let mut unavailable_current = BTreeSet::new();
        let mut normative_states = BTreeMap::new();
        if let Some(candidate_context) = &candidate_context {
            let selected = candidate_context
                .rows
                .iter()
                .filter(|row| {
                    candidate_references.contains(&row.row_id)
                        || row
                            .object_id
                            .as_deref()
                            .is_some_and(|id| candidate_references.contains(id))
                        || row
                            .current_revision_id
                            .as_deref()
                            .is_some_and(|id| candidate_references.contains(id))
                })
                .take(65)
                .collect::<Vec<_>>();
            let task_selection = read_access.selected_task.is_some();
            // These Work candidates use their canonical closure in the fresh exact check below.
            // Applying the coarse whole-Task gate first would withhold physically independent members.
            let coarse;
            let rows_for_coarse_check = if task_selection {
                coarse = selected
                    .iter()
                    .copied()
                    .filter(|row| {
                        !row.object_kind
                            .as_deref()
                            .is_some_and(is_work_search_member_kind)
                    })
                    .collect::<Vec<_>>();
                &coarse
            } else {
                &selected
            };
            let blocked = self
                .blocked_read_rows_from_rows(
                    scope
                        .binding
                        .repository_report
                        .as_deref()
                        .or(report.as_ref()),
                    &candidate_context.rows,
                    rows_for_coarse_check,
                    scope.anchor.repository_id.filter(|_| !task_selection),
                    Some(method_deadline),
                )
                .await?;
            if std::time::Instant::now() >= method_deadline {
                return ready(empty_result(
                    request_id,
                    McpServiceStatus::Partial,
                    &label,
                    "partial",
                    ["search_deadline_exhausted"],
                ));
            }
            let reviewed_candidates = selected_candidates
                .iter()
                .filter(|candidate| {
                    selected.iter().any(|row| {
                        normal_search_candidate_matches_row(candidate, row, follow_up, quote_facets)
                    })
                })
                .map(|candidate| candidate.candidate_id.clone())
                .collect::<BTreeSet<_>>();
            blocked_candidates = selected_candidates
                .iter()
                .filter(|candidate| {
                    selected.iter().any(|row| {
                        normal_search_candidate_matches_row(candidate, row, follow_up, quote_facets)
                            && blocked.contains(&row.row_id)
                    })
                })
                .map(|candidate| candidate.candidate_id.clone())
                .collect();
            if !blocked_candidates.is_empty() {
                found
                    .degraded_reasons
                    .insert("source_read_restricted".into());
            }
            // Missing current proof withholds the candidate without asserting a permissions decision.
            for reference in candidate_ids.difference(&reviewed_candidates) {
                blocked_candidates.insert(reference.clone());
                found
                    .degraded_reasons
                    .insert("search_access_unavailable".into());
            }
            let fresh_access = SearchReadAccess {
                frontier: candidate_context.frontier,
                authority: crate::repository::RepositoryReadAuthority::observed(repository_report),
                ..read_access
            };
            let mut reviewed_context = rule_context.clone();
            if !rule_context.current_fields.bindings.is_empty() {
                reviewed_context = Box::pin(crate::search::execution::current_rule_context(
                    &fresh_access,
                    &context,
                    active_workspace,
                    now,
                ))
                .await;
                if reviewed_context.current_fields != rule_context.current_fields
                    && let Some(semantics) = &scoped_rules
                {
                    blocked_candidates.extend(semantics.states.keys().cloned());
                }
            }
            // Keep the bounded exact-read futures out of the retrieval/assembly stack frame.
            normative_states = Box::pin(self.authorize_search_candidates(
                &fresh_access,
                &selected_candidates,
                &mut blocked_candidates,
                &mut found.degraded_reasons,
                &reviewed_context,
                atom_revision_history,
                scoped_rules.as_deref(),
            ))
            .await;
            if !explicit_view && !entity_list && !episode_history {
                let mut resolved_rules = BTreeMap::new();
                if let Some(semantics) = &scoped_rules {
                    for id in semantics.states.keys() {
                        if let Some(rule) = normative_states.remove(id) {
                            resolved_rules.insert(id.clone(), rule);
                        }
                    }
                }
                let (peers, explicit) = Box::pin(crate::search::resolve_scoped_rules(
                    &self.search_index,
                    &fresh_access,
                    &reviewed_context,
                    self.session_report.as_deref(),
                    &mut normative_states,
                    &BTreeSet::new(),
                    &mut found.budget,
                ))
                .await;
                normative_states.extend(resolved_rules);
                let stale_rules = scoped_rules.as_ref().is_some_and(|semantics| {
                    semantics
                        .states
                        .keys()
                        .any(|id| blocked_candidates.contains(id))
                });
                for (missing, reason) in [
                    (stale_rules, "normative_resolution_incomplete"),
                    (peers, "normative_cohort_unresolved"),
                    (explicit, "normative_supersession_unresolved"),
                ] {
                    if missing {
                        found.degraded_reasons.insert(reason.into());
                        if found.completeness == RetrievalCompleteness::Complete {
                            found.completeness = RetrievalCompleteness::Partial;
                        }
                    }
                }
            }
            let method_hits = found
                .candidates
                .iter()
                .take(3)
                .filter(|candidate| {
                    candidate.object_kind.as_deref() == Some("revision_proposal_revision")
                })
                .map(|candidate| candidate.candidate_id.clone())
                .collect::<BTreeSet<_>>();
            if !method_hits.is_empty() {
                methods = crate::jobs::procedure::readable_revisions_from_rows(
                    &self.writer,
                    &candidate_context.rows,
                    scope
                        .binding
                        .repository_report
                        .as_deref()
                        .or(report.as_ref()),
                    self.runtime_snapshot.effective_config_hash,
                    (scope.anchor.repository_id, scope.anchor.worktree_id),
                    Some(&method_hits),
                    method_deadline,
                )
                .await
                .map_err(|_| McpServiceError::Store)?;
            }
            unavailable_current.extend(
                found
                    .candidates
                    .iter()
                    .take(3)
                    .filter(|candidate| unavailable(&candidate_context.rows, candidate))
                    .map(|candidate| candidate.candidate_id.clone()),
            );
        }
        let (review_frontier, review_rows) = candidate_context
            .as_ref()
            .map(|context| (context.frontier, context.rows.as_slice()))
            .unwrap_or((scope.context.frontier, scope.context.rows.as_slice()));
        if let Some(current) = &candidate_context {
            context.execution = scope
                .anchor
                .execution_context(current.frontier, &current.scope);
        }
        let mut review = self
            .classify_search_candidates(SearchCandidateReviewInput {
                request_id: &request_id,
                label: &label,
                anchor: &scope.anchor,
                frontier: review_frontier,
                now,
                rows: review_rows,
                context: &context,
                candidates: &found.candidates,
                methods: &methods,
                blocked_candidates: &blocked_candidates,
                unavailable_current: &unavailable_current,
                normative_states: &normative_states,
            })
            .await?;
        // The original normal path reports an unreadable method proposal as
        // truncated rather than presenting it; keep that output contract
        // while sharing the selection and route implementation above.
        review.omitted.extend(review.unreadable_methods);
        // Proved nonmatches do not need a citation. An independently readable
        // operand outside the sequence domain remains a named gap, not a match or exclusion.
        let unresolved = context
            .query_facets
            .target_anchors
            .iter()
            .filter(|target| {
                !temporal_operands.nonmatches.contains(*target)
                    && !review.items.iter().any(|item| {
                        [
                            item.object_ref.as_ref(),
                            item.object_revision_ref.as_ref(),
                            item.source_revision_ref.as_ref(),
                        ]
                        .into_iter()
                        .flatten()
                        .any(|reference| reference == *target)
                    })
            })
            .collect::<Vec<_>>();
        let targets_resolved = unresolved.is_empty();
        if !targets_resolved {
            found
                .degraded_reasons
                .insert("search_target_unresolved".into());
            if found.completeness == RetrievalCompleteness::Complete {
                found.completeness = RetrievalCompleteness::Partial;
            }
        }
        let overflowed = [
            "retrieval_budget_exhausted",
            "evidence_channel_budget_exhausted",
        ]
        .iter()
        .any(|reason| found.degraded_reasons.contains(*reason));
        let resolved_dispute = page.grounded_view.as_ref().is_some_and(|view| {
            !view.conflicts.is_empty()
                && view
                    .trace
                    .iter()
                    .any(|step| step.relation.as_deref() == Some("atom_contradicts"))
        });
        let relation_view = explicit_view || resolved_dispute;
        let same_frontier = found.authoritative_frontier == review_frontier;
        let mut operand_gaps_reviewed = !targets_resolved
            && same_frontier
            && page.grounded_view.as_ref().is_some_and(|view| {
                unresolved.iter().all(|target| {
                    let outside_sequence =
                        source_sequence && temporal_operands.different_domain.contains(*target);
                    let archive_unavailable = crate::search::source_target_observation(target)
                        .is_some_and(|id| {
                            temporal_operands
                                .unavailable_archives
                                .contains(&id.to_string())
                        });
                    (outside_sequence || archive_unavailable)
                        && view.unresolved_gaps.iter().any(|gap| {
                            gap.changes_result && gap.identifier.as_str() == target.as_str()
                        })
                })
            });
        if operand_gaps_reviewed {
            // Archive loss does not grant access. Recheck sources named only as gaps.
            for target in unresolved {
                let Some(source) = crate::search::source_target_observation(target) else {
                    operand_gaps_reviewed = false;
                    break;
                };
                if Box::pin(read_access.check_evidence(&source.to_string()))
                    .await
                    .is_err()
                {
                    operand_gaps_reviewed = false;
                    break;
                }
            }
        }
        let mut view = None;
        if (targets_resolved || operand_gaps_reviewed)
            && same_frontier
            && (relation_view || overflowed || entity_list)
        {
            let reviewed = review
                .items
                .iter()
                .filter(|item| {
                    item.partition == McpItemPartition::Evidence
                        && matches!(item.kind.as_str(), "atom_revision" | "evidence_surface")
                })
                .filter_map(|item| item.object_revision_ref.as_deref())
                .collect::<BTreeSet<_>>();
            if relation_view {
                if let Some(grounded) = page.grounded_view
                    && (!grounded.candidate_set.candidate_refs.is_empty()
                        || (source_sequence && operand_gaps_reviewed))
                    && grounded
                        .candidate_set
                        .candidate_refs
                        .iter()
                        .all(|id| reviewed.contains(id.as_str()))
                {
                    if exact_shape && grounded.completeness != RetrievalCompleteness::Complete {
                        found
                            .degraded_reasons
                            .insert("search_bounded_operator_partial".into());
                    }
                    if explicit_exact || (atom_relation && !grounded.unresolved_gaps.is_empty()) {
                        let reason = if explicit_exact {
                            "search_exact_request_partial"
                        } else {
                            "search_relation_unresolved"
                        };
                        found.degraded_reasons.insert(reason.into());
                    }
                    view = Some(Box::new(grounded));
                }
            } else {
                view = ProductionSearch::new(self.search_index.clone())
                    .ground_reviewed(&context, found.clone(), &reviewed, scope.deadline)
                    .await
                    .map(Box::new);
            }
        }
        if entity_list && !review.items.is_empty() {
            found
                .degraded_reasons
                .insert("search_entity_list_partial".into());
            if found.completeness == RetrievalCompleteness::Complete {
                found.completeness = RetrievalCompleteness::Partial;
            }
        }
        let complete_empty_sequence = source_sequence
            && targets_resolved
            && found.candidates.is_empty()
            && found.completeness == RetrievalCompleteness::Complete;
        if (relation_view || (entity_list && !review.items.is_empty()))
            && view.is_none()
            && !complete_empty_sequence
        {
            found
                .degraded_reasons
                .insert("grounded_view_unavailable".into());
            if found.completeness != RetrievalCompleteness::Unknown {
                found.completeness = RetrievalCompleteness::Partial;
            }
        }
        if !found.omitted_refs.is_empty() {
            found.omitted_refs.clear();
            found
                .degraded_reasons
                .insert("retrieval_budget_exhausted".into());
            if found.completeness == RetrievalCompleteness::Complete {
                found.completeness = RetrievalCompleteness::Partial;
            }
            if same_frontier
                && review_frontier == read_access.frontier
                && found.projection_frontier == review_frontier
            {
                for reference in continuation_refs {
                    if Box::pin(check_search_continuation(
                        &read_access,
                        review_rows,
                        &reference,
                        atom_revision_history,
                        (&self.runtime_snapshot.cas_dir, &mut archive_budget),
                    ))
                    .await
                    {
                        found.omitted_refs.insert(reference);
                    }
                }
            }
        }
        if let Some(grounded) = &mut view {
            grounded
                .omitted_refs
                .retain(|reference| found.omitted_refs.contains(reference));
        }
        let mut result = Self::search_result_from_review(
            request_id,
            label,
            scope.anchor.cwd_only,
            found,
            review.items,
            review.omitted,
            blocked_candidates,
        );
        result.grounded_view = view;
        ready(result)
    }

    async fn global_support_search(
        &self,
        request_id: RequestId,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        successor: evertrace_domain::revision::RevisionId,
        search: ProductionSearch,
        mut context: SearchContext,
    ) -> Result<McpServiceResult, McpServiceError> {
        let label = scope_label_for_binding(&scope.binding, Some(&scope.anchor));
        let unavailable = |reason| {
            empty_result(
                request_id,
                McpServiceStatus::Partial,
                &label,
                "partial",
                [reason],
            )
        };
        let Some(repository) = scope.anchor.repository_id else {
            return Ok(unavailable("search_relation_unresolved"));
        };
        let shard = (repository, scope.anchor.worktree_id, scope.anchor.task_id);
        let successor = successor.to_string();
        if context.query_facets.exact_identifiers.as_slice() != [successor.as_str()] {
            return Ok(unavailable("search_relation_unresolved"));
        }
        let mut archive_budget = RelationArchiveBudget::default();
        let limit = context.budget.candidates_remaining as usize;
        let cas = &self.runtime_snapshot.cas_dir;
        let Some(trace) = Box::pin(access.scoped_support_trace(
            &successor,
            shard,
            limit,
            cas,
            &mut archive_budget,
        ))
        .await
        else {
            return Ok(unavailable("search_relation_unresolved"));
        };
        context.budget.latency_us_remaining = access
            .deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_micros()
            .try_into()
            .unwrap_or_default();
        if context.budget.latency_us_remaining == 0 {
            return Ok(unavailable("search_deadline_exhausted"));
        }
        // Only the exact operands of the admitted closure enter the shared retrieval; no unscoped candidates can enter.
        let refs = trace
            .rows
            .iter()
            .filter_map(|row| row.current_revision_id.clone())
            .collect();
        context.task_id = None;
        context.repository_id = None;
        context.worktree_id = None;
        context.execution = None;
        let search = search
            .with_procedure_revisions(BTreeSet::from([successor.clone()]))
            .with_readable_refs(access.frontier, refs)
            .with_canonical_sources(access.frontier, trace.path.rows.clone())
            .with_relation_read(Some(std::sync::Arc::new(trace.path.clone())));
        let (page, _) =
            Box::pin(search.retrieve(context, false, None, &|_, _| Ok(Vec::new()), None))
                .await
                .map_err(|_| McpServiceError::Store)?;
        if page.result.projection_frontier != access.frontier
            || page.result.authoritative_frontier != access.frontier
            || Box::pin(access.scoped_support_trace(
                &successor,
                shard,
                limit,
                cas,
                &mut archive_budget,
            ))
            .await
            .as_ref()
                != Some(&trace)
        {
            return Ok(unavailable("search_relation_unresolved"));
        }
        let mut found = page.result;
        if !trace.omitted.is_empty() {
            found
                .degraded_reasons
                .insert("relation_candidate_budget_exhausted".into());
        }
        if trace.archive_gap {
            found
                .degraded_reasons
                .insert("search_relation_source_unavailable".into());
        }
        let view = page.grounded_view.and_then(|mut view| {
            view.omitted_refs.extend(trace.omitted.iter().cloned());
            view.validate().ok().map(|()| view)
        });
        if let Some(view) = &view {
            if !view.unresolved_gaps.is_empty() {
                found
                    .degraded_reasons
                    .insert("search_relation_unresolved".into());
            }
        } else {
            found
                .degraded_reasons
                .insert("grounded_view_unavailable".into());
        }
        let now = unix_time_us_for_mcp();
        let items = found
            .candidates
            .iter()
            .filter_map(|candidate| {
                let row = trace.rows.iter().find(|row| {
                    row.current_revision_id.as_ref() == Some(&candidate.candidate_id)
                })?;
                let mut item = classify_object_row(row, Some(candidate.text.clone()), true, now);
                // A support trace is evidence, never Procedure guidance or a normative instruction.
                item.partition = McpItemPartition::Evidence;
                Some(item)
            })
            .collect();
        let mut reply = Self::search_result_from_review(
            request_id,
            label,
            scope.anchor.cwd_only,
            found,
            items,
            trace.omitted,
            BTreeSet::new(),
        );
        reply.grounded_view = view.map(Box::new);
        Ok(reply)
    }

    async fn work_relation_search(
        &self,
        request_id: RequestId,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        relation: crate::search::WorkRelation,
        search: ProductionSearch,
        mut context: SearchContext,
    ) -> Result<McpServiceResult, McpServiceError> {
        let label = scope_label_for_binding(&scope.binding, Some(&scope.anchor));
        let unavailable = |reason| {
            empty_result(
                request_id,
                McpServiceStatus::Partial,
                &label,
                "partial",
                [reason],
            )
        };
        let mut archive = RelationArchiveBudget::default();
        let slots = context.budget.candidates_remaining as usize;
        let Some((rows, trace)) =
            Box::pin(self.work_relation_operands(scope, access, relation, slots, &mut archive))
                .await
        else {
            return Ok(unavailable("search_relation_unresolved"));
        };
        context.budget.latency_us_remaining = access
            .deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_micros()
            .try_into()
            .unwrap_or_default();
        if context.budget.latency_us_remaining == 0 {
            return Ok(unavailable("search_deadline_exhausted"));
        }
        let refs = rows
            .iter()
            .filter_map(|row| row.current_revision_id.clone())
            .collect();
        let trace = std::sync::Arc::new(trace);
        let search = search
            .with_readable_refs(access.frontier, refs)
            .with_canonical_sources(access.frontier, trace.rows.clone())
            .with_relation_read(Some(std::sync::Arc::clone(&trace)));
        let (page, _) =
            Box::pin(search.retrieve(context, false, None, &|_, _| Ok(Vec::new()), None))
                .await
                .map_err(|_| McpServiceError::Store)?;
        if page.result.authoritative_frontier != access.frontier
            || page.result.projection_frontier != access.frontier
            || !Box::pin(self.work_relation_operands(scope, access, relation, slots, &mut archive))
                .await
                .is_some_and(|(fresh, proof)| fresh == rows && proof == *trace)
        {
            return Ok(unavailable("search_relation_unresolved"));
        }
        let items = page
            .result
            .candidates
            .iter()
            .filter_map(|candidate| {
                let row = rows.iter().find(|row| {
                    row.current_revision_id.as_ref() == Some(&candidate.candidate_id)
                })?;
                let mut item = classify_object_row(
                    row,
                    Some(candidate.text.clone()),
                    true,
                    unix_time_us_for_mcp(),
                );
                item.partition = McpItemPartition::Evidence;
                Some(item)
            })
            .collect();
        let mut found = page.result;
        if page
            .grounded_view
            .as_ref()
            .is_none_or(|view| !view.unresolved_gaps.is_empty())
        {
            found
                .degraded_reasons
                .insert("search_relation_unresolved".into());
        }
        let mut reply = Self::search_result_from_review(
            request_id,
            label,
            scope.anchor.cwd_only,
            found,
            items,
            BTreeSet::new(),
            BTreeSet::new(),
        );
        reply.grounded_view = page.grounded_view.map(Box::new);
        Ok(reply)
    }

    async fn work_relation_operands(
        &self,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        relation: crate::search::WorkRelation,
        slots: usize,
        archive: &mut RelationArchiveBudget,
    ) -> Option<(Vec<ObjectRow>, crate::search::read_context::RelationRead)> {
        use crate::search::WorkRelation;
        use evertrace_codex::binding::PublicWorkspace;
        use evertrace_domain::query::MemoryScopeSelection as Scope;
        let physical_selection = || {
            if access.selected_task.is_some() {
                return None;
            }
            match scope.binding.workspace {
                PublicWorkspace::Repository(repository_id)
                    if scope.anchor.repository_id == Some(repository_id)
                        && scope.anchor.worktree_id.is_none() =>
                {
                    Some(Scope::Repository { repository_id })
                }
                PublicWorkspace::Worktree(worktree_id)
                    if scope.anchor.worktree_id == Some(worktree_id) =>
                {
                    Some(Scope::Worktree { worktree_id })
                }
                PublicWorkspace::PathHint(_) => scope
                    .anchor
                    .worktree_id
                    .map(|worktree_id| Scope::Worktree { worktree_id }),
                _ => None,
            }
        };
        match relation {
            WorkRelation::OperationEffects(operation, ..)
            | WorkRelation::OperationBinding(operation) => {
                let (wants_binding, version) = match relation {
                    WorkRelation::OperationEffects(_, revision, current_only) => {
                        (false, (revision, current_only))
                    }
                    _ => (true, (None, true)),
                };
                if wants_binding
                    && slots >= 3
                    && let Some(path) =
                        Box::pin(self.physical_binding_operands(scope, access, operation, archive))
                            .await
                {
                    return Some(path);
                }
                if slots < 2 || scope.anchor.task_id.is_some() {
                    return None;
                }
                let mut proof = Box::pin(access.selected_operation_effects(
                    operation,
                    version,
                    physical_selection()?,
                    &self.runtime_snapshot.cas_dir,
                    archive,
                ))
                .await?;
                if proof.archive_gap {
                    return None;
                }
                if wants_binding {
                    proof
                        .path
                        .missing
                        .insert(crate::search::BINDING_EFFECT_RELATION);
                }
                Some((proof.rows, proof.path))
            }
            WorkRelation::Transition {
                id,
                version,
                verification,
            } => {
                if slots < 3 {
                    return None;
                }
                let shard = match physical_selection()? {
                    Scope::Repository { repository_id } => (repository_id, None),
                    Scope::Worktree { worktree_id } => {
                        (scope.anchor.repository_id?, Some(worktree_id))
                    }
                    _ => return None,
                };
                let current_only = version.is_none();
                let (mut rows, mut path) = Box::pin(access.selected_lineage(
                    (id, version),
                    shard,
                    [!verification, true],
                    current_only,
                ))
                .await?;
                if verification {
                    rows.extend(
                        Box::pin(access.verify_lineage(
                            (shard.0, current_only),
                            &mut path,
                            slots,
                            &self.runtime_snapshot.cas_dir,
                            archive,
                        ))
                        .await,
                    );
                }
                Some((rows, path))
            }
            WorkRelation::SnapshotVerification { id, current_only }
                if slots >= 2 && scope.anchor.task_id.is_none() =>
            {
                Box::pin(access.snapshot_verification(
                    physical_selection()?,
                    id,
                    current_only,
                    slots,
                    &self.runtime_snapshot.cas_dir,
                    archive,
                ))
                .await
            }
            WorkRelation::Research(research) if slots > usize::from(relation.hops()) => {
                Box::pin(access.research_relation(
                    &self.search_index,
                    (physical_selection()?, research),
                    &self.runtime_snapshot.cas_dir,
                    archive,
                ))
                .await
                .filter(|proof| !proof.rows.is_empty())
                .map(|proof| (proof.rows, proof.path))
            }
            WorkRelation::ProcedureUsage(procedure, usage, evidence)
                if slots > usize::from(relation.hops()) =>
            {
                let shard = match physical_selection()? {
                    Scope::Repository { repository_id } => (repository_id, None),
                    Scope::Worktree { worktree_id } => {
                        (scope.anchor.repository_id?, Some(worktree_id))
                    }
                    _ => return None,
                };
                Box::pin(access.selected_procedure_usage(
                    shard,
                    procedure,
                    usage,
                    evidence,
                    (&self.runtime_snapshot.cas_dir, archive),
                ))
                .await
            }
            WorkRelation::SnapshotVerification { .. }
            | WorkRelation::Research(_)
            | WorkRelation::ProcedureUsage(..) => None,
            WorkRelation::TaskWorkstream(task) => Box::pin(access.current_task_workstreams(
                &self.search_index,
                task,
                slots,
                &self.runtime_snapshot.cas_dir,
                archive,
            ))
            .await
            .map(|proof| (proof.rows, proof.path)),
            WorkRelation::WorkstreamEpisode(workstream)
            | WorkRelation::WorkstreamAttempt(workstream) => {
                let attempt_slots = matches!(relation, WorkRelation::WorkstreamAttempt(_))
                    .then(|| slots.saturating_sub(2));
                Box::pin(self.workstream_episode_operands(
                    scope,
                    access,
                    workstream,
                    attempt_slots,
                    archive,
                ))
                .await
            }
            WorkRelation::EpisodeAttempt(episode) => {
                Box::pin(self.episode_attempt_operands(
                    scope,
                    access,
                    episode,
                    slots.saturating_sub(1),
                    archive,
                ))
                .await
            }
        }
    }

    fn work_relation_in_scope(
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        row: &ObjectRow,
    ) -> bool {
        let anchor = &scope.anchor;
        let has_task = |id: evertrace_domain::ids::TaskId| {
            row.task_id.as_deref() == Some(id.to_string().as_str())
        };
        anchor
            .repository_id
            .is_none_or(|id| row.repository_id.as_deref() == Some(id.to_string().as_str()))
            && anchor
                .worktree_id
                .is_none_or(|id| row.worktree_id.as_deref() == Some(id.to_string().as_str()))
            && (anchor.repository_id.is_some() || anchor.task_id.is_some_and(has_task))
            && access.selected_task.is_none_or(has_task)
    }

    async fn workstream_episode_operands(
        &self,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        workstream: evertrace_domain::ids::WorkstreamId,
        attempt_slots: Option<usize>,
        archive: &mut RelationArchiveBudget,
    ) -> Option<(Vec<ObjectRow>, crate::search::read_context::RelationRead)> {
        use crate::search::{
            EPISODE_ATTEMPT_RELATION, WORKSTREAM_EPISODE_RELATION,
            read_context::{RelationRead, current_workstream_episode},
        };
        let key = workstream.to_string();
        let (root, work, _) = Box::pin(access.checked_workstream(
            workstream,
            &self.runtime_snapshot.cas_dir,
            archive,
        ))
        .await
        .ok()?;
        if !Self::work_relation_in_scope(scope, access, &root) {
            return None;
        }
        let kind = WORKSTREAM_EPISODE_RELATION;
        let mut path = RelationRead {
            missing: BTreeSet::from([kind]),
            ..Default::default()
        };
        if attempt_slots.is_some() {
            path.missing.insert(EPISODE_ATTEMPT_RELATION);
        }
        let mut rows = vec![root];
        let Some(episode) = work
            .active_episode_id
            .filter(|_| !work.status.is_terminal())
        else {
            return Some((rows, path));
        };
        let episode_key = episode.to_string();
        let member = Box::pin(access.checked_current_reference(&episode_key, None, "work_episode"))
            .await
            .ok();
        if let Some(row) = member
            .as_ref()
            .and_then(|context| context.selected.as_ref())
            && Self::work_relation_in_scope(scope, access, row)
            && let JournalPayload::WorkEpisodeRecorded(episode) =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?
            && current_workstream_episode(&work, &episode)
        {
            path.rows
                .push(evertrace_store::query::canonical_work_episode_source(row, true).ok()?);
            path.edges.push((episode_key, key, kind.into()));
            path.missing.remove(kind);
            rows.push(row.clone());
            if let Some(limit) = attempt_slots {
                let (attempts, proof) = Box::pin(
                    self.assigned_attempt_members(scope, access, &episode, limit, archive),
                )
                .await?;
                rows.extend(attempts);
                path.edges.extend(proof.edges);
                path.missing.remove(EPISODE_ATTEMPT_RELATION);
                path.missing.extend(proof.missing);
            }
        }
        Some((rows, path))
    }

    async fn episode_attempt_operands(
        &self,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        episode: evertrace_domain::ids::WorkEpisodeId,
        limit: usize,
        archive: &mut RelationArchiveBudget,
    ) -> Option<(Vec<ObjectRow>, crate::search::read_context::RelationRead)> {
        let key = episode.to_string();
        let closure = Box::pin(access.checked_current_reference(&key, None, "work_episode"))
            .await
            .ok()?;
        let row = closure.selected.as_ref()?;
        if !Self::work_relation_in_scope(scope, access, row) {
            return None;
        }
        let JournalPayload::WorkEpisodeRecorded(episode) =
            serde_json::from_str(row.payload_json.as_deref()?).ok()?
        else {
            return None;
        };
        let (mut rows, mut path) =
            Box::pin(self.assigned_attempt_members(scope, access, &episode, limit, archive))
                .await?;
        rows.insert(0, row.clone());
        path.rows
            .push(evertrace_store::query::canonical_work_episode_source(row, true).ok()?);
        Some((rows, path))
    }

    async fn assigned_attempt_members(
        &self,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        episode: &evertrace_domain::work::WorkEpisode,
        limit: usize,
        archive: &mut RelationArchiveBudget,
    ) -> Option<(Vec<ObjectRow>, crate::search::read_context::RelationRead)> {
        use crate::search::{
            EPISODE_ATTEMPT_RELATION,
            read_context::{RelationRead, named_assignment_attempt},
        };
        let mut rows = Vec::new();
        let mut path = RelationRead::default();
        // Only read the slots this path has left after reserving its root and any intermediate endpoint.
        for id in episode.attempt_ids.iter().take(limit) {
            if std::time::Instant::now() >= access.deadline {
                return None;
            }
            let key = id.to_string();
            let Ok(member) =
                Box::pin(access.checked_current_reference(&key, None, "attempt")).await
            else {
                continue;
            };
            let Some(row) = member
                .selected
                .as_ref()
                .filter(|row| Self::work_relation_in_scope(scope, access, row))
            else {
                continue;
            };
            let JournalPayload::AttemptRecorded(attempt) =
                serde_json::from_str(row.payload_json.as_deref()?).ok()?
            else {
                return None;
            };
            if named_assignment_attempt(&attempt, episode.episode_id)
                && Box::pin(self.episode_assignment_read(scope, access, &attempt, archive)).await
            {
                path.edges.push((
                    episode.episode_id.to_string(),
                    key,
                    EPISODE_ATTEMPT_RELATION.into(),
                ));
                rows.push(row.clone());
            }
        }
        if path.edges.is_empty() || path.edges.len() != episode.attempt_ids.len() {
            path.missing.insert(EPISODE_ATTEMPT_RELATION);
        }
        Some((rows, path))
    }

    async fn episode_assignment_read(
        &self,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        attempt: &evertrace_domain::work::Attempt,
        archive: &mut RelationArchiveBudget,
    ) -> bool {
        use crate::search::read_context::{
            check_relation_archive, current_assignment_witness, operation_binding_references,
            physical_read_index, select_operation_binding,
        };
        let read = async {
            for id in &attempt.work_binding_revision_refs {
                let reference = id.to_string();
                let Ok(closure) =
                    Box::pin(access.check_record(&reference, &reference, "work_binding")).await
                else {
                    continue;
                };
                let JournalPayload::WorkBindingRecorded(binding) =
                    serde_json::from_str(closure.selected.as_ref()?.payload_json.as_deref()?)
                        .ok()?
                else {
                    return None;
                };
                let index = physical_read_index(&closure.rows);
                let Some(sources) =
                    current_assignment_witness(&index, attempt, &binding, access.deadline)
                else {
                    continue;
                };
                let operation = binding.operation_id;
                let identifiers = operation_binding_references(
                    &self.search_index,
                    &operation.to_string(),
                    access.frontier,
                )
                .await?;
                if identifiers.is_empty() {
                    continue;
                }
                let candidate = evertrace_store::NormalSearchCandidateRequest {
                    identifiers: identifiers.clone(),
                    task_id: scope.anchor.task_id,
                    repository_id: scope.anchor.repository_id,
                    worktree_id: scope.anchor.worktree_id,
                    include_procedure_route: false,
                    include_derived_candidate_rows: false,
                };
                let loaded = self
                    .writer
                    .normal_search_candidate_context(scope.request.clone(), candidate)
                    .await
                    .ok()?;
                if loaded.frontier != access.frontier {
                    return None;
                }
                let current = select_operation_binding(
                    operation,
                    &identifiers,
                    &physical_read_index(&loaded.rows),
                    access.frontier,
                    access.deadline,
                );
                if current.and_then(|row| row.object_id.as_deref()) != Some(reference.as_str()) {
                    continue;
                }
                if check_relation_archive(
                    &sources,
                    &self.writer,
                    &self.runtime_snapshot.cas_dir,
                    &index,
                    archive,
                    access.deadline,
                )
                .await
                {
                    return Some(());
                }
            }
            None
        };
        tokio::time::timeout_at(tokio::time::Instant::from_std(access.deadline), read)
            .await
            .ok()
            .flatten()
            .is_some()
    }

    async fn physical_binding_operands(
        &self,
        scope: &NormalSearchScope,
        access: &SearchReadAccess<'_>,
        operation: evertrace_domain::ids::OperationId,
        archive_budget: &mut RelationArchiveBudget,
    ) -> Option<(Vec<ObjectRow>, crate::search::read_context::RelationRead)> {
        use crate::search::read_context::{
            operation_binding_references, physical_read_index, select_operation_binding,
        };
        use evertrace_domain::query::MemoryScopeSelection as Selection;
        let read = async {
            let operation_key = operation.to_string();
            let references =
                operation_binding_references(&self.search_index, &operation_key, access.frontier)
                    .await?;
            if references.is_empty() || references.len() >= 64 {
                return None;
            }
            let anchor = &scope.anchor;
            let selected_scope = if let Some(worktree_id) = anchor.worktree_id {
                Selection::Worktree { worktree_id }
            } else if let Some(repository_id) = anchor.repository_id {
                Selection::Repository { repository_id }
            } else {
                Selection::Task {
                    task_id: anchor.task_id?,
                }
            };
            let loaded = self
                .writer
                .normal_search_candidate_context(
                    scope.request.clone(),
                    evertrace_store::NormalSearchCandidateRequest {
                        identifiers: std::iter::once(operation_key)
                            .chain(references.iter().cloned())
                            .collect(),
                        task_id: anchor.task_id,
                        repository_id: anchor.repository_id,
                        worktree_id: anchor.worktree_id,
                        include_procedure_route: false,
                        include_derived_candidate_rows: false,
                    },
                )
                .await
                .ok()?;
            if loaded.frontier != access.frontier {
                return None;
            }
            let index = physical_read_index(&loaded.rows);
            let row = select_operation_binding(
                operation,
                &references,
                &index,
                loaded.frontier,
                access.deadline,
            )?;
            access
                .verified_operation_binding(
                    row,
                    selected_scope,
                    (anchor.task_id, anchor.repository_id),
                    &self.runtime_snapshot.cas_dir,
                    archive_budget,
                )
                .await
                .filter(|proof| !proof.archive_gap)
                .map(|proof| (proof.rows, proof.path))
        };
        tokio::time::timeout_at(tokio::time::Instant::from_std(access.deadline), read)
            .await
            .ok()
            .flatten()
    }

    #[allow(clippy::too_many_arguments)]
    async fn authorize_search_candidates(
        &self,
        access: &SearchReadAccess<'_>,
        candidates: &[&SearchCandidate],
        blocked: &mut BTreeSet<String>,
        reasons: &mut BTreeSet<String>,
        context: &crate::semantic::ResolverContext,
        historical_atoms: bool,
        scoped_rules: Option<&crate::search::SemanticSearchResolution>,
    ) -> BTreeMap<String, crate::search::CurrentRule> {
        let mut states = BTreeMap::new();
        let deadline = tokio::time::Instant::from_std(access.deadline);
        for candidate in candidates {
            let revision = &candidate.candidate_id;
            if blocked.contains(revision) {
                continue;
            }
            let check =
                async {
                    if let Some(semantics) = scoped_rules
                        && semantics.states.contains_key(revision)
                        && semantics.frontier != access.frontier
                    {
                        return Err(ErrorCode::StoreCorrupt);
                    }
                    if let Some((scope, member)) =
                        scoped_rules.and_then(|rules| rules.core_members.get(revision))
                    {
                        access
                            .check_current(&candidate.source_ref, revision, "atom_revision")
                            .await?;
                        let (atom, rule) = Box::pin(crate::search::checked_core_rule(
                            access,
                            scope,
                            *member,
                            self.session_report.as_deref(),
                            context,
                        ))
                        .await?;
                        return if atom.to_string() == *revision {
                            Ok(Some(rule))
                        } else {
                            Err(ErrorCode::StoreCorrupt)
                        };
                    }
                    if candidate.row_variant == SearchCandidateVariant::EvidenceSurface {
                        access.check_evidence(&candidate.source_ref).await?;
                        return Ok(None);
                    }
                    let Some(kind) = candidate.object_kind.as_deref().filter(|kind| {
                        crate::search::read_context::SCOPED_OBJECT_KINDS.contains(kind)
                    }) else {
                        return Ok(None);
                    };
                    if historical_atoms && kind == "atom_revision" {
                        access.check_revision(revision).await?;
                        return Ok(None);
                    }
                    let checked = access
                        .checked_current(&candidate.source_ref, revision, kind)
                        .await?;
                    if kind != "atom_revision" {
                        return Ok(None);
                    }
                    let live = match &self.session_report {
                        Some(report) => Some(report.read().await),
                        None => None,
                    };
                    Ok(crate::search::current_rule_precondition(
                        &checked,
                        live.as_deref().and_then(Option::as_ref),
                        context,
                    ))
                };
            let outcome = tokio::time::timeout_at(deadline, Box::pin(check)).await;
            let reason = match outcome {
                _ if tokio::time::Instant::now() >= deadline => "search_deadline_exhausted",
                Ok(Ok(rule)) => {
                    if let Some(rule) = rule {
                        states.insert(revision.clone(), rule);
                    }
                    continue;
                }
                Ok(Err(ErrorCode::Untrusted)) => "source_read_restricted",
                Ok(Err(ErrorCode::ResourceExhausted)) => "search_access_window_exhausted",
                Ok(Err(_)) => "search_access_unavailable",
                Err(_) => "search_deadline_exhausted",
            };
            reasons.insert(reason.into());
            blocked.insert(revision.clone());
        }
        states
    }

    async fn classify_search_candidates(
        &self,
        input: SearchCandidateReviewInput<'_>,
    ) -> Result<SearchCandidateReview, McpServiceError> {
        let SearchCandidateReviewInput {
            request_id,
            label,
            anchor,
            frontier,
            now,
            rows,
            context,
            candidates,
            methods,
            blocked_candidates,
            unavailable_current,
            normative_states,
        } = input;
        let facets = &context.query_facets;
        let atom_time =
            crate::search::mcp_atom_temporal(&facets.temporal_qualifiers, &facets.target_anchors);
        let explicit_atom_history = context.intent == SearchIntent::HistoryLookup
            && (atom_time
                || (facets.temporal_mode == TemporalMode::Any
                    && !facets.relation_requirements.is_empty()));
        let mut items = Vec::new();
        let mut omitted = BTreeSet::new();
        let mut unreadable_methods = BTreeSet::new();
        let mut procedure_revisions = Vec::new();
        for candidate in candidates.iter().take(3) {
            if candidate.object_kind.as_deref() == Some("revision_proposal_revision")
                && !methods.contains(&candidate.candidate_id)
            {
                unreadable_methods.insert(candidate.candidate_id.clone());
                continue;
            }
            if blocked_candidates.contains(candidate.candidate_id.as_str()) {
                continue;
            }
            if unavailable_current.contains(&candidate.candidate_id) {
                // A bounded recomputation handles a newly stale current
                // candidate once.  If it remains unprovable, never present
                // an old body as current.
                omitted.insert(candidate.candidate_id.clone());
                continue;
            }
            if candidate.object_kind.as_deref() == Some("procedure_revision") {
                procedure_revisions.push(candidate.candidate_id.clone());
                continue;
            }
            match classify_search_candidate_rows(rows, label, candidate, now) {
                Some(mut item) => {
                    if let Some(state) = normative_states
                        .get(&candidate.candidate_id)
                        .map(|rule| rule.state)
                    {
                        if state != NormativeResolutionState::Active {
                            item.partition = McpItemPartition::Evidence;
                        } else if candidate.retrieval_origins.contains("normative")
                            && candidate.semantic_resolution
                                == Some(evertrace_domain::semantic::SemanticResolution::Normative(
                                    state,
                                ))
                        {
                            item.partition = McpItemPartition::NormativeConstraint;
                        }
                        item.applicability = Some(
                            match state {
                                NormativeResolutionState::Active => "true",
                                NormativeResolutionState::Inapplicable => "false",
                                NormativeResolutionState::ApplicabilityUnknown => "unknown",
                                NormativeResolutionState::SupportUnavailable => {
                                    "support_unavailable"
                                }
                                NormativeResolutionState::Shadowed => "shadowed",
                            }
                            .into(),
                        );
                    }
                    // Historical readings quote revisions; even a current root is not guidance.
                    if item.kind == "atom_revision" && explicit_atom_history {
                        item.partition = McpItemPartition::Evidence;
                        if atom_time {
                            item.applicability = None;
                        }
                    }
                    items.push(item);
                }
                None => {
                    omitted.insert(candidate.candidate_id.clone());
                }
            }
        }
        if !procedure_revisions.is_empty() {
            let procedure_view =
                crate::procedure::ProcedureUsageCurrentView::from_rows(frontier, rows)
                    .map_err(|_| McpServiceError::Store)?;
            let routed = procedure_view
                .route_search_rows(rows, anchor, context, &procedure_revisions)
                .map_err(|_| McpServiceError::Store)?;
            omitted.extend(procedure_revisions);
            let command_id =
                CommandId::from_uuid(request_id.as_uuid()).map_err(|_| McpServiceError::Store)?;
            let mut route_events = Vec::new();
            for item in routed.items {
                let (Some(workstream), Some(episode)) =
                    (anchor.workstream_id, anchor.episode_revision_id)
                else {
                    continue;
                };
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
                    crate::procedure::ProcedureUsageResolution::Command { command, .. } => {
                        route_events.extend_from_slice(command.events())
                    }
                    crate::procedure::ProcedureUsageResolution::NoDelta(usage)
                        if usage.stage
                            == evertrace_domain::procedure::ProcedureUsageStage::Routed =>
                    {
                        let command = procedure_view
                            .reroute_pending_usage(route_context, &usage)
                            .map_err(|_| McpServiceError::Store)?;
                        route_events.extend_from_slice(command.events());
                    }
                    crate::procedure::ProcedureUsageResolution::NoDelta(_)
                    | crate::procedure::ProcedureUsageResolution::HistoricalRouteMismatch
                    | crate::procedure::ProcedureUsageResolution::UnprovenContext => {}
                }
                let apply = item.decision == crate::procedure::ProcedureDecision::Apply;
                let mut presentation = serde_json::json!({
                    "decision": if apply { "APPLY" } else { "DEFER" },
                    "reason": item.reason,
                    "guardrail_only": item.mode == crate::procedure::ProcedureGuidanceMode::GuardrailOnly,
                    "avoid": item.avoid,
                    "excludes": item.excludes,
                    "pitfalls": item.pitfalls,
                });
                if apply && item.mode == crate::procedure::ProcedureGuidanceMode::Normal {
                    presentation["actions"] =
                        serde_json::to_value(&item.actions).map_err(|_| McpServiceError::Store)?;
                    presentation["done"] =
                        serde_json::to_value(&item.done).map_err(|_| McpServiceError::Store)?;
                }
                let text =
                    serde_json::to_string(&presentation).map_err(|_| McpServiceError::Store)?;
                omitted.remove(&item.revision_id.to_string());
                items.push(McpServiceItem {
                    partition: McpItemPartition::Procedure,
                    kind: "procedure_revision".into(),
                    object_ref: Some(item.procedure_id.to_string()),
                    object_revision_ref: Some(item.revision_id.to_string()),
                    source_revision_ref: None,
                    scope: Some(label.into()),
                    applicability: Some(if apply { "apply" } else { "defer" }.into()),
                    authority: Some("none".into()),
                    content_trust: ContentTrust::UntrustedSourceContent,
                    capture_completeness: None,
                    instruction_authority: InstructionAuthority::None,
                    text: Some(text),
                });
            }
            if !route_events.is_empty() {
                let command = JournalCommand::new(command_id, route_events)
                    .map_err(|_| McpServiceError::Store)?;
                self.writer
                    .commit_if_frontier(command, now, frontier)
                    .await
                    .map_err(|_| McpServiceError::Store)?;
            }
        }
        Ok(SearchCandidateReview {
            items,
            omitted,
            unreadable_methods,
        })
    }

    fn search_result_from_review(
        request_id: RequestId,
        label: String,
        cwd_only: bool,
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
                "grounded_view_unavailable",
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
        // Only a failed index read is an index fault. Neither an incomplete quote nor
        // an empty candidate set from a failed channel establishes a healthy search.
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
            grounded_view: None,
            warnings: {
                let mut warnings = found.degraded_reasons.into_iter().collect::<Vec<_>>();
                if cwd_only {
                    warnings.push("cwd_only_scope".into());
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
        scope: McpRequestScope,
        identifier: String,
    ) -> Result<McpServiceResult, McpServiceError> {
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
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        let repository_report = scope
            .binding
            .repository_report
            .as_deref()
            .or(report.as_ref());
        let deadline = std::time::Instant::now() + std::time::Duration::from_micros(750_000);
        if row.object_kind.as_deref() == Some("revision_proposal_revision") {
            let selected = row.current_revision_id.iter().cloned().collect();
            let fresh = self
                .writer
                .project()
                .await
                .map_err(|_| McpServiceError::Store)?;
            let methods = crate::jobs::procedure::readable_revisions(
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
            authority: crate::repository::RepositoryReadAuthority::observed(repository_report),
            selected_task: None,
            frontier: scope.snapshot.frontier,
            config_hash: self.runtime_snapshot.effective_config_hash,
            deadline,
        };
        let field_restricted = if restricted {
            true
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
                "atom_revision" => read_access.check_revision(revision).await.is_err(),
                "procedure_revision" if !is_current => read_access
                    .check_procedure_revision(key, revision)
                    .await
                    .is_err(),
                _ => read_access
                    .check_current(key, revision, kind)
                    .await
                    .is_err(),
            }
        } else {
            false
        };
        if field_restricted {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::NotFound,
                &scope_label(&scope),
                "current",
                ["source_read_restricted"],
            ));
        }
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
        let retained_forgotten_source = retained_forgotten_source(&scope.snapshot, row)?;
        let mut warnings = payload_omitted
            .then_some("payload_available_by_local_object_ref".into())
            .into_iter()
            .collect::<Vec<_>>();
        if retained_forgotten_source {
            warnings.push("source_retained_object_forgotten".into());
        }
        Ok(McpServiceResult {
            request_id,
            status: McpServiceStatus::Ok,
            scope: scope_label(&scope),
            freshness: "current".into(),
            completeness: "complete".into(),
            grounded_view: None,
            items: vec![classify_object_row(
                row,
                payload,
                is_current,
                unix_time_us_for_mcp(),
            )],
            warnings,
            truncated: payload_omitted,
            next_refs: Vec::new(),
        })
    }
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
    for generation in [
        evertrace_store::DefaultRetrievalSuppressionGeneration::ObservationSpanV1,
        evertrace_store::DefaultRetrievalSuppressionGeneration::ContentSpanV2,
    ] {
        let reference =
            evertrace_store::default_retrieval_suppression_ref_hash(&surface, &receipt, generation)
                .map_err(|_| McpServiceError::Store)?;
        if suppressed.contains(&reference) {
            return Ok(true);
        }
    }
    Ok(false)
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
                    let mut matching = scope.snapshot.data_rows().filter(|row| {
                        normal_search_candidate_matches_row(candidate, row, None, None)
                    });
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
            grounded_view: None,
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

fn normal_search_candidate_matches_row(
    candidate: &evertrace_domain::query::SearchCandidate,
    row: &ObjectRow,
    follow_up: Option<(&str, &str)>,
    quote_facets: Option<&QueryFacetSet>,
) -> bool {
    match candidate.row_variant {
        evertrace_domain::query::SearchCandidateVariant::Object => {
            row.row_id == candidate.candidate_id
                || row.object_id.as_deref() == Some(candidate.candidate_id.as_str())
                || row.current_revision_id.as_deref() == Some(candidate.candidate_id.as_str())
        }
        evertrace_domain::query::SearchCandidateVariant::EvidenceSurface => {
            let excerpt = follow_up
                .filter(|(added, _)| *added == candidate.candidate_id)
                .map(|(_, identifier)| identifier);
            search_surface(row, &candidate.source_ref, &candidate.candidate_id).is_some_and(
                |surface| {
                    crate::search::matches_packed_snippet(
                        &surface.protected_text,
                        &candidate.text,
                        excerpt,
                        quote_facets,
                    )
                },
            )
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

async fn check_search_continuation(
    access: &SearchReadAccess<'_>,
    rows: &[ObjectRow],
    reference: &str,
    historical_atoms: bool,
    archive: (&std::path::Path, &mut RelationArchiveBudget),
) -> bool {
    if let Some((source, _, _)) = EvidenceSurface::parse_candidate_ref(reference) {
        let source = source.to_string();
        return rows
            .iter()
            .any(|row| search_surface(row, &source, reference).is_some())
            && access
                .checked_source_receipt(&source, Some(archive))
                .await
                .is_ok();
    }
    let Ok(Some((row, _))) = select_object_row_rows(rows, reference) else {
        return false;
    };
    if row.current_revision_id.as_deref() != Some(reference) {
        return false;
    }
    let Some(key) = row.object_id.as_deref() else {
        return false;
    };
    match row.object_kind.as_deref() {
        Some("atom_revision") if historical_atoms => access.check_revision(reference).await.is_ok(),
        Some(kind @ ("atom_revision" | "attempt" | "procedure_revision" | "work_episode"))
            if kind != "work_episode" || episode_search_prefix(rows, row).is_some() =>
        {
            access.check_current(key, reference, kind).await.is_ok()
        }
        Some("workstream") => {
            let Ok(id) = key.parse() else {
                return false;
            };
            access
                .checked_workstream(id, archive.0, archive.1)
                .await
                .is_ok_and(|(current, _, _)| {
                    current.current_revision_id.as_deref() == Some(reference)
                })
        }
        _ => false,
    }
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
