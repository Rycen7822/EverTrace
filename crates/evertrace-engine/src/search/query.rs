//! Unified SQLite FTS5 + scope-filter + optional lazy Zvec RRF search pipeline.
//!
//! Executes ONE pooled WAL snapshot query against `search_fts` + `search_rows`,
//! optionally fuses dense `ZvecVectorIndex` hits via Reciprocal Rank Fusion (RRF)
//! when `<data_dir>/store/evertrace_search.zvec` exists and an embedding is supplied,
//! expands bounded relations over ONLY the 23 kept edges, and enforces suppression,
//! scope, temporal, exclusion, and budget contracts.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use evertrace_domain::{
    ids::SourceObservationId,
    query::{
        LifecycleBoundary, Polarity, QuantityConstraint, RetrievalBudget, RetrievalCompleteness,
        RetrievalLayer, ScopeBoundary, SearchCandidate, SearchCandidateVariant, SearchContext,
        SearchCurrentness, SearchIntent, SearchResult, SourceBoundary, SuppressionSnapshot,
        TemporalMode, TemporalQualifier, valid_target_reference,
    },
    semantic::{NormativeResolutionState, SemanticResolution},
};
use evertrace_store::{
    SearchHardFilter, SearchIndex, SearchProjectionRow, StoreError,
    vector_index::{ZvecVectorIndex, vector_index_path},
};
use thiserror::Error;

use super::expand::{detect_atom_conflicts, expand_relations};

const RRF_K: f32 = 60.0;
const SEARCH_EVIDENCE_SURFACE: &str = "evidence_surface";
const MAX_FETCH_MULTIPLIER: usize = 4;

#[derive(Debug, Error)]
pub enum SearchError {
    #[error("invalid search context")]
    InvalidInput(#[from] evertrace_domain::query::QueryError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("unsupported search mode")]
    Unsupported,
    #[error("corrupt search state")]
    Corrupt,
}

#[derive(Clone)]
pub struct ProductionSearch {
    index: SearchIndex,
    vector_index_dir: PathBuf,
    vector_index: Arc<OnceLock<Option<ZvecVectorIndex>>>,
    procedure_revisions: Option<BTreeSet<String>>,
    method_proposal_revisions: BTreeSet<String>,
    readable_refs: Option<(u64, BTreeSet<String>)>,
    state_revisions: Option<Arc<BTreeSet<String>>>,
    include_raw_sources: bool,
    global_only: bool,
    active_rule_revisions: BTreeSet<String>,
    validated_frontier: Option<u64>,
}

impl ProductionSearch {
    pub fn new(index: SearchIndex) -> Self {
        let native_dir = index.data_dir().join("store");
        let vector_index_dir = vector_index_path(&native_dir);
        Self {
            index,
            vector_index_dir,
            vector_index: Arc::new(OnceLock::new()),
            procedure_revisions: None,
            method_proposal_revisions: BTreeSet::new(),
            readable_refs: None,
            state_revisions: None,
            include_raw_sources: false,
            global_only: false,
            active_rule_revisions: BTreeSet::new(),
            validated_frontier: None,
        }
    }

    pub fn with_procedure_revisions(mut self, revisions: BTreeSet<String>) -> Self {
        self.procedure_revisions = Some(revisions);
        self
    }

    pub fn with_method_proposal_revisions(mut self, revisions: BTreeSet<String>) -> Self {
        self.method_proposal_revisions = revisions;
        self
    }

    pub fn with_readable_refs(mut self, frontier: u64, refs: BTreeSet<String>) -> Self {
        self.readable_refs = Some((frontier, refs));
        self
    }

    pub fn with_state_revisions(mut self, revisions: BTreeSet<String>) -> Self {
        self.state_revisions = Some(Arc::new(revisions));
        self
    }

    pub(crate) fn with_raw_sources(mut self, include: bool) -> Self {
        self.include_raw_sources = include;
        self
    }

    pub(crate) fn with_global_only(mut self, global_only: bool) -> Self {
        self.global_only = global_only;
        self
    }

    pub(crate) fn with_active_rule_revisions(mut self, revisions: BTreeSet<String>) -> Self {
        self.active_rule_revisions = revisions;
        self
    }

    pub(crate) fn with_validated_frontier(mut self, frontier: u64) -> Self {
        self.validated_frontier = Some(frontier);
        self
    }

    /// Lazily open the optional embedded Zvec collection only when dense search is requested
    /// and `<data_dir>/store/evertrace_search.zvec` exists on disk (0 RAM when absent).
    fn lazy_vector_index(&self) -> Option<&ZvecVectorIndex> {
        self.vector_index
            .get_or_init(|| {
                if !self.vector_index_dir.exists() {
                    return None;
                }
                ZvecVectorIndex::open_read_only(&self.vector_index_dir).ok()
            })
            .as_ref()
    }

    pub async fn search(&self, context: SearchContext) -> Result<SearchResult, SearchError> {
        self.search_with_embedding(context, None).await
    }

    /// Execute the unified search pipeline with an optional dense query embedding for Zvec RRF.
    pub async fn search_with_embedding(
        &self,
        mut context: SearchContext,
        query_embedding: Option<&[f32]>,
    ) -> Result<SearchResult, SearchError> {
        context.validate()?;
        let started = Instant::now();
        let deadline = started
            .checked_add(Duration::from_micros(context.budget.latency_us_remaining))
            .unwrap_or(started);

        if matches!(context.suppression, SuppressionSnapshot::Unavailable) {
            return Ok(empty_unknown_result(
                context,
                0,
                0,
                ["suppression_unavailable"],
            ));
        }
        if context.query_facets.polarity == Polarity::Negative {
            return Ok(empty_unknown_result(
                context,
                0,
                0,
                ["query_polarity_unverified"],
            ));
        }
        if Instant::now() >= deadline {
            context.budget.latency_us_remaining = 0;
            return Ok(empty_unknown_result(
                context,
                0,
                0,
                ["search_deadline_exhausted"],
            ));
        }

        let snapshot = match run_before_deadline(deadline, async {
            match self.validated_frontier {
                Some(frontier) => self.index.snapshot_after_validated_frontier(frontier).await,
                None => self.index.snapshot().await,
            }
        })
        .await
        {
            Ok(Ok(snapshot)) => snapshot,
            Ok(Err(error)) => return Err(SearchError::Store(error)),
            Err(()) => {
                context.budget.latency_us_remaining = 0;
                return Ok(empty_unknown_result(
                    context,
                    0,
                    0,
                    ["search_deadline_exhausted"],
                ));
            }
        };

        let projection_frontier = snapshot.frontier();
        let authoritative_frontier = snapshot.authoritative_frontier();
        if let Some((expected_frontier, _)) = &self.readable_refs
            && (*expected_frontier != projection_frontier
                || *expected_frontier != authoritative_frontier)
        {
            return Ok(empty_unknown_result(
                context,
                projection_frontier,
                authoritative_frontier,
                ["search_projection_stale"],
            ));
        }

        let mut degraded_reasons = BTreeSet::new();
        if projection_frontier < authoritative_frontier {
            degraded_reasons.insert("search_projection_stale".to_owned());
        }
        if context.protected_query != context.raw_query {
            degraded_reasons.insert("query_redacted".to_owned());
        }

        let result_limit = effective_candidate_limit(&context);
        let fetch_limit = result_limit
            .saturating_mul(MAX_FETCH_MULTIPLIER)
            .clamp(16, 128);

        let object_filter = self.build_filter(&context, true);
        let evidence_filter = self.build_evidence_filter(&context);

        // Phase 1: Exact-ID structured hits (strictly prioritized ahead of lexical/dense channels).
        let exact_ids = collect_exact_identifiers(&context);
        let mut exact_rows = Vec::new();
        if !exact_ids.is_empty() {
            match run_before_deadline(
                deadline,
                snapshot.structured(&exact_ids, &object_filter, fetch_limit),
            )
            .await
            {
                Ok(Ok(rows)) => exact_rows.extend(rows),
                Ok(Err(error)) => return Err(SearchError::Store(error)),
                Err(()) => {
                    context.budget.latency_us_remaining = 0;
                    return Ok(empty_unknown_result(
                        context,
                        projection_frontier,
                        authoritative_frontier,
                        ["search_deadline_exhausted"],
                    ));
                }
            }
            if let Some(ev_filter) = &evidence_filter {
                match run_before_deadline(
                    deadline,
                    snapshot.structured(&exact_ids, ev_filter, fetch_limit),
                )
                .await
                {
                    Ok(Ok(rows)) => exact_rows.extend(rows),
                    Ok(Err(error)) => return Err(SearchError::Store(error)),
                    Err(()) => {
                        degraded_reasons.insert("search_deadline_exhausted".to_owned());
                    }
                }
            }
        }

        // Phase 2: SQLite FTS5 lexical search on objects + (optional) evidence surfaces.
        let query_text = context.protected_query.trim();
        let mut fts_rows = Vec::new();
        if !query_text.is_empty() {
            let obj_fts = run_before_deadline(
                deadline,
                snapshot.fts(query_text, &object_filter, fetch_limit),
            )
            .await;
            match obj_fts {
                Ok(Ok(rows)) => fts_rows.extend(rows),
                Ok(Err(error)) => return Err(SearchError::Store(error)),
                Err(()) => {
                    context.budget.latency_us_remaining = 0;
                    return Ok(empty_unknown_result(
                        context,
                        projection_frontier,
                        authoritative_frontier,
                        ["fts_deadline_exhausted"],
                    ));
                }
            }
            if let Some(ev_filter) = &evidence_filter {
                match run_before_deadline(
                    deadline,
                    snapshot.fts(query_text, ev_filter, fetch_limit),
                )
                .await
                {
                    Ok(Ok(rows)) => fts_rows.extend(rows),
                    Ok(Err(error)) => return Err(SearchError::Store(error)),
                    Err(()) => {
                        degraded_reasons.insert("fts_deadline_exhausted".to_owned());
                    }
                }
            }
        }

        // Phase 3: Optional lazy Zvec dense vector search + RRF fusion.
        let mut vector_ranks = BTreeMap::<String, usize>::new();
        let mut extra_vector_rows = Vec::new();
        if let Some(embedding) = query_embedding
            && let Some(zvec) = self.lazy_vector_index()
            && let Ok(hits) = zvec.search(embedding, fetch_limit)
            && !hits.is_empty()
        {
            let existing_row_ids = exact_rows
                .iter()
                .chain(&fts_rows)
                .map(|row| row.row_id.as_str())
                .collect::<BTreeSet<_>>();
            let mut missing_row_ids = Vec::new();
            for (rank, hit) in hits.into_iter().enumerate() {
                vector_ranks.insert(hit.row_id.clone(), rank);
                if !existing_row_ids.contains(hit.row_id.as_str()) {
                    missing_row_ids.push(hit.row_id);
                }
            }
            if !missing_row_ids.is_empty() {
                if let Ok(Ok(rows)) = run_before_deadline(
                    deadline,
                    snapshot.by_row_ids(&missing_row_ids, &object_filter, fetch_limit),
                )
                .await
                {
                    extra_vector_rows.extend(rows);
                }
                if let Some(ev_filter) = &evidence_filter
                    && let Ok(Ok(rows)) = run_before_deadline(
                        deadline,
                        snapshot.by_row_ids(&missing_row_ids, ev_filter, fetch_limit),
                    )
                    .await
                {
                    extra_vector_rows.extend(rows);
                }
            }
        }

        // Phase 4: Merge exact, FTS5, and optional Zvec hits with deterministic ranking.
        let mut merged = merge_and_rank(exact_rows, fts_rows, extra_vector_rows, &vector_ranks);

        // Phase 5: Bounded graph expansion over ONLY the 23 kept relation edges.
        if !context.query_facets.relation_requirements.is_empty()
            && context.budget.hops_remaining > 0
            && !merged.is_empty()
        {
            let seeds = merged
                .iter()
                .filter_map(|(row, _)| row.candidate_id.clone().or_else(|| row.source_ref.clone()))
                .chain(context.query_facets.target_anchors.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(32)
                .collect::<Vec<_>>();
            if let Ok(Ok(expansion)) = run_before_deadline(
                deadline,
                expand_relations(
                    &snapshot,
                    &seeds,
                    &context.query_facets.relation_requirements,
                    context.budget.hops_remaining,
                    fetch_limit,
                ),
            )
            .await
            {
                if expansion.incomplete {
                    degraded_reasons.insert("retrieval_budget_exhausted".to_owned());
                }
                let neighbor_ids = expansion.neighbor_refs.into_iter().collect::<Vec<_>>();
                if !neighbor_ids.is_empty()
                    && let Ok(Ok(rel_rows)) = run_before_deadline(
                        deadline,
                        snapshot.structured(&neighbor_ids, &object_filter, fetch_limit),
                    )
                    .await
                {
                    let seen = merged
                        .iter()
                        .filter_map(|(row, _)| row.candidate_id.clone())
                        .collect::<BTreeSet<_>>();
                    for row in rel_rows {
                        let Some(id) = row.candidate_id.as_ref() else {
                            continue;
                        };
                        if !seen.contains(id) {
                            merged.push((row, BTreeSet::from(["typed_relation".to_owned()])));
                        }
                    }
                }
            }
        }

        // Phase 6: Apply suppression, explicit exclusions, condition literals, and budgets.
        let suppressed = match &context.suppression {
            SuppressionSnapshot::Current { ref_hashes, .. } => ref_hashes,
            SuppressionSnapshot::Unavailable => unreachable!(),
        };
        let mut filtered_candidates = Vec::new();
        for (row, origins) in merged {
            if is_suppressed(&row, suppressed) || is_excluded(&row, &context) {
                continue;
            }
            if !matches_condition_literals(&row, &context) {
                continue;
            }
            if let Some(candidate) = self.row_to_candidate(&row, origins) {
                filtered_candidates.push(candidate);
            }
        }

        let mut omitted_refs = BTreeSet::new();
        let mut candidates = Vec::new();
        let mut tokens_used = 0u32;
        for candidate in filtered_candidates {
            if candidates.len() >= result_limit {
                omitted_refs.insert(candidate.candidate_id);
                continue;
            }
            let cost = estimate_tokens(&candidate.text);
            if tokens_used.saturating_add(cost) > context.budget.tokens_remaining
                && !candidates.is_empty()
            {
                omitted_refs.insert(candidate.candidate_id);
                continue;
            }
            tokens_used = tokens_used.saturating_add(cost);
            candidates.push(candidate);
        }

        // Phase 7: Conflict detection (explicit `atom_contradicts` edges + literal multi-claim conflict).
        let candidate_ids = candidates
            .iter()
            .map(|c| c.candidate_id.clone())
            .collect::<Vec<_>>();
        let graph_conflicts = detect_atom_conflicts(&snapshot, &candidate_ids)
            .await
            .unwrap_or_default();
        let mut any_conflict = false;
        for candidate in &mut candidates {
            if graph_conflicts.contains(&candidate.candidate_id) {
                candidate.conflicted = true;
                any_conflict = true;
            }
        }
        if mark_conservative_conflicts(&mut candidates, &context) {
            any_conflict = true;
        }

        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let remaining_candidates = context
            .budget
            .candidates_remaining
            .saturating_sub(candidates.len() as u32);
        let remaining_tokens = context.budget.tokens_remaining.saturating_sub(tokens_used);
        let remaining_latency = context
            .budget
            .latency_us_remaining
            .saturating_sub(elapsed_us);

        let completeness = if any_conflict {
            RetrievalCompleteness::Conflicted
        } else if !degraded_reasons.is_empty() {
            RetrievalCompleteness::Partial
        } else {
            RetrievalCompleteness::Complete
        };

        Ok(SearchResult {
            layer: RetrievalLayer::A,
            completeness,
            projection_frontier,
            authoritative_frontier,
            degraded_reasons,
            candidates,
            omitted_refs,
            budget: RetrievalBudget {
                candidates_remaining: remaining_candidates,
                tokens_remaining: remaining_tokens,
                latency_us_remaining: remaining_latency,
                hops_remaining: context.budget.hops_remaining,
                follow_ups_remaining: context.budget.follow_ups_remaining,
            },
        })
    }

    fn build_filter(&self, context: &SearchContext, object_only: bool) -> SearchHardFilter {
        let suppressed_hashes = match &context.suppression {
            SuppressionSnapshot::Current { ref_hashes, .. } => ref_hashes.clone(),
            SuppressionSnapshot::Unavailable => BTreeSet::new(),
        };
        let (source_role, authority) = source_filter(context.query_facets.source_boundary);
        let (task_id, repository_id, worktree_id) = match context.query_facets.scope_boundary {
            Some(ScopeBoundary::Task { task_id }) => (Some(task_id), None, None),
            Some(ScopeBoundary::Repository { repository_id }) => (None, Some(repository_id), None),
            Some(ScopeBoundary::Worktree { worktree_id }) => (None, None, Some(worktree_id)),
            None => (context.task_id, context.repository_id, context.worktree_id),
        };
        let raw_only = context.query_facets.object_kind.as_deref() == Some(SEARCH_EVIDENCE_SURFACE);
        let readable_refs = if object_only && raw_only {
            Some(BTreeSet::new())
        } else {
            self.readable_refs.as_ref().map(|(_, refs)| {
                refs.iter()
                    .filter(|id| id.parse::<SourceObservationId>().is_ok() != object_only)
                    .cloned()
                    .collect()
            })
        };
        SearchHardFilter {
            readable_refs,
            condition_literals: Vec::new(),
            excluded_identifiers: context.query_facets.explicit_exclusions.clone(),
            procedure_revisions: self.procedure_revisions.clone(),
            method_proposal_revisions: self.method_proposal_revisions.clone(),
            object_kind: None,
            requested_object_kind: context
                .query_facets
                .object_kind
                .clone()
                .filter(|kind| kind != SEARCH_EVIDENCE_SURFACE),
            state_revisions: self.state_revisions.clone(),
            object_access: None,
            task_id: task_id.map(|id| id.to_string()),
            repository_id: repository_id.map(|id| id.to_string()),
            worktree_id: worktree_id.map(|id| id.to_string()),
            inherited_global_constraints: BTreeSet::new(),
            source_kind: None,
            source_role,
            source_roles: BTreeSet::new(),
            content_trust: None,
            capture_completeness: capture_label(context).map(str::to_owned),
            authority,
            lifecycle: match context.query_facets.lifecycle_boundary {
                LifecycleBoundary::Active => Some("active".into()),
                LifecycleBoundary::Terminal => Some("terminal".into()),
                LifecycleBoundary::Any => None,
            },
            object_only,
            global_only: self.global_only,
            current_only: requires_current_objects(context),
            suppressed_refs: suppressed_hashes.clone(),
            suppressed_hashes,
            event_time_as_of: match context.query_facets.temporal_qualifiers.as_slice() {
                [TemporalQualifier::EventTimeAsOf { at_us }] => Some(*at_us),
                _ => None,
            },
            event_time_interval: match context.query_facets.temporal_qualifiers.as_slice() {
                [TemporalQualifier::EventTimeInterval { start_us, end_us }] => {
                    Some((*start_us, *end_us))
                }
                _ => None,
            },
        }
    }

    fn build_evidence_filter(&self, context: &SearchContext) -> Option<SearchHardFilter> {
        if !self.include_raw_sources || !allows_raw_sources(context) {
            return None;
        }
        match context.query_facets.source_boundary {
            Some(SourceBoundary::ProjectPolicy | SourceBoundary::ObjectiveEvidence) => None,
            role => {
                let mut filter = self.build_filter(context, false);
                filter.current_only = false;
                filter.lifecycle = None;
                filter.authority = None;
                filter.requested_object_kind = None;
                filter.source_kind = Some("evidence_surface".into());
                filter.source_role = role
                    .and_then(super::evidence_source_role)
                    .map(|(_, label)| label.to_owned());
                Some(filter)
            }
        }
    }

    fn row_to_candidate(
        &self,
        row: &SearchProjectionRow,
        origins: BTreeSet<String>,
    ) -> Option<SearchCandidate> {
        let candidate_id = row.candidate_id.clone()?;
        let source_ref = row.source_ref.clone()?;
        let row_variant = match row.row_variant.as_str() {
            "evidence_surface" => SearchCandidateVariant::EvidenceSurface,
            "object" => SearchCandidateVariant::Object,
            _ => return None,
        };
        let currentness = match row_variant {
            SearchCandidateVariant::EvidenceSurface => None,
            SearchCandidateVariant::Object => match row.currentness.as_deref() {
                Some("current") => Some(SearchCurrentness::Current),
                Some("historical") => Some(SearchCurrentness::Historical),
                _ => Some(SearchCurrentness::Current),
            },
        };
        let semantic_resolution = self
            .active_rule_revisions
            .contains(&candidate_id)
            .then_some(SemanticResolution::Normative(
                NormativeResolutionState::Active,
            ));
        Some(SearchCandidate {
            candidate_id,
            source_sequence: None,
            source_time: None,
            validity_interval: None,
            revision_order: None,
            source_ref,
            row_variant,
            currentness,
            object_kind: row.object_kind.clone(),
            text: row.text.clone(),
            source_role: row.source_role.clone(),
            content_trust: row.content_trust.clone(),
            capture_completeness: row.capture_completeness.clone(),
            retrieval_origins: origins,
            instruction_authority: "none".to_owned(),
            conflicted: false,
            semantic_resolution,
        })
    }
}

fn merge_and_rank(
    exact_rows: Vec<SearchProjectionRow>,
    fts_rows: Vec<SearchProjectionRow>,
    extra_vector_rows: Vec<SearchProjectionRow>,
    vector_ranks: &BTreeMap<String, usize>,
) -> Vec<(SearchProjectionRow, BTreeSet<String>)> {
    struct Entry {
        row: SearchProjectionRow,
        is_exact: bool,
        exact_rank: usize,
        fts_rank: Option<usize>,
        vec_rank: Option<usize>,
        origins: BTreeSet<String>,
    }

    let mut entries = BTreeMap::<String, Entry>::new();
    for (idx, row) in exact_rows.into_iter().enumerate() {
        let Some(id) = row.candidate_id.clone() else {
            continue;
        };
        let origin = if row.row_variant == "evidence_surface" {
            "evidence_exact"
        } else {
            "exact"
        };
        let vec_rank = vector_ranks.get(&row.row_id).copied();
        entries
            .entry(id)
            .and_modify(|entry| {
                entry.is_exact = true;
                entry.exact_rank = entry.exact_rank.min(idx);
                entry.origins.insert(origin.to_owned());
            })
            .or_insert_with(|| Entry {
                row,
                is_exact: true,
                exact_rank: idx,
                fts_rank: None,
                vec_rank,
                origins: BTreeSet::from([origin.to_owned()]),
            });
    }

    for (idx, row) in fts_rows.into_iter().enumerate() {
        let Some(id) = row.candidate_id.clone() else {
            continue;
        };
        let origin = if row.row_variant == "evidence_surface" {
            "evidence_fts"
        } else {
            "fts"
        };
        let vec_rank = vector_ranks.get(&row.row_id).copied();
        entries
            .entry(id)
            .and_modify(|entry| {
                entry.fts_rank = Some(entry.fts_rank.map_or(idx, |cur| cur.min(idx)));
                entry.origins.insert(origin.to_owned());
            })
            .or_insert_with(|| Entry {
                row,
                is_exact: false,
                exact_rank: usize::MAX,
                fts_rank: Some(idx),
                vec_rank,
                origins: BTreeSet::from([origin.to_owned()]),
            });
    }

    for row in extra_vector_rows {
        let Some(id) = row.candidate_id.clone() else {
            continue;
        };
        let vec_rank = vector_ranks.get(&row.row_id).copied();
        entries
            .entry(id)
            .and_modify(|entry| {
                entry.vec_rank = entry.vec_rank.or(vec_rank);
                entry.origins.insert("vector".to_owned());
            })
            .or_insert_with(|| Entry {
                row,
                is_exact: false,
                exact_rank: usize::MAX,
                fts_rank: None,
                vec_rank,
                origins: BTreeSet::from(["vector".to_owned()]),
            });
    }

    let mut ranked = entries.into_values().collect::<Vec<_>>();
    ranked.sort_by(|a, b| {
        b.is_exact
            .cmp(&a.is_exact)
            .then_with(|| a.exact_rank.cmp(&b.exact_rank))
            .then_with(|| {
                let score_a = rrf_score(a.fts_rank, a.vec_rank);
                let score_b = rrf_score(b.fts_rank, b.vec_rank);
                score_b
                    .partial_cmp(&score_a)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.row.row_id.cmp(&b.row.row_id))
    });
    ranked
        .into_iter()
        .map(|entry| (entry.row, entry.origins))
        .collect()
}

fn rrf_score(fts_rank: Option<usize>, vec_rank: Option<usize>) -> f32 {
    let fts = fts_rank.map_or(0.0, |rank| 1.0 / (RRF_K + (rank as f32) + 1.0));
    let vec = vec_rank.map_or(0.0, |rank| 1.0 / (RRF_K + (rank as f32) + 1.0));
    fts + vec
}

fn collect_exact_identifiers(context: &SearchContext) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ids = Vec::new();
    for id in context
        .query_facets
        .target_anchors
        .iter()
        .chain(&context.query_facets.exact_identifiers)
    {
        if !id.is_empty() && seen.insert(id.clone()) {
            ids.push(id.clone());
        }
    }
    ids
}

fn effective_candidate_limit(context: &SearchContext) -> usize {
    let mut limit = context.budget.candidates_remaining as usize;
    for constraint in &context.query_facets.quantity_constraints {
        if let QuantityConstraint::ResultLimit { limit: max_items } = constraint {
            limit = limit.min(*max_items as usize);
        }
    }
    limit.min(32)
}

fn requires_current_objects(context: &SearchContext) -> bool {
    match context.query_facets.temporal_mode {
        TemporalMode::Current => true,
        TemporalMode::Any | TemporalMode::Unknown => context.intent != SearchIntent::HistoryLookup,
        _ => false,
    }
}

fn allows_raw_sources(context: &SearchContext) -> bool {
    if !context.query_facets.permits_evidence_surfaces()
        || context.query_facets.record_states.is_some()
        || context.intent == SearchIntent::HistoryLookup
    {
        return false;
    }
    if context
        .query_facets
        .object_kind
        .as_deref()
        .is_some_and(|kind| kind != SEARCH_EVIDENCE_SURFACE)
    {
        return false;
    }
    if context.query_facets.temporal_mode == TemporalMode::AsOf
        && context
            .query_facets
            .temporal_qualifiers
            .iter()
            .any(|q| matches!(q, TemporalQualifier::EventTimeAsOf { .. }))
    {
        return false;
    }
    context.query_facets.lifecycle_boundary != LifecycleBoundary::Terminal
}

fn source_filter(boundary: Option<SourceBoundary>) -> (Option<String>, Option<String>) {
    match boundary {
        None => (None, None),
        Some(SourceBoundary::User) => (None, Some("user_explicit".into())),
        Some(SourceBoundary::Assistant | SourceBoundary::AgentInferred) => {
            (None, Some("agent_inferred".into()))
        }
        Some(SourceBoundary::Imported) => (None, Some("imported_claim".into())),
        Some(SourceBoundary::ProjectPolicy) => (None, Some("project_policy".into())),
        Some(SourceBoundary::ObjectiveEvidence) => (None, Some("objective_evidence".into())),
        Some(SourceBoundary::Tool) => (Some("tool".into()), None),
        Some(SourceBoundary::Host) => (Some("host".into()), None),
    }
}

fn capture_label(context: &SearchContext) -> Option<&'static str> {
    use evertrace_domain::evidence::CaptureCompleteness as C;
    match context.query_facets.capture_completeness {
        Some(C::Complete) => Some("complete"),
        Some(C::Partial) => Some("partial"),
        Some(C::Opaque) => Some("opaque"),
        None => None,
    }
}

fn is_suppressed(row: &SearchProjectionRow, suppressed: &BTreeSet<String>) -> bool {
    if suppressed.is_empty() {
        return false;
    }
    row.candidate_id
        .as_deref()
        .is_some_and(|id| suppressed.contains(id))
        || row
            .source_ref
            .as_deref()
            .is_some_and(|id| suppressed.contains(id))
        || row
            .suppression_ref_hash
            .as_deref()
            .is_some_and(|hash| suppressed.contains(hash))
}

fn is_excluded(row: &SearchProjectionRow, context: &SearchContext) -> bool {
    context.query_facets.explicit_exclusions.iter().any(|ex| {
        !ex.is_empty()
            && (row.candidate_id.as_deref() == Some(ex.as_str())
                || row.source_ref.as_deref() == Some(ex.as_str())
                || row.text.to_lowercase().contains(&ex.to_lowercase()))
    })
}

fn matches_condition_literals(row: &SearchProjectionRow, context: &SearchContext) -> bool {
    context
        .query_facets
        .condition_literals
        .iter()
        .all(|lit| lit.is_empty() || row.text.to_lowercase().contains(&lit.to_lowercase()))
}

fn estimate_tokens(text: &str) -> u32 {
    u32::try_from(text.len().div_ceil(4))
        .unwrap_or(u32::MAX)
        .max(1)
}

fn mark_conservative_conflicts(
    candidates: &mut [SearchCandidate],
    context: &SearchContext,
) -> bool {
    let mut conflicted = false;
    for identifier in context
        .query_facets
        .exact_identifiers
        .iter()
        .filter(|id| !valid_target_reference(id))
    {
        let matching = candidates
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.text.contains(identifier.as_str()))
            .map(|(idx, _)| idx)
            .collect::<Vec<_>>();
        if matching.len() > 1 {
            let texts = matching
                .iter()
                .map(|idx| candidates[*idx].text.as_str())
                .collect::<BTreeSet<_>>();
            let refs = matching
                .iter()
                .map(|idx| candidates[*idx].source_ref.as_str())
                .collect::<BTreeSet<_>>();
            if texts.len() > 1 && refs.len() > 1 {
                conflicted = true;
                for idx in matching {
                    candidates[idx].conflicted = true;
                }
            }
        }
    }
    conflicted
}

fn empty_unknown_result<const N: usize>(
    context: SearchContext,
    projection_frontier: u64,
    authoritative_frontier: u64,
    reasons: [&str; N],
) -> SearchResult {
    SearchResult {
        layer: RetrievalLayer::A,
        completeness: RetrievalCompleteness::Unknown,
        projection_frontier,
        authoritative_frontier,
        degraded_reasons: reasons.into_iter().map(str::to_owned).collect(),
        candidates: Vec::new(),
        omitted_refs: BTreeSet::new(),
        budget: context.budget,
    }
}

async fn run_before_deadline<T>(
    deadline: Instant,
    future: impl Future<Output = T>,
) -> Result<T, ()> {
    if Instant::now() >= deadline {
        return Err(());
    }
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
        .await
        .map_err(|_| ())
}
