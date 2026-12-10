use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_domain::{
    config::{EmbeddingConfig, RerankConfig},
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
    SearchHardFilter, SearchIndex, SearchProjectionRow, StoreError, search::RelationDirection,
};
use thiserror::Error;

use super::expand::{detect_atom_conflicts, expand_relations};

const RRF_K: f32 = 60.0;
const JOINT_BOOST_WEIGHT: f32 = 0.25;
const RERANK_DOC_MAX_BYTES: usize = 4_096;
pub(crate) const LOCAL_FALLBACK_RESERVE: Duration = Duration::from_millis(250);
const RERANK_TAIL_RESERVE: Duration = Duration::from_millis(50);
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VitalitySearchMode {
    ExcludeDormant,
    OnlyDormant,
}

#[derive(Clone, Debug)]
pub struct VitalitySearchOverlay {
    pub mode: VitalitySearchMode,
    pub overlay: evertrace_store::VitalityOverlay,
}

impl VitalitySearchOverlay {
    fn row_object_id(row: &SearchProjectionRow) -> Option<&str> {
        matches!(
            row.object_kind.as_deref(),
            Some("atom_revision" | "procedure_revision")
        )
        .then_some(row.source_ref.as_deref())
        .flatten()
    }

    fn allows(&self, row: &SearchProjectionRow) -> bool {
        let is_dormant =
            Self::row_object_id(row).is_some_and(|id| self.overlay.dormant_ids.contains(id));
        match self.mode {
            VitalitySearchMode::ExcludeDormant => !is_dormant,
            VitalitySearchMode::OnlyDormant => is_dormant,
        }
    }

    fn fade_multiplier(&self, row: &SearchProjectionRow) -> f32 {
        if self.mode == VitalitySearchMode::OnlyDormant {
            return 1.0;
        }
        Self::row_object_id(row)
            .and_then(|id| self.overlay.fade_bps.get(id).copied())
            .map_or(1.0, |bps| f32::from(bps.min(10_000)) / 10_000.0)
    }
}

#[derive(Clone)]
pub struct ProductionSearch {
    index: SearchIndex,
    procedure_revisions: Option<BTreeSet<String>>,
    method_proposal_revisions: BTreeSet<String>,
    readable_refs: Option<(u64, BTreeSet<String>)>,
    state_revisions: Option<Arc<BTreeSet<String>>>,
    include_raw_sources: bool,
    global_only: bool,
    active_rule_revisions: BTreeSet<String>,
    validated_frontier: Option<u64>,
    vitality: Option<VitalitySearchOverlay>,
}

impl ProductionSearch {
    pub fn new(index: SearchIndex) -> Self {
        Self {
            index,
            procedure_revisions: None,
            method_proposal_revisions: BTreeSet::new(),
            readable_refs: None,
            state_revisions: None,
            include_raw_sources: false,
            global_only: false,
            active_rule_revisions: BTreeSet::new(),
            validated_frontier: None,
            vitality: None,
        }
    }

    pub fn with_vitality_overlay(mut self, vitality: VitalitySearchOverlay) -> Self {
        self.vitality = Some(vitality);
        self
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

    pub async fn search(&self, context: SearchContext) -> Result<SearchResult, SearchError> {
        self.search_with_embedding(context, None).await
    }

    pub async fn search_with_embedding(
        &self,
        mut context: SearchContext,
        query_embedding: Option<(&str, &[f32])>,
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

        for attempt in 0..8 {
            match Box::pin(self.search_with_embedding_once(
                context.clone(),
                query_embedding,
                started,
                deadline,
            ))
            .await
            {
                Err(SearchError::Store(StoreError::SearchEngine))
                    if attempt < 7 && Instant::now() < deadline =>
                {
                    tokio::task::yield_now().await;
                    continue;
                }
                other => return other,
            }
        }
        unreachable!("bounded search retry loop always returns")
    }

    async fn search_with_embedding_once(
        &self,
        mut context: SearchContext,
        query_embedding: Option<(&str, &[f32])>,
        started: Instant,
        deadline: Instant,
    ) -> Result<SearchResult, SearchError> {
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

        let mut vector_ranks = BTreeMap::<String, usize>::new();
        let mut extra_vector_rows = Vec::new();
        if let Some((embedding_model, embedding)) = query_embedding
            && let Ok(Ok(hits)) = run_before_deadline(
                deadline,
                snapshot.search_vectors(
                    embedding_model,
                    embedding.to_vec(),
                    &object_filter,
                    fetch_limit,
                ),
            )
            .await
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

        let has_episode = exact_rows
            .iter()
            .chain(&fts_rows)
            .chain(&extra_vector_rows)
            .any(|row| row.object_kind.as_deref() == Some("work_episode"));
        let atom_ids = if has_episode {
            exact_rows
                .iter()
                .chain(&fts_rows)
                .chain(&extra_vector_rows)
                .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
                .filter_map(|row| row.candidate_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(fetch_limit)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut atom_obs = BTreeMap::<String, BTreeSet<String>>::new();
        let obs_edge_kind = ["atom_from_source_observation".to_owned()];
        for atom_id in &atom_ids {
            match run_before_deadline(
                deadline,
                snapshot.adjacent_relations(
                    std::slice::from_ref(atom_id),
                    &obs_edge_kind,
                    RelationDirection::Outgoing,
                    64,
                ),
            )
            .await
            {
                Ok(Ok(Some(neighbourhood))) => {
                    for edge in neighbourhood.edges {
                        if let (Some(src), Some(dst)) = (edge.source_id, edge.target_id) {
                            atom_obs.entry(src).or_default().insert(dst);
                        }
                    }
                }
                Err(()) => break,
                Ok(_) => {}
            }
        }

        if let Some(overlay) = &self.vitality {
            exact_rows.retain(|row| overlay.allows(row));
            fts_rows.retain(|row| overlay.allows(row));
            extra_vector_rows.retain(|row| overlay.allows(row));
        }

        let mut merged = merge_and_rank(
            exact_rows,
            fts_rows,
            extra_vector_rows,
            &vector_ranks,
            &atom_obs,
            self.vitality.as_ref(),
        );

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
                        if let Some(overlay) = &self.vitality
                            && !overlay.allows(&row)
                        {
                            continue;
                        }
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

        let (mut candidates, omitted_refs, tokens_used) = select_bucketed_candidates(
            filtered_candidates,
            result_limit,
            context.budget.tokens_remaining,
            context.query_facets.object_kind.is_some(),
        );

        let candidate_ids = candidates
            .iter()
            .filter(|c| c.object_kind.as_deref() == Some("atom_revision"))
            .map(|c| c.candidate_id.clone())
            .collect::<Vec<_>>();
        let graph_conflicts = if candidate_ids.len() >= 2 {
            detect_atom_conflicts(&snapshot, &candidate_ids)
                .await
                .unwrap_or_default()
        } else {
            BTreeSet::new()
        };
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
    atom_obs: &BTreeMap<String, BTreeSet<String>>,
    vitality: Option<&VitalitySearchOverlay>,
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
                entry.vec_rank = entry.vec_rank.or(vec_rank);
                entry.origins.insert(origin.to_owned());
                if vec_rank.is_some() {
                    entry.origins.insert("vector".to_owned());
                }
            })
            .or_insert_with(|| {
                let mut origins = BTreeSet::from([origin.to_owned()]);
                if vec_rank.is_some() {
                    origins.insert("vector".to_owned());
                }
                Entry {
                    row,
                    is_exact: true,
                    exact_rank: idx,
                    fts_rank: None,
                    vec_rank,
                    origins,
                }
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
                entry.vec_rank = entry.vec_rank.or(vec_rank);
                entry.origins.insert(origin.to_owned());
                if vec_rank.is_some() {
                    entry.origins.insert("vector".to_owned());
                }
            })
            .or_insert_with(|| {
                let mut origins = BTreeSet::from([origin.to_owned()]);
                if vec_rank.is_some() {
                    origins.insert("vector".to_owned());
                }
                Entry {
                    row,
                    is_exact: false,
                    exact_rank: usize::MAX,
                    fts_rank: Some(idx),
                    vec_rank,
                    origins,
                }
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

    // Bounded Episode/Atom/Digest joint boost strictly within the non-exact RRF tier.
    let base_scores = ranked
        .iter()
        .map(|entry| rrf_score(entry.fts_rank, entry.vec_rank))
        .collect::<Vec<_>>();
    let mut non_exact_ranks = vec![None::<usize>; ranked.len()];
    let mut non_exact_pos = 0usize;
    for (idx, entry) in ranked.iter().enumerate() {
        if !entry.is_exact {
            non_exact_ranks[idx] = Some(non_exact_pos);
            non_exact_pos += 1;
        }
    }
    let episodes = ranked
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.row.object_kind.as_deref() == Some("work_episode"))
        .map(|(idx, entry)| {
            let (digests, obs) = episode_linked_tokens(&entry.row.text);
            (
                idx,
                non_exact_ranks[idx].unwrap_or(0),
                entry.row.task_id.as_deref(),
                digests,
                obs,
            )
        })
        .collect::<Vec<_>>();

    let mut boosts = vec![0.0_f32; ranked.len()];
    if !episodes.is_empty() {
        let mut best_ep_partner_rank = BTreeMap::<usize, usize>::new();
        for (idx, entry) in ranked.iter().enumerate() {
            let kind = entry.row.object_kind.as_deref();
            if !matches!(kind, Some("atom_revision" | "semantic_digest")) {
                continue;
            }
            let item_rank = non_exact_ranks[idx].unwrap_or(0);
            let cand_id = entry.row.candidate_id.as_deref();
            let item_task = entry.row.task_id.as_deref();
            let item_obs = cand_id.and_then(|id| atom_obs.get(id));
            let mut best_linked_ep_rank: Option<usize> = None;
            for (ep_idx, ep_rank, ep_task, ep_digests, ep_obs) in &episodes {
                let linked = match kind {
                    Some("semantic_digest") => {
                        cand_id.is_some_and(|id| ep_digests.contains(id))
                            || (item_task.is_some() && item_task == *ep_task)
                    }
                    Some("atom_revision") => {
                        item_obs.is_some_and(|obs| !obs.is_disjoint(ep_obs))
                            || (item_task.is_some() && item_task == *ep_task)
                    }
                    _ => false,
                };
                if linked {
                    best_linked_ep_rank =
                        Some(best_linked_ep_rank.map_or(*ep_rank, |cur| cur.min(*ep_rank)));
                    best_ep_partner_rank
                        .entry(*ep_idx)
                        .and_modify(|cur| *cur = (*cur).min(item_rank))
                        .or_insert(item_rank);
                }
            }
            if !entry.is_exact
                && let Some(ep_rank) = best_linked_ep_rank
            {
                boosts[idx] = JOINT_BOOST_WEIGHT / (RRF_K + (ep_rank as f32) + 1.0);
            }
        }
        for (ep_idx, partner_rank) in best_ep_partner_rank {
            if !ranked[ep_idx].is_exact {
                boosts[ep_idx] = JOINT_BOOST_WEIGHT / (RRF_K + (partner_rank as f32) + 1.0);
            }
        }
    }

    let fade_multipliers = ranked
        .iter()
        .map(|entry| {
            if entry.is_exact {
                1.0
            } else {
                vitality.map_or(1.0, |v| v.fade_multiplier(&entry.row))
            }
        })
        .collect::<Vec<_>>();
    let mut order = (0..ranked.len()).collect::<Vec<_>>();
    order.sort_by(|&a, &b| {
        ranked[b]
            .is_exact
            .cmp(&ranked[a].is_exact)
            .then_with(|| ranked[a].exact_rank.cmp(&ranked[b].exact_rank))
            .then_with(|| {
                let score_a = (base_scores[a] + boosts[a]) * fade_multipliers[a];
                let score_b = (base_scores[b] + boosts[b]) * fade_multipliers[b];
                score_b
                    .partial_cmp(&score_a)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| ranked[a].row.row_id.cmp(&ranked[b].row.row_id))
    });
    let mut slots = ranked.into_iter().map(Some).collect::<Vec<_>>();
    order
        .into_iter()
        .filter_map(|idx| slots[idx].take())
        .map(|entry| (entry.row, entry.origins))
        .collect()
}

fn episode_linked_tokens(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut digests = BTreeSet::new();
    let mut obs = BTreeSet::new();
    for token in text.split_ascii_whitespace() {
        let cleaned = token.trim_matches(|ch: char| {
            matches!(ch, ',' | ';' | '.' | '(' | ')' | '[' | ']' | '"' | '\'')
        });
        if let Some(digest_id) = cleaned.strip_prefix("digest:") {
            if !digest_id.is_empty() {
                digests.insert(digest_id.to_owned());
            }
        } else if cleaned.starts_with("obs:") && cleaned.len() > 4 {
            obs.insert(cleaned.to_owned());
        }
    }
    (digests, obs)
}

fn rrf_score(fts_rank: Option<usize>, vec_rank: Option<usize>) -> f32 {
    let fts = fts_rank.map_or(0.0, |rank| 1.0 / (RRF_K + (rank as f32) + 1.0));
    let vec = vec_rank.map_or(0.0, |rank| 1.0 / (RRF_K + (rank as f32) + 1.0));
    fts + vec
}

pub(crate) async fn embed_search_query(
    config: &EmbeddingConfig,
    protected_query: &str,
    deadline: Instant,
) -> Option<Vec<f32>> {
    let query = protected_query.trim();
    if !config.enabled || query.is_empty() {
        return None;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let embed_budget = remaining.checked_sub(LOCAL_FALLBACK_RESERVE)?;
    if embed_budget.is_zero() {
        return None;
    }
    let provider = crate::provider::EmbeddingProvider::new(config).ok()?;
    let budget = embed_budget.min(provider.timeout());
    let input = [query.to_owned()];
    match tokio::time::timeout(budget, provider.embed(&input)).await {
        Ok(Ok(mut vectors)) if vectors.len() == 1 => vectors.pop(),
        _ => None,
    }
}

/// Strictly post-authorization reranking over redacted projection text.
/// Preserves exact-ID candidates ahead of non-exact candidates and silently falls back on error/timeout.
pub(crate) async fn rerank_authorized_candidates(
    config: &RerankConfig,
    protected_query: &str,
    candidates: &mut Vec<SearchCandidate>,
    deadline: Instant,
) {
    let query = protected_query.trim();
    if !config.enabled || query.is_empty() || candidates.len() < 2 {
        return;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let Some(rerank_budget) = remaining.checked_sub(RERANK_TAIL_RESERVE) else {
        return;
    };
    if rerank_budget.is_zero() {
        return;
    }
    let Ok(provider) = crate::provider::RerankProvider::new(config) else {
        return;
    };
    let mut exact = Vec::new();
    let mut non_exact = Vec::new();
    for candidate in candidates.drain(..) {
        if candidate.retrieval_origins.contains("exact")
            || candidate.retrieval_origins.contains("evidence_exact")
        {
            exact.push(candidate);
        } else {
            non_exact.push(candidate);
        }
    }
    if non_exact.len() < 2 {
        candidates.extend(exact);
        candidates.extend(non_exact);
        return;
    }
    let top_k = usize::from(provider.top_n()).min(non_exact.len());
    let docs = non_exact[..top_k]
        .iter()
        .map(|candidate| {
            let end = candidate
                .text
                .floor_char_boundary(RERANK_DOC_MAX_BYTES.min(candidate.text.len()));
            candidate.text[..end].to_owned()
        })
        .collect::<Vec<_>>();
    let budget = rerank_budget.min(provider.timeout());
    let Ok(Ok(scores)) =
        tokio::time::timeout(budget, provider.rerank(query, &docs, Some(top_k))).await
    else {
        candidates.extend(exact);
        candidates.extend(non_exact);
        return;
    };
    if scores.is_empty() {
        candidates.extend(exact);
        candidates.extend(non_exact);
        return;
    }
    let mut rest = non_exact.split_off(top_k);
    let mut slots = non_exact.into_iter().map(Some).collect::<Vec<_>>();
    let mut reranked = Vec::with_capacity(slots.len());
    for score in scores {
        if let Some(candidate) = slots.get_mut(score.index).and_then(Option::take) {
            reranked.push(candidate);
        }
    }
    for remaining_candidate in slots.into_iter().flatten() {
        reranked.push(remaining_candidate);
    }
    candidates.extend(exact);
    candidates.extend(reranked);
    candidates.append(&mut rest);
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

fn select_bucketed_candidates(
    filtered: Vec<SearchCandidate>,
    result_limit: usize,
    token_budget: u32,
    explicit_kind_filter: bool,
) -> (Vec<SearchCandidate>, BTreeSet<String>, u32) {
    let mut omitted_refs = BTreeSet::new();
    let mut candidates = Vec::new();
    let mut tokens_used = 0u32;
    if result_limit == 0 || filtered.is_empty() {
        for c in filtered {
            omitted_refs.insert(c.candidate_id);
        }
        return (candidates, omitted_refs, 0);
    }

    let order: Vec<usize> = if explicit_kind_filter || filtered.len() <= result_limit {
        (0..filtered.len()).collect()
    } else {
        let mut picked = Vec::with_capacity(filtered.len());
        let mut seen = vec![false; filtered.len()];
        let is_exact = |c: &SearchCandidate| {
            c.retrieval_origins.contains("exact") || c.retrieval_origins.contains("evidence_exact")
        };
        for (i, c) in filtered.iter().enumerate() {
            if is_exact(c) {
                seen[i] = true;
                picked.push(i);
            }
        }
        let mut reserve_first = |pred: &dyn Fn(&SearchCandidate) -> bool| {
            if picked.len() < result_limit
                && let Some(i) = filtered
                    .iter()
                    .enumerate()
                    .find_map(|(i, c)| (!seen[i] && pred(c)).then_some(i))
            {
                seen[i] = true;
                picked.push(i);
            }
        };
        reserve_first(&|c| c.object_kind.as_deref() == Some("atom_revision"));
        reserve_first(&|c| c.object_kind.as_deref() == Some("procedure_revision"));
        if result_limit >= 3 {
            reserve_first(&|c| {
                matches!(
                    c.object_kind.as_deref(),
                    Some("semantic_digest" | "work_episode")
                )
            });
        }
        for (i, used) in seen.into_iter().enumerate() {
            if !used {
                picked.push(i);
            }
        }
        picked
    };

    let mut slots: Vec<Option<SearchCandidate>> = filtered.into_iter().map(Some).collect();
    for idx in order {
        let Some(candidate) = slots[idx].take() else {
            continue;
        };
        if candidates.len() >= result_limit {
            omitted_refs.insert(candidate.candidate_id);
            continue;
        }
        let cost = estimate_tokens(&candidate.text);
        if tokens_used.saturating_add(cost) > token_budget && !candidates.is_empty() {
            omitted_refs.insert(candidate.candidate_id);
            continue;
        }
        tokens_used = tokens_used.saturating_add(cost);
        candidates.push(candidate);
    }
    (candidates, omitted_refs, tokens_used)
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

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::config::{DurationValue, ValidatedBaseUrl};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn projection_row(
        id: &str,
        kind: &str,
        text: &str,
        task_id: Option<&str>,
    ) -> SearchProjectionRow {
        SearchProjectionRow {
            row_id: format!("row:{id}"),
            row_variant: "object".into(),
            candidate_id: Some(id.into()),
            source_ref: Some(id.into()),
            source_kind: None,
            text: text.into(),
            source_role: None,
            content_trust: None,
            capture_completeness: None,
            instruction_authority: "none".into(),
            object_kind: Some(kind.into()),
            currentness: Some("current".into()),
            lifecycle: Some("active".into()),
            epistemic: None,
            authority: None,
            task_id: task_id.map(str::to_owned),
            repository_id: None,
            worktree_id: None,
            event_time_us: 100,
            recorded_at_us: 100,
            source_sequence: 1,
            time_domain: "recorded".into(),
            retrieval_completeness: "complete".into(),
            suppression_ref_hash: None,
            source_event_seq: 1,
            projection_generation: 1,
        }
    }

    fn candidate(id: &str, text: &str, origins: &[&str]) -> SearchCandidate {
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
    fn merge_and_rank_joint_boosts_linked_episode_digest_and_atom_preserving_exact_priority() {
        let exact = projection_row("rev-exact", "atom_revision", "exact target", None);
        let standalone = projection_row("rev-solo", "atom_revision", "unlinked hit", None);
        let episode = projection_row(
            "rev-ep",
            "work_episode",
            "episode summary digest:sdig-1 obs:obs-shared",
            Some("task-a"),
        );
        let digest = projection_row("sdig-1", "semantic_digest", "structured digest", None);
        let atom = projection_row("rev-atom", "atom_revision", "linked atom", None);

        // Standalone starts ahead of episode/digest/atom in FTS rank, but episode+digest+atom
        // share corroboration via digest token and atom_obs overlap.
        let fts_rows = vec![standalone, episode, digest, atom];
        let mut atom_obs = BTreeMap::new();
        atom_obs.insert("rev-atom".into(), BTreeSet::from(["obs:obs-shared".into()]));

        let ranked = merge_and_rank(
            vec![exact],
            fts_rows,
            Vec::new(),
            &BTreeMap::new(),
            &atom_obs,
            None,
        );
        let ids = ranked
            .iter()
            .filter_map(|(row, _)| row.candidate_id.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(ids[0], "rev-exact", "exact-ID match must stay first");
        assert!(
            ids.iter().position(|id| *id == "rev-ep") < ids.iter().position(|id| *id == "rev-solo"),
            "corroborated episode should outrank unlinked solo row: {ids:?}"
        );
        assert!(
            ids.iter().position(|id| *id == "sdig-1") < ids.iter().position(|id| *id == "rev-solo"),
            "linked digest should outrank unlinked solo row: {ids:?}"
        );
        assert!(
            ids.iter().position(|id| *id == "rev-atom")
                < ids.iter().position(|id| *id == "rev-solo"),
            "linked atom via observation overlap should outrank unlinked solo row: {ids:?}"
        );
    }

    #[test]
    fn merge_and_rank_fuses_fts_and_vector_with_dual_origins() {
        let fts_only = projection_row("rev-fts", "atom_revision", "fts only", None);
        let dual = projection_row("rev-dual", "atom_revision", "fts and vector", None);
        let vec_only = projection_row("rev-vec", "atom_revision", "vector only", None);
        let mut vector_ranks = BTreeMap::new();
        vector_ranks.insert(vec_only.row_id.clone(), 0);
        vector_ranks.insert(dual.row_id.clone(), 1);

        let ranked = merge_and_rank(
            Vec::new(),
            vec![fts_only, dual],
            vec![vec_only],
            &vector_ranks,
            &BTreeMap::new(),
            None,
        );
        assert_eq!(ranked[0].0.candidate_id.as_deref(), Some("rev-dual"));
        assert!(ranked[0].1.contains("fts"));
        assert!(ranked[0].1.contains("vector"));
        assert_eq!(ranked.len(), 3);
    }

    #[test]
    fn merge_and_rank_applies_bounded_fade_multiplier_without_penalizing_exact_hits() {
        let mut exact = projection_row("rev-exact", "atom_revision", "exact hit", None);
        exact.source_ref = Some("atom-exact".into());
        let mut fading_top =
            projection_row("rev-fading", "atom_revision", "best semantic match", None);
        fading_top.source_ref = Some("atom-fading".into());
        let mut fresh_second = projection_row("rev-fresh", "atom_revision", "newer match", None);
        fresh_second.source_ref = Some("atom-fresh".into());
        let mut fresh_weak = projection_row("rev-weak", "atom_revision", "distant match", None);
        fresh_weak.source_ref = Some("atom-weak".into());

        let mut fade_bps = BTreeMap::new();
        fade_bps.insert("atom-exact".into(), 7_000);
        fade_bps.insert("atom-fading".into(), 7_000); // 30% max penalty
        let overlay = VitalitySearchOverlay {
            mode: VitalitySearchMode::ExcludeDormant,
            overlay: evertrace_store::VitalityOverlay {
                dormant_ids: BTreeSet::new(),
                fade_bps,
            },
        };
        // fading_top has both FTS rank 0 + vector rank 0 (~0.0328); with 0.7x = ~0.0230,
        // which still beats fresh_weak (FTS rank 2 only, ~0.0159), while losing to dual-matched fresh_second!
        let mut vector_ranks = BTreeMap::new();
        vector_ranks.insert(fading_top.row_id.clone(), 0);
        vector_ranks.insert(fresh_second.row_id.clone(), 1);
        let ranked = merge_and_rank(
            vec![exact],
            vec![fading_top, fresh_second, fresh_weak],
            Vec::new(),
            &vector_ranks,
            &BTreeMap::new(),
            Some(&overlay),
        );
        let ids: Vec<_> = ranked
            .iter()
            .filter_map(|(r, _)| r.candidate_id.as_deref())
            .collect();
        assert_eq!(
            ids,
            vec!["rev-exact", "rev-fresh", "rev-fading", "rev-weak"]
        );
    }

    #[tokio::test]
    async fn rerank_authorized_preserves_exact_reorders_non_exact_and_falls_back_on_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let responses = [
                (
                    200u16,
                    serde_json::json!({
                        "results": [
                            {"index": 1, "relevance_score": 0.95},
                            {"index": 0, "relevance_score": 0.10}
                        ]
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

        let cfg = RerankConfig {
            enabled: true,
            top_n: 2,
            timeout: DurationValue::from_seconds(2).unwrap(),
            base_url: ValidatedBaseUrl::parse(&format!("http://localhost:{port}/v1")).unwrap(),
            api_key_env: "PATH".into(),
            ..Default::default()
        };

        let mut list = vec![
            candidate("exact-0", "exact hit", &["exact"]),
            candidate("non-0", "less relevant", &["fts"]),
            candidate("non-1", "most relevant", &["vector"]),
            candidate("non-2", "tail untouched", &["fts"]),
        ];
        rerank_authorized_candidates(
            &cfg,
            "query",
            &mut list,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        let ordered = list
            .iter()
            .map(|c| c.candidate_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ordered, vec!["exact-0", "non-1", "non-0", "non-2"]);

        // Second call gets HTTP 500 -> silent fallback preserves current order without error.
        rerank_authorized_candidates(
            &cfg,
            "query",
            &mut list,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        let fallback_ordered = list
            .iter()
            .map(|c| c.candidate_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(fallback_ordered, vec!["exact-0", "non-1", "non-0", "non-2"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn embed_search_query_reserves_local_fallback_margin_on_hanging_provider() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
        let cfg = EmbeddingConfig {
            enabled: true,
            base_url: ValidatedBaseUrl::parse(&format!("http://localhost:{port}/v1")).unwrap(),
            api_key_env: "PATH".into(),
            timeout: DurationValue::from_seconds(15).unwrap(),
            ..Default::default()
        };

        // Remaining below LOCAL_FALLBACK_RESERVE skips HTTP immediately.
        let tight_deadline = Instant::now() + Duration::from_millis(150);
        let skipped = embed_search_query(&cfg, "deadlock", tight_deadline).await;
        assert!(skipped.is_none());
        assert!(
            tight_deadline.saturating_duration_since(Instant::now()) >= Duration::from_millis(100),
            "tight deadline must skip embedding without waiting"
        );

        // Hanging provider with 15s configured timeout must stop before LOCAL_FALLBACK_RESERVE.
        let deadline = Instant::now() + Duration::from_millis(450);
        let timed_out = embed_search_query(&cfg, "deadlock", deadline).await;
        assert!(timed_out.is_none());
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            left >= Duration::from_millis(150),
            "hanging embedding starved local FTS5/auth fallback reserve: left={left:?}"
        );
        server.abort();
    }

    #[test]
    fn bucketed_selection_prevents_l0_evidence_from_crowding_out_l2_atoms_and_procedures() {
        let mk = |id: &str, kind: &str, variant: SearchCandidateVariant| {
            let mut c = candidate(id, &format!("body for {id}"), &["fts"]);
            c.object_kind = Some(kind.into());
            c.row_variant = variant;
            c
        };
        let mut filtered: Vec<SearchCandidate> = (0..10)
            .map(|i| {
                mk(
                    &format!("ev-{i}"),
                    "evidence_surface",
                    SearchCandidateVariant::EvidenceSurface,
                )
            })
            .collect();
        filtered.push(mk(
            "atom-1",
            "atom_revision",
            SearchCandidateVariant::Object,
        ));
        filtered.push(mk(
            "proc-1",
            "procedure_revision",
            SearchCandidateVariant::Object,
        ));
        filtered.push(mk(
            "dig-1",
            "semantic_digest",
            SearchCandidateVariant::Object,
        ));

        let (selected, omitted, _) = select_bucketed_candidates(filtered, 4, 2_000, false);
        let ids: Vec<&str> = selected.iter().map(|c| c.candidate_id.as_str()).collect();
        assert_eq!(ids, vec!["atom-1", "proc-1", "dig-1", "ev-0"]);
        assert!(omitted.contains("ev-1"));
    }
}
