//! Deterministic, deletion-first production retrieval over one pinned snapshot.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use evertrace_domain::query::{
    AnswerShape, CountUnit, FacetParseStatus, HumanSearchPage, LifecycleBoundary,
    QuantityConstraint, QueryError, QueryFacetSet, RetrievalCompleteness, RetrievalLayer,
    SEARCH_EVIDENCE_SURFACE, ScopeBoundary, SearchCandidate, SearchContext, SearchResult,
    SourceBoundary, SuppressionSnapshot, TemporalMode, TemporalOrdering, TemporalQualifier,
    production_retrieval_layer, requested_ordering, valid_target_reference,
};
use evertrace_domain::{
    error::ErrorCode,
    evidence::{CaptureCompleteness, SourceInstanceId, SourceRevision, SourceRole},
    ids::SourceObservationId,
};
use evertrace_store::{
    SearchHardFilter, SearchIndex, SearchProjectionRow, StoreError,
    search::{SearchObjectAccess, SearchSnapshot},
};
use thiserror::Error;

use super::{
    read_context::SCOPED_OBJECT_KINDS,
    retrieval::{ExactEvidence, ScopedCandidateRead},
};

#[derive(Default)]
pub(crate) struct TemporalOperandReview {
    pub nonmatches: BTreeSet<String>,
    pub different_domain: BTreeSet<String>,
    pub unavailable_archives: BTreeSet<String>,
}

pub(crate) struct NativeSearchRead<'a> {
    pub access: super::read_context::SearchReadAccess<'a>,
    pub archive: (
        &'a std::path::Path,
        &'a mut super::read_context::RelationArchiveBudget,
    ),
    pub discover_atom_revisions: bool,
}

/// One canonical source revision, resolved after the native read gate.
pub(crate) struct SourceSequenceScope {
    pub source_anchor: evertrace_domain::ids::SourceObservationId,
    /// Authorized coordinates in the selected domain. Native exact reads also check the out-of-bound operands.
    pub positions: BTreeMap<String, u64>,
    pub coverage_complete: bool,
    pub source_prefix_ranges: Option<Vec<[u64; 2]>>,
}

impl SourceSequenceScope {
    pub fn position(
        &self,
        row: &SearchProjectionRow,
    ) -> Result<Option<evertrace_domain::query::SourceSequencePosition>, SearchError> {
        if row.row_variant != "evidence_surface" {
            return Ok(None);
        }
        let sequence = self
            .positions
            .get(row.source_ref.as_deref().ok_or(SearchError::Corrupt)?)
            .ok_or(SearchError::Corrupt)?;
        if *sequence != row.source_sequence {
            return Err(SearchError::Corrupt);
        }
        Ok(Some(evertrace_domain::query::SourceSequencePosition {
            source_anchor: self.source_anchor,
            sequence: *sequence,
            coverage_complete: self.coverage_complete,
        }))
    }
}
/// Canonical metadata only; current resolver state is not recomputed at a historical clock.
#[derive(Clone)]
pub(crate) enum TemporalPosition {
    Source {
        receipt: Box<evertrace_domain::evidence::SourceReceipt>,
        coverage_complete: bool,
        previous_revision: Option<evertrace_domain::evidence::SourceRevision>,
        revision_order: Option<evertrace_domain::query::RevisionOrderPosition>,
    },
    Object {
        validity: Option<evertrace_domain::semantic::ValidityInterval>,
        revision_order: Option<evertrace_domain::query::RevisionOrderPosition>,
        contextual: bool,
    },
}

impl TemporalPosition {
    pub fn source(&self) -> Option<evertrace_domain::query::SourceTimePosition> {
        match self {
            Self::Source { receipt: value, .. } => {
                Some(evertrace_domain::query::SourceTimePosition {
                    event_time_us: value.event_time_us,
                    recorded_at_us: value.recorded_at_us,
                    provenance: value.event_time_provenance,
                })
            }
            _ => None,
        }
    }
    pub fn sequence(
        &self,
        facets: &evertrace_domain::query::QueryFacetSet,
    ) -> Option<evertrace_domain::query::SourceSequencePosition> {
        if !facets
            .answer_shape
            .is_some_and(evertrace_domain::query::AnswerShape::uses_temporal_order)
            || (!facets.temporal_qualifiers.is_empty()
                && !matches!(
                    requested_ordering(&facets.temporal_qualifiers),
                    Some(TemporalOrdering::SourceSequence | TemporalOrdering::Supersession)
                ))
        {
            return None;
        }
        match self {
            Self::Source {
                receipt: value,
                coverage_complete,
                ..
            } => Some(evertrace_domain::query::SourceSequencePosition {
                source_anchor: value.source_observation_id,
                sequence: value.source_sequence,
                coverage_complete: *coverage_complete,
            }),
            _ => None,
        }
    }
    pub fn validity(&self) -> Option<evertrace_domain::semantic::ValidityInterval> {
        match self {
            Self::Object { validity, .. } => validity.clone(),
            _ => None,
        }
    }
    pub fn revision_order(&self) -> Option<evertrace_domain::query::RevisionOrderPosition> {
        match self {
            Self::Object { revision_order, .. } | Self::Source { revision_order, .. } => {
                revision_order.clone()
            }
        }
    }
    pub fn matches(&self, qualifiers: &[TemporalQualifier]) -> Option<bool> {
        match self {
            Self::Source { .. } => self
                .source()
                .and_then(|value| value.temporal_match(qualifiers)),
            Self::Object { validity, .. } => validity
                .as_ref()
                .and_then(|validity| evertrace_domain::query::validity_match(validity, qualifiers)),
        }
    }
    pub fn contextual(&self) -> bool {
        matches!(
            self,
            Self::Object {
                contextual: true,
                ..
            }
        )
    }
    pub fn wire_bytes(&self) -> usize {
        match self {
            Self::Source { revision_order, .. } => {
                self.source().map_or(0, |value| value.wire_bytes())
                    + revision_order
                        .as_ref()
                        .map_or(0, |value| value.wire_bytes())
            }
            Self::Object {
                validity,
                revision_order,
                ..
            } => {
                validity.as_ref().map_or(0, |value| {
                    serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len() + 21)
                }) + revision_order
                    .as_ref()
                    .map_or(0, |value| value.wire_bytes())
            }
        }
    }
}

/// Borrow canonical facts at the pinned frontier; do not mirror a source/authority catalogue.
pub(crate) struct TemporalReadScope<'a> {
    /// Original endpoint and same-revision witnesses, not grants or prequalified rows.
    pub revision_bridge: Option<(&'a str, &'a BTreeSet<String>)>,
    pub frontier: u64,
    pub read: &'a (dyn Fn(&str) -> Option<TemporalPosition> + Sync),
    pub readable_refs: Option<&'a BTreeSet<String>>,
    pub source_domain: bool,
}

impl TemporalReadScope<'_> {
    pub fn position(
        &self,
        row: &SearchProjectionRow,
    ) -> Result<Option<TemporalPosition>, SearchError> {
        let reference = if row.row_variant == "evidence_surface" {
            &row.source_ref
        } else {
            &row.candidate_id
        };
        let position = (self.read)(reference.as_deref().ok_or(SearchError::Corrupt)?);
        match &position {
            Some(TemporalPosition::Source { receipt: value, .. })
                if row.row_variant == "evidence_surface" =>
            {
                if value.validate().is_err()
                    || value.event_time_us != row.event_time_us
                    || value.recorded_at_us != row.recorded_at_us
                    || value.source_sequence != row.source_sequence
                {
                    return Err(SearchError::Corrupt);
                }
            }
            Some(TemporalPosition::Object {
                validity,
                revision_order,
                ..
            }) if row.row_variant == "object" => {
                if let Some(validity) = validity {
                    if row.object_kind.as_deref() != Some("atom_revision") {
                        return Err(SearchError::Corrupt);
                    }
                    validity.validate().map_err(|_| SearchError::Corrupt)?;
                }
                if revision_order.as_ref().is_some_and(|position| {
                    row.source_ref.as_ref() != Some(&position.anchor)
                        || row.source_event_seq != position.sequence
                        || position.sequence == 0
                        || position.sequence > self.frontier
                }) {
                    return Err(SearchError::Corrupt);
                }
            }
            None if !self.source_domain || row.row_variant != "evidence_surface" => {}
            _ => return Err(SearchError::Corrupt),
        }
        Ok(position)
    }

    pub(super) fn missing_revision_bridge(
        &self,
        candidates: &[SearchCandidate],
        deadline: &RequestDeadline,
    ) -> Option<(&str, &BTreeSet<String>)> {
        let plan = self.revision_bridge?;
        let TemporalPosition::Source {
            receipt: bridge, ..
        } = (self.read)(plan.1.first()?)?
        else {
            return None;
        };
        for candidate in candidates {
            if deadline.remaining().is_none() {
                return None;
            }
            if let Some(TemporalPosition::Source { receipt, .. }) =
                (self.read)(&candidate.source_ref)
                && receipt.source_instance_id == bridge.source_instance_id
                && receipt.source_revision == bridge.source_revision
            {
                return None;
            }
        }
        Some(plan)
    }

    /// Align only returned coordinates, never filter a broad query to one source.
    pub(super) fn align_sequence_domain(
        &self,
        candidates: &mut [SearchCandidate],
        deadline: &RequestDeadline,
    ) -> Result<(), SearchError> {
        for candidate in candidates.iter_mut() {
            if let Some(position) = &mut candidate.source_sequence {
                position.source_anchor = candidate
                    .source_ref
                    .parse()
                    .map_err(|_| SearchError::Corrupt)?;
            }
        }
        let mut domains = BTreeMap::new();
        let mut members = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            let Some(position) = &candidate.source_sequence else {
                // Object context has no source sequence; it still cannot join a global Timeline order.
                continue;
            };
            if deadline.remaining().is_none() {
                return Ok(());
            }
            let Some(TemporalPosition::Source { receipt, .. }) = (self.read)(&candidate.source_ref)
            else {
                return Err(SearchError::Corrupt);
            };
            if receipt.source_sequence != position.sequence
                || receipt.source_observation_id != position.source_anchor
            {
                return Err(SearchError::Corrupt);
            }
            let domain = (receipt.source_instance_id, receipt.source_revision);
            let anchor = domains
                .entry(domain.clone())
                .or_insert(position.source_anchor);
            *anchor = (*anchor).min(position.source_anchor);
            members.push((index, domain));
        }
        for (index, domain) in members {
            if let Some(position) = &mut candidates[index].source_sequence {
                position.source_anchor = domains[&domain];
            }
        }
        Ok(())
    }

    pub(super) fn align_revision_domain(
        &self,
        candidates: &mut [SearchCandidate],
        facets: &evertrace_domain::query::QueryFacetSet,
        budget: &mut evertrace_domain::query::RetrievalBudget,
        deadline: &RequestDeadline,
    ) -> Result<(), SearchError> {
        let comparison =
            facets.answer_shape == Some(evertrace_domain::query::AnswerShape::TemporalComparison);
        let mut instance = None;
        let mut targets = BTreeSet::new();
        if comparison {
            if requested_ordering(&facets.temporal_qualifiers)
                != Some(TemporalOrdering::Supersession)
            {
                return Ok(());
            }
            for candidate in candidates.iter().filter(|candidate| {
                facets
                    .target_anchors
                    .iter()
                    .any(|target| candidate.matches_reference(target))
            }) {
                if deadline.remaining().is_none() {
                    return Ok(());
                }
                if candidate.revision_order.is_none() {
                    continue;
                }
                if let Some(TemporalPosition::Source { receipt, .. }) =
                    (self.read)(&candidate.source_ref)
                {
                    if instance
                        .as_ref()
                        .is_some_and(|value| value != &receipt.source_instance_id)
                    {
                        return Ok(());
                    }
                    instance = Some(receipt.source_instance_id);
                    targets.insert(receipt.source_revision);
                }
            }
            if targets.is_empty() {
                return Ok(());
            }
        }
        let mut revisions = BTreeMap::new();
        let mut members = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.row_variant
                != evertrace_domain::query::SearchCandidateVariant::EvidenceSurface
                || candidate.revision_order.is_none()
            {
                continue;
            }
            if deadline.remaining().is_none() {
                return Ok(());
            }
            let Some(TemporalPosition::Source {
                receipt,
                previous_revision,
                ..
            }) = (self.read)(&candidate.source_ref)
            else {
                return Err(SearchError::Corrupt);
            };
            if instance
                .as_ref()
                .is_some_and(|value| value != &receipt.source_instance_id)
            {
                if comparison {
                    continue;
                }
                return Ok(());
            }
            instance = Some(receipt.source_instance_id);
            let revision = receipt.source_revision;
            if revisions
                .get(&revision)
                .is_some_and(|value| value != &previous_revision)
            {
                return Err(SearchError::Corrupt);
            }
            revisions.insert(revision.clone(), previous_revision);
            members.push((index, revision, receipt.source_observation_id));
        }
        if comparison {
            let Some(path) = comparison_revision_path(&revisions, &targets) else {
                return Ok(());
            };
            revisions.retain(|revision, _| path.contains(revision));
        }
        if !(1..=3).contains(&revisions.len()) {
            return Ok(());
        }
        let mut roots = revisions.iter().filter(|(_, previous)| {
            previous
                .as_ref()
                .is_none_or(|value| !revisions.contains_key(value))
        });
        let Some((root, _)) = roots.next() else {
            return Ok(());
        };
        if roots.next().is_some() {
            return Ok(());
        }
        let mut ranks = BTreeMap::from([(root.clone(), 0_u64)]);
        let mut current = root;
        for rank in 1..revisions.len() {
            let mut next = revisions
                .iter()
                .filter(|(_, previous)| previous.as_ref() == Some(current));
            let Some((revision, _)) = next.next() else {
                return Ok(());
            };
            if next.next().is_some() || ranks.contains_key(revision) {
                return Ok(());
            }
            ranks.insert(revision.clone(), rank as u64);
            current = revision;
        }
        let hops = (revisions.len() - 1) as u8;
        if deadline.remaining().is_none() || budget.hops_remaining < hops {
            return Ok(());
        }
        let anchor = members
            .iter()
            .filter(|(_, revision, _)| ranks.contains_key(revision))
            .map(|(_, _, observation)| *observation)
            .min()
            .ok_or(SearchError::Corrupt)?
            .to_string();
        for (index, revision, _) in members {
            if let Some(rank) = ranks.get(&revision) {
                candidates[index].revision_order =
                    Some(evertrace_domain::query::RevisionOrderPosition {
                        anchor: anchor.clone(),
                        sequence: *rank,
                    });
            }
        }
        budget.hops_remaining -= hops;
        Ok(())
    }
}

// Only paths already present in the frozen candidate cohort can bridge two targets.
fn comparison_revision_path(
    revisions: &BTreeMap<SourceRevision, Option<SourceRevision>>,
    targets: &BTreeSet<SourceRevision>,
) -> Option<BTreeSet<SourceRevision>> {
    if !(1..=2).contains(&targets.len()) {
        return None;
    }
    let mut selected = None;
    for head in targets {
        let mut current = head;
        let mut path = BTreeSet::from([head.clone()]);
        for depth in 0..=2 {
            if targets.is_subset(&path) {
                if selected.is_some() {
                    return None;
                }
                selected = Some(path);
                break;
            }
            if depth == 2 {
                break;
            }
            let Some(previous) = revisions.get(current).and_then(Option::as_ref) else {
                break;
            };
            if !revisions.contains_key(previous) || !path.insert(previous.clone()) {
                break;
            }
            current = previous;
        }
    }
    selected
}

pub(crate) type RelationSources<'a> = &'a (
        dyn Fn(&[String], &BTreeSet<String>) -> Result<Vec<SearchProjectionRow>, SearchError> + Sync
    );

const SEARCH_ACCESS_WINDOW: usize = 32;

struct CandidateGrants {
    frontiers: (u64, u64),
    object_revisions: BTreeSet<String>,
    evidence_sources: BTreeSet<String>,
}

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
enum OfferedRead {
    Object {
        revision: String,
        key: String,
        kind: String,
    },
    Evidence(String),
}

pub(crate) struct SearchStateSelection {
    pub frontier: u64,
    pub revisions: std::sync::Arc<BTreeSet<String>>,
    /// Named operands rejected by a state predicate, with the exact revision used to decide.
    pub exact_nonmatches: BTreeMap<String, String>,
    pub degraded_reasons: BTreeSet<String>,
}

pub struct ProductionSearch {
    index: SearchIndex,
    exact_object_kind: Option<&'static str>,
    source_candidates: bool,
    sequence_scope: Option<SourceSequenceScope>,
    procedure_revisions: Option<BTreeSet<String>>,
    method_proposal_revisions: BTreeSet<String>,
    validated_frontier: Option<u64>,
    readable_refs: Option<(u64, BTreeSet<String>)>,
    state_selection: Option<SearchStateSelection>,
    exact_source_nonmatches: BTreeSet<String>,
    candidate_grants: Option<CandidateGrants>,
    semantics: Option<std::sync::Arc<super::resolution::SemanticSearchResolution>>,
    canonical_sources: Option<(u64, Vec<SearchProjectionRow>)>,
    relation_read: Option<std::sync::Arc<super::read_context::RelationRead>>,
    recall_sources: BTreeSet<String>,
    matched_sources: BTreeSet<String>,
    matched_contexts: BTreeSet<String>,
}

impl ProductionSearch {
    pub const fn new(index: SearchIndex) -> Self {
        Self {
            index,
            exact_object_kind: None,
            source_candidates: true,
            sequence_scope: None,
            procedure_revisions: None,
            method_proposal_revisions: BTreeSet::new(),
            validated_frontier: None,
            readable_refs: None,
            state_selection: None,
            exact_source_nonmatches: BTreeSet::new(),
            candidate_grants: None,
            semantics: None,
            canonical_sources: None,
            relation_read: None,
            recall_sources: BTreeSet::new(),
            matched_sources: BTreeSet::new(),
            matched_contexts: BTreeSet::new(),
        }
    }

    /// Resolve explicit target anchors in one canonical family, without broadened lexical discovery.
    pub(crate) fn with_exact_object_kind(mut self, kind: &'static str) -> Self {
        self.exact_object_kind = Some(kind);
        self
    }

    /// Source snippets have no object lifecycle and cannot satisfy an explicit state selection.
    pub(crate) fn with_source_candidates(mut self, enabled: bool) -> Self {
        self.source_candidates = enabled;
        self
    }

    pub fn with_procedure_revisions(mut self, revisions: BTreeSet<String>) -> Self {
        self.procedure_revisions = Some(revisions);
        self
    }

    pub(crate) fn with_method_proposals(mut self, revisions: BTreeSet<String>) -> Self {
        self.method_proposal_revisions = revisions;
        self
    }

    /// A current `WriterHandle::project` result can avoid a duplicate
    /// pre-pin frontier scan while the store still validates after pinning.
    pub(crate) fn with_validated_frontier(mut self, frontier: u64) -> Self {
        self.validated_frontier = Some(frontier);
        self
    }

    /// Grants come from the native canonical access owner at this frontier,
    /// never caller-built authority or an unversioned Web allowlist.
    #[must_use]
    pub fn with_readable_refs(mut self, frontier: u64, refs: BTreeSet<String>) -> Self {
        self.readable_refs = Some((frontier, refs));
        self
    }

    pub(crate) fn with_state_selection(mut self, selection: SearchStateSelection) -> Self {
        self.state_selection = Some(selection);
        self
    }

    pub(crate) fn with_exact_source_nonmatches(mut self, references: BTreeSet<String>) -> Self {
        self.exact_source_nonmatches = references;
        self
    }

    pub(crate) fn with_semantic_resolution(
        mut self,
        semantics: std::sync::Arc<super::resolution::SemanticSearchResolution>,
    ) -> Self {
        self.semantics = Some(semantics);
        self
    }

    pub(crate) fn with_matched_sources(
        mut self,
        refs: BTreeSet<String>,
        contexts: BTreeSet<String>,
    ) -> Self {
        self.matched_sources = refs;
        self.matched_contexts = contexts;
        self
    }

    pub(crate) fn with_recall_sources(mut self, refs: BTreeSet<String>) -> Self {
        self.recall_sources = refs;
        self
    }

    pub(crate) fn with_relation_read(
        mut self,
        relation_read: Option<std::sync::Arc<super::read_context::RelationRead>>,
    ) -> Self {
        self.relation_read = relation_read;
        self
    }

    pub(crate) fn with_canonical_sources(
        mut self,
        frontier: u64,
        rows: Vec<SearchProjectionRow>,
    ) -> Self {
        self.canonical_sources = Some((frontier, rows));
        self
    }

    fn apply_canonical_sources(
        &self,
        snapshot: SearchSnapshot,
    ) -> Result<SearchSnapshot, StoreError> {
        if let Some((frontier, rows)) = &self.canonical_sources
            && *frontier == snapshot.frontier()
            && *frontier == snapshot.authoritative_frontier()
        {
            return snapshot.with_canonical_sources(*frontier, rows.clone());
        }
        Ok(snapshot)
    }

    pub(crate) fn with_sequence_scope(mut self, scope: Option<SourceSequenceScope>) -> Self {
        self.sequence_scope = scope;
        self
    }

    fn hard_filter(
        &self,
        context: &SearchContext,
        object_only: bool,
        time_scope: Option<&TemporalReadScope<'_>>,
    ) -> SearchHardFilter {
        let suppressed_hashes = match &context.suppression {
            SuppressionSnapshot::Current { ref_hashes, .. } => ref_hashes.clone(),
            SuppressionSnapshot::Unavailable => unreachable!("handled above"),
        };
        let (source_role, authority) = source_filter(context.query_facets.source_boundary);
        let (task_id, repository_id, worktree_id) = match context.query_facets.scope_boundary {
            Some(ScopeBoundary::Task { task_id }) => (Some(task_id), None, None),
            Some(ScopeBoundary::Repository { repository_id }) => (None, Some(repository_id), None),
            Some(ScopeBoundary::Worktree { worktree_id }) => (None, None, Some(worktree_id)),
            None => (context.task_id, context.repository_id, context.worktree_id),
        };
        let raw_only = context.query_facets.object_kind.as_deref() == Some(SEARCH_EVIDENCE_SURFACE);
        SearchHardFilter {
            readable_refs: if object_only && (raw_only || event_time_query(context, time_scope)) {
                // Objects cannot answer raw-only queries or attest their sources' clock.
                Some(BTreeSet::new())
            } else {
                time_scope
                    .and_then(|scope| scope.readable_refs)
                    .or_else(|| self.readable_refs.as_ref().map(|(_, refs)| refs))
                    .map(|refs| {
                        // Evidence is granted by observation ID; objects use their own revisions.
                        refs.iter()
                            .filter(|id| id.parse::<SourceObservationId>().is_ok() != object_only)
                            .cloned()
                            .collect()
                    })
            },
            // A is a candidate channel; C owns positive facet compatibility.
            condition_literals: Vec::new(),
            excluded_identifiers: context.query_facets.explicit_exclusions.clone(),
            procedure_revisions: self.procedure_revisions.clone(),
            method_proposal_revisions: self.method_proposal_revisions.clone(),
            object_kind: self
                .exact_object_kind
                .or_else(|| validity_query(context).then_some("atom_revision"))
                .map(str::to_owned),
            // Raw spans have a row variant, not an object-kind column.
            requested_object_kind: context
                .query_facets
                .object_kind
                .clone()
                .filter(|kind| kind != SEARCH_EVIDENCE_SURFACE),
            state_revisions: self
                .state_selection
                .as_ref()
                .map(|selection| selection.revisions.clone()),
            object_access: self
                .candidate_grants
                .as_ref()
                .filter(|_| object_only)
                .map(|grants| SearchObjectAccess {
                    kinds: SCOPED_OBJECT_KINDS,
                    revisions: Some(grants.object_revisions.clone()),
                }),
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
            global_only: false,
            current_only: requires_current_objects(context),
            suppressed_refs: suppressed_hashes.clone(),
            suppressed_hashes,
            event_time_as_of: match context.query_facets.temporal_qualifiers.as_slice() {
                [TemporalQualifier::EventTimeAsOf { at_us }] if time_scope.is_none() => {
                    Some(*at_us)
                }
                _ => None,
            },
            event_time_interval: match context.query_facets.temporal_qualifiers.as_slice() {
                [TemporalQualifier::EventTimeInterval { start_us, end_us }]
                    if time_scope.is_none() =>
                {
                    Some((*start_us, *end_us))
                }
                _ => None,
            },
        }
    }

    fn closed_relation_operands(&self, context: &SearchContext) -> bool {
        let facets = &context.query_facets;
        self.relation_read.as_ref().is_some_and(|read| {
            facets.target_anchors == facets.exact_identifiers
                && !facets.target_anchors.is_empty()
                && !facets.relation_requirements.is_empty()
                && (facets.target_anchors.len() == 1
                    || facets
                        .relation_requirements
                        .iter()
                        .all(|kind| read.supplies(kind)))
        })
    }

    fn evidence_filter(
        &self,
        context: &SearchContext,
        global_only: bool,
        time_scope: Option<&TemporalReadScope<'_>>,
    ) -> Option<SearchHardFilter> {
        use evertrace_domain::query::SourceBoundary;
        if !self.source_candidates
            || self.exact_object_kind.is_some()
            || self.closed_relation_operands(context)
            || !allows_raw_sources(context)
        {
            return None;
        }
        match context.query_facets.source_boundary {
            Some(SourceBoundary::ProjectPolicy | SourceBoundary::ObjectiveEvidence) => None,
            role => {
                let mut filter = self.hard_filter(context, false, time_scope);
                filter.global_only = global_only;
                filter.current_only = false;
                filter.lifecycle = None;
                filter.authority = None;
                filter.source_kind = Some("evidence_surface".into());
                filter.source_role = role
                    .and_then(evidence_source_role)
                    .map(|(_, label)| label.to_owned());
                if let Some(grants) = &self.candidate_grants {
                    filter.readable_refs = Some(grants.evidence_sources.clone());
                }
                if let Some(scope) = &self.sequence_scope
                    && let Some(refs) = &mut filter.readable_refs
                {
                    refs.retain(|reference| scope.positions.contains_key(reference));
                }
                Some(filter)
            }
        }
    }

    pub(crate) async fn retrieve(
        &self,
        context: SearchContext,
        global_only: bool,
        time_scope: Option<&TemporalReadScope<'_>>,
        relation_sources: RelationSources<'_>,
        mut read: Option<NativeSearchRead<'_>>,
    ) -> Result<(HumanSearchPage, Option<u64>), SearchError> {
        context.validate()?;
        if self.readable_refs.is_none() {
            return Err(SearchError::Unsupported);
        }
        if matches!(context.suppression, SuppressionSnapshot::Unavailable)
            || super::unresolved_negation(&context.query_facets).is_some()
        {
            return Ok((ungrounded(self.search(context).await?), None));
        }
        let deadline = RequestDeadline::new(Instant::now(), context.budget.latency_us_remaining);
        let snapshot = match deadline
            .run(
                self.index
                    .snapshot_after_validated_frontier(self.validated_frontier.unwrap_or(0)),
            )
            .await
        {
            Ok(snapshot) => snapshot?,
            Err(()) => {
                return Ok((
                    ungrounded(deadline_result(
                        context,
                        "snapshot_deadline_exhausted",
                        0,
                        0,
                    )),
                    None,
                ));
            }
        };
        let snapshot = self.apply_canonical_sources(snapshot)?;
        let mut objects = self.hard_filter(&context, true, time_scope);
        objects.global_only = global_only;
        let evidence = self.evidence_filter(&context, global_only, time_scope);
        let result = Box::pin(self.search_snapshot(
            context.clone(),
            false,
            &snapshot,
            &deadline,
            global_only,
            evidence.as_ref(),
            time_scope,
        ))
        .await?;
        let version = snapshot.version();
        let access = read.as_mut().map(|read| ScopedCandidateRead {
            index: &self.index,
            access: &read.access,
            checks_remaining: (context.budget.candidates_remaining as usize)
                .saturating_sub(result.candidates.len()),
            discover: read.discover_atom_revisions,
            archive: (read.archive.0, &mut *read.archive.1),
            dispute: None,
        });
        let mut confirmed_nonmatches = self
            .state_selection
            .iter()
            .flat_map(|selection| selection.exact_nonmatches.keys())
            .chain(&self.exact_source_nonmatches)
            .cloned()
            .collect();
        let retrieval = super::retrieval::NativeRetrieval {
            context: &context,
            result,
            objects,
            evidence,
            deadline: &deadline,
            semantics: self.semantics.as_deref(),
            sequence_scope: self.sequence_scope.as_ref(),
            confirmed_nonmatches: &mut confirmed_nonmatches,
            time_scope,
            relation_sources: Some(relation_sources),
            relation_read: self.relation_read.as_deref(),
            count_nominated_sources: false,
            include_hit_window: true,
        };
        let page = Box::pin(retrieval.run(snapshot, access)).await?;
        Ok((page, Some(version)))
    }

    pub async fn search(&self, context: SearchContext) -> Result<SearchResult, SearchError> {
        self.search_inner(context, false).await
    }

    /// Resolve the scoped lexical access window outside the native read lease.
    /// Both ranking channels apply their admitted immutable references before top-k.
    pub(crate) async fn search_with_access(
        mut self,
        mut context: SearchContext,
        access: &super::read_context::SearchReadAccess<'_>,
        now_us: i64,
        archive_budget: &mut super::read_context::RelationArchiveBudget,
    ) -> Result<(HumanSearchPage, TemporalOperandReview), SearchError> {
        let without_scope = |result| (ungrounded(result), TemporalOperandReview::default());
        context.validate()?;
        if matches!(context.suppression, SuppressionSnapshot::Unavailable) {
            return self.search(context).await.map(without_scope);
        }
        let atom_relation = !context.query_facets.relation_requirements.is_empty();
        let qualifiers = context.query_facets.temporal_qualifiers.as_slice();
        let atom_time = super::mcp_atom_temporal(qualifiers, &context.query_facets.target_anchors);
        let ordering = requested_ordering(qualifiers);
        let supersession = ordering == Some(TemporalOrdering::Supersession);
        let source_order = ordering.filter(|order| {
            !atom_time
                && matches!(
                    order,
                    TemporalOrdering::SourceSequence
                        | TemporalOrdering::EventTime
                        | TemporalOrdering::Supersession
                )
        });
        let sequence_qualifier = qualifiers
            .first()
            .copied()
            .filter(|qualifier| qualifier.source_sequence_ref().is_some());
        let source_time = source_order.is_some()
            || sequence_qualifier.is_some()
            || matches!(qualifiers, [qualifier] if qualifier.is_event_time());
        let count_unit = context.query_facets.count_unit();
        let source_only = source_time || count_unit == Some(CountUnit::SourceObservation);
        let atoms_only =
            atom_time || atom_relation || count_unit == Some(CountUnit::ObjectRevision);
        let current_only = requires_current_objects(&context);
        let ordinary_current = current_only
            && !atom_relation
            && context.query_facets.answer_shape.is_none()
            && context.query_facets.temporal_qualifiers.is_empty()
            && context.budget.follow_ups_remaining == 0;
        // Open Episodes are not FTS documents. Only the caller's pinned, explicitly
        // named current Episode can supply a request-local structured row here.
        let bound_episode = match (&context.query_facets.target_anchors[..], &context.execution) {
            ([key], Some(work))
                if self.exact_object_kind == Some("work_episode")
                    && current_only
                    && context.query_facets.lifecycle_boundary != LifecycleBoundary::Terminal
                    && context.query_facets.source_boundary.is_none()
                    && work.capture_context.is_some()
                    && !work.episode.capture_receipt_revision_ids.is_empty()
                    && work.episode.episode_id.to_string() == *key =>
            {
                Some(OfferedRead::Object {
                    key: key.clone(),
                    revision: work.episode.revision_id.to_string(),
                    kind: "work_episode".into(),
                })
            }
            _ => None,
        };
        let discover = async {
            let snapshot = self
                .index
                .snapshot_after_validated_frontier(access.frontier)
                .await?;
            let frontiers = (snapshot.frontier(), snapshot.authoritative_frontier());
            if frontiers.1 != access.frontier {
                return Ok((frontiers, Vec::new(), false, false, BTreeMap::new()));
            }
            let mut objects = self.hard_filter(&context, true, None);
            objects.object_access = Some(SearchObjectAccess {
                kinds: SCOPED_OBJECT_KINDS,
                revisions: None,
            });
            if atoms_only {
                objects.object_kind = Some("atom_revision".into());
            }
            // The existing lagging-index path is limited to revalidated current objects.
            let evidence = if !atoms_only && frontiers.0 == frontiers.1 {
                self.evidence_filter(&context, false, None)
                    .map(|mut filter| {
                        if source_time {
                            // A scalar index time cannot exclude an exact operand before receipt verification.
                            filter.event_time_as_of = None;
                            filter.event_time_interval = None;
                        }
                        filter
                    })
            } else {
                None
            };
            let limit = SEARCH_ACCESS_WINDOW + 1;
            let mut identifiers = context.query_facets.target_anchors.clone();
            if !source_only && count_unit.is_none() && self.exact_object_kind.is_none() {
                identifiers.extend(exact_identifiers(&context));
            }
            identifiers.sort();
            identifiers.dedup();
            let mut offered = Vec::new();
            let mut sequence_span_sources = BTreeMap::new();
            let mut incomplete = false;
            let mut fts_failed = false;
            if frontiers.0 == frontiers.1
                && let Some(read) = &bound_episode
            {
                offered.push(((0, 0, 0, 0), read.clone()));
            }
            if let Some(semantics) = &self.semantics {
                let mut filter = objects.clone();
                filter.inherited_global_constraints =
                    semantics.inherited_global_constraints.clone();
                let references = semantics.active_references();
                let rows = snapshot
                    .structured(&references, &filter, references.len() + 1)
                    .await?;
                incomplete |= rows.len() != references.len();
                for (rank, row) in rows.into_iter().enumerate() {
                    let read = OfferedRead::Object {
                        key: row.source_ref.ok_or(StoreError::StoreCorrupt)?,
                        revision: row.candidate_id.ok_or(StoreError::StoreCorrupt)?,
                        kind: row.object_kind.ok_or(StoreError::StoreCorrupt)?,
                    };
                    offered.push(((0, rank, 0, 0), read));
                }
            }
            let channels = std::iter::once((0, objects))
                .filter(|_| !source_only)
                .chain(evidence.map(|filter| (1, filter)));
            for (channel, filter) in channels {
                let mut tiers = vec![(0, snapshot.structured(&identifiers, &filter, limit).await?)];
                if !atoms_only
                    && !source_only
                    && self.exact_object_kind.is_none()
                    && exact_query_reference(&context).is_none()
                    && !identifier_only_temporal_query(&context)
                {
                    let preferred = (channel == 1)
                        .then(|| super::retrieval::preferred_evidence_filter(&context, &filter))
                        .flatten();
                    for (tier, filter) in preferred
                        .as_ref()
                        .map(|value| (1, value))
                        .into_iter()
                        .chain([(2, &filter)])
                    {
                        match snapshot
                            .fts(scoped_lexical_query(&context), filter, limit)
                            .await
                        {
                            Ok(rows) => tiers.push((tier, rows)),
                            Err(_) => fts_failed = true,
                        }
                    }
                }
                for (tier, rows) in tiers {
                    for (rank, row) in rows.into_iter().enumerate() {
                        let order = target_anchor_position(&context, &row)
                            .map_or((tier + 1, rank, channel, 0), |position| {
                                (0, position, channel, rank)
                            });
                        let reference = row.source_ref.ok_or(StoreError::StoreCorrupt)?;
                        let read = if channel == 0 {
                            OfferedRead::Object {
                                revision: row.candidate_id.ok_or(StoreError::StoreCorrupt)?,
                                key: reference,
                                kind: row.object_kind.ok_or(StoreError::StoreCorrupt)?,
                            }
                        } else {
                            if sequence_qualifier.is_some()
                                && let Some(span) = row.candidate_id
                                && identifiers.binary_search(&span).is_ok()
                            {
                                sequence_span_sources.insert(span, reference.clone());
                            }
                            OfferedRead::Evidence(reference)
                        };
                        offered.push((order, read));
                    }
                }
            }
            // Explicit targets, then exact and FTS share the same bounded access window.
            offered.sort_unstable_by_key(|(order, _)| *order);
            let mut seen = BTreeSet::new();
            let ordered = offered
                .into_iter()
                .map(|(_, read)| read)
                .filter(|read| seen.insert(read.clone()))
                .take(limit)
                .collect();
            Ok::<_, StoreError>((
                frontiers,
                ordered,
                incomplete,
                fts_failed,
                sequence_span_sources,
            ))
        };
        let Ok(discovered) =
            tokio::time::timeout_at(tokio::time::Instant::from_std(access.deadline), discover)
                .await
        else {
            return Ok(without_scope(deadline_result(
                context,
                "search_access_window_exhausted",
                0,
                0,
            )));
        };
        let (frontiers, offered, mut unavailable, fts_failed, sequence_span_sources) = discovered?;
        if frontiers.1 != access.frontier {
            return Ok(without_scope(deadline_result(
                context,
                "execution_context_frontier_changed",
                frontiers.0,
                frontiers.1,
            )));
        }
        let mut grants = CandidateGrants {
            frontiers,
            object_revisions: BTreeSet::new(),
            evidence_sources: BTreeSet::new(),
        };
        let mut temporal_positions = BTreeMap::new();
        let mut supported = BTreeSet::new();
        let mut restricted = false;
        let archive_sources = super::named_temporal_archive_sources(&context.query_facets);
        let cas_dir = access.writer.read_handle().data_dir().join("cas");
        let mut temporal_operands = TemporalOperandReview::default();
        let checks_remaining = SEARCH_ACCESS_WINDOW.saturating_sub(offered.len());
        let exhausted = offered.len() > SEARCH_ACCESS_WINDOW;
        let mut episode_source = None;
        for read in offered.into_iter().take(SEARCH_ACCESS_WINDOW) {
            let is_bound_episode =
                frontiers.0 == frontiers.1 && bound_episode.as_ref() == Some(&read);
            let (verified, reference, target) = match read {
                OfferedRead::Object {
                    revision,
                    key,
                    kind,
                } => {
                    let verified = if atom_time {
                        access
                            .checked_atom_position(&revision, supersession)
                            .await
                            .map(|position| {
                                temporal_positions.insert(revision.clone(), position);
                            })
                    } else if !current_only && kind == "atom_revision" {
                        access.check_revision(&revision).await
                    } else {
                        access
                            .checked_current(&key, &revision, &kind)
                            .await
                            .and_then(|checked| {
                                if is_bound_episode {
                                    let row =
                                        checked.selected.as_ref().ok_or(ErrorCode::StoreCorrupt)?;
                                    episode_source = Some(
                                        evertrace_store::query::canonical_work_episode_source(
                                            row, true,
                                        )
                                        .map_err(|_| ErrorCode::StoreCorrupt)?,
                                    );
                                }
                                if ordinary_current
                                    && kind == "atom_revision"
                                    && super::resolution::supported_current_atom(
                                        &checked, &context, now_us,
                                    )
                                {
                                    supported.insert(revision.clone());
                                }
                                Ok(())
                            })
                    };
                    (verified, revision, &mut grants.object_revisions)
                }
                OfferedRead::Evidence(source) => {
                    let verified = if source_time {
                        async {
                            let archive = archive_sources
                                .contains(&source)
                                .then_some((cas_dir.as_path(), &mut *archive_budget));
                            let receipt = access.checked_source_receipt(&source, archive).await?;
                            let coverage_complete = source_order
                                == Some(TemporalOrdering::SourceSequence)
                                && access.checked_source_coverage(&receipt, None).await;
                            temporal_positions.insert(
                                source.clone(),
                                TemporalPosition::Source {
                                    receipt,
                                    coverage_complete,
                                    previous_revision: None,
                                    revision_order: None,
                                },
                            );
                            Ok(())
                        }
                        .await
                    } else {
                        access.check_evidence(&source).await
                    };
                    (verified, source, &mut grants.evidence_sources)
                }
            };
            match verified {
                Ok(()) => {
                    target.insert(reference);
                }
                Err(ErrorCode::Untrusted) => restricted = true,
                Err(ErrorCode::NotFound) if archive_sources.contains(&reference) => {
                    temporal_operands.unavailable_archives.insert(reference);
                }
                Err(_) => unavailable = true,
            }
            if Instant::now() >= access.deadline {
                return Ok(without_scope(deadline_result(
                    context,
                    "search_access_window_exhausted",
                    frontiers.0,
                    frontiers.1,
                )));
            }
        }
        if let Some(qualifier) = sequence_qualifier
            && let Some(source_anchor) = qualifier.source_sequence_ref()
        {
            let Some(TemporalPosition::Source {
                receipt: anchor, ..
            }) = temporal_positions.get(&source_anchor.to_string())
            else {
                return Ok(without_scope(deadline_result(
                    context,
                    "source_sequence_scope_unresolved",
                    frontiers.0,
                    frontiers.1,
                )));
            };
            let through = super::source_sequence_coverage_bound(&qualifier);
            let coverage_complete = access.checked_source_coverage(anchor, through).await;
            let mut positions = BTreeMap::new();
            for (reference, position) in &temporal_positions {
                let TemporalPosition::Source { receipt, .. } = position else {
                    continue;
                };
                let same_domain = receipt.source_instance_id == anchor.source_instance_id
                    && receipt.source_revision == anchor.source_revision;
                if !same_domain {
                    temporal_operands.different_domain.insert(reference.clone());
                } else if qualifier.matches_sequence(receipt.source_sequence) == Some(true) {
                    positions.insert(reference.clone(), receipt.source_sequence);
                } else {
                    temporal_operands.nonmatches.insert(reference.clone());
                }
            }
            // A receipt identifies the sequence coordinate, but does not prove an arbitrary span exists.
            for (span, source) in sequence_span_sources {
                if temporal_operands.different_domain.contains(&source) {
                    temporal_operands.different_domain.insert(span);
                } else if temporal_operands.nonmatches.contains(&source) {
                    temporal_operands.nonmatches.insert(span);
                }
            }
            self.sequence_scope = Some(SourceSequenceScope {
                source_anchor,
                positions,
                coverage_complete,
                source_prefix_ranges: None,
            });
        }
        self.candidate_grants = Some(grants);
        if let Some(source) = episode_source {
            self = self.with_canonical_sources(access.frontier, vec![source]);
        }
        context.budget.latency_us_remaining = access
            .deadline
            .saturating_duration_since(Instant::now())
            .as_micros()
            .try_into()
            .unwrap_or(u64::MAX);
        if context.budget.latency_us_remaining == 0 {
            return Ok(without_scope(deadline_result(
                context,
                "search_deadline_exhausted",
                frontiers.0,
                frontiers.1,
            )));
        }
        if (atom_time || source_only || count_unit.is_some()) && frontiers.0 != frontiers.1 {
            return Ok(without_scope(deadline_result(
                context,
                "search_projection_stale",
                frontiers.0,
                frontiers.1,
            )));
        }
        let exact_followup = context.budget.follow_ups_remaining > 0;
        let explicit_view =
            atom_time || atom_relation || source_only || exact_followup || count_unit.is_some();
        let view_context = (explicit_view || !supported.is_empty()).then(|| context.clone());
        let mut result = if source_only || atom_time {
            SearchResult {
                layer: RetrievalLayer::B,
                candidates: Vec::new(),
                projection_frontier: frontiers.0,
                authoritative_frontier: frontiers.1,
                completeness: RetrievalCompleteness::Complete,
                omitted_refs: BTreeSet::new(),
                degraded_reasons: BTreeSet::new(),
                budget: context.budget,
            }
        } else {
            self.search(context).await?
        };
        if self
            .candidate_grants
            .as_ref()
            .is_some_and(|grants| !grants.object_revisions.is_disjoint(&result.omitted_refs))
        {
            result
                .degraded_reasons
                .insert("retrieval_budget_exhausted".into());
            if result.completeness == RetrievalCompleteness::Complete {
                result.completeness = RetrievalCompleteness::Partial;
            }
        }
        for (present, reason) in [
            (restricted, "source_read_restricted"),
            (exhausted, "search_access_window_exhausted"),
            (unavailable, "search_access_unavailable"),
            (fts_failed, "fts_unavailable"),
            (
                !temporal_operands.unavailable_archives.is_empty(),
                "search_relation_source_unavailable",
            ),
            (
                !temporal_operands.different_domain.is_empty(),
                "source_sequence_domain_mismatch",
            ),
            (
                source_order == Some(TemporalOrdering::SourceSequence)
                    && (temporal_positions.is_empty()
                        || temporal_positions.values().any(|position| {
                            !matches!(
                                position,
                                TemporalPosition::Source {
                                    coverage_complete: true,
                                    ..
                                }
                            )
                        })),
                "source_sequence_coverage_unverified",
            ),
            (
                atom_time && unavailable,
                if supersession {
                    "revision_order_unverified"
                } else {
                    "validity_interval_unverified"
                },
            ),
        ] {
            if present {
                result.degraded_reasons.insert(reason.into());
                if result.completeness == RetrievalCompleteness::Complete {
                    result.completeness = RetrievalCompleteness::Partial;
                }
            }
        }
        supported.retain(|id| {
            result
                .candidates
                .iter()
                .any(|candidate| candidate.candidate_id == *id)
        });
        let dispute = !supported.is_empty();
        if let Some(context) = view_context
            && (explicit_view || dispute)
        {
            let read =
                (atom_relation || exact_followup || dispute).then_some(ScopedCandidateRead {
                    index: &self.index,
                    access,
                    checks_remaining,
                    discover: true,
                    archive: (&cas_dir, archive_budget),
                    dispute: dispute.then_some((now_us, supported)),
                });
            let time = (atom_time || (source_time && sequence_qualifier.is_none()))
                .then_some((temporal_positions, source_time));
            // Source revision bridging can suspend inside another bounded archive read.
            if let Some(page) = Box::pin(self.finish_mcp_view(
                &context,
                result.clone(),
                access.deadline,
                read,
                time,
                &mut temporal_operands.nonmatches,
            ))
            .await
            {
                if page.grounded_view.is_none() {
                    temporal_operands = TemporalOperandReview::default();
                }
                return Ok((page, temporal_operands));
            }
            if dispute {
                result
                    .degraded_reasons
                    .insert("descriptive_conflict_unresolved".into());
                result.completeness = RetrievalCompleteness::Partial;
            }
        }
        // Without a grounded view, the candidates have not passed through quote packing.
        // The output review must see the same bounded quotation as on the grounded route.
        let mut clipped = false;
        for candidate in &mut result.candidates {
            if candidate.row_variant
                == evertrace_domain::query::SearchCandidateVariant::EvidenceSurface
            {
                clipped |= super::retrieval::clip_snippet(&mut candidate.text);
            }
        }
        if clipped {
            result
                .degraded_reasons
                .insert("source_snippet_truncated".into());
            if result.completeness == RetrievalCompleteness::Complete {
                result.completeness = RetrievalCompleteness::Partial;
            }
        }
        Ok(without_scope(result))
    }

    /// Ordinary MCP can group already reviewed evidence without reopening the candidate pool.
    pub(crate) async fn ground_reviewed(
        &self,
        context: &SearchContext,
        mut result: SearchResult,
        approved_refs: &BTreeSet<&str>,
        expires: Instant,
    ) -> Option<evertrace_domain::query::GroundedEvidenceView> {
        result
            .candidates
            .retain(|candidate| approved_refs.contains(candidate.candidate_id.as_str()));
        if result.candidates.is_empty() {
            return None;
        }
        // Unreturned references did not pass the final output review.
        result.omitted_refs.clear();
        result.budget.hops_remaining = 0;
        result.budget.follow_ups_remaining = 0;
        Box::pin(self.finish_mcp_view(context, result, expires, None, None, &mut BTreeSet::new()))
            .await?
            .grounded_view
    }

    async fn scoped_revision_bridge<'q>(
        context: &'q SearchContext,
        snapshot: &SearchSnapshot,
        positions: &BTreeMap<String, TemporalPosition>,
        deadline: &RequestDeadline,
    ) -> Option<(
        &'q str,
        SourceInstanceId,
        SourceRevision,
        SourceRevision,
        u64,
    )> {
        use super::read_context::{
            SourceBridgeOperands, source_bridge_targets, source_replacement,
        };

        let targets = source_bridge_targets(&context.query_facets)?;
        let resolve = |id: evertrace_domain::ids::SourceObservationId| {
            if let TemporalPosition::Source {
                receipt,
                previous_revision,
                ..
            } = positions.get(&id.to_string())?
            {
                Some((receipt.as_ref(), previous_revision.as_ref()))
            } else {
                None
            }
        };
        let (left, left_parent) = resolve(targets[0].1)?;
        let (right, right_parent) = resolve(targets[1].1)?;
        let operands = SourceBridgeOperands::new([left, right], [left_parent, right_parent])?;
        let keys = operands
            .parents
            .into_iter()
            .flatten()
            .map(|revision| (operands.source.clone(), revision.clone()))
            .collect();
        let rows = deadline
            .run(snapshot.source_revision_rows(&keys))
            .await
            .ok()?
            .ok()??;
        let (endpoint, middle, parent, seq) =
            operands.find(|revision| source_replacement(operands.source, revision, rows.iter()))?;
        Some((
            targets[endpoint].0,
            operands.source.clone(),
            middle.clone(),
            parent.clone(),
            seq,
        ))
    }

    async fn finish_mcp_view(
        &self,
        context: &SearchContext,
        mut result: SearchResult,
        expires: Instant,
        mut access: Option<ScopedCandidateRead<'_>>,
        mut time: Option<(BTreeMap<String, TemporalPosition>, bool)>,
        sequence_nonmatches: &mut BTreeSet<String>,
    ) -> Option<HumanSearchPage> {
        if result.projection_frontier != result.authoritative_frontier
            || result.completeness == RetrievalCompleteness::Unknown
        {
            return None;
        }
        let started = Instant::now();
        let latency = expires
            .checked_duration_since(started)?
            .as_micros()
            .try_into()
            .ok()?;
        let deadline = RequestDeadline::new(started, latency);
        let mut snapshot = deadline
            .run(
                self.index
                    .snapshot_after_validated_frontier(result.projection_frontier),
            )
            .await
            .ok()?
            .ok()?;
        if snapshot.frontier() != result.projection_frontier
            || snapshot.authoritative_frontier() != result.authoritative_frontier
        {
            return None;
        }
        let mut revision_bridge = None;
        if let Some((positions, true)) = &mut time
            && requested_ordering(&context.query_facets.temporal_qualifiers)
                == Some(TemporalOrdering::Supersession)
        {
            let revisions = positions
                .values()
                .filter_map(|position| match position {
                    TemporalPosition::Source { receipt, .. } => Some((
                        receipt.source_instance_id.clone(),
                        receipt.source_revision.clone(),
                    )),
                    _ => None,
                })
                .collect();
            let rows = deadline
                .run(snapshot.source_revision_rows(&revisions))
                .await
                .ok()?
                .ok()??;
            for position in positions.values_mut() {
                if let TemporalPosition::Source {
                    receipt,
                    previous_revision,
                    revision_order,
                    ..
                } = position
                {
                    *previous_revision =
                        super::read_context::source_predecessor(receipt, rows.iter());
                    *revision_order = Some(evertrace_domain::query::RevisionOrderPosition {
                        anchor: receipt.source_observation_id.to_string(),
                        sequence: 0,
                    });
                }
            }
            if let Some(scoped) = access.take()
                && result.degraded_reasons.is_empty()
                && context.protected_facets.is_empty()
                && let Some((endpoint, source, middle, parent, seq)) =
                    Self::scoped_revision_bridge(context, &snapshot, positions, &deadline).await
            {
                // Authorization uses the writer's metadata readers; release our pin before awaiting it.
                let frontier = snapshot.frontier();
                drop(snapshot);
                let read = scoped.access;
                let (cas_dir, archive_budget) = scoped.archive;
                let witnesses = async {
                    let ids = read
                        .writer
                        .search_revision_witness_refs(
                            frontier,
                            source.clone(),
                            middle.clone(),
                            seq,
                            read.deadline,
                        )
                        .await
                        .ok()??;
                    if ids.len() > scoped.checks_remaining {
                        return None;
                    }
                    let mut proved = BTreeMap::new();
                    let mut missing_archive = false;
                    for id in ids {
                        let reference = id.to_string();
                        let receipt = match read
                            .checked_source_receipt(
                                &reference,
                                Some((cas_dir, &mut *archive_budget)),
                            )
                            .await
                        {
                            Ok(receipt) => receipt,
                            Err(ErrorCode::Untrusted) => continue,
                            Err(ErrorCode::NotFound) => {
                                missing_archive = true;
                                continue;
                            }
                            Err(_) => return None,
                        };
                        if receipt.source_instance_id != source || receipt.source_revision != middle
                        {
                            return None;
                        }
                        proved.insert(
                            reference.clone(),
                            TemporalPosition::Source {
                                receipt,
                                coverage_complete: false,
                                previous_revision: Some(parent.clone()),
                                revision_order: Some(
                                    evertrace_domain::query::RevisionOrderPosition {
                                        anchor: reference,
                                        sequence: 0,
                                    },
                                ),
                            },
                        );
                    }
                    Some((proved, missing_archive))
                };
                // Keep the nested archive/access future off the daemon worker's stack.
                if let Ok(Some((proved, missing_archive))) = deadline.run(Box::pin(witnesses)).await
                {
                    if !proved.is_empty() {
                        revision_bridge = Some((endpoint, proved.keys().cloned().collect()));
                        positions.extend(proved);
                    } else if missing_archive {
                        result
                            .degraded_reasons
                            .insert("search_relation_source_unavailable".into());
                    }
                }
                snapshot = deadline
                    .run(self.index.snapshot_after_validated_frontier(frontier))
                    .await
                    .ok()?
                    .ok()?;
                if snapshot.frontier() != frontier || snapshot.authoritative_frontier() != frontier
                {
                    return None;
                }
            }
        }
        let position = |reference: &str| time.as_ref()?.0.get(reference).cloned();
        let time_scope = time.as_ref().map(|(_, source_domain)| TemporalReadScope {
            revision_bridge: revision_bridge
                .as_ref()
                .map(|(endpoint, witnesses)| (*endpoint, witnesses)),
            frontier: result.authoritative_frontier,
            read: &position,
            readable_refs: None, // The object/evidence filter uses these same-frontier access grants.
            source_domain: *source_domain,
        });
        let time_scope = time_scope.as_ref();
        if time_scope.is_some_and(|scope| !scope.source_domain) {
            // Use the same pinned projection for candidate ranking and the final bounded answer.
            let mut selected = self
                .search_snapshot(
                    context.clone(),
                    false,
                    &snapshot,
                    &deadline,
                    false,
                    None,
                    time_scope,
                )
                .await
                .ok()?;
            selected.degraded_reasons.extend(result.degraded_reasons);
            result = selected;
        }
        let source_count = context.query_facets.count_unit() == Some(CountUnit::SourceObservation);
        let source_time =
            self.sequence_scope.is_some() || time_scope.is_some_and(|scope| scope.source_domain);
        let evidence = (source_count || source_time || result.budget.follow_ups_remaining > 0)
            .then(|| self.evidence_filter(context, false, time_scope))
            .flatten();
        let mut retrieval = super::retrieval::NativeRetrieval {
            context,
            result,
            objects: self.hard_filter(context, true, time_scope),
            evidence,
            deadline: &deadline,
            semantics: None,
            sequence_scope: self.sequence_scope.as_ref(),
            confirmed_nonmatches: sequence_nonmatches,
            time_scope,
            relation_sources: None,
            relation_read: None,
            count_nominated_sources: source_count,
            include_hit_window: false,
        };
        if source_count || source_time {
            let mode = if source_count {
                ExactEvidence::Counted
            } else {
                ExactEvidence::Ordered
            };
            retrieval
                .read_exact_evidence(&snapshot, &context.query_facets.target_anchors, mode)
                .await
                .ok()?;
        }
        let page = Box::pin(retrieval.finish(snapshot, access)).await.ok()?;
        page.validate().then_some(page)
    }

    pub async fn search_with_diagnostic_fts_failure(
        &self,
        context: SearchContext,
        _failure: DiagnosticFtsFailure,
    ) -> Result<SearchResult, SearchError> {
        self.search_inner(context, true).await
    }

    async fn search_inner(
        &self,
        context: SearchContext,
        force_fts_failure: bool,
    ) -> Result<SearchResult, SearchError> {
        let started = Instant::now();
        context.validate()?;
        if matches!(context.suppression, SuppressionSnapshot::Unavailable) {
            return Ok(SearchResult {
                layer: production_retrieval_layer(),
                projection_frontier: 0,
                authoritative_frontier: 0,
                candidates: Vec::new(),
                completeness: RetrievalCompleteness::Unknown,
                degraded_reasons: BTreeSet::from(["suppression_unavailable".into()]),
                omitted_refs: BTreeSet::new(),
                budget: context.budget,
            });
        }
        if let Some(reason) = super::unresolved_negation(&context.query_facets) {
            return Ok(SearchResult {
                layer: RetrievalLayer::A,
                projection_frontier: 0,
                authoritative_frontier: 0,
                candidates: Vec::new(),
                completeness: RetrievalCompleteness::Unknown,
                degraded_reasons: BTreeSet::from([reason.into()]),
                omitted_refs: BTreeSet::new(),
                budget: context.budget,
            });
        }
        let deadline = RequestDeadline::new(started, context.budget.latency_us_remaining);
        let snapshot = match deadline
            .run(async {
                if let Some(frontier) = self.validated_frontier {
                    self.index.snapshot_after_validated_frontier(frontier).await
                } else {
                    self.index.snapshot().await
                }
            })
            .await
        {
            Ok(Ok(snapshot)) => snapshot,
            Ok(Err(error)) => return Err(error.into()),
            Err(()) => {
                return Ok(deadline_result(
                    context,
                    "snapshot_deadline_exhausted",
                    0,
                    0,
                ));
            }
        };
        let snapshot = self.apply_canonical_sources(snapshot)?;
        let evidence = self
            .candidate_grants
            .as_ref()
            .filter(|grants| !grants.evidence_sources.is_empty())
            .and_then(|_| self.evidence_filter(&context, false, None));
        let Some(evidence) = evidence else {
            return self
                .search_snapshot(
                    context,
                    force_fts_failure,
                    &snapshot,
                    &deadline,
                    false,
                    None,
                    None,
                )
                .await;
        };
        let result = self
            .search_snapshot(
                context.clone(),
                force_fts_failure,
                &snapshot,
                &deadline,
                false,
                Some(&evidence),
                None,
            )
            .await?;
        if result.completeness == RetrievalCompleteness::Unknown {
            return Ok(result);
        }
        let mut retrieval = super::retrieval::NativeRetrieval {
            context: &context,
            result,
            objects: self.hard_filter(&context, true, None),
            evidence: Some(evidence),
            deadline: &deadline,
            semantics: self.semantics.as_deref(),
            sequence_scope: self.sequence_scope.as_ref(),
            confirmed_nonmatches: &mut BTreeSet::new(),
            time_scope: None,
            relation_sources: None,
            relation_read: None,
            count_nominated_sources: false,
            include_hit_window: false,
        };
        let has_unread_source = self.candidate_grants.as_ref().is_some_and(|grants| {
            grants.evidence_sources.iter().any(|id| {
                !retrieval.result.candidates.iter().any(|candidate| {
                    candidate.row_variant
                        == evertrace_domain::query::SearchCandidateVariant::EvidenceSurface
                        && &candidate.source_ref == id
                })
            })
        });
        if has_unread_source {
            retrieval
                .read_evidence(&snapshot, scoped_lexical_query(&context))
                .await?;
        }
        let unavailable = match deadline.run(snapshot.is_current()).await {
            Ok(Ok(true)) => None,
            Ok(Ok(false)) => Some("read_access_frontier_changed"),
            Ok(Err(_)) => Some("search_access_unavailable"),
            Err(()) => Some("search_deadline_exhausted"),
        };
        if let Some(reason) = unavailable {
            return Ok(deadline_result(
                context,
                reason,
                snapshot.frontier(),
                snapshot.authoritative_frontier(),
            ));
        }
        let mut result = retrieval.result;
        result.budget.latency_us_remaining = deadline.remaining().map_or(0, |remaining| {
            remaining.as_micros().try_into().unwrap_or(u64::MAX)
        });
        if result.completeness == RetrievalCompleteness::Complete
            && (!result.degraded_reasons.is_empty() || !result.omitted_refs.is_empty())
        {
            result.completeness = RetrievalCompleteness::Partial;
        }
        Ok(result)
    }

    async fn search_snapshot(
        &self,
        mut context: SearchContext,
        force_fts_failure: bool,
        snapshot: &evertrace_store::SearchSnapshot,
        deadline: &RequestDeadline,
        global_only: bool,
        anchor_evidence: Option<&SearchHardFilter>,
        time_scope: Option<&TemporalReadScope<'_>>,
    ) -> Result<SearchResult, SearchError> {
        let started = deadline.started;
        let mut changed_frontiers = BTreeSet::new();
        let frontiers = (snapshot.frontier(), snapshot.authoritative_frontier());
        if self
            .candidate_grants
            .as_ref()
            .is_some_and(|grants| grants.frontiers != frontiers)
            || self
                .readable_refs
                .as_ref()
                .is_some_and(|(frontier, _)| (*frontier, *frontier) != frontiers)
            || self
                .semantics
                .as_ref()
                .is_some_and(|value| value.frontier != snapshot.frontier())
        {
            changed_frontiers.insert("read_access_frontier_changed".into());
        }
        if context.query_facets.record_states.is_some()
            && self
                .state_selection
                .as_ref()
                .is_none_or(|selection| (selection.frontier, selection.frontier) != frontiers)
        {
            changed_frontiers.insert("search_state_selection_unavailable".into());
        }
        if self
            .canonical_sources
            .as_ref()
            .is_some_and(|(frontier, _)| {
                *frontier != snapshot.frontier() || *frontier != snapshot.authoritative_frontier()
            })
        {
            changed_frontiers.insert("canonical_source_frontier_changed".into());
        }
        if context.execution.as_ref().is_some_and(|execution| {
            execution.frontier != snapshot.frontier()
                || execution.frontier != snapshot.authoritative_frontier()
        }) {
            changed_frontiers.insert("execution_context_frontier_changed".into());
        }
        if context
            .query_facets
            .temporal_qualifiers
            .iter()
            .any(|qualifier| qualifier.source_sequence_ref().is_some())
            && self.sequence_scope.is_none()
        {
            changed_frontiers.insert("source_sequence_scope_unresolved".into());
        }
        if time_scope.is_some_and(|scope| scope.frontier != snapshot.frontier()) {
            changed_frontiers.insert("source_time_frontier_changed".into());
        }
        if !changed_frontiers.is_empty() {
            return Ok(SearchResult {
                layer: RetrievalLayer::A,
                projection_frontier: snapshot.frontier(),
                authoritative_frontier: snapshot.authoritative_frontier(),
                candidates: Vec::new(),
                completeness: RetrievalCompleteness::Unknown,
                degraded_reasons: changed_frontiers,
                omitted_refs: BTreeSet::new(),
                budget: context.budget,
            });
        }
        let closed_source_operands = self.readable_refs.is_some()
            && (exact_sequence_refs(&context).is_some()
                || super::exact_source_count_refs(
                    &context.raw_query,
                    &context.protected_query,
                    &context.query_facets,
                    &context.protected_facets,
                )
                .is_some());
        if closed_source_operands
            || self
                .sequence_scope
                .as_ref()
                .is_some_and(|scope| scope.source_prefix_ranges.is_some())
        {
            // The canonical prefix or exact evidence channel owns the operands.
            // Unrelated lexical or object candidates cannot answer these requests.
            return Ok(SearchResult {
                layer: RetrievalLayer::A,
                projection_frontier: frontiers.0,
                authoritative_frontier: frontiers.1,
                candidates: Vec::new(),
                completeness: RetrievalCompleteness::Complete,
                degraded_reasons: BTreeSet::new(),
                omitted_refs: BTreeSet::new(),
                budget: context.budget,
            });
        }
        let mut filter = self.hard_filter(&context, true, time_scope);
        filter.global_only = global_only;
        let exact_atom_only = self.candidate_grants.is_some()
            && (!context.query_facets.relation_requirements.is_empty()
                || context.query_facets.count_unit() == Some(CountUnit::ObjectRevision));
        if exact_atom_only {
            filter.object_kind = Some("atom_revision".into());
        }
        let human_window = self.readable_refs.is_some();
        let maximum = context.budget.candidates_remaining;
        let requested_limit = if human_window {
            maximum
        } else {
            candidate_limit(&context.query_facets, maximum)
        };
        let limit = usize::try_from(requested_limit).map_err(|_| SearchError::Unsupported)?;
        let fetch_limit = if limit >= 32 {
            limit
        } else {
            limit.saturating_mul(4).min(32)
        };
        let exact_time_operands = identifier_only_temporal_query(&context);
        let event_time = event_time_query(&context, time_scope);
        let include_object_context = !exact_time_operands && !event_time;
        let closed_relation = self.closed_relation_operands(&context);
        // The anchor lookup already selects every exact identifier of a closed path.
        let exact_identifiers =
            if self.exact_object_kind.is_some() || exact_time_operands || closed_relation {
                Vec::new()
            } else {
                exact_identifiers(&context)
            };
        let mut structured = Vec::new();
        let mut degraded_reasons = BTreeSet::new();
        let unverified_polarity = super::unverified_polarity(&context.query_facets);
        if unverified_polarity {
            degraded_reasons.insert("query_polarity_unverified".into());
        }
        if context.raw_query != context.protected_query {
            degraded_reasons.insert("query_redacted".into());
        }
        if !context.protected_facets.is_empty() {
            degraded_reasons.insert("protected_facet_unverifiable".into());
        }
        if let Some(selection) = &self.state_selection {
            degraded_reasons.extend(selection.degraded_reasons.iter().cloned());
        }
        let mut omitted_refs = BTreeSet::new();
        // Exact operands and event-time requests do not need inherited object context.
        if let Some(semantics) = &self.semantics
            && include_object_context
        {
            if semantics.incomplete {
                degraded_reasons.insert("normative_resolution_incomplete".into());
            }
            let references = semantics.active_references();
            if !references.is_empty() {
                let mut normative = filter.clone();
                normative.inherited_global_constraints =
                    semantics.inherited_global_constraints.clone();
                match deadline
                    .run(snapshot.structured(&references, &normative, 33))
                    .await
                {
                    Ok(Ok(mut rows)) => {
                        if rows.len() > 32 {
                            omitted_refs.extend(
                                rows[32..].iter().filter_map(|row| row.candidate_id.clone()),
                            );
                            rows.truncate(32);
                            degraded_reasons.insert("normative_candidate_budget_exhausted".into());
                        }
                        structured.extend(rows);
                    }
                    Ok(Err(_)) => {
                        degraded_reasons.insert("normative_channel_unavailable".into());
                    }
                    Err(()) => {
                        degraded_reasons.insert("normative_deadline_exhausted".into());
                    }
                }
            }
        }
        let primary_sources = self
            .recall_sources
            .union(&self.matched_sources)
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut source_rows = Vec::new();
        // A matching contract must not be displaced by its supporting Episodes
        // before fusion. Both groups share one 32-row window and one lookahead.
        for references in [
            primary_sources.iter().cloned().collect::<Vec<_>>(),
            self.matched_contexts
                .difference(&primary_sources)
                .cloned()
                .collect(),
        ] {
            if !include_object_context || source_rows.len() == 33 {
                break;
            }
            if references.is_empty() {
                continue;
            }
            match deadline
                .run(snapshot.structured(&references, &filter, 33 - source_rows.len()))
                .await
            {
                Ok(Ok(rows)) => source_rows.extend(rows),
                Ok(Err(_)) => {
                    degraded_reasons.insert("recall_source_channel_unavailable".into());
                }
                Err(()) => {
                    degraded_reasons.insert("recall_source_deadline_exhausted".into());
                }
            }
        }
        if source_rows.len() > 32 {
            omitted_refs.extend(
                source_rows[32..]
                    .iter()
                    .filter_map(|row| row.candidate_id.clone()),
            );
            source_rows.truncate(32);
            degraded_reasons.insert("recall_source_budget_exhausted".into());
        }
        structured.extend(source_rows);
        let targets = &context.query_facets.target_anchors;
        if !targets.is_empty() {
            for anchor_filter in std::iter::once(&filter).chain(anchor_evidence) {
                let ordered_sources = exact_time_operands && !anchor_filter.object_only;
                match deadline
                    .run(snapshot.structured(
                        targets,
                        anchor_filter,
                        32 + usize::from(ordered_sources),
                    ))
                    .await
                {
                    Ok(Ok(mut rows)) => {
                        if ordered_sources {
                            if rows.len() > 32 {
                                // A prefix cannot prove unique time operands.
                                degraded_reasons.insert("evidence_channel_budget_exhausted".into());
                                continue;
                            }
                            if super::retrieval::remove_ambiguous_temporal_operands(
                                &mut rows, targets,
                            ) {
                                degraded_reasons.insert("temporal_operand_ambiguous".into());
                            }
                        }
                        structured.extend(rows);
                    }
                    Ok(Err(_)) => {
                        degraded_reasons.insert("target_anchor_channel_unavailable".into());
                    }
                    Err(()) => {
                        degraded_reasons.insert("target_anchor_deadline_exhausted".into());
                    }
                }
            }
        }
        match deadline
            .run(snapshot.structured(&exact_identifiers, &filter, fetch_limit))
            .await
        {
            Ok(Ok(rows)) => structured.extend(rows),
            Ok(Err(error)) => return Err(error.into()),
            Err(()) => {
                return Ok(deadline_result(
                    context,
                    "structured_deadline_exhausted",
                    snapshot.frontier(),
                    snapshot.authoritative_frontier(),
                ));
            }
        }
        // Resolve each named source once before ranking against the lexical hits.
        if let Some(evidence) = anchor_evidence {
            let source_refs: Vec<_> = exact_identifiers
                .iter()
                .filter(|reference| super::source_target(reference) && !targets.contains(reference))
                .cloned()
                .collect();
            if !source_refs.is_empty() {
                match deadline
                    .run(snapshot.structured(&source_refs, evidence, fetch_limit))
                    .await
                {
                    Ok(Ok(rows)) => structured.extend(rows),
                    Ok(Err(_)) => {
                        degraded_reasons.insert("evidence_structured_unavailable".into());
                    }
                    Err(()) => {
                        degraded_reasons.insert("evidence_structured_deadline_exhausted".into());
                    }
                }
            }
        }
        if !self.exact_source_nonmatches.is_empty() {
            structured.retain(|row| {
                row.row_variant != "evidence_surface"
                    || [row.candidate_id.as_ref(), row.source_ref.as_ref()]
                        .into_iter()
                        .flatten()
                        .all(|id| !self.exact_source_nonmatches.contains(id))
            });
        }
        let fts_result = if event_time
            || exact_atom_only
            || self.exact_object_kind.is_some()
            || exact_query_reference(&context).is_some()
            || closed_relation
            || exact_time_operands
            || (human_window
                && super::closed_exact_anchors(&context.protected_query, &context.query_facets)
                    .is_some())
        {
            Ok(Vec::new())
        } else if force_fts_failure {
            Err(StoreError::LanceDb)
        } else {
            let lexical = human_window
                .then(|| native_lexical_filter(&context, &filter))
                .flatten();
            match deadline
                .run(snapshot.fts(
                    if self.candidate_grants.is_some() || human_window {
                        scoped_lexical_query(&context)
                    } else {
                        &context.protected_query
                    },
                    lexical.as_ref().unwrap_or(&filter),
                    fetch_limit + usize::from(human_window),
                ))
                .await
            {
                Ok(result) => result,
                Err(()) => {
                    context.budget.latency_us_remaining = 0;
                    degraded_reasons.insert("fts_deadline_exhausted".into());
                    Ok(Vec::new())
                }
            }
        };
        let fts = match fts_result {
            Ok(rows) => rows,
            Err(_) => {
                degraded_reasons.insert("fts_unavailable".into());
                Vec::new()
            }
        };
        let fts_ranks = fts
            .iter()
            .enumerate()
            .map(|(position, row)| (row.row_id.clone(), position))
            .collect::<BTreeMap<_, _>>();
        let mut rows = structured;
        rows.extend(fts);
        rows.sort();
        rows.dedup_by(|left, right| left.row_id == right.row_id);
        let exact_slots = context
            .query_facets
            .exact_identifiers
            .iter()
            .map(|id| (id.as_str(), !valid_target_reference(id)))
            .collect::<Vec<_>>();
        let query = primary_query(&context).trim();
        let mut ranked = Vec::with_capacity(rows.len());
        for row in &rows {
            let inherited = row.object_kind.as_deref() == Some("atom_revision")
                && row.currentness.as_deref() == Some("current")
                && row.task_id.is_none()
                && row.repository_id.is_none()
                && row.worktree_id.is_none()
                && row.candidate_id.as_ref().is_some_and(|id| {
                    self.semantics.as_ref().is_some_and(|semantics| {
                        semantics.inherited_global_constraints.contains(id)
                    })
                });
            if row.candidate_id.is_none()
                || !hard_compatible_with_inheritance(row, &context, time_scope, inherited)?
            {
                continue;
            }
            let exact = row.matches_reference(query)
                || exact_slots.iter().any(|(id, literal)| {
                    row.matches_reference(id) || (*literal && row.text.contains(*id))
                });
            let anchor_position = target_anchor_position(&context, row);
            let active = row
                .candidate_id
                .as_ref()
                .and_then(|id| self.semantics.as_ref()?.states.get(id))
                == Some(&evertrace_domain::semantic::SemanticResolution::Normative(
                    evertrace_domain::semantic::NormativeResolutionState::Active,
                ));
            let recall = row.candidate_id.as_ref().is_some_and(|id| {
                self.recall_sources.contains(id) || self.matched_sources.contains(id)
            });
            let rank = if active {
                (0, 0)
            } else if recall {
                (0, 1)
            } else if row
                .candidate_id
                .as_ref()
                .is_some_and(|id| self.matched_contexts.contains(id))
            {
                (0, 2)
            } else if let Some(position) = anchor_position {
                (1, position)
            } else if exact {
                (2, 0)
            } else if let Some(position) = fts_ranks.get(&row.row_id) {
                (3, *position)
            } else {
                continue;
            };
            ranked.push((rank, row, exact));
        }
        ranked.sort_by(|(left_rank, left, _), (right_rank, right, _)| {
            left_rank
                .cmp(right_rank)
                .then_with(|| left.candidate_id.cmp(&right.candidate_id))
        });
        let mut selected =
            BTreeMap::<String, ((u8, usize), SearchCandidate, &SearchProjectionRow)>::new();
        for (row_index, (rank, row, explicit_exact)) in ranked.iter().enumerate() {
            let candidate_id = row.candidate_id.clone().ok_or(SearchError::Corrupt)?;
            let matched = self.matched_sources.contains(&candidate_id)
                || self.matched_contexts.contains(&candidate_id);
            let origin = match rank.0 {
                0 if rank.1 == 0 => "normative",
                0 if matched => "future_cue_match",
                0 => "recall_source",
                1 => "target_anchor",
                2 => "exact",
                _ => "fts",
            };
            let mut origins = BTreeSet::from([origin.to_owned()]);
            if self.recall_sources.contains(&candidate_id) {
                origins.insert("recall_source".into());
            }
            if matched {
                origins.insert("future_cue_match".into());
            }
            if rank.0 <= 1 && *explicit_exact {
                origins.insert("exact".into());
            }
            if *explicit_exact && row.row_variant == "evidence_surface" {
                origins.insert("evidence_exact".into());
            }
            if rank.0 == 0 && target_anchor_position(&context, row).is_some() {
                origins.insert("target_anchor".into());
            }
            if fts_ranks.contains_key(&row.row_id) {
                origins.insert("fts".into());
            }
            if let Some(entry) = selected.get_mut(&candidate_id) {
                entry.1.retrieval_origins.extend(origins);
                continue;
            }
            let temporal = time_scope
                .map(|scope| scope.position(row))
                .transpose()?
                .flatten();
            let source_time = temporal.as_ref().and_then(TemporalPosition::source);
            let validity_interval = temporal.as_ref().and_then(TemporalPosition::validity);
            let revision_order = temporal.as_ref().and_then(TemporalPosition::revision_order);
            let source_sequence = self
                .sequence_scope
                .as_ref()
                .map(|scope| scope.position(row))
                .transpose()?
                .flatten()
                .or_else(|| {
                    temporal
                        .as_ref()
                        .and_then(|position| position.sequence(&context.query_facets))
                });
            let time_bytes = temporal
                .as_ref()
                .map_or(0, TemporalPosition::wire_bytes)
                .saturating_add(
                    source_sequence
                        .as_ref()
                        .map_or(0, |position| position.wire_bytes()),
                );
            if context
                .budget
                .consume_candidate_text(row.text.len().saturating_add(time_bytes))
                .is_err()
            {
                omitted_refs.extend(
                    ranked[row_index..]
                        .iter()
                        .filter_map(|(_, value, _)| value.candidate_id.as_ref())
                        .filter(|id| !selected.contains_key(*id))
                        .cloned(),
                );
                break;
            }
            let row_variant = match row.row_variant.as_str() {
                "object" => evertrace_domain::query::SearchCandidateVariant::Object,
                "evidence_surface" => {
                    if row.retrieval_completeness != "complete" {
                        degraded_reasons.insert("source_retrieval_partial".into());
                    }
                    evertrace_domain::query::SearchCandidateVariant::EvidenceSurface
                }
                _ => return Err(SearchError::Corrupt),
            };
            let semantic_resolution = self
                .semantics
                .as_ref()
                .and_then(|value| value.states.get(&candidate_id))
                .copied();
            let candidate = SearchCandidate {
                source_sequence,
                source_time,
                validity_interval,
                revision_order,
                candidate_id: candidate_id.clone(),
                source_ref: row.source_ref.clone().unwrap_or_default(),
                row_variant,
                currentness: row
                    .currentness
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| SearchError::Corrupt)?,
                object_kind: row.object_kind.clone(),
                text: row.text.clone(),
                source_role: row.source_role.clone(),
                content_trust: row.content_trust.clone(),
                capture_completeness: row.capture_completeness.clone(),
                retrieval_origins: origins,
                instruction_authority: "none".into(),
                conflicted: semantic_resolution
                    == Some(evertrace_domain::semantic::SemanticResolution::Descriptive(
                        evertrace_domain::semantic::DescriptiveResolutionState::Disputed,
                    )),
                semantic_resolution,
            };
            selected.insert(candidate_id, (*rank, candidate, *row));
        }
        let mut candidates = selected.into_values().collect::<Vec<_>>();
        if context.unverified_hard_constraint() {
            candidates.retain(|(_, candidate, _)| super::resolution::active_rule(candidate));
            omitted_refs.retain(|reference| {
                self.semantics.as_ref().is_some_and(|semantics| {
                    semantics.states.get(reference)
                        == Some(&evertrace_domain::semantic::SemanticResolution::Normative(
                            evertrace_domain::semantic::NormativeResolutionState::Active,
                        ))
                })
            });
        }
        candidates.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.candidate_id.cmp(&right.1.candidate_id))
        });
        if candidates.len() > limit {
            omitted_refs.extend(
                candidates[limit..]
                    .iter()
                    .map(|(_, candidate, _)| candidate.candidate_id.clone()),
            );
            candidates.truncate(limit);
        }
        let conflicted = mark_conservative_conflicts(&mut candidates, &context)
            || candidates
                .iter()
                .any(|(_, candidate, _)| candidate.conflicted);
        let temporal_partial =
            temporal_is_partial(&candidates, &context, time_scope, &mut degraded_reasons);
        let mut completeness = if conflicted {
            RetrievalCompleteness::Conflicted
        } else if temporal_partial
            || unverified_polarity
            || context.query_facets.parse_status != FacetParseStatus::Complete
            || context.raw_query != context.protected_query
            || !context.protected_facets.is_empty()
        {
            RetrievalCompleteness::Partial
        } else {
            RetrievalCompleteness::Complete
        };
        if snapshot.frontier() < snapshot.authoritative_frontier() {
            degraded_reasons.insert("search_projection_stale".into());
            if completeness == RetrievalCompleteness::Complete {
                completeness = RetrievalCompleteness::Partial;
            }
        }
        let elapsed = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        if context.budget.consume_latency(elapsed).is_err() {
            context.budget.latency_us_remaining = 0;
            degraded_reasons.insert("latency_budget_exhausted".into());
        }
        Ok(SearchResult {
            layer: RetrievalLayer::A,
            projection_frontier: snapshot.frontier(),
            authoritative_frontier: snapshot.authoritative_frontier(),
            candidates: candidates
                .into_iter()
                .map(|(_, candidate, _)| candidate)
                .collect(),
            completeness,
            degraded_reasons,
            omitted_refs,
            budget: context.budget,
        })
    }
}

pub(super) fn candidate_limit(facets: &QueryFacetSet, maximum: u32) -> u32 {
    // Mechanical operators derive from the bounded candidate set, not display pagination.
    if facets.count_unit().is_some()
        || matches!(
            facets.answer_shape,
            Some(AnswerShape::Latest | AnswerShape::TemporalComparison)
        )
    {
        return maximum;
    }
    facets
        .quantity_constraints
        .iter()
        .filter_map(|constraint| match constraint {
            QuantityConstraint::ResultLimit { limit } => Some(*limit),
            QuantityConstraint::DistinctCount { .. } => None,
        })
        .min()
        .unwrap_or(maximum)
        .min(maximum)
}

fn target_anchor_position(context: &SearchContext, row: &SearchProjectionRow) -> Option<usize> {
    context
        .query_facets
        .target_anchors
        .iter()
        .position(|id| row.matches_reference(id))
}

// The reserved suffix is syntax only when it agrees with the authoritative request-local facets.
fn protected_search_filters(
    context: &SearchContext,
) -> Option<(&str, super::ExplicitSearchFilters)> {
    use evertrace_domain::query::StatementRole;

    let (query, filters) = super::explicit_search_filters(&context.protected_query).ok()?;
    let filters = filters?;
    let facets = &context.query_facets;
    // An enclosing repository filter can have a narrower effective worktree boundary.
    let scope_matches = filters.scope == facets.scope_boundary
        || matches!(
            (filters.scope, facets.scope_boundary),
            (
                Some(ScopeBoundary::Repository { repository_id }),
                Some(ScopeBoundary::Worktree { worktree_id })
            ) if context.repository_id == Some(repository_id) && context.worktree_id == Some(worktree_id)
        );
    (filters.source == facets.source_boundary
        && filters.capture_completeness == facets.capture_completeness
        && scope_matches
        && filters.statement.unwrap_or(StatementRole::Unknown) == facets.statement_role
        && filters
            .lifecycle
            .is_none_or(|state| state == facets.lifecycle_boundary))
    .then_some((query, filters))
}

fn primary_query(context: &SearchContext) -> &str {
    protected_search_filters(context).map_or(context.protected_query.as_str(), |(query, _)| query)
}

fn validity_query(context: &SearchContext) -> bool {
    matches!(context.query_facets.temporal_qualifiers.as_slice(), [qualifier] if qualifier.is_validity())
}

fn event_time_query(context: &SearchContext, scope: Option<&TemporalReadScope<'_>>) -> bool {
    // A validated source-time read is distinct from the projection-only history lookup.
    scope.is_some_and(|scope| scope.source_domain)
        && matches!(context.query_facets.temporal_qualifiers.as_slice(), [qualifier] if qualifier.is_event_time())
}

fn allows_raw_sources(context: &SearchContext) -> bool {
    if !context.query_facets.permits_evidence_surfaces()
        || context.query_facets.record_states.is_some()
        || validity_query(context)
    {
        return false;
    }
    match context.query_facets.lifecycle_boundary {
        LifecycleBoundary::Any => true,
        LifecycleBoundary::Terminal => false,
        // The implicit active default keeps the raw evidence channel. A requested
        // object state cannot be proved by a source snippet with no lifecycle.
        LifecycleBoundary::Active => {
            protected_search_filters(context).is_none_or(|(_, filters)| filters.lifecycle.is_none())
        }
    }
}

pub(super) fn scoped_lexical_query(context: &SearchContext) -> &str {
    let text = exact_slot_primary(context);
    if context.query_facets.answer_shape == Some(AnswerShape::EntityList)
        && let Some(topic) = super::entity_list_topic(text)
    {
        return topic;
    }
    text
}

/// Apply answer literals before taking lexical top-k, but never to exact or mandatory lookups.
pub(super) fn native_lexical_filter(
    context: &SearchContext,
    filter: &SearchHardFilter,
) -> Option<SearchHardFilter> {
    let literals =
        super::lexical_answer_literals(&context.query_facets, context.unverified_hard_constraint());
    if literals.is_empty() {
        return None;
    }
    let mut filter = filter.clone();
    filter.condition_literals.extend_from_slice(literals);
    Some(filter)
}

fn exact_slot_primary(context: &SearchContext) -> &str {
    let facets = &context.query_facets;
    let text = primary_query(context);
    // The protected IR must agree with the existing anchored exact-slot syntax.
    // An undeclared or redacted suffix stays ordinary lexical text.
    if context.budget.follow_ups_remaining != 0
        && context.protected_facets.is_empty()
        && let Some((primary, _)) = text.split_once(super::EXACT_SLOT_SEPARATOR)
        && super::explicit_exact_slots(text, &facets.target_anchors).is_some_and(|slots| {
            slots.len() == facets.exact_identifiers.len()
                && slots
                    .iter()
                    .all(|slot| facets.exact_identifiers.contains(slot))
        })
    {
        primary.trim()
    } else {
        text
    }
}

pub(crate) fn exact_query_reference(context: &SearchContext) -> Option<&str> {
    let reference = primary_query(context).trim();
    // A matching sequence anchor binds the source domain, not an implicit answer operand.
    (valid_target_reference(reference)
        && !context
            .query_facets
            .temporal_qualifiers
            .iter()
            .filter_map(TemporalQualifier::source_sequence_ref)
            .any(|anchor| anchor.to_string() == reference))
    .then_some(reference)
}

pub(super) fn exact_sequence_refs(context: &SearchContext) -> Option<&[String]> {
    super::exact_source_sequence_refs(
        &context.raw_query,
        &context.protected_query,
        &context.query_facets,
        &context.protected_facets,
    )
}

pub(super) fn identifier_only_temporal_query(context: &SearchContext) -> bool {
    super::nominated_time_refs(
        primary_query(context),
        &context.query_facets,
        &context.protected_facets,
    )
    .is_some()
}

fn exact_identifiers(context: &SearchContext) -> Vec<String> {
    let mut refs = context.query_facets.exact_identifiers.clone();
    refs.push(
        exact_query_reference(context)
            .unwrap_or_else(|| primary_query(context))
            .to_owned(),
    );
    refs.sort();
    refs.dedup();
    refs
}

pub(super) struct RequestDeadline {
    started: Instant,
    at: Instant,
}

impl RequestDeadline {
    fn new(started: Instant, latency_us: u64) -> Self {
        Self {
            started,
            at: started + Duration::from_micros(latency_us),
        }
    }

    pub(super) fn remaining(&self) -> Option<Duration> {
        self.at.checked_duration_since(Instant::now())
    }

    pub(super) async fn run<F: std::future::Future>(&self, future: F) -> Result<F::Output, ()> {
        let remaining = self
            .remaining()
            .filter(|value| !value.is_zero())
            .ok_or(())?;
        tokio::time::timeout(remaining, future)
            .await
            .map_err(|_| ())
    }
}

fn ungrounded(result: SearchResult) -> HumanSearchPage {
    HumanSearchPage {
        result,
        grounded_view: None,
        hit_window: None,
        hit_page: None,
    }
}

fn deadline_result(
    mut context: SearchContext,
    reason: &str,
    projection_frontier: u64,
    authoritative_frontier: u64,
) -> SearchResult {
    context.budget.latency_us_remaining = 0;
    SearchResult {
        layer: RetrievalLayer::A,
        projection_frontier,
        authoritative_frontier,
        candidates: Vec::new(),
        completeness: RetrievalCompleteness::Unknown,
        degraded_reasons: BTreeSet::from([reason.into()]),
        omitted_refs: BTreeSet::new(),
        budget: context.budget,
    }
}

pub struct DiagnosticFtsFailure {
    _diagnostic_only: (),
}

impl DiagnosticFtsFailure {
    pub const fn for_characterization() -> Self {
        Self {
            _diagnostic_only: (),
        }
    }
}

pub(crate) fn evidence_source_role(boundary: SourceBoundary) -> Option<(SourceRole, &'static str)> {
    Some(match boundary {
        SourceBoundary::User => (SourceRole::User, "user"),
        SourceBoundary::Assistant | SourceBoundary::AgentInferred => {
            (SourceRole::Assistant, "assistant")
        }
        SourceBoundary::Tool => (SourceRole::Tool, "tool"),
        SourceBoundary::Host => (SourceRole::Host, "host"),
        SourceBoundary::Imported => (SourceRole::Imported, "imported"),
        SourceBoundary::ProjectPolicy | SourceBoundary::ObjectiveEvidence => return None,
    })
}

fn capture_label(context: &SearchContext) -> Option<&'static str> {
    context
        .query_facets
        .capture_completeness
        .map(|state| match state {
            CaptureCompleteness::Complete => "complete",
            CaptureCompleteness::Partial => "partial",
            CaptureCompleteness::Opaque => "opaque",
        })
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
        // An objectively supported object does not identify which raw source role produced it.
        Some(boundary @ (SourceBoundary::Tool | SourceBoundary::Host)) => (
            evidence_source_role(boundary).map(|(_, label)| label.to_owned()),
            None,
        ),
    }
}

fn requires_current_objects(context: &SearchContext) -> bool {
    match context.query_facets.temporal_mode {
        TemporalMode::Current => true,
        TemporalMode::Any | TemporalMode::Unknown => {
            context.intent != evertrace_domain::query::SearchIntent::HistoryLookup
        }
        _ => false,
    }
}

pub(super) fn hard_compatible(
    row: &SearchProjectionRow,
    context: &SearchContext,
    time_scope: Option<&TemporalReadScope<'_>>,
) -> Result<bool, QueryError> {
    hard_compatible_with_inheritance(row, context, time_scope, false)
}

fn hard_compatible_with_inheritance(
    row: &SearchProjectionRow,
    context: &SearchContext,
    time_scope: Option<&TemporalReadScope<'_>>,
    inherited_global_constraint: bool,
) -> Result<bool, QueryError> {
    if let Some(hash) = row.suppression_ref_hash.as_deref()
        && context.suppression.suppresses(hash)?
    {
        return Ok(false);
    }
    let has_route = context.task_id.is_some()
        || context.repository_id.is_some()
        || context.worktree_id.is_some();
    let route_matches = context
        .task_id
        .is_some_and(|id| row.task_id.as_deref() == Some(id.to_string().as_str()))
        || context
            .repository_id
            .is_some_and(|id| row.repository_id.as_deref() == Some(id.to_string().as_str()))
        || context
            .worktree_id
            .is_some_and(|id| row.worktree_id.as_deref() == Some(id.to_string().as_str()));
    if !inherited_global_constraint && has_route && !route_matches
        || context
            .query_facets
            .object_kind
            .as_ref()
            .is_some_and(|kind| {
                if kind == SEARCH_EVIDENCE_SURFACE {
                    row.row_variant != SEARCH_EVIDENCE_SURFACE
                } else {
                    row.object_kind.as_ref() != Some(kind)
                }
            })
        || !source_compatible(row, context.query_facets.source_boundary)
        || capture_label(context)
            .is_some_and(|label| row.capture_completeness.as_deref() != Some(label))
        || row.row_variant == "evidence_surface" && !allows_raw_sources(context)
        || row.row_variant == "object"
            && requires_current_objects(context)
            && row.currentness.as_deref() != Some("current")
        || row.row_variant == "object"
            && match context.query_facets.lifecycle_boundary {
                LifecycleBoundary::Active => row.lifecycle.as_deref() != Some("active"),
                LifecycleBoundary::Terminal => row.lifecycle.as_deref() != Some("terminal"),
                LifecycleBoundary::Any => false,
            }
        || !inherited_global_constraint
            && context
                .query_facets
                .scope_boundary
                .is_some_and(|boundary| match boundary {
                    ScopeBoundary::Task { task_id } => {
                        row.task_id.as_deref() != Some(task_id.to_string().as_str())
                    }
                    ScopeBoundary::Repository { repository_id } => {
                        row.repository_id.as_deref() != Some(repository_id.to_string().as_str())
                    }
                    ScopeBoundary::Worktree { worktree_id } => {
                        row.worktree_id.as_deref() != Some(worktree_id.to_string().as_str())
                    }
                })
        || context
            .query_facets
            .explicit_exclusions
            .iter()
            .any(|value| {
                row.candidate_id.as_deref() == Some(value)
                    || row.source_ref.as_deref() == Some(value)
                    || row.text.contains(value)
            })
        || !temporal_compatible(row, context, time_scope)?
        || context
            .suppression
            .suppresses(row.candidate_id.as_deref().unwrap_or_default())?
        || context
            .suppression
            .suppresses(row.source_ref.as_deref().unwrap_or_default())?
    {
        return Ok(false);
    }
    Ok(true)
}

fn source_compatible(row: &SearchProjectionRow, boundary: Option<SourceBoundary>) -> bool {
    match row.row_variant.as_str() {
        "evidence_surface" => boundary.is_none_or(|boundary| {
            evidence_source_role(boundary)
                .is_some_and(|(_, label)| row.source_role.as_deref() == Some(label))
        }),
        "object" => {
            let (role, authority) = source_filter(boundary);
            role.is_none_or(|value| row.source_role.as_ref() == Some(&value))
                && authority.is_none_or(|value| row.authority.as_ref() == Some(&value))
        }
        _ => false,
    }
}

pub(super) fn temporal_is_partial(
    candidates: &[((u8, usize), SearchCandidate, &SearchProjectionRow)],
    context: &SearchContext,
    time_scope: Option<&TemporalReadScope<'_>>,
    degraded: &mut BTreeSet<String>,
) -> bool {
    let required_domain = match context.query_facets.temporal_qualifiers.as_slice() {
        [] => return false,
        [TemporalQualifier::OrderBy { .. }] => return false,
        [qualifier] if qualifier.is_event_time() || qualifier.is_validity() => "event_time",
        // The caller has already pinned a canonical source revision and its
        // readable references. Event timestamps do not invalidate its sequence.
        [qualifier] if qualifier.source_sequence_ref().is_some() => return false,
        _ => {
            degraded.insert("temporal_qualifier_unknown".into());
            return true;
        }
    };
    if time_scope.is_some() {
        let partial = candidates.iter().any(|(_, candidate, _)| {
            candidate
                .temporal_match(&context.query_facets.temporal_qualifiers)
                .is_none()
        });
        if partial {
            degraded.insert(
                super::temporal_provenance_gap(&context.query_facets.temporal_qualifiers).into(),
            );
        }
        return partial;
    }
    if candidates.is_empty()
        || candidates
            .iter()
            .any(|(_, _, row)| row.time_domain != required_domain)
    {
        degraded.insert("temporal_domain_incomplete".into());
    } else {
        // An indexed scalar/domain does not attest clock origin or uncertainty.
        degraded.insert("event_clock_provenance_unverified".into());
    }
    true
}

fn temporal_compatible(
    row: &SearchProjectionRow,
    context: &SearchContext,
    time_scope: Option<&TemporalReadScope<'_>>,
) -> Result<bool, QueryError> {
    if validity_query(context) && row.object_kind.as_deref() != Some("atom_revision")
        || event_time_query(context, time_scope) && row.row_variant == "object"
    {
        return Ok(false);
    }
    if row.row_variant == "object"
        && context
            .query_facets
            .temporal_qualifiers
            .iter()
            .any(|qualifier| qualifier.source_sequence_ref().is_some())
    {
        return time_scope.map_or(Ok(false), |scope| {
            scope
                .position(row)
                .map_err(|_| QueryError::Invalid)
                .map(|position| position.is_some_and(|position| position.contextual()))
        });
    }
    if let Some(scope) = time_scope
        && matches!(
            context.query_facets.temporal_qualifiers.as_slice(),
            [qualifier] if qualifier.is_event_time() || qualifier.is_validity()
        )
    {
        return Ok(scope
            .position(row)
            .map_err(|_| QueryError::Invalid)?
            .is_none_or(|position| {
                position.matches(&context.query_facets.temporal_qualifiers) != Some(false)
                    || position.contextual()
                    || target_anchor_position(context, row).is_some()
            }));
    }
    Ok(match context.query_facets.temporal_qualifiers.as_slice() {
        [] | [TemporalQualifier::OrderBy { .. }] => true,
        [TemporalQualifier::EventTimeAsOf { at_us }] => {
            row.time_domain == "event_time" && row.event_time_us <= *at_us
        }
        [TemporalQualifier::EventTimeInterval { start_us, end_us }] => {
            row.time_domain == "event_time"
                && row.event_time_us >= *start_us
                && row.event_time_us < *end_us
        }
        [qualifier] if qualifier.source_sequence_ref().is_some() => {
            row.row_variant == "evidence_surface"
                && qualifier.matches_sequence(row.source_sequence) == Some(true)
        }
        _ => false,
    })
}

fn mark_conservative_conflicts(
    candidates: &mut [((u8, usize), SearchCandidate, &SearchProjectionRow)],
    context: &SearchContext,
) -> bool {
    let mut conflicted = false;
    // A stable reference identifies an object, not a claim made by text that cites it.
    for identifier in context
        .query_facets
        .exact_identifiers
        .iter()
        .filter(|id| !valid_target_reference(id))
    {
        let matching = candidates
            .iter()
            .enumerate()
            .filter(|(_, (_, candidate, _))| candidate.text.contains(identifier))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matching.len() > 1 {
            let texts = matching
                .iter()
                .map(|index| candidates[*index].1.text.as_str())
                .collect::<BTreeSet<_>>();
            let refs = matching
                .iter()
                .map(|index| candidates[*index].1.source_ref.as_str())
                .collect::<BTreeSet<_>>();
            if texts.len() > 1 && refs.len() > 1 {
                conflicted = true;
                for index in matching {
                    candidates[index].1.conflicted = true;
                }
            }
        }
    }
    conflicted
}
#[derive(Debug, Error)]
pub enum SearchError {
    #[error("query contract failed")]
    Query(#[from] QueryError),
    #[error("search store failed")]
    Store(#[from] StoreError),
    #[error("search projection is corrupt")]
    Corrupt,
    #[error("unsupported retrieval operation")]
    Unsupported,
}
