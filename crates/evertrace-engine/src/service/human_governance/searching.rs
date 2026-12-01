use super::*;
use crate::repository::RepositoryReadAuthority;
use evertrace_domain::{
    evidence::{EvidenceSurface, SourceObservation, SourceRole},
    query::*,
    semantic::{ConstraintTruth, NormativeResolutionState, SemanticResolution},
};
use evertrace_store::search::RelationDirection;

use crate::search::read_context::{
    ATTEMPT_RUN_RELATION, LINEAGE_RELATIONS, LineageQuery, OperationRead, RUN_RESULT_RELATION,
    RelationArchiveBudget, RelationRead, ScopedWorkRead, SearchAssignments, SearchReadAccess,
    check_relation_archive, check_research_archive, current_operation_binding,
    current_search_revision, current_workstream_episode, global_support_path,
    operation_binding_read, recorded_native_partial_result, recorded_operation_correlation,
    repository_operation_read, search_observation_access, support_observation_roots,
    support_snapshot_dependencies,
};

use crate::search::{
    BINDING_EFFECT_RELATION, EPISODE_ATTEMPT_RELATION, OPERATION_EFFECT_RELATION, ResearchRelation,
    SearchStateSelection, TASK_WORKSTREAM_RELATION, WORKSTREAM_EPISODE_RELATION, WorkRelation,
    closed_exact_anchors, source_target_observation,
};

const SEARCH_HIT_ORDER_REVISION: u32 = 67;
const NATIVE_SEARCH_CANDIDATES: u32 = 32;

fn lexical_surface_role(raw: &str, observation: &str) -> Option<SourceRole> {
    // A role-only predicate does not need the protected text or a second copy of the surface.
    #[derive(serde::Deserialize)]
    #[serde(tag = "kind", content = "value", rename_all = "snake_case")]
    enum SurfaceRole<'a> {
        EvidenceSurfaceRecorded {
            source_observation_revision_ref: &'a str,
            source_role: SourceRole,
        },
    }
    let SurfaceRole::EvidenceSurfaceRecorded {
        source_observation_revision_ref,
        source_role,
    } = serde_json::from_str(raw).ok()?;
    (source_observation_revision_ref == observation).then_some(source_role)
}

fn lineage_anchor(
    selection: MemoryScopeSelection,
    repository: Option<RepositoryId>,
    facets: &QueryFacetSet,
    index: &export::SearchReadIndex<'_>,
) -> Option<LineageQuery> {
    let repository = repository?;
    let worktree = match selection {
        MemoryScopeSelection::Worktree { worktree_id } => Some(worktree_id),
        MemoryScopeSelection::Repository { .. } => None,
        _ => return None,
    };
    let [anchor] = facets.target_anchors.as_slice() else {
        return None;
    };
    let requested = LINEAGE_RELATIONS.map(|kind| {
        facets
            .relation_requirements
            .iter()
            .any(|value| value == kind)
    });
    if !requested.into_iter().any(|value| value)
        || !facets.temporal_qualifiers.is_empty()
        || !matches!(
            facets.temporal_mode,
            TemporalMode::Current | TemporalMode::Any
        )
    {
        return None;
    }
    let exact = parse_transition_revision(anchor);
    let id = exact.map(|(id, _)| id).or_else(|| anchor.parse().ok())?;
    let (head, _) = index
        .get(id.to_string().as_str())?
        .iter()
        .filter_map(|row| {
            let reference = row.current_revision_id.as_deref()?;
            let (key, version) = parse_transition_revision(reference)?;
            (key == id && row.object_kind.as_deref() == Some("worktree_transition"))
                .then_some((reference, version))
        })
        .max_by_key(|(_, version)| *version)?;
    let revision = if exact.is_some() { anchor } else { head };
    let current = head == revision;
    if facets.temporal_mode == TemporalMode::Current && !current {
        return None;
    }
    Some(LineageQuery {
        repository,
        worktree,
        revision: revision.to_owned(),
        current,
        requested,
        verification: facets
            .relation_requirements
            .iter()
            .any(|kind| kind == SNAPSHOT_VERIFICATION_RESULT),
        current_only: facets.temporal_mode == TemporalMode::Current,
    })
}

fn closed_exact_anchor<'a>(text: &str, facets: &'a QueryFacetSet) -> Option<&'a str> {
    let [anchor] = closed_exact_anchors(text, facets)? else {
        return None;
    };
    (facets.answer_shape == Some(AnswerShape::SourceSnippet)
        && facets.temporal_qualifiers.is_empty())
    .then_some(anchor)
}

fn support_anchor<'a>(
    selection: MemoryScopeSelection,
    text: &str,
    facets: &'a QueryFacetSet,
) -> Option<&'a str> {
    let anchor = closed_exact_anchor(text, facets)?;
    (selection == MemoryScopeSelection::All
        && anchor.parse::<RevisionId>().is_ok()
        && matches!(
            facets.temporal_mode,
            TemporalMode::Current | TemporalMode::Any
        )
        && facets
            .relation_requirements
            .iter()
            .any(|kind| kind == SUCCESSOR_SUPPORT_CONTRACT)
        && facets.relation_requirements.iter().all(|kind| {
            matches!(
                kind.as_str(),
                SUCCESSOR_SUPPORT_CONTRACT | SUPPORT_CONTRACT_EVIDENCE
            )
        }))
    .then_some(anchor)
}

fn closed_support_snapshot_anchor<'a>(
    selection: MemoryScopeSelection,
    (raw, text): (&str, &str),
    facets: &'a QueryFacetSet,
    protected: &BTreeSet<ProtectedFacet>,
) -> Option<&'a str> {
    (raw == text
        && protected.is_empty()
        && facets.polarity == Polarity::Positive
        && facets.scope_boundary.is_none()
        && facets.record_states.is_none())
    .then(|| support_anchor(selection, text, facets))
    .flatten()
}

#[derive(Clone, Copy)]
struct TaskRelation {
    task: evertrace_domain::ids::TaskId,
    workstream: Option<evertrace_domain::ids::WorkstreamId>,
}

impl TaskRelation {
    fn kinds(self) -> &'static [&'static str] {
        if self.workstream.is_some() {
            &[TASK_WORKSTREAM_RELATION, WORKSTREAM_EPISODE_RELATION]
        } else {
            &[TASK_WORKSTREAM_RELATION]
        }
    }

    fn from_query(
        selection: MemoryScopeSelection,
        text: &str,
        facets: &QueryFacetSet,
    ) -> Option<Self> {
        if facets.temporal_mode != TemporalMode::Current {
            return None;
        }
        let anchor = closed_exact_anchor(text, facets)?;
        let kinds = facets.relation_requirements.as_slice();
        if kinds == [TASK_WORKSTREAM_RELATION] {
            let task = anchor.parse().ok()?;
            if selection == MemoryScopeSelection::All
                || selection == (MemoryScopeSelection::Task { task_id: task })
            {
                return Some(Self {
                    task,
                    workstream: None,
                });
            }
        } else if let MemoryScopeSelection::Task { task_id } = selection
            && facets.polarity == Polarity::Positive
            && (kinds == [TASK_WORKSTREAM_RELATION, WORKSTREAM_EPISODE_RELATION]
                || kinds == [WORKSTREAM_EPISODE_RELATION, TASK_WORKSTREAM_RELATION])
        {
            return Some(Self {
                task: task_id,
                workstream: Some(anchor.parse().ok()?),
            });
        }
        None
    }
}

#[derive(Clone, Copy)]
enum ClosedWorkRelation {
    Task(TaskRelation),
    Relation(WorkRelation),
    ScopeEffectBinding(evertrace_domain::ids::ScopeEffectId),
    Support(RevisionId, bool),
    Transition {
        id: evertrace_domain::ids::WorktreeTransitionId,
        version: Option<u32>,
        requested: [bool; 2],
        verification: bool,
        current_only: bool,
    },
}

impl ClosedWorkRelation {
    fn from_query(
        selection: MemoryScopeSelection,
        text: &str,
        facets: &QueryFacetSet,
    ) -> Option<Self> {
        if facets.polarity != Polarity::Positive || facets.record_states.is_some() {
            return None;
        }
        if let Some(task) = TaskRelation::from_query(selection, text, facets) {
            return Some(Self::Task(task));
        }
        if let Some(effect) = scope_effect_binding_anchor(selection, text, facets) {
            return Some(Self::ScopeEffectBinding(effect));
        }
        let kinds = &facets.relation_requirements;
        let requested = LINEAGE_RELATIONS.map(|kind| kinds.iter().any(|value| value == kind));
        if matches!(
            selection,
            MemoryScopeSelection::Repository { .. } | MemoryScopeSelection::Worktree { .. }
        ) && matches!(
            facets.temporal_mode,
            TemporalMode::Current | TemporalMode::Any
        ) && requested.into_iter().any(|included| included)
            && kinds.iter().all(|kind| {
                LINEAGE_RELATIONS.contains(&kind.as_str()) || kind == SNAPSHOT_VERIFICATION_RESULT
            })
        {
            let anchor = closed_exact_anchor(text, facets)?;
            let (id, version) = parse_transition_revision(anchor)
                .map(|(id, version)| (id, Some(version)))
                .or_else(|| anchor.parse().ok().map(|id| (id, None)))?;
            return Some(Self::Transition {
                id,
                version,
                requested,
                verification: kinds
                    .iter()
                    .any(|kind| kind == SNAPSHOT_VERIFICATION_RESULT),
                current_only: facets.temporal_mode == TemporalMode::Current,
            });
        }
        Self::bounded(scoped_work_anchor(selection, text, facets)?)
    }

    fn bounded(relation: WorkRelation) -> Option<Self> {
        matches!(
            relation,
            WorkRelation::Research(_)
                | WorkRelation::OperationEffects(..)
                | WorkRelation::OperationBinding(_)
                | WorkRelation::SnapshotVerification { .. }
                | WorkRelation::WorkstreamEpisode(_)
                | WorkRelation::EpisodeAttempt(_)
                | WorkRelation::WorkstreamAttempt(_)
                | WorkRelation::ProcedureUsage(..)
        )
        .then_some(Self::Relation(relation))
    }

    fn kinds(self) -> &'static [&'static str] {
        match self {
            Self::Task(relation) => relation.kinds(),
            Self::Relation(relation) => relation.kinds(),
            Self::ScopeEffectBinding(_) => &[BINDING_EFFECT_RELATION],
            Self::Support(..) | Self::Transition { .. } => &[],
        }
    }
}

enum ScopedSearchPlan<'a> {
    Relation(WorkRelation),
    Task(TaskRelation),
    ScopeEffectBinding(evertrace_domain::ids::ScopeEffectId),
    NamedResearch {
        runs: Vec<(RevisionId, bool)>,
        results: Vec<(RevisionId, bool)>,
        ordinary: Vec<&'a ObjectRow>,
        require_source_archive: bool,
    },
}

impl ScopedSearchPlan<'_> {
    fn kinds(&self) -> &'static [&'static str] {
        match self {
            Self::Relation(relation) => relation.kinds(),
            Self::Task(relation) => relation.kinds(),
            Self::ScopeEffectBinding(_) => &[BINDING_EFFECT_RELATION],
            Self::NamedResearch { .. } => &[],
        }
    }
}

fn named_search_object<'a>(
    anchor: &str,
    mode: TemporalMode,
    index: &export::SearchReadIndex<'a>,
) -> Option<(&'a ObjectRow, bool)> {
    let alias = (anchor.parse::<RevisionId>().is_err())
        .then(|| current_search_revision(index, anchor))
        .flatten();
    let revision = alias.unwrap_or(anchor);
    let mut rows = index.get(revision)?.iter().copied().filter(|row| {
        row.row_class == Some(ObjectRowClass::Object)
            && row
                .object_kind
                .as_deref()
                .is_some_and(is_searchable_object_kind)
            && row.current_revision_id.as_deref() == Some(revision)
    });
    let row = rows.next()?;
    rows.next()
        .is_none()
        .then_some((row, alias.is_some() || mode == TemporalMode::Current))
}

fn named_research_plan<'a>(
    anchors: &[String],
    facets: &QueryFacetSet,
    index: &export::SearchReadIndex<'a>,
) -> Option<ScopedSearchPlan<'a>> {
    use evertrace_domain::{
        semantic::{EvidenceCompleteness, ResultScope},
        work::AttemptBindingStatus,
    };
    let requested_kind = facets.object_kind.as_deref();
    let allow_excerpts = matches!(
        facets.answer_shape,
        None | Some(AnswerShape::SourceSnippet | AnswerShape::EntityList)
    );
    // A time filter may cite a partial record as contrast without confirming its event time.
    let allow_partial = allow_excerpts
        || facets.answer_shape == Some(AnswerShape::Count)
        || (matches!(
            facets.answer_shape,
            Some(AnswerShape::Timeline | AnswerShape::Latest)
        ) && facets.temporal_mode.has_temporal_predicate()
            && matches!(facets.temporal_qualifiers.as_slice(), [q] if q.is_event_time()));
    let mut runs = Vec::new();
    let mut results = Vec::new();
    let mut recorded_partial = false;
    let mut ordinary = Vec::new();
    for anchor in anchors {
        if facets.permits_evidence_surfaces()
            && let Some(source) = source_target_observation(anchor)
        {
            if !allow_excerpts {
                return None; // Source counts and ordering keep their own operand contract.
            }
            let id = source.to_string();
            if let Some(rows) = index.get(id.as_str()) {
                let mut observations = rows.iter().copied().filter(|row| {
                    row.object_kind.as_deref() == Some("source_observation")
                        && row.object_id.as_deref() == Some(id.as_str())
                        && row.current_revision_id == row.object_id
                });
                if let Some(row) = observations.next()
                    && observations.next().is_none()
                {
                    ordinary.push(row);
                }
            }
            continue;
        }
        let Some((row, current_only)) = named_search_object(anchor, facets.temporal_mode, index)
        else {
            continue; // The original anchor stays in the facets as a named gap.
        };
        let kind = row.object_kind.as_deref();
        if requested_kind.is_some() && requested_kind != kind {
            continue;
        }
        if kind == Some("experiment_run")
            && let Ok(JournalPayload::ExperimentRunRecorded(run)) = decode_search_state(row)
            && run.attempt_binding_status == AttemptBindingStatus::Resolved
            && !run.source_receipt_refs.is_empty()
        {
            runs.push((run.revision_id, current_only));
        } else if kind == Some("result_evidence") {
            if let Ok(JournalPayload::ResultEvidenceRecorded(result)) = decode_search_state(row)
                && row.current_revision_id.as_deref()
                    == Some(result.revision_id.to_string().as_str())
            {
                let partial = recorded_native_partial_result(&result);
                recorded_partial |= partial;
                if (result.result_scope == ResultScope::Complete
                    && result.completeness == EvidenceCompleteness::Complete)
                    || (allow_partial && partial)
                {
                    results.push((result.revision_id, current_only));
                }
            }
        } else if requested_kind.is_none() && row.object_kind.as_deref() != Some("wiki_projection")
        {
            if facets.temporal_mode.has_temporal_predicate() {
                return None; // Leave non-Result time evidence to its existing reader.
            }
            ordinary.push(row);
        }
    }
    if facets.temporal_qualifiers.is_empty()
        && matches!(
            facets.answer_shape,
            Some(AnswerShape::Timeline | AnswerShape::Latest)
        )
        && !ordinary.is_empty()
    {
        return None; // Keep mixed default time queries on the general operand path.
    }
    if runs.is_empty()
        && results.is_empty()
        && !recorded_partial
        && (requested_kind.is_none() || anchors.iter().any(|id| index.contains_key(id.as_str())))
    {
        return None;
    }
    for operands in [&mut runs, &mut results] {
        operands.sort_unstable_by_key(|(revision, current_only)| (*revision, !current_only));
        operands.dedup_by_key(|(revision, _)| *revision);
    }
    ordinary.sort_unstable_by(|a, b| a.row_id.cmp(&b.row_id));
    ordinary.dedup_by(|a, b| a.row_id == b.row_id);
    Some(ScopedSearchPlan::NamedResearch {
        runs,
        results,
        ordinary,
        require_source_archive: matches!(facets.temporal_qualifiers.as_slice(), [q] if q.is_event_time()),
    })
}

fn result_query_anchors<'a>(text: &str, facets: &'a QueryFacetSet) -> Option<&'a [String]> {
    if facets.object_kind.as_deref() != Some("result_evidence")
        || facets.condition_literals.is_empty()
    {
        return closed_exact_anchors(text, facets);
    }
    let anchors = facets.target_anchors.as_slice();
    if anchors.is_empty()
        || anchors != facets.exact_identifiers
        || facets.parse_status != FacetParseStatus::Complete
        || facets.statement_role != StatementRole::Unknown
        || facets.source_boundary.is_some()
        || !facets.explicit_exclusions.is_empty()
    {
        return None;
    }
    // A closed Result query can append its explicit literals, but not unparsed prose.
    let literals = facets.condition_literals.iter().filter(|literal| {
        !anchors
            .iter()
            .any(|anchor| anchor.contains(literal.as_str()))
    });
    text.split_whitespace()
        .eq(anchors
            .iter()
            .map(String::as_str)
            .chain(literals.flat_map(|literal| literal.split_whitespace())))
        .then_some(anchors)
}

fn named_research_targets<'a>(
    text: &'a str,
    facets: &'a QueryFacetSet,
) -> Option<std::borrow::Cow<'a, [String]>> {
    let object_kind = facets.object_kind.as_deref();
    let uses_research_endpoints = match (facets.answer_shape, facets.temporal_qualifiers.as_slice())
    {
        (
            None
            | Some(
                AnswerShape::SourceSnippet
                | AnswerShape::EntityList
                | AnswerShape::Timeline
                | AnswerShape::Latest,
            ),
            [],
        ) => true,
        (Some(AnswerShape::Count), []) => facets.count_unit() == Some(CountUnit::ObjectRevision),
        (
            Some(AnswerShape::Timeline | AnswerShape::Latest | AnswerShape::TemporalComparison),
            [
                TemporalQualifier::OrderBy {
                    domain: TemporalOrdering::EventTime | TemporalOrdering::Supersession,
                },
            ],
        ) => true,
        (Some(AnswerShape::Count), [qualifier]) if qualifier.is_event_time() => {
            facets.count_unit() == Some(CountUnit::ObjectRevision)
        }
        (
            Some(
                AnswerShape::SourceSnippet
                | AnswerShape::EntityList
                | AnswerShape::Timeline
                | AnswerShape::Latest,
            ),
            [qualifier],
        ) => qualifier.is_event_time(),
        _ => false,
    };
    if !uses_research_endpoints
        || facets.polarity != Polarity::Positive
        || !facets.relation_requirements.is_empty()
        || object_kind.is_some_and(|kind| !matches!(kind, "result_evidence" | "experiment_run"))
    {
        return None;
    }
    if facets.temporal_mode != TemporalMode::Unknown
        && let Some(anchors) = result_query_anchors(text, facets)
    {
        return Some(std::borrow::Cow::Borrowed(anchors));
    }
    let text = text.trim();
    // A bare Result or Run ID can nominate an exact lookup without parsed facets.
    (matches!(facets.answer_shape, None | Some(AnswerShape::SourceSnippet))
        && facets.temporal_qualifiers.is_empty()
        && facets.parse_status != FacetParseStatus::Partial
        && facets.target_anchors.is_empty()
        && facets.exact_identifiers.is_empty()
        && facets.condition_literals.is_empty()
        && facets.explicit_exclusions.is_empty()
        && facets.source_boundary.is_none()
        && facets.statement_role == StatementRole::Unknown
        && (text.parse::<ResultEvidenceId>().is_ok()
            || text
                .parse::<evertrace_domain::ids::ExperimentRunId>()
                .is_ok()
            || text.parse::<RevisionId>().is_ok()))
    .then(|| std::borrow::Cow::Owned(vec![text.to_owned()]))
}

fn scoped_search_plan<'a>(
    selection: MemoryScopeSelection,
    text: &str,
    facets: &QueryFacetSet,
    index: &export::SearchReadIndex<'a>,
) -> Option<ScopedSearchPlan<'a>> {
    if let Some(anchors) = named_research_targets(text, facets)
        && let Some(plan) = named_research_plan(&anchors, facets, index)
    {
        return Some(plan);
    }
    if let Some(relation) = TaskRelation::from_query(selection, text, facets) {
        return Some(ScopedSearchPlan::Task(relation));
    }
    if let Some(effect) = scope_effect_binding_anchor(selection, text, facets) {
        return Some(ScopedSearchPlan::ScopeEffectBinding(effect));
    }
    scoped_work_anchor(selection, text, facets).map(ScopedSearchPlan::Relation)
}

fn scope_effect_binding_anchor(
    selection: MemoryScopeSelection,
    text: &str,
    facets: &QueryFacetSet,
) -> Option<evertrace_domain::ids::ScopeEffectId> {
    (facets.relation_requirements.as_slice() == [BINDING_EFFECT_RELATION]
        && facets.temporal_mode == TemporalMode::Current
        && facets.polarity == Polarity::Positive
        && matches!(
            selection,
            MemoryScopeSelection::Task { .. }
                | MemoryScopeSelection::Repository { .. }
                | MemoryScopeSelection::Worktree { .. }
        ))
    .then(|| closed_exact_anchor(text, facets)?.parse().ok())
    .flatten()
}

fn scope_effect_binding_path(mut proof: ScopedWorkRead, effect: &str) -> Option<ScopedWorkRead> {
    if !proof.path.covers(effect) && !proof.archive_gap {
        return None;
    }
    proof
        .path
        .edges
        .retain(|(_, to, kind)| to == effect && kind == BINDING_EFFECT_RELATION);
    let binding = match proof.path.edges.as_slice() {
        [] => {
            proof.path.missing.insert(BINDING_EFFECT_RELATION);
            None
        }
        [(binding, _, _)] => Some(binding.as_str()),
        _ => return None,
    };
    // The Operation proves the edge but is not an answer operand for this one-hop query.
    let selected = |id: &str| id == effect || binding == Some(id);
    proof
        .path
        .rows
        .retain(|row| row.candidate_id.as_deref().is_some_and(selected));
    proof
        .rows
        .retain(|row| row.current_revision_id.as_deref().is_some_and(selected));
    proof.path.missing.remove(OPERATION_EFFECT_RELATION);
    Some(proof)
}

fn scoped_work_anchor(
    selection: MemoryScopeSelection,
    text: &str,
    facets: &QueryFacetSet,
) -> Option<WorkRelation> {
    let kinds = facets.relation_requirements.as_slice();
    let physical_scope = matches!(
        selection,
        MemoryScopeSelection::Repository { .. } | MemoryScopeSelection::Worktree { .. }
    );
    let research_scope = physical_scope || matches!(selection, MemoryScopeSelection::Task { .. });
    let usage = kinds.first().map(String::as_str) == Some(PROCEDURE_USAGE_RELATION);
    let attempt_run = kinds == [ATTEMPT_RUN_RELATION];
    let attempt_result = kinds == [ATTEMPT_RUN_RELATION, RUN_RESULT_RELATION]
        || kinds == [RUN_RESULT_RELATION, ATTEMPT_RUN_RELATION];
    let recorded_run_result =
        kinds == [RUN_RESULT_RELATION] && facets.temporal_mode == TemporalMode::Any;
    if usage || attempt_run || attempt_result || recorded_run_result {
        let scoped = if usage {
            physical_scope
        } else {
            research_scope
        };
        if !scoped
            || crate::search::exact_anchor_text(text, facets).is_none()
            || !facets.temporal_qualifiers.is_empty()
            || facets.statement_role != StatementRole::Unknown
            || facets.answer_shape != Some(AnswerShape::SourceSnippet)
            || facets.polarity != Polarity::Positive
            || facets.source_boundary.is_some()
            || !facets.condition_literals.is_empty()
            || !facets.explicit_exclusions.is_empty()
        {
            return None;
        }
        if usage {
            return (facets.temporal_mode == TemporalMode::Any
                && facets.lifecycle_boundary == LifecycleBoundary::Any)
                .then(|| WorkRelation::procedure_usage(&facets.target_anchors).ok())
                .flatten()
                .filter(|relation| kinds == relation.kinds());
        }
        use LifecycleBoundary::Any;
        let relation = match (
            facets.target_anchors.as_slice(),
            facets.temporal_mode,
            facets.lifecycle_boundary,
        ) {
            ([attempt, run], TemporalMode::Current, Any) if attempt_run => {
                ResearchRelation::AttemptRun(attempt.parse().ok()?, run.parse().ok()?)
            }
            ([attempt, run], TemporalMode::Current, _) if attempt_result => {
                ResearchRelation::AttemptRunResult(attempt.parse().ok()?, run.parse().ok()?)
            }
            ([attempt, run], TemporalMode::Any, Any) if attempt_run => {
                ResearchRelation::RecordedAttemptRun(attempt.parse().ok()?, run.parse().ok()?)
            }
            ([run, result], TemporalMode::Any, Any) if recorded_run_result => {
                ResearchRelation::RecordedRunResult(run.parse().ok()?, result.parse().ok()?)
            }
            ([attempt, run, result], TemporalMode::Any, Any) if attempt_result => {
                ResearchRelation::RecordedAttemptRunResult(
                    attempt.parse().ok()?,
                    run.parse().ok()?,
                    result.parse().ok()?,
                )
            }
            // A single Attempt still uses the existing bounded multi-run research path.
            _ => return None,
        };
        return Some(WorkRelation::Research(relation));
    }
    let anchor = closed_exact_anchor(text, facets)?;
    if kinds == [SNAPSHOT_VERIFICATION_RESULT]
        && facets.polarity == Polarity::Positive
        && matches!(
            facets.temporal_mode,
            TemporalMode::Current | TemporalMode::Any
        )
        && facets.lifecycle_boundary == LifecycleBoundary::Any
        && matches!(
            selection,
            MemoryScopeSelection::Repository { .. } | MemoryScopeSelection::Worktree { .. }
        )
    {
        return Some(WorkRelation::SnapshotVerification {
            id: anchor.parse().ok()?,
            current_only: facets.temporal_mode == TemporalMode::Current,
        });
    }
    if kinds == [RUN_RESULT_RELATION]
        && facets.temporal_mode == TemporalMode::Current
        && facets.lifecycle_boundary == LifecycleBoundary::Any
        && facets.polarity == Polarity::Positive
        && research_scope
    {
        return Some(WorkRelation::Research(ResearchRelation::RunResult(
            anchor.parse().ok()?,
        )));
    }
    if kinds == [OPERATION_EFFECT_RELATION]
        && facets.polarity == Polarity::Positive
        && matches!(
            selection,
            MemoryScopeSelection::Repository { .. } | MemoryScopeSelection::Worktree { .. }
        )
    {
        return match (facets.temporal_mode, parse_operation_revision(anchor)) {
            (TemporalMode::Any | TemporalMode::Current, Some((id, version))) => {
                Some(WorkRelation::OperationEffects(
                    id,
                    Some(version),
                    facets.temporal_mode == TemporalMode::Current,
                ))
            }
            (TemporalMode::Current, None) => anchor
                .parse()
                .ok()
                .map(|id| WorkRelation::OperationEffects(id, None, true)),
            _ => None,
        };
    }
    if facets.temporal_mode != TemporalMode::Current {
        return None;
    }
    if (kinds == [OPERATION_EFFECT_RELATION, BINDING_EFFECT_RELATION]
        || kinds == [BINDING_EFFECT_RELATION, OPERATION_EFFECT_RELATION])
        && facets.polarity == Polarity::Positive
        && matches!(
            selection,
            MemoryScopeSelection::Task { .. }
                | MemoryScopeSelection::Repository { .. }
                | MemoryScopeSelection::Worktree { .. }
        )
    {
        return anchor.parse().ok().map(WorkRelation::OperationBinding);
    }
    if kinds == [WORKSTREAM_EPISODE_RELATION] && facets.polarity == Polarity::Positive {
        anchor.parse().ok().map(WorkRelation::WorkstreamEpisode)
    } else if kinds == [EPISODE_ATTEMPT_RELATION] {
        anchor.parse().ok().map(WorkRelation::EpisodeAttempt)
    } else if kinds == [WORKSTREAM_EPISODE_RELATION, EPISODE_ATTEMPT_RELATION]
        || kinds == [EPISODE_ATTEMPT_RELATION, WORKSTREAM_EPISODE_RELATION]
    {
        anchor.parse().ok().map(WorkRelation::WorkstreamAttempt)
    } else {
        None
    }
}

fn assignment_row_in_scope(row: &ObjectRow, selection: MemoryScopeSelection) -> bool {
    let matches = |actual: &Option<String>, id: &dyn std::fmt::Display| {
        actual.as_deref() == Some(&id.to_string())
    };
    match selection {
        MemoryScopeSelection::All => true,
        MemoryScopeSelection::Task { task_id } => matches(&row.task_id, &task_id),
        MemoryScopeSelection::Repository { repository_id } => {
            matches(&row.repository_id, &repository_id)
        }
        MemoryScopeSelection::Worktree { worktree_id } => matches(&row.worktree_id, &worktree_id),
        MemoryScopeSelection::Global | MemoryScopeSelection::Unassigned => false,
    }
}

fn research_anchor(
    selection: MemoryScopeSelection,
    text: &str,
    facets: &QueryFacetSet,
) -> Option<evertrace_domain::ids::AttemptId> {
    let anchor = closed_exact_anchor(text, facets)?;
    (matches!(
        selection,
        MemoryScopeSelection::Repository { .. } | MemoryScopeSelection::Worktree { .. }
    ) && facets.temporal_mode == TemporalMode::Current
        && (facets.relation_requirements.is_empty()
            || facets
                .relation_requirements
                .iter()
                .any(|kind| kind == ATTEMPT_RUN_RELATION))
        && facets
            .relation_requirements
            .iter()
            .all(|kind| matches!(kind.as_str(), ATTEMPT_RUN_RELATION | RUN_RESULT_RELATION)))
    .then(|| anchor.parse().ok())
    .flatten()
}

/// The index nominates access checks, not relations that are already authorized.
async fn research_neighbours(
    search: &evertrace_store::SearchIndex,
    frontier: u64,
    attempt: evertrace_domain::ids::AttemptId,
    worktree: Option<(
        evertrace_domain::ids::WorkstreamId,
        evertrace_domain::ids::WorktreeId,
    )>,
    results: bool,
) -> Result<(BTreeSet<String>, bool), HumanGovernanceError> {
    let unavailable = |_| HumanGovernanceError::Store;
    let snapshot = search
        .snapshot_after_validated_frontier(frontier)
        .await
        .map_err(unavailable)?;
    let anchor = attempt.to_string();
    let mut keys = BTreeSet::from([anchor.clone()]);
    if snapshot.frontier() != frontier || snapshot.authoritative_frontier() != frontier {
        return Ok((keys, true));
    }
    let capacity = NATIVE_SEARCH_CANDIDATES as usize;
    let mut runs = if let Some((stream, tree)) = worktree {
        snapshot
            .worktree_attempt_runs((attempt, stream, tree), capacity)
            .await
            .map_err(unavailable)?
    } else {
        snapshot
            .adjacent_relations(
                std::slice::from_ref(&anchor),
                &[ATTEMPT_RUN_RELATION.into()],
                RelationDirection::Incoming,
                capacity,
            )
            .await
            .map_err(unavailable)?
            .map(|value| {
                value
                    .edges
                    .into_iter()
                    .filter_map(|edge| edge.source_id)
                    .collect()
            })
    }
    .ok_or(HumanGovernanceError::Store)?;
    let truncated = runs.len() == capacity;
    runs.truncate(capacity - 1);
    keys.extend(runs.iter().cloned());
    if !results || keys.len() == capacity {
        return Ok((keys, truncated || results));
    }
    let limit = capacity - keys.len();
    let outcomes = snapshot
        .adjacent_relations(
            &runs,
            &[RUN_RESULT_RELATION.into()],
            RelationDirection::Incoming,
            limit + 1,
        )
        .await
        .map_err(unavailable)?
        .ok_or(HumanGovernanceError::Store)?
        .edges;
    let truncated = truncated || outcomes.len() > limit;
    keys.extend(
        outcomes
            .into_iter()
            .take(limit)
            .filter_map(|edge| edge.source_id),
    );
    Ok((keys, truncated))
}

fn research_head<'a>(index: &export::SearchReadIndex<'a>, key: &str) -> Option<&'a ObjectRow> {
    index
        .get(key)?
        .iter()
        .copied()
        .filter(|row| row.object_id.as_deref() == Some(key))
        .max_by_key(|row| row.source_event_seq)
}

fn research_endpoint_tree(
    row: &ObjectRow,
    root: &ObjectRow,
    index: &export::SearchReadIndex<'_>,
    worktree: Option<evertrace_domain::ids::WorktreeId>,
    readable: Option<&BTreeSet<String>>,
) -> Option<evertrace_domain::ids::WorktreeId> {
    fn decode(row: &ObjectRow) -> Option<evertrace_store::JournalPayload> {
        serde_json::from_str(row.payload_json.as_deref()?).ok()
    }
    use evertrace_store::JournalPayload::{
        AttemptRecorded, ExperimentRunRecorded, ResultEvidenceRecorded, WorktreeSnapshotRecorded,
    };
    let AttemptRecorded(attempt) = decode(root)? else {
        return None;
    };
    use crate::search::read_context::{research_result_binds, research_run_binds};
    let bound_tree = |run: &evertrace_domain::work::ExperimentRun| {
        let WorktreeSnapshotRecorded(snapshot) =
            decode(research_head(index, &run.code_snapshot_id.to_string())?)?
        else {
            return None;
        };
        let tree = snapshot.worktree_instance_id;
        (worktree.is_none_or(|selected| selected == tree)
            && research_run_binds(&attempt, run, &snapshot))
        .then_some(tree)
    };
    match decode(row)? {
        ExperimentRunRecorded(run) => bound_tree(&run),
        ResultEvidenceRecorded(result) => {
            let parent = research_head(index, &result.experiment_run_id.to_string())?;
            let revision = parent.current_revision_id.as_ref()?;
            if *revision != result.experiment_run_revision_id.to_string()
                || readable.is_some_and(|refs| !refs.contains(revision))
            {
                return None;
            }
            match decode(parent)? {
                ExperimentRunRecorded(run) if research_result_binds(&result, &run) => {
                    bound_tree(&run)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn state_label(value: impl serde::Serialize) -> Result<String, HumanGovernanceError> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(value)) => Ok(value),
        _ => Err(HumanGovernanceError::Store),
    }
}

fn recorded_condition(
    row: &ObjectRow,
    states: &SearchRecordStates,
    index: &export::SearchReadIndex<'_>,
) -> Result<ConstraintTruth, HumanGovernanceError> {
    if states.operation_pairing.is_some()
        || states.operation_correlation.is_some()
        || states.work_assignment.is_some()
    {
        if row.object_kind.as_deref() != Some("operation") || states.applicability_context.is_some()
        {
            return Ok(ConstraintTruth::False);
        }
        let JournalPayload::OperationDerived(operation) = decode_search_state(row)? else {
            return Err(HumanGovernanceError::Store);
        };
        if states
            .operation_pairing
            .is_some_and(|pairing| operation.pairing_state != pairing)
        {
            return Ok(ConstraintTruth::False);
        }
        if let Some(wanted) = states.operation_correlation {
            let actual = recorded_operation_correlation(index, operation.host_occurrence_id);
            return Ok(actual.map_or(ConstraintTruth::Unknown, |actual| {
                ConstraintTruth::from(actual == wanted)
            }));
        }
        return Ok(ConstraintTruth::True);
    }
    let Some(context) = &states.applicability_context else {
        return Ok(ConstraintTruth::True);
    };
    let kind = row.object_kind.as_deref();
    if !matches!(kind, Some("atom_revision" | "procedure_revision")) {
        return Ok(ConstraintTruth::False);
    }
    let previous = context.previous.as_ref();
    match decode_search_state(row)? {
        JournalPayload::AtomRecorded(atom) if kind == Some("atom_revision") => {
            Ok(atom.applicability_expr.evaluate(&context.current, previous))
        }
        JournalPayload::ProcedureRevisionRecorded(procedure)
            if kind == Some("procedure_revision") =>
        {
            Ok(procedure
                .draft
                .applicability_expr
                .evaluate(&context.current, previous))
        }
        _ => Err(HumanGovernanceError::Store),
    }
}

fn decode_search_state(row: &ObjectRow) -> Result<JournalPayload, HumanGovernanceError> {
    serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?,
    )
    .map_err(|_| HumanGovernanceError::Store)
}

type AssignmentInputs = std::collections::BTreeMap<String, String>;

/// Filter immutable record conditions at the pinned frontier, without supplying execution or granting access.
#[allow(clippy::too_many_arguments)]
async fn search_state_selection(
    service: &HumanGovernanceService,
    snapshot: &ProjectionSnapshot,
    context: &SearchContext,
    states: &SearchRecordStates,
    index: &export::SearchReadIndex<'_>,
    selection: MemoryScopeSelection,
    scoped_operation: Option<&str>,
    readable: &BTreeSet<String>,
    deadline: std::time::Instant,
) -> Result<(SearchStateSelection, AssignmentInputs), HumanGovernanceError> {
    let assignment = states.work_assignment;
    let assignments = assignment
        .filter(|filter| filter.revision.is_none())
        .and_then(|_| SearchAssignments::at_frontier(snapshot, deadline));
    let exact_assignment = assignment
        .and_then(|filter| filter.revision)
        .and_then(|id| {
            let [row] = index.get(id.to_string().as_str())?.as_slice() else {
                return None;
            };
            let JournalPayload::WorkBindingRecorded(binding) = decode_search_state(row).ok()?
            else {
                return None;
            };
            (binding.work_binding_revision_id == id).then_some((*row, binding))
        });
    let mut assignment_inputs = AssignmentInputs::new();
    let publication = states.publication.map(state_label).transpose()?;
    let support = states.support.map(state_label).transpose()?;
    let authority = states.authority.map(|value| value.as_str());
    let selected_kind = context.query_facets.object_kind.as_deref();
    let nominated = context
        .query_facets
        .target_anchors
        .iter()
        .chain(&context.query_facets.exact_identifiers)
        .map(String::as_str)
        .chain(crate::search::exact_query_reference(context))
        .collect::<BTreeSet<_>>();
    let in_scope = |row: &ObjectRow| match selection {
        MemoryScopeSelection::Global => {
            row.task_id.is_none() && row.repository_id.is_none() && row.worktree_id.is_none()
        }
        _ => assignment_row_in_scope(row, selection),
    };
    let aliases = nominated
        .iter()
        .filter_map(|alias| {
            current_search_revision(index, alias).map(|revision| (revision, *alias))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let explicit_targets = !nominated.is_empty();
    let mut matching = BTreeSet::new();
    let mut nonmatches = std::collections::BTreeMap::new();
    let mut degraded_reasons = BTreeSet::new();
    let needs_payload = states.applicability_context.is_some()
        || states.operation_pairing.is_some()
        || states.operation_correlation.is_some()
        || assignment.is_some();
    for row in snapshot.data_rows() {
        export::check_deadline(deadline).map_err(|_| HumanGovernanceError::Store)?;
        let Some(revision) = row.current_revision_id.as_ref().filter(|_| {
            row.object_kind.as_deref().is_some_and(|kind| {
                is_searchable_object_kind(kind) && selected_kind.is_none_or(|wanted| wanted == kind)
            })
        }) else {
            continue;
        };
        let comparisons = [
            (publication.as_deref(), row.publication_state.as_deref()),
            (support.as_deref(), row.support_state.as_deref()),
            (authority, row.authority.as_deref()),
        ];
        let exact_revision = nominated.contains(revision.as_str());
        let current_alias = aliases.get(revision.as_str()).copied();
        let is_target = exact_revision || current_alias.is_some();
        let readable_in_scope = || {
            readable.contains(revision)
                && (in_scope(row) || scoped_operation == Some(revision.as_str()))
        };
        let mut record_nonmatch = || {
            if exact_revision {
                nonmatches.insert(revision.clone(), revision.clone());
            }
            if let Some(alias) = current_alias {
                nonmatches.insert(alias.to_owned(), revision.clone());
            }
        };
        if !comparisons
            .iter()
            .all(|(want, actual)| want.is_none() || want == actual)
        {
            if is_target
                && readable_in_scope()
                && comparisons
                    .iter()
                    .any(|(want, actual)| want.is_some() && actual.is_some() && want != actual)
            {
                record_nonmatch();
            }
            continue;
        }
        if needs_payload && !readable.contains(revision) {
            continue;
        }
        let mut result = recorded_condition(row, states, index)?;
        if result == ConstraintTruth::True
            && let Some(filter) = assignment
        {
            let JournalPayload::OperationDerived(operation) = decode_search_state(row)? else {
                return Err(HumanGovernanceError::Store);
            };
            let current = context.query_facets.temporal_mode == TemporalMode::Current
                && context.query_facets.temporal_qualifiers.is_empty()
                && !exact_revision;
            let through = if current {
                snapshot.frontier
            } else {
                row.source_event_seq
            };
            let record = if filter.revision.is_some() {
                exact_assignment.as_ref().map(|(row, binding)| {
                    (
                        *row,
                        binding.assignment_status,
                        binding.operation_id == operation.operation_id,
                    )
                })
            } else {
                assignments
                    .as_ref()
                    .and_then(|history| history.through(operation.operation_id, through))
                    .map(|(row, status)| (row, status, true))
            };
            result = match record {
                Some((row, status, same_operation))
                    if service
                        .search_assignment_readable(snapshot, index, row, deadline)
                        .await =>
                {
                    let input = row
                        .current_revision_id
                        .as_ref()
                        .ok_or(HumanGovernanceError::Store)?;
                    assignment_inputs.insert(revision.clone(), input.clone());
                    ConstraintTruth::from(same_operation && status == filter.status)
                }
                _ => {
                    if (!explicit_targets || is_target) && readable_in_scope() {
                        degraded_reasons.insert("search_work_assignment_unproven".into());
                    }
                    continue;
                }
            };
        }
        match result {
            ConstraintTruth::True => {
                matching.insert(revision.clone());
            }
            ConstraintTruth::False if is_target && readable_in_scope() => record_nonmatch(),
            ConstraintTruth::Unknown if (!explicit_targets || is_target) && readable_in_scope() => {
                let reason = if states.operation_correlation.is_some() {
                    "search_operation_correlation_unavailable"
                } else {
                    "search_applicability_context_incomplete"
                };
                degraded_reasons.insert(reason.into());
            }
            _ => {}
        }
    }
    Ok((
        SearchStateSelection {
            frontier: snapshot.frontier,
            revisions: std::sync::Arc::new(matching),
            exact_nonmatches: nonmatches,
            degraded_reasons,
        },
        assignment_inputs,
    ))
}

type SearchPolicy = Option<(String, Option<evertrace_codex::policy::PolicyEvidence>)>;

fn search_policy(report: Option<&evertrace_codex::HostProbeReport>) -> SearchPolicy {
    report.map(|value| {
        (
            value.manifest().adapter_manifest_id.clone(),
            value.current_project_policy_evidence(),
        )
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchHitCursor {
    frontier: u64,
    data_identity: ReadDataIdentity,
    projection_version: u64,
    policy: SearchPolicy,
    inherited_repository: Option<RepositoryId>,
    blocked_task_shards: Option<BTreeSet<RepositoryId>>,
    relation_archive_budget: RelationArchiveBudget,
    relation_archive_sources: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "AssignmentInputs::is_empty")]
    assignment_inputs: AssignmentInputs,
    after: Option<String>,
    // Earlier hits still belong to the same permission-checked candidate boundary.
    window: Vec<HumanSearchHit>,
    layer: RetrievalLayer,
    completeness: RetrievalCompleteness,
    reasons: BTreeSet<String>,
    budget: RetrievalBudget,
}

impl SearchHitCursor {
    fn open(
        key: &evertrace_capture::DeviceKey,
        binding: &[u8],
        token: &str,
    ) -> Result<Self, HumanGovernanceError> {
        // Query validation has already bounded and checked the lowercase hex envelope.
        let mut bytes = token
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |byte| {
                    if byte <= b'9' {
                        byte - b'0'
                    } else {
                        byte - b'a' + 10
                    }
                };
                digit(pair[0]) << 4 | digit(pair[1])
            })
            .collect::<Vec<_>>();
        let plaintext = key
            .open_search_continuation(binding, &mut bytes)
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        serde_json::from_slice(plaintext).map_err(|_| HumanGovernanceError::InvalidInput)
    }

    fn take_page(
        &mut self,
        selection: MemoryScopeSelection,
        limit: u16,
        key: &evertrace_capture::DeviceKey,
        binding: &[u8],
    ) -> Result<(Vec<HumanSearchHit>, HumanSearchHitPage), HumanGovernanceError> {
        let start = match &self.after {
            None => 0,
            Some(after) => {
                self.window
                    .iter()
                    .position(|hit| hit.candidate_id == *after)
                    .ok_or(HumanGovernanceError::InvalidInput)?
                    + 1
            }
        };
        let end = (start + usize::from(limit)).min(self.window.len());
        let hits = self.window[start..end].to_vec();
        self.after = hits.last().map(|hit| hit.candidate_id.clone());
        let next_cursor = if end == self.window.len() {
            None
        } else {
            let bytes = serde_json::to_vec(&self).map_err(|_| HumanGovernanceError::Store)?;
            let sealed = key
                .seal_search_continuation(binding, &bytes)
                .map_err(|_| HumanGovernanceError::Store)?;
            use std::fmt::Write;
            let mut token = String::with_capacity(sealed.len() * 2);
            for byte in sealed {
                write!(token, "{byte:02x}").map_err(|_| HumanGovernanceError::Store)?;
            }
            if valid_search_cursor(&token) {
                Some(token)
            } else {
                // Failure to continue does not undo the page's already verified hits.
                self.reasons.insert("search_cursor_size_exhausted".into());
                if self.completeness == RetrievalCompleteness::Complete {
                    self.completeness = RetrievalCompleteness::Partial;
                }
                None
            }
        };
        Ok((
            hits,
            HumanSearchHitPage {
                selection,
                data_identity: self.data_identity,
                projection_version: self.projection_version,
                next_cursor,
            },
        ))
    }
}

#[derive(Default)]
struct SearchHitInputs {
    policy: SearchPolicy,
    inherited_repository: Option<RepositoryId>,
    blocked_task_shards: Option<BTreeSet<RepositoryId>>,
    relation_archive_budget: RelationArchiveBudget,
    relation_archive_sources: BTreeSet<String>,
    assignment_inputs: AssignmentInputs,
}

type FirstHitPage<'a> = (
    (&'a HumanSearchPaging, &'a [u8]),
    ((u64, ReadDataIdentity), u64),
);

fn finish_search_page(
    mut page: HumanSearchPage,
    selection: MemoryScopeSelection,
    paging: Option<FirstHitPage<'_>>,
    key: &evertrace_capture::DeviceKey,
    deadline: std::time::Instant,
    inputs: SearchHitInputs,
) -> Result<HumanSearchPage, HumanGovernanceError> {
    page.result.budget.latency_us_remaining = page
        .result
        .budget
        .latency_us_remaining
        .min(latency_remaining(deadline));
    if let Some(((paging, binding), ((frontier, data_identity), projection_version))) = paging
        && let Some(window) = page.hit_window.take()
    {
        let mut assignment_inputs = inputs.assignment_inputs;
        assignment_inputs.retain(|id, _| window.iter().any(|hit| hit.candidate_id == *id));
        let mut cursor = SearchHitCursor {
            frontier,
            data_identity,
            projection_version,
            policy: inputs.policy,
            inherited_repository: inputs.inherited_repository,
            blocked_task_shards: inputs.blocked_task_shards,
            relation_archive_budget: inputs.relation_archive_budget,
            relation_archive_sources: inputs.relation_archive_sources,
            assignment_inputs,
            after: None,
            window,
            layer: page.result.layer,
            completeness: page.result.completeness,
            reasons: page.result.degraded_reasons.clone(),
            budget: page.result.budget.clone(),
        };
        let (hits, hit_page) = cursor.take_page(selection, paging.limit, key, binding)?;
        if page.result.completeness != cursor.completeness {
            partial_search(&mut page);
        }
        page.result.degraded_reasons = cursor.reasons;
        page.hit_window = Some(hits);
        page.hit_page = Some(hit_page);
    }
    if !page.validate() {
        return Err(HumanGovernanceError::Store);
    }
    Ok(page)
}

fn latency_remaining(deadline: std::time::Instant) -> u64 {
    u64::try_from(
        deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_micros(),
    )
    .unwrap_or(u64::MAX)
}

fn search_budget(deadline: std::time::Instant) -> RetrievalBudget {
    RetrievalBudget {
        candidates_remaining: NATIVE_SEARCH_CANDIDATES,
        tokens_remaining: 16_384,
        latency_us_remaining: latency_remaining(deadline),
        hops_remaining: 2,
        follow_ups_remaining: 1,
    }
}

fn withhold_changed_search(page: &mut HumanSearchPage) {
    page.result.candidates.clear();
    page.result.omitted_refs.clear();
    page.result.completeness = RetrievalCompleteness::Unknown;
    page.result
        .degraded_reasons
        .insert("read_access_changed".into());
    page.grounded_view = None;
    page.hit_window = None;
}

fn partial_search(page: &mut HumanSearchPage) {
    if page.result.completeness == RetrievalCompleteness::Complete {
        page.result.completeness = RetrievalCompleteness::Partial;
    }
    if let Some(view) = &mut page.grounded_view {
        view.completeness = page.result.completeness;
        if let Some(count) = &mut view.candidate_count {
            count.value = None;
            if count.source_prefix_ranges.is_some() {
                view.candidate_count =
                    view.derive_candidate_count(&page.result.candidates, &BTreeSet::new());
            }
        }
    }
}

async fn objects_unavailable(
    search: &evertrace_store::SearchIndex,
    deadline: std::time::Instant,
) -> Result<HumanSearchPage, HumanGovernanceError> {
    let pinned = search
        .snapshot()
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
    let mut degraded_reasons = BTreeSet::from(["current_objects_unavailable".into()]);
    if pinned.frontier() != pinned.authoritative_frontier() {
        degraded_reasons.insert("search_projection_stale".into());
    }
    Ok(HumanSearchPage {
        result: SearchResult {
            layer: RetrievalLayer::A,
            projection_frontier: pinned.frontier(),
            authoritative_frontier: pinned.authoritative_frontier(),
            candidates: Vec::new(),
            completeness: RetrievalCompleteness::Unknown,
            degraded_reasons,
            omitted_refs: BTreeSet::new(),
            budget: search_budget(deadline),
        },
        grounded_view: None,
        hit_window: None,
        hit_page: None,
    })
}

async fn search_inputs_unavailable(
    search: &evertrace_store::SearchIndex,
    frontier: u64,
    reason: &str,
) -> Result<HumanSearchPage, HumanGovernanceError> {
    // Report the read boundary without turning inaccessible inputs into matches or an index gap.
    let pinned = search
        .snapshot_after_validated_frontier(frontier)
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
    let mut page = cursor_unavailable(pinned.authoritative_frontier(), reason);
    page.result.projection_frontier = pinned.frontier();
    if pinned.frontier() != pinned.authoritative_frontier() {
        page.result
            .degraded_reasons
            .insert("search_projection_stale".into());
    }
    Ok(page)
}

fn cursor_unavailable(frontier: u64, reason: &str) -> HumanSearchPage {
    HumanSearchPage {
        result: SearchResult {
            layer: RetrievalLayer::A,
            projection_frontier: 0,
            authoritative_frontier: frontier,
            candidates: Vec::new(),
            completeness: RetrievalCompleteness::Unknown,
            degraded_reasons: BTreeSet::from([reason.into()]),
            omitted_refs: BTreeSet::new(),
            budget: RetrievalBudget {
                candidates_remaining: 0,
                tokens_remaining: 0,
                latency_us_remaining: 0,
                hops_remaining: 0,
                follow_ups_remaining: 0,
            },
        },
        grounded_view: None,
        hit_window: None,
        hit_page: None,
    }
}

fn source_sequence_scope(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    readable: &BTreeSet<String>,
    facets: &QueryFacetSet,
    prefix_count_limit: Option<u32>,
    exact_operands: bool,
    deadline: std::time::Instant,
) -> Option<crate::search::SourceSequenceScope> {
    let [qualifier] = facets.temporal_qualifiers.as_slice() else {
        return None;
    };
    let source_ref = qualifier.source_sequence_ref()?;
    let reference = source_ref.to_string();
    if !readable.contains(&reference) || std::time::Instant::now() >= deadline {
        return None;
    }
    let anchor = source_receipt(index, &reference)?;
    let mut positions = std::collections::BTreeMap::new();
    let mut count_ranges = prefix_count_limit.map(|_| Vec::new());
    for reference in readable {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        let Some(receipt) = source_receipt(index, reference) else {
            continue;
        };
        if receipt.source_instance_id != anchor.source_instance_id
            || receipt.source_revision != anchor.source_revision
        {
            continue;
        }
        let matches = qualifier.matches_sequence(receipt.source_sequence) == Some(true);
        if exact_operands || matches {
            positions.insert(reference.clone(), receipt.source_sequence);
        }
        if matches && let Some(ranges) = &mut count_ranges {
            if receipt.source_kind == anchor.source_kind
                && receipt.source_sequence_origin == Some(0)
                && let Some(range) = receipt.source_byte_range
                && range.start < range.end
                && range.end == receipt.source_sequence
                && ranges.len() < prefix_count_limit.unwrap_or(0) as usize
            {
                ranges.push([range.start, range.end]);
            } else {
                count_ranges = None;
            }
        }
    }
    let through = crate::search::source_sequence_coverage_bound(qualifier);
    let coverage_complete = source_coverage_complete(index, &anchor, through);
    let source_prefix_ranges = count_ranges
        .filter(|_| coverage_complete)
        .and_then(|mut ranges| {
            // The watermark proves ingestion, not permission or current visibility for each receipt.
            ranges.sort_unstable();
            (ranges.first().is_none_or(|range| range[0] == 0)
                && ranges.windows(2).all(|pair| pair[0][1] == pair[1][0])
                && Some(ranges.last().map_or(0, |range| range[1])) == through)
                .then_some(ranges)
        });
    Some(crate::search::SourceSequenceScope {
        source_anchor: source_ref,
        positions,
        coverage_complete,
        source_prefix_ranges,
    })
}

type SourcePrefixBound = (evertrace_domain::ids::SourceObservationId, u64);

fn source_prefix_bound(
    selection: MemoryScopeSelection,
    raw: &str,
    text: &str,
    facets: &QueryFacetSet,
    protected: &BTreeSet<ProtectedFacet>,
) -> Option<SourcePrefixBound> {
    let [
        TemporalQualifier::SourceSequenceAtMost {
            source_ref,
            sequence,
        },
    ] = facets.temporal_qualifiers.as_slice()
    else {
        return None;
    };
    // An unfiltered metadata prefix cannot prove membership in a narrower source or object query.
    (selection == MemoryScopeSelection::All
        && facets.permits_evidence_surfaces()
        && facets.record_states.is_none()
        && facets.capture_completeness.is_none()
        && facets.count_unit() == Some(CountUnit::SourceObservation)
        && text == source_ref.to_string()
        && facets.parse_status == FacetParseStatus::Complete
        && facets.polarity == Polarity::Positive
        && facets.source_boundary.is_none()
        && facets.statement_role == StatementRole::Unknown
        && facets.lifecycle_boundary == LifecycleBoundary::Any
        && facets.target_anchors.is_empty()
        && facets.exact_identifiers.is_empty()
        && facets.condition_literals.is_empty()
        && facets.explicit_exclusions.is_empty()
        && facets.relation_requirements.is_empty()
        && protected.is_empty()
        && raw == text)
        .then_some((*source_ref, *sequence))
}

fn source_prefix_roots(
    snapshot: &ProjectionSnapshot,
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    anchor: evertrace_domain::ids::SourceObservationId,
    through: u64,
    deadline: std::time::Instant,
) -> Option<BTreeSet<String>> {
    let reference = anchor.to_string();
    let receipt = source_receipt(index, &reference)?;
    let mut roots = BTreeSet::from([reference]);
    // The descriptor selects the work to authorize; it does not verify continuity, coverage or read permission.
    for row in snapshot
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("source_receipt"))
    {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        let JournalPayload::SourceReceiptRecorded(candidate) =
            serde_json::from_str(row.payload_json.as_deref()?).ok()?
        else {
            return None;
        };
        if candidate.source_instance_id == receipt.source_instance_id
            && candidate.source_revision == receipt.source_revision
            && candidate.source_sequence <= through
        {
            roots.insert(candidate.source_observation_id.to_string());
            if roots.len() > NATIVE_SEARCH_CANDIDATES as usize {
                return None;
            }
        }
    }
    Some(roots)
}

fn source_archive(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    reference: &str,
) -> Option<crate::search::read_context::SourceArchive> {
    crate::search::read_context::source_archive(reference, |key| {
        let [row] = index.get(key)?.as_slice() else {
            return None;
        };
        Some(*row)
    })
}

fn source_receipt(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    reference: &str,
) -> Option<Box<evertrace_domain::evidence::SourceReceipt>> {
    source_archive(index, reference).map(|(receipt, _)| receipt)
}

fn source_receipt_in_scope(
    receipt: &evertrace_domain::evidence::SourceReceipt,
    selection: MemoryScopeSelection,
) -> bool {
    match selection {
        MemoryScopeSelection::All => true,
        MemoryScopeSelection::Global => {
            receipt.task_id.is_none()
                && receipt.repository_instance_id.is_none()
                && receipt.worktree_instance_id.is_none()
        }
        MemoryScopeSelection::Task { task_id } => receipt.task_id == Some(task_id),
        MemoryScopeSelection::Repository { repository_id } => {
            receipt.repository_instance_id == Some(repository_id)
        }
        MemoryScopeSelection::Worktree { worktree_id } => {
            receipt.worktree_instance_id == Some(worktree_id)
        }
        MemoryScopeSelection::Unassigned => false,
    }
}

fn source_facet_mismatch(facets: &QueryFacetSet, observation: &SourceObservation) -> Option<bool> {
    let wrong_role = match facets.source_boundary {
        Some(boundary) => {
            crate::search::evidence_source_role(boundary)?.0 != observation.source_role
        }
        None => false,
    };
    Some(
        wrong_role
            || facets
                .capture_completeness
                .is_some_and(|wanted| wanted != observation.capture_completeness),
    )
}

enum ExactSourceReview {
    Filtered,
    TextUnavailable,
}

fn reviews_source_text(context: &SearchContext) -> bool {
    let facets = &context.query_facets;
    matches!(
        facets.answer_shape,
        Some(AnswerShape::SourceSnippet | AnswerShape::EntityList)
    ) && facets.parse_status == FacetParseStatus::Complete
        && context.protected_facets.is_empty()
        && facets.relation_requirements.is_empty()
        && facets.temporal_qualifiers.is_empty()
        && !facets.temporal_mode.has_temporal_predicate()
}

fn source_review_operands(context: &SearchContext, review_text: bool) -> BTreeSet<&str> {
    let facets = &context.query_facets;
    let timed_source_count = facets.answer_shape == Some(AnswerShape::Count)
        && facets.count_unit() == Some(CountUnit::SourceObservation)
        && matches!(facets.temporal_qualifiers.as_slice(), [q] if q.is_event_time());
    if !(matches!(
        facets.answer_shape,
        Some(AnswerShape::SourceSnippet | AnswerShape::EntityList)
    ) || timed_source_count)
        || !facets.permits_evidence_surfaces()
        || facets.record_states.is_some()
        || facets.lifecycle_boundary != LifecycleBoundary::Any
        || context.unverified_hard_constraint()
    {
        return BTreeSet::new();
    }
    if review_text
        && (!facets.condition_literals.is_empty()
            || facets
                .explicit_exclusions
                .iter()
                .any(|id| EvidenceSurface::parse_candidate_ref(id).is_some()))
    {
        return facets
            .target_anchors
            .iter()
            .chain(&facets.exact_identifiers)
            .map(String::as_str)
            .collect();
    }
    if let Some(reference) = crate::search::exact_query_reference(context) {
        return BTreeSet::from([reference]);
    }
    if !facets.relation_requirements.is_empty()
        || !facets.condition_literals.is_empty()
        || facets
            .temporal_qualifiers
            .iter()
            .any(|qualifier| qualifier.source_sequence_ref().is_some())
    {
        return BTreeSet::new();
    }
    crate::search::exact_anchor_text(&context.protected_query, facets)
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect()
}

fn indexed_evidence_surface<'a>(
    index: &export::SearchReadIndex<'a>,
    source: &str,
) -> Option<&'a ObjectRow> {
    let mut matches = index.get(source)?.iter().copied().filter(|row| {
        row.object_kind.as_deref() == Some("evidence_surface")
            && row.current_revision_id.as_deref() == Some(source)
    });
    let surface = matches.next()?;
    matches.next().is_none().then_some(surface)
}

fn review_exact_source(
    reference: &str,
    facets: &QueryFacetSet,
    review_text: bool,
    selection: MemoryScopeSelection,
    readable: &BTreeSet<String>,
    index: &export::SearchReadIndex<'_>,
) -> Option<(ExactSourceReview, String)> {
    use evertrace_domain::evidence::{CaptureCompleteness, ProtectedPresentation};
    let source_id = source_target_observation(reference)?;
    let source = source_id.to_string();
    let whole_source = source == reference;
    let literals = &facets.condition_literals;
    if (!whole_source && (!review_text || literals.is_empty()))
        || !readable.contains(&source)
        || facets
            .explicit_exclusions
            .iter()
            .any(|id| id == reference || id == &source)
    {
        return None;
    }
    let (receipt, observation) = source_archive(index, &source)?;
    if !source_receipt_in_scope(&receipt, selection)
        || receipt.capture_completeness != observation.capture_completeness
    {
        return None;
    }
    let wrong_facets = source_facet_mismatch(facets, &observation)?;
    if whole_source && wrong_facets {
        return Some((ExactSourceReview::Filtered, source));
    }
    if receipt.unsupported_record_classification.is_some()
        || matches!(
            receipt.protected_presentation,
            Some(ProtectedPresentation::Unavailable { .. })
        )
    {
        return whole_source.then_some((ExactSourceReview::TextUnavailable, source));
    }
    // Only a complete source's exact protected span can close a text-filtered operand.
    if !review_text || receipt.capture_completeness != CaptureCompleteness::Complete {
        return None;
    }
    let review_excluded_span = whole_source
        && facets.explicit_exclusions.iter().any(|id| {
            EvidenceSurface::parse_candidate_ref(id)
                .is_some_and(|(parent, _, _)| parent == source_id)
        });
    if literals.is_empty() && !review_excluded_span {
        return None;
    }
    let raw = indexed_evidence_surface(index, &source)?
        .payload_json
        .as_deref()?;
    let JournalPayload::EvidenceSurfaceRecorded(surface) = serde_json::from_str(raw).ok()? else {
        return None;
    };
    let span = (!whole_source || review_excluded_span).then(|| surface.candidate_ref());
    (surface.source_observation_revision_ref == observation.source_observation_id
        && surface.capture_completeness == CaptureCompleteness::Complete
        && (whole_source || span.as_deref() == Some(reference))
        && (wrong_facets
            || span.is_some_and(|span| facets.explicit_exclusions.contains(&span))
            || !literals
                .iter()
                .all(|literal| surface.protected_text.contains(literal))))
    .then_some((ExactSourceReview::Filtered, source))
}

fn source_predecessor(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    receipt: &evertrace_domain::evidence::SourceReceipt,
) -> Option<evertrace_domain::evidence::SourceRevision> {
    let rows = index.get(receipt.source_revision.as_str())?;
    (rows.len() <= 64)
        .then(|| crate::search::read_context::source_predecessor(receipt, rows.iter().copied()))
        .flatten()
}

fn source_revision_middle(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    endpoints: [&evertrace_domain::evidence::SourceReceipt; 2],
) -> Option<(usize, evertrace_domain::evidence::SourceRevision)> {
    use crate::search::read_context::{SourceBridgeOperands, source_replacement};

    let parents = endpoints.map(|receipt| source_predecessor(index, receipt));
    let operands = SourceBridgeOperands::new(endpoints, parents.each_ref().map(Option::as_ref))?;
    let (endpoint, middle, _, _) = operands.find(|revision| {
        let rows = index.get(revision.as_str())?;
        (rows.len() <= 64)
            .then(|| source_replacement(operands.source, revision, rows.iter().copied()))
            .flatten()
    })?;
    Some((endpoint, middle.clone()))
}

/// Find one revision's canonical witnesses; Native selects only after every request hard gate.
fn source_revision_bridge(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    readable: &BTreeSet<String>,
    targets: [(&str, evertrace_domain::ids::SourceObservationId); 2],
    deadline: std::time::Instant,
) -> Option<(String, BTreeSet<String>)> {
    let receipt = |id: evertrace_domain::ids::SourceObservationId| {
        let reference = id.to_string();
        readable
            .contains(&reference)
            .then(|| source_receipt(index, &reference))
            .flatten()
    };
    let [left, right] = [receipt(targets[0].1)?, receipt(targets[1].1)?];
    let (endpoint, middle) = source_revision_middle(index, [&left, &right])?;
    let mut witnesses = BTreeSet::new();
    for reference in readable {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        if let Some(receipt) = source_receipt(index, reference)
            && receipt.source_instance_id == left.source_instance_id
            && receipt.source_revision == middle
        {
            witnesses.insert(reference.clone());
        }
    }
    (!witnesses.is_empty()).then(|| (targets[endpoint].0.to_owned(), witnesses))
}

fn source_coverage_keys(receipt: &evertrace_domain::evidence::SourceReceipt) -> [String; 3] {
    let watermark = evertrace_store::SourceIngestWatermark {
        source_instance_id: receipt.source_instance_id.clone(),
        source_revision: receipt.source_revision.clone(),
        source_sequence: 0,
        confirmed_prefix_digest: None,
        earlier_prefix: None,
    };
    [
        format!("runtime:watermark:source:{}", watermark.stable_key()),
        evertrace_store::session_import_row_id(receipt.source_instance_id.as_str()),
        evertrace_store::session_import_row_id(&receipt.source_session_ref),
    ]
}

/// Admission verified each contiguous byte/CAS leg; this reader never computes a second digest.
fn source_coverage_complete(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    receipt: &evertrace_domain::evidence::SourceReceipt,
    through: Option<u64>,
) -> bool {
    let [key, current, fallback] = source_coverage_keys(receipt);
    let Some([row]) = index.get(key.as_str()).map(Vec::as_slice) else {
        return false;
    };
    let Some(Ok(JournalPayload::SourceIngestWatermark(watermark))) = row
        .payload_json
        .as_ref()
        .map(|json| serde_json::from_str(json))
    else {
        return false;
    };
    crate::search::read_context::confirmed_source_coverage(receipt, &watermark, through, || {
        let [row] = index
            .get(current.as_str())
            .or_else(|| index.get(fallback.as_str()))?
            .as_slice()
        else {
            return None;
        };
        evertrace_store::session_import::restore_current(row)
            .ok()
            .flatten()
    })
}

fn atom_validity(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    reference: &str,
) -> Option<evertrace_domain::semantic::ValidityInterval> {
    let mut rows = index.get(reference)?.iter().filter(|row| {
        row.object_kind.as_deref() == Some("atom_revision")
            && row.current_revision_id.as_deref() == Some(reference)
    });
    let row = rows.next()?;
    if rows.next().is_some() {
        return None;
    }
    crate::search::read_context::atom_validity(row, reference)
}

fn object_revision_order(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    reference: &str,
) -> Option<evertrace_domain::query::RevisionOrderPosition> {
    let mut rows = index.get(reference)?.iter().filter(|row| {
        row.row_class == Some(ObjectRowClass::Object)
            && row.current_revision_id.as_deref() == Some(reference)
            && row
                .object_kind
                .as_deref()
                .is_some_and(evertrace_domain::query::is_searchable_object_kind)
    });
    let row = rows.next()?;
    if rows.any(|other| other.row_id != row.row_id) {
        return None;
    }
    crate::search::read_context::revision_order_position(row)
}

fn canonical_episode_sources(
    frontier: u64,
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    readable: &BTreeSet<String>,
    references: &[String],
    deadline: std::time::Instant,
    open_heads_only: bool,
) -> Result<Vec<evertrace_store::SearchProjectionRow>, HumanGovernanceError> {
    use evertrace_store::projections::{READ_DEPENDENCY_BYTES, READ_DEPENDENCY_LIMIT};
    let mut lineage = std::collections::BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut bytes = 0u64;
    for reference in references {
        for row in index.get(reference.as_str()).into_iter().flatten() {
            if std::time::Instant::now() >= deadline {
                return Err(HumanGovernanceError::Store);
            }
            if row.object_kind.as_deref() == Some("work_episode")
                && row
                    .current_revision_id
                    .as_ref()
                    .is_some_and(|id| readable.contains(id))
            {
                for ancestor in row
                    .object_id
                    .as_deref()
                    .filter(|id| seen.insert(*id))
                    .and_then(|id| index.get(id))
                    .into_iter()
                    .flatten()
                {
                    if std::time::Instant::now() >= deadline {
                        return Err(HumanGovernanceError::Store);
                    }
                    if ancestor.object_kind.as_deref() == Some("work_episode")
                        && !lineage.contains_key(&ancestor.row_id)
                    {
                        bytes = bytes.saturating_add(
                            ancestor.payload_json.as_ref().map_or(0, |raw| raw.len()) as u64,
                        );
                        if lineage.len() >= READ_DEPENDENCY_LIMIT || bytes > READ_DEPENDENCY_BYTES {
                            return Err(HumanGovernanceError::Store);
                        }
                        lineage.insert(ancestor.row_id.clone(), (*ancestor).clone());
                    }
                }
            }
        }
    }
    let heads = evertrace_store::EpisodeCurrentView::from_rows(
        frontier,
        &lineage.into_values().collect::<Vec<_>>(),
    )
    .map_err(|_| HumanGovernanceError::Store)?;
    let mut sources = std::collections::BTreeMap::new();
    for reference in references {
        let Some(rows) = index.get(reference.as_str()) else {
            continue;
        };
        for row in rows {
            if row.object_kind.as_deref() != Some("work_episode")
                || !row
                    .current_revision_id
                    .as_ref()
                    .is_some_and(|id| readable.contains(id))
            {
                continue;
            }
            let id = row
                .object_id
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?
                .parse()
                .map_err(|_| HumanGovernanceError::Store)?;
            let head = heads.episodes.get(&id).ok_or(HumanGovernanceError::Store)?;
            let current =
                row.current_revision_id.as_deref() == Some(head.revision_id.to_string().as_str());
            if open_heads_only
                && (!current
                    || head.lifecycle_status != evertrace_domain::work::EpisodeLifecycle::Open)
            {
                continue;
            }
            if std::time::Instant::now() >= deadline {
                return Err(HumanGovernanceError::Store);
            }
            let source = evertrace_store::query::canonical_work_episode_source(row, current)
                .map_err(|_| HumanGovernanceError::Store)?;
            sources.insert(source.row_id.clone(), source);
        }
    }
    Ok(sources.into_values().collect())
}

fn wiki_navigation_pages<'a>(
    snapshot: &ProjectionSnapshot,
    index: &std::collections::BTreeMap<&str, Vec<&'a ObjectRow>>,
    pages: Option<&BTreeSet<&str>>,
    deadline: std::time::Instant,
) -> Result<std::collections::BTreeMap<String, Vec<&'a ObjectRow>>, HumanGovernanceError> {
    let current = |reference: &str, kind: &str| {
        index
            .get(reference)?
            .iter()
            .copied()
            .filter(|row| {
                row.row_class == Some(ObjectRowClass::Object)
                    && row.object_kind.as_deref() == Some(kind)
            })
            .max_by_key(|row| row.source_event_seq)
    };
    let mut output = std::collections::BTreeMap::new();
    'pages: for row in snapshot
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("wiki_projection"))
    {
        export::check_deadline(deadline).map_err(|_| HumanGovernanceError::Store)?;
        let wiki = evertrace_store::projections::wiki_projection(row)
            .map_err(|_| HumanGovernanceError::Store)?
            .ok_or(HumanGovernanceError::Store)?;
        let page_id = wiki.page_id.to_string();
        if wiki.compiler_version != 1
            || wiki.source_watermark > snapshot.frontier
            || pages.is_some_and(|pages| !pages.contains(page_id.as_str()))
        {
            continue;
        }
        let references = wiki
            .source_atom_ids
            .iter()
            .map(|id| (id.to_string(), "atom_revision", "active"))
            .chain(
                wiki.source_episode_ids
                    .iter()
                    .map(|id| (id.to_string(), "work_episode", "closed")),
            );
        let mut inputs = Vec::new();
        for (id, kind, lifecycle) in references {
            export::check_deadline(deadline).map_err(|_| HumanGovernanceError::Store)?;
            let Some(input) = current(&id, kind).filter(|row| {
                row.lifecycle.as_deref() == Some(lifecycle)
                    && row.source_event_seq <= wiki.source_watermark
                    && row.current_revision_id.is_some()
            }) else {
                continue 'pages;
            };
            inputs.push(input);
        }
        output.insert(page_id, inputs);
    }
    Ok(output)
}

fn wiki_navigation_sources(
    pages: std::collections::BTreeMap<String, Vec<&ObjectRow>>,
    readable: &BTreeSet<String>,
    now: i64,
    deadline: std::time::Instant,
) -> Result<std::collections::BTreeMap<String, BTreeSet<String>>, HumanGovernanceError> {
    use evertrace_domain::semantic::{AtomAuthority, AtomScope};

    let mut output = std::collections::BTreeMap::new();
    'pages: for (page_id, rows) in pages {
        let mut sources = BTreeSet::new();
        for row in rows {
            export::check_deadline(deadline).map_err(|_| HumanGovernanceError::Store)?;
            let Some(revision) = row
                .current_revision_id
                .as_ref()
                .filter(|id| readable.contains(*id))
            else {
                continue 'pages;
            };
            if row.object_kind.as_deref() == Some("atom_revision") {
                let JournalPayload::AtomRecorded(atom) = decode_search_state(row)? else {
                    return Err(HumanGovernanceError::Store);
                };
                // Wiki search is explicit all-repository navigation, not policy inheritance.
                if !matches!(atom.scope, AtomScope::Repository { .. })
                    || atom.authority == AtomAuthority::ProjectPolicy
                    || !atom.validity_interval.contains(now)
                    || !atom
                        .applicability_expr
                        .evaluate(&Default::default(), None)
                        .allows_enforcement()
                {
                    continue 'pages;
                }
            }
            sources.insert(revision.clone());
        }
        output.insert(page_id, sources);
    }
    Ok(output)
}

#[derive(Default)]
struct MatchedSources {
    references: BTreeSet<String>,
    contexts: BTreeSet<String>,
    checks: BTreeSet<String>,
    omitted: BTreeSet<String>,
    unknown: bool,
}

fn selected_shard_repository(
    selection: MemoryScopeSelection,
    snapshot: &ProjectionSnapshot,
) -> Result<Option<RepositoryId>, &'static str> {
    const UNRESOLVED: &str = "scope_unresolved";
    match selection {
        MemoryScopeSelection::Repository { repository_id } => Ok(Some(repository_id)),
        MemoryScopeSelection::Worktree { worktree_id } => {
            let key = evertrace_store::repository::worktree_row_id(&worktree_id);
            let mut rows = snapshot.data_rows().filter(|row| row.row_id == key);
            let row = rows.next().ok_or(UNRESOLVED)?;
            if rows.next().is_some() {
                return Err(UNRESOLVED);
            }
            worktree_scope_repository(row, worktree_id)
                .map(Some)
                .ok_or(UNRESOLVED)
        }
        _ => Ok(None),
    }
}

fn worktree_scope_repository(row: &ObjectRow, id: WorktreeId) -> Option<RepositoryId> {
    let JournalPayload::WorktreeInstanceRecorded(tree) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    // This identifies the retained scope, not live Git state or access to its content.
    (tree.worktree_instance_id == id && tree.validate().is_ok())
        .then_some(tree.repository_instance_id)
}

fn selected_scope_row_repository(
    selection: MemoryScopeSelection,
    row: Option<&ObjectRow>,
) -> Result<Option<RepositoryId>, &'static str> {
    match selection {
        MemoryScopeSelection::Repository { repository_id } => Ok(Some(repository_id)),
        MemoryScopeSelection::Worktree { worktree_id } => row
            .and_then(|row| worktree_scope_repository(row, worktree_id))
            .map(Some)
            .ok_or("scope_unresolved"),
        _ => Ok(None),
    }
}

fn selected_task_scope(
    selection: MemoryScopeSelection,
    row: Option<&ObjectRow>,
) -> Option<Vec<RepositoryId>> {
    let MemoryScopeSelection::Task { task_id } = selection else {
        return None;
    };
    task_row_shards(row?, task_id)
}

fn task_search_shards(
    index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
    id: evertrace_domain::ids::TaskId,
) -> Option<Vec<evertrace_domain::ids::RepositoryId>> {
    let [row] = index.get(id.to_string().as_str())?.as_slice() else {
        return None;
    };
    task_row_shards(row, id)
}

fn task_row_shards(
    row: &ObjectRow,
    id: evertrace_domain::ids::TaskId,
) -> Option<Vec<evertrace_domain::ids::RepositoryId>> {
    let JournalPayload::TaskRecorded(task) =
        serde_json::from_str(row.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    if task.task_id != id || task.validate().is_err() {
        return None;
    }
    Some(
        task.scope_memberships
            .iter()
            .filter_map(|membership| membership.repository_instance_id)
            .collect(),
    )
}

impl HumanGovernanceService {
    async fn search_scope_gap(
        &self,
        repository: Result<Option<RepositoryId>, &'static str>,
        report: Option<&evertrace_codex::HostProbeReport>,
        deadline: std::time::Instant,
    ) -> Result<Option<&'static str>, HumanGovernanceError> {
        Ok(match repository {
            Err(reason) => Some(reason),
            Ok(Some(repository)) => (!self
                .search_shards_readable(
                    &[repository],
                    RepositoryReadAuthority::retained(report),
                    deadline,
                )
                .await?)
                .then_some("source_read_restricted"),
            Ok(None) => None,
        })
    }

    async fn search_shards_readable(
        &self,
        repositories: &[evertrace_domain::ids::RepositoryId],
        authority: RepositoryReadAuthority<'_>,
        deadline: std::time::Instant,
    ) -> Result<bool, HumanGovernanceError> {
        Ok(self
            .blocked_search_shards(repositories, authority, deadline)
            .await?
            .is_some_and(|blocked| blocked.is_empty()))
    }

    async fn blocked_search_shards(
        &self,
        repositories: &[RepositoryId],
        authority: RepositoryReadAuthority<'_>,
        deadline: std::time::Instant,
    ) -> Result<Option<BTreeSet<RepositoryId>>, HumanGovernanceError> {
        let mut blocked = BTreeSet::new();
        for batch in repositories.chunks(usize::from(METADATA_READ_LIMIT)) {
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
            let (denied, _) = crate::repository::repository_read_assessment(
                &self.writer,
                batch.iter().copied().collect(),
                &authority,
                deadline,
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
            blocked.extend(denied);
        }
        Ok((std::time::Instant::now() < deadline).then_some(blocked))
    }

    async fn blocked_task_shards(
        &self,
        index: &std::collections::BTreeMap<&str, Vec<&ObjectRow>>,
        selection: MemoryScopeSelection,
        report: Option<&evertrace_codex::HostProbeReport>,
        deadline: std::time::Instant,
    ) -> Result<Option<BTreeSet<RepositoryId>>, HumanGovernanceError> {
        let MemoryScopeSelection::Task { task_id } = selection else {
            return Ok(None);
        };
        let shards = task_search_shards(index, task_id);
        self.blocked_task_shard_list(shards.as_deref(), report, deadline)
            .await
    }

    async fn blocked_task_shard_list(
        &self,
        shards: Option<&[RepositoryId]>,
        report: Option<&evertrace_codex::HostProbeReport>,
        deadline: std::time::Instant,
    ) -> Result<Option<BTreeSet<RepositoryId>>, HumanGovernanceError> {
        match shards {
            Some(shards) => {
                self.blocked_search_shards(
                    shards,
                    RepositoryReadAuthority::retained(report),
                    deadline,
                )
                .await
            }
            None => Ok(None),
        }
    }

    async fn source_dependency_access(
        &self,
        snapshot: &ProjectionSnapshot,
        index: &export::SearchReadIndex<'_>,
        dependencies: &BTreeSet<String>,
        deadline: std::time::Instant,
    ) -> Option<BTreeSet<String>> {
        let mut checks = BTreeSet::new();
        for reference in dependencies {
            let current = index
                .get(reference.as_str())?
                .iter()
                .filter(|row| row.row_class == Some(ObjectRowClass::Object))
                .max_by_key(|row| row.source_event_seq)?;
            self.readable_search_row(snapshot, current, index, None, deadline)
                .await
                .ok()?;
            checks.insert(current.row_id.clone());
        }
        Some(checks)
    }

    async fn matched_cue_sources(
        &self,
        snapshot: &ProjectionSnapshot,
        index: &export::SearchReadIndex<'_>,
        readable: &BTreeSet<String>,
        context: &SearchContext,
        deadline: std::time::Instant,
    ) -> Result<MatchedSources, HumanGovernanceError> {
        let triggers = crate::recall::RecallTriggerIndex::from_snapshot(snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut result = MatchedSources::default();
        if !triggers
            .entries
            .iter()
            .any(|entry| readable.contains(&entry.contract.source_revision_id.to_string()))
        {
            return Ok(result);
        }
        let episodes = evertrace_store::EpisodeCurrentView::from_snapshot(snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut remaining = (context.budget.candidates_remaining as usize).min(32);
        for episode in episodes.episodes.values() {
            if episode.lifecycle_status != evertrace_domain::work::EpisodeLifecycle::Open
                || !readable.contains(&episode.revision_id.to_string())
                || context.task_id.is_some_and(|id| id != episode.task_id)
                || context
                    .repository_id
                    .is_some_and(|id| Some(id) != episode.repository_instance_id)
                || context.worktree_id.is_some_and(|id| {
                    episode
                        .worktree_instance_id
                        .is_some_and(|current| current != id)
                })
            {
                continue;
            }
            let read = tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.writer
                    .recall_source_contexts(episode.revision_id, remaining + 1),
            )
            .await;
            let Ok(Ok(mut contexts)) = read else {
                result.unknown = true;
                break;
            };
            let overflow = contexts.len() > remaining;
            if overflow {
                result.checks.insert(episode.revision_id.to_string());
                result.omitted.insert(episode.revision_id.to_string());
                contexts.truncate(remaining);
            }
            remaining -= contexts.len();
            for source in contexts {
                if source.frontier != snapshot.frontier {
                    result.unknown = true;
                    continue;
                }
                let (matches, unknown) = triggers.read_matches(&source, readable);
                if matches.is_empty() && !unknown {
                    continue;
                }
                let mut dependencies = matches
                    .iter()
                    .map(ToString::to_string)
                    .collect::<BTreeSet<_>>();
                dependencies.extend([
                    source.task.task_id.to_string(),
                    source.workstream.workstream_id.to_string(),
                    source.execution_lane.execution_lane_id.to_string(),
                    source.episode.revision_id.to_string(),
                    source.checkpoint.stable_key(),
                    source.binding.work_binding_revision_id.to_string(),
                ]);
                dependencies.extend(
                    source
                        .previous_checkpoint
                        .as_ref()
                        .map(|checkpoint| checkpoint.stable_key()),
                );
                dependencies.extend(
                    source
                        .checkpoint
                        .active_attempt_ids
                        .iter()
                        .map(ToString::to_string),
                );
                dependencies.extend(source.checkpoint.verifier_refs.iter().cloned());
                dependencies.extend(
                    source
                        .workstream
                        .active_worktree_instance_id
                        .map(|id| id.to_string()),
                );
                dependencies.extend(
                    source
                        .binding
                        .scope_effect_refs
                        .iter()
                        .map(ToString::to_string),
                );
                let Some(checks) = self
                    .source_dependency_access(snapshot, index, &dependencies, deadline)
                    .await
                else {
                    result.unknown = true;
                    continue;
                };
                result.checks.extend(checks);
                result.unknown |= unknown;
                if !matches.is_empty() {
                    result
                        .references
                        .extend(matches.iter().map(ToString::to_string));
                    result
                        .contexts
                        .insert(source.episode.revision_id.to_string());
                }
            }
            if overflow {
                break;
            }
        }
        Ok(result)
    }

    async fn recall_source_refs(
        &self,
        snapshot: &ProjectionSnapshot,
        index: &export::SearchReadIndex<'_>,
        readable: &BTreeSet<String>,
        deadline: std::time::Instant,
    ) -> Result<(BTreeSet<String>, BTreeSet<String>, bool), HumanGovernanceError> {
        let mut sources = BTreeSet::new();
        let mut checks = BTreeSet::new();
        let mut incomplete = false;
        for row in snapshot
            .data_rows()
            .filter(|row| row.object_kind.as_deref() == Some("recall_need"))
        {
            if std::time::Instant::now() >= deadline {
                return Err(HumanGovernanceError::Store);
            }
            let need = evertrace_store::projections::recall_need(row)
                .map_err(|_| HumanGovernanceError::Store)?
                .ok_or(HumanGovernanceError::Store)?;
            if need.obligation_state != evertrace_domain::recall::RecallObligationState::Active
                || !need
                    .source_revision_ids
                    .iter()
                    .all(|id| readable.contains(&id.to_string()))
            {
                continue;
            }
            let mut dependencies = need
                .source_revision_ids
                .iter()
                .map(ToString::to_string)
                .collect::<BTreeSet<_>>();
            dependencies.extend([
                need.task_id.to_string(),
                need.workstream_id.to_string(),
                need.execution_lane_id.to_string(),
                need.boundary_event_ref.clone(),
            ]);
            dependencies.extend(
                need.trigger_state
                    .binding_revision_id
                    .map(|id| id.to_string()),
            );
            dependencies.extend(
                need.trigger_state
                    .worktree_snapshot_id
                    .map(|id| id.to_string()),
            );
            dependencies.extend(
                need.trigger_state
                    .attempt_ids
                    .iter()
                    .map(ToString::to_string),
            );
            dependencies.extend(
                need.trigger_state
                    .scope_effect_refs
                    .iter()
                    .map(ToString::to_string),
            );
            dependencies.extend(need.recall_plan.supporting_evidence_refs.iter().cloned());
            let Some(dependency_checks) = self
                .source_dependency_access(snapshot, index, &dependencies, deadline)
                .await
            else {
                incomplete = true;
                continue;
            };
            checks.extend(dependency_checks);
            match crate::recall::revalidate_need(snapshot, &need, now_us()?)
                .map_err(|_| HumanGovernanceError::Store)?
            {
                crate::recall::RecallNeedValidity::Valid => {
                    sources.extend(need.source_revision_ids.iter().map(ToString::to_string));
                }
                crate::recall::RecallNeedValidity::Unavailable => incomplete = true,
                crate::recall::RecallNeedValidity::Terminal(_) => {}
            }
        }
        Ok((sources, checks, incomplete))
    }

    #[allow(clippy::too_many_arguments)]
    async fn search_checks_readable(
        &self,
        snapshot: &ProjectionSnapshot,
        index: &export::SearchReadIndex<'_>,
        checks: &BTreeSet<String>,
        archive_budget: &mut RelationArchiveBudget,
        research: bool,
        physical: Option<&OperationRead<'_>>,
        deadline: std::time::Instant,
    ) -> bool {
        let checked_rows = |reference: &String| -> &[&ObjectRow] {
            index.get(reference.as_str()).map_or(&[], Vec::as_slice)
        };
        // These are fresh decisions for the final or continuation boundary, not the admission batch.
        let report = self.search_report().await;
        let observations = Box::pin(search_observation_access(
            &self.writer,
            &RepositoryReadAuthority::retained(report.as_ref()),
            snapshot,
            index,
            Box::new(
                checks
                    .iter()
                    .flat_map(|key| checked_rows(key).iter().copied()),
            ),
            deadline,
        ))
        .await;
        let mut verify_relation_archive = false;
        for reference in checks {
            let mut found = false;
            for &row in checked_rows(reference) {
                if row.row_class != Some(ObjectRowClass::Object) {
                    continue;
                }
                found = true;
                if let Some(allowed) = observations.get(row.row_id.as_str()) {
                    if !allowed {
                        return false;
                    }
                } else if self
                    .readable_search_row(snapshot, row, index, None, deadline)
                    .await
                    .is_err()
                {
                    return false;
                }
                if research
                    && matches!(
                        row.object_kind.as_deref(),
                        Some("experiment_run" | "result_evidence")
                    )
                {
                    let Some(runtime) = &self.runtime_snapshot else {
                        return false;
                    };
                    if !check_research_archive(
                        row,
                        &self.writer,
                        &runtime.cas_dir,
                        index,
                        archive_budget,
                        deadline,
                    )
                    .await
                    {
                        return false;
                    }
                }
                if row.object_kind.as_deref() == Some("work_binding") {
                    let Some(proof) = operation_binding_read(row, index) else {
                        return false;
                    };
                    if !self
                        .retained_relation_archive(&proof.sources, index, archive_budget, deadline)
                        .await
                    {
                        return false;
                    }
                }
                verify_relation_archive |= index
                    .live_episode
                    .as_ref()
                    .is_some_and(|proof| proof.contains(row));
            }
            if !found {
                return false;
            }
        }
        // An Operation reaches every effect through the stored dependency closure;
        // each effect reciprocally reaches the Operation, including on a last cursor page.
        if let Some(proof) = physical
            && checks.iter().any(|id| proof.contains(id))
            && !self
                .retained_relation_archive(&proof.physical_sources, index, archive_budget, deadline)
                .await
        {
            return false;
        }
        if verify_relation_archive {
            let (Some(proof), Some(runtime)) = (&index.live_episode, &self.runtime_snapshot) else {
                return false;
            };
            return proof
                .check_archive(
                    &self.writer,
                    &runtime.cas_dir,
                    index,
                    archive_budget,
                    deadline,
                )
                .await;
        }
        true
    }

    async fn search_assignment_readable(
        &self,
        snapshot: &ProjectionSnapshot,
        index: &export::SearchReadIndex<'_>,
        row: &ObjectRow,
        deadline: std::time::Instant,
    ) -> bool {
        let Ok(JournalPayload::WorkBindingRecorded(binding)) = decode_search_state(row) else {
            return false;
        };
        row.object_kind.as_deref() == Some("work_binding")
            && row.current_revision_id.as_deref()
                == Some(binding.work_binding_revision_id.to_string().as_str())
            && binding
                .evidence_refs
                .iter()
                .all(|reference| index.contains_key(reference.as_str()))
            && self
                .readable_search_row(snapshot, row, index, None, deadline)
                .await
                .is_ok()
    }

    async fn search_assignments_readable(
        &self,
        snapshot: &ProjectionSnapshot,
        index: &export::SearchReadIndex<'_>,
        inputs: &AssignmentInputs,
        deadline: std::time::Instant,
    ) -> bool {
        for id in inputs.values().map(String::as_str).collect::<BTreeSet<_>>() {
            let Some([row]) = index.get(id).map(Vec::as_slice) else {
                return false;
            };
            if !self
                .search_assignment_readable(snapshot, index, row, deadline)
                .await
            {
                return false;
            }
        }
        true
    }

    async fn retained_relation_archive(
        &self,
        sources: &BTreeSet<String>,
        index: &export::SearchReadIndex<'_>,
        budget: &mut RelationArchiveBudget,
        deadline: std::time::Instant,
    ) -> bool {
        let Some(runtime) = &self.runtime_snapshot else {
            return false;
        };
        check_relation_archive(
            sources,
            &self.writer,
            &runtime.cas_dir,
            index,
            budget,
            deadline,
        )
        .await
    }

    async fn search_report(&self) -> Option<evertrace_codex::HostProbeReport> {
        match &self.session_report {
            Some(value) => value.read().await.clone(),
            None => None,
        }
    }

    async fn read_lineage(
        &self,
        query: &LineageQuery,
        frontier: u64,
        report: Option<&evertrace_codex::HostProbeReport>,
        budget: &mut RelationArchiveBudget,
        deadline: std::time::Instant,
    ) -> Option<RelationRead> {
        let access = crate::search::read_context::SearchReadAccess {
            writer: &self.writer,
            authority: RepositoryReadAuthority::retained(report),
            selected_task: None,
            frontier,
            config_hash: self.effective_config_hash,
            deadline,
        };
        let mut lineage = Box::pin(access.lineage(query)).await?;
        if query.verification {
            let runtime = self.runtime_snapshot.as_ref()?;
            Box::pin(access.verify_lineage(
                (query.repository, query.current_only),
                &mut lineage,
                NATIVE_SEARCH_CANDIDATES as usize,
                &runtime.cas_dir,
                budget,
            ))
            .await;
        }
        Some(lineage)
    }

    async fn read_closed_work(
        &self,
        search: &evertrace_store::SearchIndex,
        (selection, relation): (MemoryScopeSelection, ClosedWorkRelation),
        (frontier, repository): (u64, Option<RepositoryId>),
        report: Option<&evertrace_codex::HostProbeReport>,
        archive: &mut RelationArchiveBudget,
        deadline: std::time::Instant,
    ) -> Option<ScopedWorkRead> {
        let runtime = self.runtime_snapshot.as_ref()?;
        let selected_task = match (relation, selection) {
            (ClosedWorkRelation::Task(relation), _) => Some(relation.task),
            (_, MemoryScopeSelection::Task { task_id }) => Some(task_id),
            _ => None,
        };
        let access = SearchReadAccess {
            writer: &self.writer,
            authority: RepositoryReadAuthority::retained(report),
            selected_task,
            frontier,
            config_hash: self.effective_config_hash,
            deadline,
        };
        match relation {
            ClosedWorkRelation::Task(relation) => {
                if let Some(stream) = relation.workstream {
                    return Box::pin(access.current_task_workstream_episode(
                        relation.task,
                        stream,
                        &runtime.cas_dir,
                        archive,
                    ))
                    .await;
                }
                Box::pin(access.current_task_workstreams(
                    search,
                    relation.task,
                    NATIVE_SEARCH_CANDIDATES as usize,
                    &runtime.cas_dir,
                    archive,
                ))
                .await
            }
            ClosedWorkRelation::Relation(WorkRelation::Research(relation)) => {
                Box::pin(access.research_relation(
                    search,
                    (selection, relation),
                    &runtime.cas_dir,
                    archive,
                ))
                .await
            }
            ClosedWorkRelation::Relation(WorkRelation::OperationEffects(
                operation,
                revision,
                current_only,
            )) => {
                Box::pin(access.selected_operation_effects(
                    operation,
                    (revision, current_only),
                    selection,
                    &runtime.cas_dir,
                    archive,
                ))
                .await
            }
            ClosedWorkRelation::Relation(WorkRelation::SnapshotVerification {
                id,
                current_only,
            }) => {
                let (rows, path) = Box::pin(access.snapshot_verification(
                    selection,
                    id,
                    current_only,
                    NATIVE_SEARCH_CANDIDATES as usize,
                    &runtime.cas_dir,
                    archive,
                ))
                .await?;
                Some(ScopedWorkRead {
                    rows,
                    path,
                    ..Default::default()
                })
            }
            ClosedWorkRelation::ScopeEffectBinding(_)
            | ClosedWorkRelation::Relation(WorkRelation::OperationBinding(_)) => {
                let (operation, effect) = match relation {
                    ClosedWorkRelation::ScopeEffectBinding(id) => {
                        let operation = search
                            .read_handle()
                            .search_effect_operation(frontier, id)
                            .await
                            .ok()??;
                        (operation, Some(id.to_string()))
                    }
                    ClosedWorkRelation::Relation(WorkRelation::OperationBinding(operation)) => {
                        (operation, None)
                    }
                    _ => return None,
                };
                let mut archive_gap = false;
                if let Some(proof) = Box::pin(access.selected_operation_binding(
                    search,
                    operation,
                    selection,
                    &runtime.cas_dir,
                    archive,
                ))
                .await
                {
                    archive_gap = proof.archive_gap;
                    // A Task cannot use the physical prefix as proof of assignment.
                    if (!archive_gap || matches!(selection, MemoryScopeSelection::Task { .. }))
                        && let Some(proof) = match effect.as_deref() {
                            Some(id) => scope_effect_binding_path(proof, id),
                            None => Some(proof),
                        }
                    {
                        return Some(proof);
                    }
                }
                if effect.is_none() && matches!(selection, MemoryScopeSelection::Task { .. }) {
                    // A physical hop on its own is not an admitted result for a Task's assignment trace.
                    return Some(ScopedWorkRead {
                        path: RelationRead {
                            missing: relation.kinds().iter().copied().collect(),
                            ..Default::default()
                        },
                        ..Default::default()
                    });
                }
                let mut proof = Box::pin(access.selected_operation_effects(
                    operation,
                    (None, true),
                    selection,
                    &runtime.cas_dir,
                    archive,
                ))
                .await?;
                proof.archive_gap |= archive_gap;
                proof.path.missing.insert(BINDING_EFFECT_RELATION);
                match effect.as_deref() {
                    Some(id) => scope_effect_binding_path(proof, id),
                    None => Some(proof),
                }
            }
            ClosedWorkRelation::Support(root, include_evidence) => {
                Box::pin(access.support_cursor_trace(
                    &root.to_string(),
                    include_evidence,
                    NATIVE_SEARCH_CANDIDATES as usize,
                    &runtime.cas_dir,
                    archive,
                ))
                .await
            }
            ClosedWorkRelation::Transition {
                id,
                version,
                requested,
                verification,
                current_only,
            } => {
                let repository = repository?;
                let worktree = match selection {
                    MemoryScopeSelection::Worktree { worktree_id } => Some(worktree_id),
                    _ => None,
                };
                let Some((mut rows, mut path)) = Box::pin(access.selected_lineage(
                    (id, version),
                    (repository, worktree),
                    requested,
                    current_only,
                ))
                .await
                else {
                    return Some(ScopedWorkRead::default());
                };
                if verification {
                    rows.extend(
                        Box::pin(access.verify_lineage(
                            (repository, current_only),
                            &mut path,
                            NATIVE_SEARCH_CANDIDATES as usize,
                            &runtime.cas_dir,
                            archive,
                        ))
                        .await,
                    );
                }
                Some(ScopedWorkRead {
                    rows,
                    path,
                    ..Default::default()
                })
            }
            ClosedWorkRelation::Relation(WorkRelation::ProcedureUsage(
                procedure,
                usage,
                evidence,
            )) => {
                let worktree = match selection {
                    MemoryScopeSelection::Worktree { worktree_id } => Some(worktree_id),
                    _ => None,
                };
                let (rows, path) = Box::pin(access.selected_procedure_usage(
                    (repository?, worktree),
                    procedure,
                    usage,
                    evidence,
                    (&runtime.cas_dir, archive),
                ))
                .await?;
                Some(ScopedWorkRead {
                    rows,
                    path,
                    ..Default::default()
                })
            }
            ClosedWorkRelation::Relation(relation) => {
                Box::pin(self.read_episode_relation(
                    search,
                    &access,
                    (selection, relation),
                    &runtime.cas_dir,
                    archive,
                ))
                .await
            }
        }
    }

    async fn read_episode_relation(
        &self,
        search: &evertrace_store::SearchIndex,
        access: &SearchReadAccess<'_>,
        (selection, relation): (MemoryScopeSelection, WorkRelation),
        cas_dir: &std::path::Path,
        archive: &mut RelationArchiveBudget,
    ) -> Option<ScopedWorkRead> {
        use crate::search::read_context::named_assignment_attempt;
        use evertrace_domain::error::ErrorCode;
        let mut proof = ScopedWorkRead::default();
        proof.path.missing.extend(relation.kinds());
        let (episode_id, workstream) = match relation {
            WorkRelation::EpisodeAttempt(id) => (id, None),
            WorkRelation::WorkstreamEpisode(id) | WorkRelation::WorkstreamAttempt(id) => {
                let (row, stream, sources) =
                    match Box::pin(access.checked_workstream(id, cas_dir, archive)).await {
                        Ok(checked) => checked,
                        Err(evertrace_domain::error::ErrorCode::NotFound) => {
                            proof.archive_gap = true;
                            return Some(proof);
                        }
                        Err(_) => return None,
                    };
                if !assignment_row_in_scope(&row, selection) {
                    return None;
                }
                proof.archive_sources = sources;
                proof.rows.push(row);
                let Some(id) = stream.active_episode_id else {
                    return Some(proof);
                };
                (id, Some(stream))
            }
            _ => return None,
        };
        let episode_ref = episode_id.to_string();
        let Some((row, episode)) = Box::pin(access.checked_work_episode(episode_id))
            .await
            .filter(|(row, _)| assignment_row_in_scope(row, selection))
        else {
            return Some(proof);
        };
        if let Some(stream) = workstream {
            if !current_workstream_episode(&stream, &episode) {
                return Some(proof);
            }
            proof.path.edges.push((
                episode_ref.clone(),
                stream.workstream_id.to_string(),
                WORKSTREAM_EPISODE_RELATION.into(),
            ));
            proof.path.missing.remove(WORKSTREAM_EPISODE_RELATION);
        }
        proof
            .path
            .rows
            .push(evertrace_store::query::canonical_work_episode_source(&row, true).ok()?);
        proof.rows.push(row);
        if matches!(relation, WorkRelation::WorkstreamEpisode(_)) {
            return Some(proof);
        }
        let slots = (NATIVE_SEARCH_CANDIDATES as usize).saturating_sub(proof.rows.len());
        let mut admitted = 0;
        for id in episode.attempt_ids.iter().take(slots) {
            if std::time::Instant::now() >= access.deadline {
                return None;
            }
            let key = id.to_string();
            let member =
                match Box::pin(access.checked_current_reference(&key, None, "attempt")).await {
                    Ok(member) => member.selected,
                    Err(_) => {
                        proof.access_gap = true;
                        continue;
                    }
                };
            let Some(row) = member.filter(|row| assignment_row_in_scope(row, selection)) else {
                continue;
            };
            let JournalPayload::AttemptRecorded(attempt) = decode_search_state(&row).ok()? else {
                return None;
            };
            if attempt.attempt_id != *id || !named_assignment_attempt(&attempt, episode_id) {
                continue;
            }
            match Box::pin(access.assigned_attempt_sources(
                search,
                &attempt,
                &proof.archive_sources,
                cas_dir,
                archive,
            ))
            .await
            {
                Ok(Some(sources)) => {
                    proof.archive_sources.extend(sources);
                    proof.path.edges.push((
                        episode_ref.clone(),
                        key,
                        EPISODE_ATTEMPT_RELATION.into(),
                    ));
                    proof.rows.push(row);
                    admitted += 1;
                }
                Ok(None) => (),
                Err(ErrorCode::NotFound) => proof.archive_gap = true,
                Err(_) => proof.access_gap = true,
            }
        }
        if admitted > 0 && admitted == episode.attempt_ids.len() {
            proof.path.missing.remove(EPISODE_ATTEMPT_RELATION);
        }
        Some(proof)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_scoped_work(
        &self,
        search: &evertrace_store::SearchIndex,
        plan: &ScopedSearchPlan<'_>,
        (selection, shard_repository): (MemoryScopeSelection, Option<RepositoryId>),
        snapshot: &ProjectionSnapshot,
        index: &export::SearchReadIndex<'_>,
        report: Option<&evertrace_codex::HostProbeReport>,
        archive: &mut RelationArchiveBudget,
        deadline: std::time::Instant,
    ) -> Option<ScopedWorkRead> {
        let closed = match plan {
            ScopedSearchPlan::Task(relation) => Some(ClosedWorkRelation::Task(*relation)),
            ScopedSearchPlan::Relation(relation) => ClosedWorkRelation::bounded(*relation),
            ScopedSearchPlan::ScopeEffectBinding(effect) => {
                Some(ClosedWorkRelation::ScopeEffectBinding(*effect))
            }
            ScopedSearchPlan::NamedResearch { .. } => None,
        };
        if let Some(closed) = closed {
            return Box::pin(self.read_closed_work(
                search,
                (selection, closed),
                (snapshot.frontier, shard_repository),
                report,
                archive,
                deadline,
            ))
            .await;
        }
        let ScopedSearchPlan::NamedResearch {
            runs,
            results,
            ordinary,
            require_source_archive,
        } = plan
        else {
            return None;
        };
        let runtime = self.runtime_snapshot.as_ref()?;
        let access = SearchReadAccess {
            writer: &self.writer,
            authority: RepositoryReadAuthority::retained(report),
            selected_task: match selection {
                MemoryScopeSelection::Task { task_id } => Some(task_id),
                _ => None,
            },
            frontier: snapshot.frontier,
            config_hash: self.effective_config_hash,
            deadline,
        };
        let mut admitted = ScopedWorkRead::default();
        for &row in ordinary {
            match self
                .readable_search_row(snapshot, row, index, None, deadline)
                .await
            {
                Ok(()) => {
                    if *require_source_archive
                        && row.object_kind.as_deref() == Some("source_observation")
                    {
                        let id = row.object_id.as_ref()?;
                        if source_receipt(index, id)
                            .is_some_and(|receipt| !source_receipt_in_scope(&receipt, selection))
                        {
                            continue;
                        }
                        let sources = BTreeSet::from([id.clone()]);
                        if !self
                            .retained_relation_archive(&sources, index, archive, deadline)
                            .await
                        {
                            admitted.archive_gap = true;
                            continue;
                        }
                        admitted.archive_sources.insert(id.clone());
                    }
                    admitted.rows.push(row.clone());
                }
                Err(export::Failure::Denied) => {}
                Err(_) => admitted.access_gap = true,
            }
        }
        for &(revision, current_only) in runs {
            if let Some(proof) = Box::pin(access.named_run_lookup(
                selection,
                revision,
                current_only,
                &runtime.cas_dir,
                archive,
            ))
            .await
            {
                admitted.rows.extend(proof.rows);
                admitted.path.rows.extend(proof.path.rows);
                admitted.archive_gap |= proof.archive_gap;
            }
        }
        for &(revision, current_only) in results {
            if let Some(proof) = Box::pin(access.named_result_lookup(
                selection,
                revision,
                current_only,
                &runtime.cas_dir,
                archive,
            ))
            .await
            {
                admitted.rows.extend(proof.rows);
                admitted.path.rows.extend(proof.path.rows);
                admitted.archive_gap |= proof.archive_gap;
            }
        }
        Some(admitted)
    }

    async fn check_closed_work_cursor(
        &self,
        (selection, relation): (MemoryScopeSelection, ClosedWorkRelation),
        cursor: &mut SearchHitCursor,
        report: Option<&evertrace_codex::HostProbeReport>,
        deadline: std::time::Instant,
    ) -> Result<bool, HumanGovernanceError> {
        let runtime = self
            .runtime_snapshot
            .as_ref()
            .ok_or(HumanGovernanceError::Store)?;
        let search = evertrace_store::SearchIndex::open_with_read_handle(
            runtime
                .data_dir()
                .map_err(|_| HumanGovernanceError::Store)?,
            self.writer.read_handle(),
        )
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
        let scope_row = search
            .read_handle()
            .search_scope_row(cursor.frontier, selection)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let repository = selected_scope_row_repository(selection, scope_row.as_ref());
        if self
            .search_scope_gap(repository, report, deadline)
            .await?
            .is_some()
        {
            return Ok(false);
        }
        let Some(proof) = Box::pin(self.read_closed_work(
            &search,
            (selection, relation),
            (cursor.frontier, repository.ok().flatten()),
            report,
            &mut cursor.relation_archive_budget,
            deadline,
        ))
        .await
        else {
            return Ok(false);
        };
        let revisions: BTreeSet<_> = proof.revisions().map(String::as_str).collect();
        if proof.archive_sources != cursor.relation_archive_sources
            || !cursor
                .window
                .iter()
                .all(|hit| revisions.contains(hit.access_reference()))
        {
            return Ok(false);
        }
        let current_report = self.search_report().await;
        if search_policy(current_report.as_ref()) != cursor.policy
            || self
                .search_scope_gap(repository, current_report.as_ref(), deadline)
                .await?
                .is_some()
        {
            return Ok(false);
        }
        // Shards absent from the page still contribute to the scope decision.
        let shards = selected_task_scope(selection, scope_row.as_ref());
        if matches!(selection, MemoryScopeSelection::Task { .. }) && shards.is_none() {
            return Ok(false);
        }
        let blocked = self
            .blocked_task_shard_list(shards.as_deref(), current_report.as_ref(), deadline)
            .await?;
        Ok(blocked == cursor.blocked_task_shards)
    }

    // The inputs are only nominations. The existing retrieval and cursor paths still recheck access.
    #[allow(clippy::too_many_arguments)]
    async fn exact_search_snapshot(
        &self,
        frontier: u64,
        selection: MemoryScopeSelection,
        (raw, text): (&str, &str),
        facets: &QueryFacetSet,
        protected: &BTreeSet<ProtectedFacet>,
        prefix: Option<SourcePrefixBound>,
        deadline: std::time::Instant,
    ) -> Option<ProjectionSnapshot> {
        if facets.record_states.is_some() || selection == MemoryScopeSelection::Unassigned {
            return None;
        }
        if let Some(successor) =
            closed_support_snapshot_anchor(selection, (raw, text), facets, protected)
        {
            return tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.writer.read_handle().search_support_inputs(
                    frontier,
                    successor.parse().ok()?,
                    support_snapshot_dependencies,
                ),
            )
            .await
            .ok()?
            .ok()?;
        }
        let exact_sequence =
            crate::search::exact_source_sequence_refs(raw, text, facets, protected);
        let ordering = requested_ordering(&facets.temporal_qualifiers);
        let read_coverage = prefix.is_some()
            || exact_sequence.is_some()
            || ordering == Some(TemporalOrdering::SourceSequence);
        let sources = crate::search::exact_source_count_refs(raw, text, facets, protected)
            .or(exact_sequence)
            .or_else(|| crate::search::exact_source_event_refs(raw, text, facets, protected))
            .or_else(|| {
                (raw == text
                    && facets.parse_status == FacetParseStatus::Complete
                    && facets.polarity == Polarity::Positive
                    && facets.relation_requirements.is_empty()
                    && facets.explicit_exclusions.is_empty()
                    && matches!(
                        ordering,
                        Some(TemporalOrdering::EventTime | TemporalOrdering::SourceSequence)
                    ))
                .then(|| crate::search::nominated_time_refs(text, facets, protected))
                .flatten()
            })
            .and_then(|refs| {
                let mut roots = refs
                    .iter()
                    .map(|id| source_target_observation(id).map(|id| id.to_string()))
                    .collect::<Option<BTreeSet<_>>>()?;
                if let [qualifier] = facets.temporal_qualifiers.as_slice()
                    && let Some(anchor) = qualifier.source_sequence_ref()
                {
                    roots.insert(anchor.to_string());
                }
                Some(roots)
            });
        let (anchors, source_only) = if let Some((anchor, through)) = prefix {
            let roots = self
                .writer
                .search_source_prefix_roots(
                    frontier,
                    anchor,
                    through,
                    NATIVE_SEARCH_CANDIDATES as usize,
                    deadline,
                )
                .await
                .ok()??;
            (roots.into_iter().map(|id| id.to_string()).collect(), true)
        } else if let Some(sources) = sources {
            (sources.into_iter().collect::<Vec<_>>(), true)
        } else {
            use evertrace_domain::ids::ExperimentRunId;
            if selection == MemoryScopeSelection::Global {
                return None;
            }
            let anchors = named_research_targets(text, facets)?;
            if anchors.iter().any(|id| {
                id.parse::<RevisionId>().is_err()
                    && id.parse::<ResultEvidenceId>().is_err()
                    && id.parse::<ExperimentRunId>().is_err()
            }) {
                return None;
            }
            (anchors.into_owned(), false)
        };
        let mut rows = std::collections::BTreeMap::new();
        let mut coverage = BTreeSet::new();
        for key in &anchors {
            let revision_ref = key.parse::<RevisionId>().ok().map(|id| id.to_string());
            let query = ExactReadQuery::Record(ExactRecordQuery {
                reference: ExactRecordRef {
                    stable_key: key.clone(),
                    revision_ref,
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            });
            let (cancel, _on_drop) = evertrace_store::StoreReadHandle::cancellation_scope();
            let MetadataReadOutcome::Page(context) = self
                .writer
                .read_stored_fields_context(
                    Box::new(query),
                    cancel,
                    deadline,
                    self.effective_config_hash,
                )
                .await
                .ok()?
            else {
                return None;
            };
            let row = context.selected?;
            let kind = row.object_kind.as_deref();
            if context.state.frontier != frontier {
                return None;
            }
            if source_only && kind == Some("source_observation") {
                if read_coverage {
                    let (receipt, _) = crate::search::read_context::source_archive(key, |key| {
                        context.rows.iter().find(|row| row.row_id == key)
                    })?;
                    coverage.extend(source_coverage_keys(&receipt));
                }
                rows.extend(
                    context
                        .rows
                        .into_iter()
                        .map(|row| (row.row_id.clone(), row)),
                );
            } else if !source_only && matches!(kind, Some("experiment_run" | "result_evidence")) {
                rows.insert(row.row_id.clone(), row);
            } else {
                return None;
            }
        }
        let (controls, scope) = self
            .writer
            .read_handle()
            .search_controls(frontier, selection, coverage)
            .await
            .ok()??;
        rows.extend(
            scope
                .into_iter()
                .chain(controls)
                .map(|row| (row.row_id.clone(), row)),
        );
        let snapshot = ProjectionSnapshot {
            frontier,
            rows: rows.into_values().collect(),
        };
        if !source_only {
            // Other research records still use the regular corpus route.
            let index =
                export::SearchReadIndex::new(&snapshot, facets, selection, deadline).ok()?;
            named_research_plan(&anchors, facets, &index)?;
        }
        Some(snapshot)
    }

    #[allow(clippy::too_many_arguments)]
    async fn search_snapshot(
        &self,
        frontier: u64,
        selection: MemoryScopeSelection,
        text: (&str, &str),
        facets: &QueryFacetSet,
        protected: &BTreeSet<ProtectedFacet>,
        prefix: Option<SourcePrefixBound>,
        deadline: std::time::Instant,
    ) -> Result<Option<ProjectionSnapshot>, HumanGovernanceError> {
        let exact = Box::pin(self.exact_search_snapshot(
            frontier, selection, text, facets, protected, prefix, deadline,
        ))
        .await;
        if exact.is_some() || prefix.is_some() {
            // No other source can repair an unresolved or oversized closed prefix.
            return Ok(exact);
        }
        self.writer
            .current_objects_for_read(deadline)
            .await
            .map_err(|_| HumanGovernanceError::Store)
    }

    async fn check_corpus_cursor(
        &self,
        query: &HumanSearchQuery,
        cursor: &mut SearchHitCursor,
        report: Option<&evertrace_codex::HostProbeReport>,
        deadline: std::time::Instant,
    ) -> Result<bool, HumanGovernanceError> {
        let reader = self.writer.read_handle();
        let prefix = source_prefix_bound(
            query.selection,
            &query.text,
            &query.text,
            &query.facets,
            &BTreeSet::new(),
        );
        let Some(snapshot) = Box::pin(self.search_snapshot(
            cursor.frontier,
            query.selection,
            (&query.text, &query.text),
            &query.facets,
            &BTreeSet::new(),
            prefix,
            deadline,
        ))
        .await?
        else {
            return Ok(false);
        };
        if snapshot.frontier != cursor.frontier {
            return Ok(false);
        }
        let Ok(selected_repository) = selected_shard_repository(query.selection, &snapshot) else {
            return Ok(false);
        };
        if let Some(repository) = selected_repository
            && !self
                .search_shards_readable(
                    &[repository],
                    RepositoryReadAuthority::retained(report),
                    deadline,
                )
                .await?
        {
            return Ok(false);
        }
        let index =
            export::SearchReadIndex::new(&snapshot, &query.facets, query.selection, deadline)
                .map_err(|_| HumanGovernanceError::Store)?;
        let mut checks = BTreeSet::new();
        // A named sequence anchor may never be a hit, but still authorizes the page's basis.
        if let [qualifier] = query.facets.temporal_qualifiers.as_slice()
            && let Some(anchor) = qualifier.source_sequence_ref()
        {
            checks.insert(anchor.to_string());
        }
        let lineage_query =
            lineage_anchor(query.selection, selected_repository, &query.facets, &index);
        let work_plan = scoped_search_plan(query.selection, &query.text, &query.facets, &index);
        let mut lineage_checks = BTreeSet::new();
        let mut wiki_hits = BTreeSet::new();
        for hit in &cursor.window {
            if !matches!(
                work_plan.as_ref(),
                Some(ScopedSearchPlan::Relation(
                    WorkRelation::SnapshotVerification { .. }
                ))
            ) && (matches!(
                hit.object_kind.as_deref(),
                Some("worktree_transition" | "worktree_snapshot")
            ) || (hit.object_kind.as_deref() == Some("result_evidence")
                && lineage_query
                    .as_ref()
                    .is_some_and(|query| query.verification)))
            {
                lineage_checks.insert(hit.access_reference());
                continue;
            }
            if hit.object_kind.as_deref() == Some("wiki_projection") {
                wiki_hits.insert(hit.candidate_id.as_str());
            } else {
                checks.insert(hit.access_reference().to_owned());
            }
        }
        // Rebuild exact dependency coordinates at the cursor's pinned frontier, not from the client.
        let wiki_pages = if wiki_hits.is_empty() {
            Default::default()
        } else {
            let pages = wiki_navigation_pages(&snapshot, &index, Some(&wiki_hits), deadline)?;
            if pages.len() != wiki_hits.len() {
                return Ok(false);
            }
            checks.extend(
                pages
                    .values()
                    .flatten()
                    .filter_map(|row| row.current_revision_id.clone()),
            );
            pages
        };
        if let Some(plan) = work_plan.as_ref() {
            let runtime = self
                .runtime_snapshot
                .as_ref()
                .ok_or(HumanGovernanceError::Store)?;
            let search = evertrace_store::SearchIndex::open_with_read_handle(
                runtime
                    .data_dir()
                    .map_err(|_| HumanGovernanceError::Store)?,
                reader.clone(),
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
            let proof = Box::pin(self.read_scoped_work(
                &search,
                plan,
                (query.selection, selected_repository),
                &snapshot,
                &index,
                report,
                &mut cursor.relation_archive_budget,
                deadline,
            ))
            .await;
            if !proof.is_some_and(|proof| {
                proof.archive_sources == cursor.relation_archive_sources
                    && checks.is_subset(&proof.revisions().cloned().collect())
            }) {
                return Ok(false);
            }
        } else {
            checks.extend(cursor.relation_archive_sources.iter().cloned());
            let physical = repository_operation_read(query.selection, &query.facets, &index);
            if !self
                .search_checks_readable(
                    &snapshot,
                    &index,
                    &checks,
                    &mut cursor.relation_archive_budget,
                    research_anchor(query.selection, &query.text, &query.facets).is_some(),
                    physical.as_ref(),
                    deadline,
                )
                .await
                || !cursor.relation_archive_sources.is_empty()
                    && !self
                        .retained_relation_archive(
                            &cursor.relation_archive_sources,
                            &index,
                            &mut cursor.relation_archive_budget,
                            deadline,
                        )
                        .await
            {
                return Ok(false);
            }
        }
        if !self
            .search_assignments_readable(&snapshot, &index, &cursor.assignment_inputs, deadline)
            .await
        {
            return Ok(false);
        }
        if !wiki_pages.is_empty()
            && wiki_navigation_sources(wiki_pages, &checks, now_us()?, deadline)?.len()
                != wiki_hits.len()
        {
            return Ok(false);
        }
        if let Some(repository) = cursor.inherited_repository
            && !self
                .search_shards_readable(
                    &[repository],
                    RepositoryReadAuthority::observed(report),
                    deadline,
                )
                .await?
        {
            return Ok(false);
        }
        let current_report = self.search_report().await;
        if !lineage_checks.is_empty() {
            let Some(query) = &lineage_query else {
                return Ok(false);
            };
            let Some(lineage) = Box::pin(self.read_lineage(
                query,
                cursor.frontier,
                current_report.as_ref(),
                &mut cursor.relation_archive_budget,
                deadline,
            ))
            .await
            else {
                return Ok(false);
            };
            if !lineage_checks.into_iter().all(|id| lineage.covers(id)) {
                return Ok(false);
            }
        }
        // Hit checks cannot detect changes to shards that contributed no hits.
        if search_policy(current_report.as_ref()) != cursor.policy
            || self
                .blocked_task_shards(&index, query.selection, current_report.as_ref(), deadline)
                .await?
                != cursor.blocked_task_shards
        {
            return Ok(false);
        }
        Ok(true)
    }

    async fn resume_hits(
        &self,
        query: &HumanSearchQuery,
        paging: &HumanSearchPaging,
        key: &evertrace_capture::DeviceKey,
        binding: &[u8],
        mut cursor: SearchHitCursor,
        started: std::time::Instant,
    ) -> Result<HumanSearchPage, HumanGovernanceError> {
        let reader = self.writer.read_handle();
        let state = (cursor.frontier, cursor.data_identity);
        let exhausted = "search_cursor_budget_exhausted";
        let deadline =
            started + std::time::Duration::from_micros(cursor.budget.latency_us_remaining);
        let run = async {
            const CONFLICT: &str = "search_cursor_conflict";
            let observed = reader
                .state()
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if observed != state {
                return Ok(cursor_unavailable(observed.0, CONFLICT));
            }
            let conflict = || Ok(cursor_unavailable(observed.0, CONFLICT));
            let report = self.search_report().await;
            if search_policy(report.as_ref()) != cursor.policy {
                return conflict();
            }
            let closed =
                ClosedWorkRelation::from_query(query.selection, &query.text, &query.facets)
                    .or_else(|| {
                        // The first page owns semantic resolution; a sealed support continuation carries only hit identities.
                        let facets = &query.facets;
                        if facets.polarity != Polarity::Positive || facets.record_states.is_some() {
                            return None;
                        }
                        let root = support_anchor(query.selection, &query.text, facets)?
                            .parse()
                            .ok()?;
                        let include_evidence = facets
                            .relation_requirements
                            .iter()
                            .any(|kind| kind == SUPPORT_CONTRACT_EVIDENCE);
                        Some(ClosedWorkRelation::Support(root, include_evidence))
                    })
                    .filter(|_| {
                        cursor
                            .window
                            .iter()
                            .all(|hit| hit.object_kind.as_deref() != Some("wiki_projection"))
                            && cursor.assignment_inputs.is_empty()
                            && cursor.inherited_repository.is_none()
                    });
            let readable = if let Some(relation) = closed {
                Box::pin(self.check_closed_work_cursor(
                    (query.selection, relation),
                    &mut cursor,
                    report.as_ref(),
                    deadline,
                ))
                .await?
            } else {
                Box::pin(self.check_corpus_cursor(query, &mut cursor, report.as_ref(), deadline))
                    .await?
            };
            if !readable {
                return conflict();
            }
            if reader
                .state()
                .await
                .map_err(|_| HumanGovernanceError::Store)?
                != state
            {
                return conflict();
            }
            let runtime = self
                .runtime_snapshot
                .as_ref()
                .ok_or(HumanGovernanceError::Store)?;
            let stamp = evertrace_store::SearchIndex::current_stamp(
                runtime
                    .data_dir()
                    .map_err(|_| HumanGovernanceError::Store)?,
                reader,
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
            if stamp != (cursor.projection_version, cursor.frontier, cursor.frontier) {
                return Ok(cursor_unavailable(stamp.2, CONFLICT));
            }
            let remaining = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_micros();
            cursor.budget.latency_us_remaining = u64::try_from(remaining).unwrap_or_default();
            if cursor.budget.latency_us_remaining == 0 {
                return Ok(cursor_unavailable(cursor.frontier, exhausted));
            }
            let (hits, hit_page) = cursor.take_page(query.selection, paging.limit, key, binding)?;
            let page = HumanSearchPage {
                result: SearchResult {
                    layer: cursor.layer,
                    projection_frontier: cursor.frontier,
                    authoritative_frontier: cursor.frontier,
                    candidates: Vec::new(),
                    completeness: cursor.completeness,
                    degraded_reasons: cursor.reasons,
                    omitted_refs: BTreeSet::new(),
                    budget: cursor.budget,
                },
                grounded_view: None,
                hit_window: Some(hits),
                hit_page: Some(hit_page),
            };
            if !page.validate() {
                return Err(HumanGovernanceError::Store);
            }
            Ok(page)
        };
        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), run).await {
            Ok(result) if std::time::Instant::now() < deadline => result,
            _ => Ok(cursor_unavailable(state.0, exhausted)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn search_closed_work(
        &self,
        search: &evertrace_store::SearchIndex,
        state: (u64, ReadDataIdentity),
        query: &HumanSearchQuery,
        prepared: crate::search::protection::PreparedQuery,
        relation: ClosedWorkRelation,
        paging: Option<(&HumanSearchPaging, &[u8])>,
        key: &evertrace_capture::DeviceKey,
        deadline: std::time::Instant,
    ) -> Result<HumanSearchPage, HumanGovernanceError> {
        let (frontier, _) = state;
        let reader = search.read_handle();
        let Some((ledger, scope_row)) = reader
            .search_controls(frontier, query.selection, BTreeSet::new())
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return objects_unavailable(search, deadline).await;
        };
        let deletion = ObjectDeletionCurrentView::from_rows(frontier, &ledger)
            .map_err(|_| HumanGovernanceError::Store)?;
        let report = self.search_report().await;
        let selected_repository =
            selected_scope_row_repository(query.selection, scope_row.as_ref());
        if let Some(reason) = self
            .search_scope_gap(selected_repository, report.as_ref(), deadline)
            .await?
        {
            return search_inputs_unavailable(search, frontier, reason).await;
        }
        let repository = selected_repository.ok().flatten();
        let shards = selected_task_scope(query.selection, scope_row.as_ref());
        let mut archive = RelationArchiveBudget::default();
        let proof = Box::pin(self.read_closed_work(
            search,
            (query.selection, relation),
            (frontier, repository),
            report.as_ref(),
            &mut archive,
            deadline,
        ))
        .await;
        let blocked_task_shards = self
            .blocked_task_shard_list(shards.as_deref(), report.as_ref(), deadline)
            .await?;
        let refs = proof
            .iter()
            .flat_map(ScopedWorkRead::revisions)
            .cloned()
            .collect();
        let path = proof
            .as_ref()
            .map(|proof| proof.path.clone())
            .unwrap_or_else(|| RelationRead {
                missing: relation.kinds().iter().copied().collect(),
                ..Default::default()
            });
        let context = SearchContext {
            query_anchor: QueryAnchor::unavailable(),
            execution: None,
            intent: SearchIntent::HistoryLookup,
            raw_query: query.text.clone(),
            protected_query: prepared.text,
            protected_facets: prepared.protected_facets,
            query_facets: prepared.facets,
            task_id: match query.selection {
                MemoryScopeSelection::Task { task_id } => Some(task_id),
                _ => None,
            },
            repository_id: match query.selection {
                MemoryScopeSelection::Repository { repository_id } => Some(repository_id),
                _ => None,
            },
            worktree_id: match query.selection {
                MemoryScopeSelection::Worktree { worktree_id } => Some(worktree_id),
                _ => None,
            },
            suppression: SuppressionSnapshot::Current {
                generation: deletion.generation,
                ref_hashes: deletion.suppression_ref_hashes(),
            },
            budget: search_budget(deadline),
        };
        let production = crate::search::ProductionSearch::new(search.clone())
            .with_canonical_sources(frontier, path.rows.clone())
            .with_relation_read(Some(std::sync::Arc::new(path)))
            .with_validated_frontier(frontier)
            .with_readable_refs(frontier, refs);
        // The closed path contains all of its authorized relation sources.
        let (mut page, version) =
            Box::pin(production.retrieve(context, false, None, &|_, _| Ok(Vec::new()), None))
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
        let current_report = self.search_report().await;
        let current = Box::pin(self.read_closed_work(
            search,
            (query.selection, relation),
            (frontier, repository),
            current_report.as_ref(),
            &mut archive,
            deadline,
        ))
        .await;
        let scope_changed = self
            .search_scope_gap(Ok(repository), current_report.as_ref(), deadline)
            .await?
            .is_some();
        let policy = search_policy(current_report.as_ref());
        let blocked = self
            .blocked_task_shard_list(shards.as_deref(), current_report.as_ref(), deadline)
            .await?;
        let observed = reader
            .state()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let pinned = search
            .snapshot_after_validated_frontier(frontier)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if paging.is_some()
            && (observed != state || version.is_some_and(|version| pinned.version() != version))
        {
            return Ok(cursor_unavailable(
                pinned.authoritative_frontier(),
                "search_cursor_conflict",
            ));
        }
        let changed = current != proof
            || scope_changed
            || blocked != blocked_task_shards
            || policy != search_policy(report.as_ref())
            || observed != state
            || pinned.frontier() != frontier
            || pinned.authoritative_frontier() != frontier;
        if changed {
            withhold_changed_search(&mut page);
        }
        let projection_gap = proof.as_ref().is_none_or(|proof| proof.access_gap);
        let archive_gap = proof.as_ref().is_some_and(|proof| proof.archive_gap);
        let restricted = !changed
            && matches!(query.selection, MemoryScopeSelection::Task { .. })
            && blocked_task_shards
                .as_ref()
                .is_none_or(|blocked| !blocked.is_empty());
        for (applies, reason) in [
            (projection_gap, "some_projection_access_unavailable"),
            (archive_gap, "search_relation_source_unavailable"),
            (restricted, "source_read_restricted"),
        ] {
            if applies {
                page.result.degraded_reasons.insert(reason.into());
            }
        }
        if projection_gap || archive_gap || restricted {
            partial_search(&mut page);
        }
        finish_search_page(
            page,
            query.selection,
            paging.zip(version.map(|v| (state, v))),
            key,
            deadline,
            SearchHitInputs {
                policy,
                blocked_task_shards,
                relation_archive_budget: archive,
                relation_archive_sources: proof
                    .map(|proof| proof.archive_sources)
                    .unwrap_or_default(),
                ..Default::default()
            },
        )
    }

    /// Native read-only entry: no MCP binding, usage, cue, Returned or journal.
    pub async fn search(
        &self,
        query: Box<HumanSearchQuery>,
    ) -> Result<HumanSearchPage, HumanGovernanceError> {
        query
            .validate()
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let runtime = self
            .runtime_snapshot
            .as_ref()
            .ok_or(HumanGovernanceError::Store)?;
        let started = std::time::Instant::now();
        let deadline = started + presentation::READ_DEADLINE;
        // Load an existing key only. Reading never installs a key or imports data.
        let key = evertrace_capture::DeviceKeyStore::new(runtime.device_key_dir.clone())
            .load()
            .map_err(|_| HumanGovernanceError::Store)?;
        let binding = query
            .paging
            .as_ref()
            .map(|paging| {
                // Query bytes are authenticated in memory; the cursor carries neither query nor digest.
                serde_json::to_vec(&(
                    SEARCH_HIT_ORDER_REVISION,
                    &query.text,
                    &query.facets,
                    query.selection,
                    query.limit,
                    paging.limit,
                    self.effective_config_hash,
                ))
            })
            .transpose()
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        if let (Some(paging), Some(binding)) = (&query.paging, binding.as_ref())
            && let Some(after) = &paging.after
        {
            let cursor = SearchHitCursor::open(&key, binding, after)?;
            return self
                .resume_hits(&query, paging, &key, binding, cursor, started)
                .await;
        }
        let protected = crate::search::protection::prepare(&query.text, &query.facets, &key)
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let mut observed_frontiers = None;
        let future = async {
            let readers = self.writer.read_handle();
            let (search, projection_frontier) = evertrace_store::SearchIndex::open_with_checkpoint(
                runtime
                    .data_dir()
                    .map_err(|_| HumanGovernanceError::Store)?,
                readers.clone(),
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
            let state = readers
                .state()
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if projection_frontier > state.0 {
                return Err(HumanGovernanceError::Store);
            }
            observed_frontiers = Some((projection_frontier, state.0));
            if projection_frontier != state.0 {
                // A lagging index cannot answer. Do not start candidate authorization.
                let mut page = cursor_unavailable(state.0, "search_projection_stale");
                page.result.projection_frontier = projection_frontier;
                return Ok(page);
            }
            if protected.protected_facets.is_empty()
                && let Some(relation) = ClosedWorkRelation::from_query(
                    query.selection,
                    &protected.text,
                    &protected.facets,
                )
            {
                return Box::pin(self.search_closed_work(
                    &search,
                    state,
                    &query,
                    protected,
                    relation,
                    query.paging.as_ref().zip(binding.as_deref()),
                    &key,
                    deadline,
                ))
                .await;
            }
            Box::pin(self.search_corpus(
                &search,
                state,
                query,
                protected,
                (&key, binding.as_deref()),
                deadline,
            ))
            .await
        };
        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future).await {
            // A ready future can win the timer poll even after its read budget has expired.
            Ok(result) if std::time::Instant::now() < deadline => result,
            _ => {
                let (projection, authority) = observed_frontiers.unwrap_or_default();
                let mut page = cursor_unavailable(authority, "search_deadline_exhausted");
                page.result.projection_frontier = projection;
                Ok(page)
            }
        }
    }

    async fn search_corpus(
        &self,
        search: &evertrace_store::SearchIndex,
        state: (u64, ReadDataIdentity),
        query: Box<HumanSearchQuery>,
        protected: crate::search::protection::PreparedQuery,
        (key, binding): (&evertrace_capture::DeviceKey, Option<&[u8]>),
        deadline: std::time::Instant,
    ) -> Result<HumanSearchPage, HumanGovernanceError> {
        let runtime = self
            .runtime_snapshot
            .as_ref()
            .ok_or(HumanGovernanceError::Store)?;
        let start_state = binding.is_some().then_some(state);
        let prefix = source_prefix_bound(
            query.selection,
            &query.text,
            &protected.text,
            &protected.facets,
            &protected.protected_facets,
        );
        let Some(snapshot) = Box::pin(self.search_snapshot(
            state.0,
            query.selection,
            (&query.text, &protected.text),
            &protected.facets,
            &protected.protected_facets,
            prefix,
            deadline,
        ))
        .await?
        else {
            if prefix.is_some() {
                return search_inputs_unavailable(search, state.0, "count_domain_unverified").await;
            }
            return objects_unavailable(search, deadline).await;
        };
        let report = self.search_report().await;
        let selected_repository = selected_shard_repository(query.selection, &snapshot);
        if let Some(reason) = self
            .search_scope_gap(selected_repository, report.as_ref(), deadline)
            .await?
        {
            return search_inputs_unavailable(search, snapshot.frontier, reason).await;
        }
        if let Some(reason) = crate::search::unresolved_negation(&protected.facets) {
            return search_inputs_unavailable(search, snapshot.frontier, reason).await;
        }
        let index =
            export::SearchReadIndex::new(&snapshot, &protected.facets, query.selection, deadline)
                .map_err(|_| HumanGovernanceError::Store)?;
        let shard_repository = selected_repository.ok().flatten();
        let research_worktree = match query.selection {
            MemoryScopeSelection::Worktree { worktree_id } => Some(worktree_id),
            _ => None,
        };
        let research = if let Some(attempt) =
            research_anchor(query.selection, &protected.text, &protected.facets)
        {
            let anchor = attempt.to_string();
            let results = protected
                .facets
                .relation_requirements
                .iter()
                .any(|kind| kind == RUN_RESULT_RELATION);
            let root = research_head(&index, &anchor).filter(|row| {
                    shard_repository.is_some_and(|id| row.repository_id.as_deref() == Some(id.to_string().as_str()))
                        && research_worktree.is_none_or(|tree| {
                            matches!(row.payload_json.as_deref().and_then(|raw| serde_json::from_str(raw).ok()),
                                Some(evertrace_store::JournalPayload::AttemptRecorded(attempt))
                                    if attempt.worktree_instance_ids.contains(&tree))
                        })
                });
            let (mut keys, truncated) = if let Some(root) = root {
                if protected.facets.relation_requirements.is_empty() {
                    (BTreeSet::from([anchor.clone()]), false)
                } else {
                    let worktree = if let Some(tree) = research_worktree {
                        let stream = root
                            .workstream_id
                            .as_deref()
                            .and_then(|id| id.parse().ok())
                            .ok_or(HumanGovernanceError::Store)?;
                        Some((stream, tree))
                    } else {
                        None
                    };
                    research_neighbours(search, snapshot.frontier, attempt, worktree, results)
                        .await?
                }
            } else {
                (BTreeSet::new(), false)
            };
            if let (Some(tree), Some(root)) = (research_worktree, root) {
                // A same-repository Run is not necessarily in the selected Worktree.
                keys.retain(|key| {
                    key == &anchor
                        || research_head(&index, key).is_some_and(|row| {
                            research_endpoint_tree(row, root, &index, Some(tree), None).is_some()
                        })
                });
            }
            Some((anchor, root, keys, truncated))
        } else {
            None
        };
        let pinned_lineage =
            lineage_anchor(query.selection, shard_repository, &protected.facets, &index);
        let exact_lineage = shard_repository.is_some()
            && closed_exact_anchor(&protected.text, &protected.facets).is_some_and(|anchor| {
                (parse_transition_revision(anchor).is_some()
                    || anchor
                        .parse::<evertrace_domain::ids::WorktreeTransitionId>()
                        .is_ok())
                    && protected
                        .facets
                        .relation_requirements
                        .iter()
                        .any(|kind| LINEAGE_RELATIONS.contains(&kind.as_str()))
                    && protected.facets.relation_requirements.iter().all(|kind| {
                        LINEAGE_RELATIONS.contains(&kind.as_str())
                            || kind == SNAPSHOT_VERIFICATION_RESULT
                    })
            });
        let atom_history =
            closed_exact_anchor(&protected.text, &protected.facets).filter(|anchor| {
                protected.protected_facets.is_empty()
                    && protected.facets.temporal_mode == TemporalMode::Any
                    && protected.facets.polarity == Polarity::Positive
                    && protected.facets.relation_requirements.as_slice()
                        == [crate::search::ATOM_SUPERSEDES]
                    && anchor
                        .parse::<evertrace_domain::revision::RevisionId>()
                        .is_ok()
            });
        let exact_atom_history = atom_history.is_some();
        let mut refs = BTreeSet::new();
        let mut proposals = BTreeSet::new();
        let mut unavailable = research
            .as_ref()
            .is_some_and(|(_, _, _, truncated)| *truncated);
        let mut relation_archive_budget = RelationArchiveBudget::default();
        let mut relation_archive_gap = false;
        let mut relation_archive_sources = BTreeSet::new();
        let work_plan =
            scoped_search_plan(query.selection, &protected.text, &protected.facets, &index);
        let mut work_proof = None;
        let work_path = if let Some(plan) = work_plan.as_ref() {
            work_proof = Box::pin(self.read_scoped_work(
                search,
                plan,
                (query.selection, shard_repository),
                &snapshot,
                &index,
                report.as_ref(),
                &mut relation_archive_budget,
                deadline,
            ))
            .await;
            let path = if let Some(proof) = &work_proof {
                for row in &proof.rows {
                    if let Some(revision) = &row.current_revision_id {
                        refs.insert(revision.clone());
                        if row.object_kind.as_deref() == Some("revision_proposal_revision") {
                            proposals.insert(revision.clone());
                        }
                    }
                }
                relation_archive_gap = proof.archive_gap;
                relation_archive_sources.extend(proof.archive_sources.iter().cloned());
                unavailable |= proof.access_gap;
                proof.path.clone()
            } else {
                unavailable = true;
                RelationRead {
                    missing: plan.kinds().iter().copied().collect(),
                    ..Default::default()
                }
            };
            Some(std::sync::Arc::new(path))
        } else {
            None
        };
        let exact_sequence = crate::search::exact_source_sequence_refs(
            &query.text,
            &protected.text,
            &protected.facets,
            &protected.protected_facets,
        );
        let closed_sequence = exact_sequence.is_some();
        let facets = &protected.facets;
        let source_order = matches!(
            requested_ordering(&facets.temporal_qualifiers),
            Some(TemporalOrdering::EventTime | TemporalOrdering::SourceSequence)
        );
        let validity_query =
            matches!(facets.temporal_qualifiers.as_slice(), [qualifier] if qualifier.is_validity());
        let event_time = matches!(facets.temporal_qualifiers.as_slice(), [qualifier] if qualifier.is_event_time());
        let exact_sources = exact_sequence
            .or_else(|| {
                crate::search::exact_source_count_refs(
                    &query.text,
                    &protected.text,
                    facets,
                    &protected.protected_facets,
                )
            })
            .or_else(|| {
                crate::search::exact_source_event_refs(
                    &query.text,
                    &protected.text,
                    facets,
                    &protected.protected_facets,
                )
            });
        let time_targets = (facets.parse_status == FacetParseStatus::Complete
            && facets.polarity == Polarity::Positive
            && facets.relation_requirements.is_empty()
            && facets.explicit_exclusions.is_empty())
        .then(|| {
            crate::search::nominated_time_refs(&protected.text, facets, &protected.protected_facets)
        })
        .flatten();
        let closed_validity = validity_query && time_targets.is_some();
        let replacement_targets = crate::search::read_context::source_bridge_targets(facets);
        let source_comparison = time_targets.and(replacement_targets);
        // Descriptors only decide which reads to offer. They grant no access.
        // If a middle revision exists, keep the full witness choice and its hard gates.
        let no_middle = source_comparison.is_some_and(|[(_, left), (_, right)]| {
            let left = source_receipt(&index, &left.to_string());
            let right = source_receipt(&index, &right.to_string());
            match (&left, &right) {
                (Some(left), Some(right)) => {
                    source_revision_middle(&index, [left, right]).is_none()
                }
                _ => true,
            }
        });
        let exact_sources = exact_sources
            .or_else(|| time_targets.filter(|_| source_order || no_middle))
            .and_then(|references| {
                // Resolve the root for access only. Retrieval must match the original exact span.
                let mut roots = references
                    .iter()
                    .map(|reference| {
                        crate::search::source_target_observation(reference).map(|id| id.to_string())
                    })
                    .collect::<Option<BTreeSet<_>>>()?;
                if closed_sequence
                    && let [qualifier] = protected.facets.temporal_qualifiers.as_slice()
                    && let Some(anchor) = qualifier.source_sequence_ref()
                {
                    roots.insert(anchor.to_string());
                }
                Some(roots)
            });
        let exact_sources = exact_sources.or_else(|| {
            prefix.map(|(anchor, through)| {
                source_prefix_roots(&snapshot, &index, anchor, through, deadline)
                    .unwrap_or_default()
            })
        });
        let closed_sources = exact_sources.is_some();
        let (task_id, repository_id, worktree_id) = match query.selection.boundary() {
            Some(ScopeBoundary::Task { task_id }) => (Some(task_id), None, None),
            Some(ScopeBoundary::Repository { repository_id }) => (None, Some(repository_id), None),
            Some(ScopeBoundary::Worktree { worktree_id }) => (None, None, Some(worktree_id)),
            None => (None, None, None),
        };
        // The raw lexical channel has a hard scope. Exact, temporal and
        // relation queries may also need original or out-of-scope witnesses.
        let plain_lexical = facets.target_anchors.is_empty()
            && facets.exact_identifiers.is_empty()
            && facets.relation_requirements.is_empty()
            && facets.temporal_qualifiers.is_empty()
            && !facets.temporal_mode.has_temporal_predicate()
            && !facets
                .answer_shape
                .is_some_and(AnswerShape::uses_temporal_order)
            && !valid_target_reference(protected.text.trim())
            && !crate::search::has_search_filter(&protected.text);
        let source_role = if plain_lexical {
            facets
                .source_boundary
                .and_then(crate::search::evidence_source_role)
                .map(|(role, _)| role)
        } else {
            None
        };
        let literals = if plain_lexical {
            crate::search::lexical_answer_literals(
                facets,
                protected
                    .protected_facets
                    .iter()
                    .any(|facet| facet.blocks_ordinary_evidence()),
            )
        } else {
            &[]
        };
        let selection = query.selection;
        let scoped_lexical = plain_lexical && selection != MemoryScopeSelection::All;
        let task = task_id.map(|id| id.to_string());
        let repository = repository_id.map(|id| id.to_string());
        let worktree = worktree_id.map(|id| id.to_string());
        let surface_for =
            |row: &ObjectRow| indexed_evidence_surface(&index, row.object_id.as_deref()?);
        let in_scope = |surface: &ObjectRow| {
            !scoped_lexical
                || match (&task, &repository, &worktree) {
                    (Some(task), _, _) => surface.task_id.as_ref() == Some(task),
                    (_, Some(repository), _) => surface.repository_id.as_ref() == Some(repository),
                    (_, _, Some(worktree)) => surface.worktree_id.as_ref() == Some(worktree),
                    _ => {
                        surface.task_id.is_none()
                            && surface.repository_id.is_none()
                            && surface.worktree_id.is_none()
                    }
                }
        };
        // Only a complete, small selection can replace the scope-only admission plan.
        // Source role and answer literals are raw-channel predicates, not grants for other channels.
        let lexical_sources = 'plan: {
            if source_role.is_none() && literals.is_empty() {
                break 'plan None;
            }
            let mut offered = BTreeSet::new();
            for row in snapshot
                .data_rows()
                .filter(|row| row.object_kind.as_deref() == Some("source_observation"))
            {
                if std::time::Instant::now() >= deadline {
                    return Err(HumanGovernanceError::Store);
                }
                let eligible = surface_for(row).is_none_or(|surface| {
                    in_scope(surface)
                        && surface.payload_json.as_deref().is_none_or(|raw| {
                            let observation = row.object_id.as_deref().unwrap_or_default();
                            if literals.is_empty() {
                                return lexical_surface_role(raw, observation)
                                    .is_none_or(|actual| source_role == Some(actual));
                            }
                            let Ok(JournalPayload::EvidenceSurfaceRecorded(value)) =
                                serde_json::from_str(raw)
                            else {
                                return true;
                            };
                            value.source_observation_revision_ref.to_string().as_str()
                                != observation
                                || (source_role.is_none_or(|role| value.source_role == role)
                                    && literals
                                        .iter()
                                        .all(|literal| value.protected_text.contains(literal)))
                        })
                });
                if eligible {
                    offered.insert(row.row_id.as_str());
                    if offered.len() > usize::from(METADATA_READ_LIMIT) {
                        break 'plan None;
                    }
                }
            }
            Some(offered)
        };
        let support_request = support_anchor(selection, &protected.text, facets).map(str::to_owned);
        let support_evidence = facets
            .relation_requirements
            .iter()
            .any(|kind| kind == SUPPORT_CONTRACT_EVIDENCE);
        let support_sources = closed_support_snapshot_anchor(
            selection,
            (&query.text, &protected.text),
            facets,
            &protected.protected_facets,
        )
        .and_then(|root| {
            support_observation_roots(&snapshot, &index, root, support_evidence, deadline)
        });
        // A closed snippet query never runs raw FTS. Other object candidates
        // and their source dependencies still use the ordinary read checks.
        let exact_snippet_sources = (query.text == protected.text
            && protected.protected_facets.is_empty()
            && facets.answer_shape == Some(AnswerShape::SourceSnippet)
            && facets.polarity == Polarity::Positive
            && facets.relation_requirements.is_empty()
            && facets.temporal_qualifiers.is_empty()
            && matches!(
                facets.temporal_mode,
                TemporalMode::Any | TemporalMode::Current
            )
            && facets.lifecycle_boundary == LifecycleBoundary::Any
            && facets.permits_evidence_surfaces()
            && facets.record_states.is_none())
        .then(|| closed_exact_anchors(&protected.text, facets))
        .flatten()
        .and_then(|refs| {
            refs.iter()
                .map(|reference| source_target_observation(reference).map(|id| id.to_string()))
                .collect::<Option<BTreeSet<_>>>()
        });
        let source_reads = support_sources.as_ref().or(exact_snippet_sources.as_ref());
        let offered_source = |row: &ObjectRow| {
            row.object_kind.as_deref() != Some("source_observation")
                || if let Some(sources) = source_reads {
                    row.object_id
                        .as_ref()
                        .is_some_and(|id| sources.contains(id))
                } else {
                    match &lexical_sources {
                        Some(sources) => sources.contains(row.row_id.as_str()),
                        None => !scoped_lexical || surface_for(row).is_none_or(in_scope),
                    }
                }
        };
        let candidates = || Box::new(snapshot.data_rows().filter(|row| offered_source(row)));
        let observation_access = if research.is_none()
            && work_path.is_none()
            && !exact_lineage
            && !exact_atom_history
            && !closed_sources
        {
            Box::pin(search_observation_access(
                &self.writer,
                &RepositoryReadAuthority::retained(report.as_ref()),
                &snapshot,
                &index,
                candidates(),
                deadline,
            ))
            .await
        } else {
            Default::default()
        };
        let rows: Box<dyn Iterator<Item = &ObjectRow> + Send> =
            if let Some(sources) = &exact_sources {
                // Admit only the nominated observation roots; readable_search_row still checks each full dependency closure.
                Box::new(sources.iter().flat_map(|id| {
                    index
                        .get(id.as_str())
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(move |row| {
                            row.object_kind.as_deref() == Some("source_observation")
                                && row.object_id.as_ref() == Some(id)
                        })
                }))
            } else if let Some(root) = atom_history {
                // The shared relation stage authorizes each newly found predecessor.
                Box::new(
                    index
                        .get(root)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(move |row| {
                            row.object_kind.as_deref() == Some("atom_revision")
                                && row.current_revision_id.as_deref() == Some(root)
                        }),
                )
            } else if let Some((_, _, keys, _)) = &research {
                Box::new(keys.iter().filter_map(|key| research_head(&index, key)))
            } else if exact_lineage || work_path.is_some() {
                Box::new(std::iter::empty())
            } else {
                candidates()
            };
        for row in rows {
            let kind = row.object_kind.as_deref().unwrap_or_default();
            // Named or related Results require their pinned Run and archive, not just a projection ID.
            if kind == "wiki_projection"
                || (kind == "result_evidence" && research.is_none())
                || !matches!(kind, "source_observation" | "work_episode")
                    && !evertrace_domain::query::is_searchable_object_kind(kind)
            {
                continue;
            }
            if std::time::Instant::now() >= deadline {
                return Err(HumanGovernanceError::Store);
            }
            if let Some(allowed) = observation_access.get(row.row_id.as_str()) {
                if *allowed && let Some(id) = &row.object_id {
                    refs.insert(id.clone());
                }
                continue;
            }
            match self
                .readable_search_row(
                    &snapshot,
                    row,
                    &index,
                    (!observation_access.is_empty()).then_some(&observation_access),
                    deadline,
                )
                .await
            {
                Ok(()) => {
                    if research.is_some()
                        && matches!(kind, "experiment_run" | "result_evidence")
                        && !check_research_archive(
                            row,
                            &self.writer,
                            &runtime.cas_dir,
                            &index,
                            &mut relation_archive_budget,
                            deadline,
                        )
                        .await
                    {
                        relation_archive_gap = true;
                        continue;
                    }
                    let id = if kind == "source_observation" {
                        row.object_id.as_ref()
                    } else {
                        row.current_revision_id.as_ref().or(row.object_id.as_ref())
                    };
                    if let Some(id) = id {
                        refs.insert(id.clone());
                        if kind == "revision_proposal_revision" {
                            proposals.insert(id.clone());
                        }
                    } else {
                        unavailable = true;
                    }
                }
                Err(export::Failure::Denied) => {}
                Err(_) => unavailable = true,
            }
        }
        let temporal_sources = crate::search::named_temporal_archive_sources(facets);
        let mut revision_bridge = None;
        if work_path.is_none() && !temporal_sources.is_empty() {
            let check_metadata = query.selection != MemoryScopeSelection::All
                || facets.source_boundary.is_some()
                || facets.capture_completeness.is_some();
            // Proven nonmatches cannot consume archive budget or bind the cursor.
            let offered = |reference: &str| {
                !facets.explicit_exclusions.iter().any(|id| id == reference)
                    && !(check_metadata
                        && source_archive(&index, reference).is_some_and(
                            |(receipt, observation)| {
                                !source_receipt_in_scope(&receipt, query.selection)
                                    || (receipt.capture_completeness
                                        == observation.capture_completeness
                                        && source_facet_mismatch(facets, &observation)
                                            == Some(true))
                            },
                        ))
            };
            for reference in temporal_sources
                .intersection(&refs)
                .cloned()
                .collect::<Vec<_>>()
            {
                if !offered(&reference) {
                    continue;
                }
                let source = BTreeSet::from([reference.clone()]);
                if self
                    .retained_relation_archive(
                        &source,
                        &index,
                        &mut relation_archive_budget,
                        deadline,
                    )
                    .await
                {
                    relation_archive_sources.insert(reference);
                } else {
                    refs.remove(&reference);
                    relation_archive_gap = true;
                }
            }
            if let Some(targets) = replacement_targets
                && targets.iter().all(|(reference, id)| {
                    !crate::search::reference_excluded(&facets.explicit_exclusions, reference)
                        && offered(&id.to_string())
                })
                && let Some((endpoint, witnesses)) =
                    source_revision_bridge(&index, &refs, targets, deadline)
            {
                let mut proved = BTreeSet::new();
                let mut missing = false;
                for reference in witnesses {
                    if !offered(&reference) {
                        continue;
                    }
                    if self
                        .retained_relation_archive(
                            &BTreeSet::from([reference.clone()]),
                            &index,
                            &mut relation_archive_budget,
                            deadline,
                        )
                        .await
                    {
                        proved.insert(reference);
                    } else {
                        refs.remove(&reference);
                        missing = true;
                    }
                }
                if !proved.is_empty() {
                    revision_bridge = Some((endpoint, proved));
                } else {
                    relation_archive_gap |= missing;
                }
            }
        }
        let missing_inputs = if prefix.is_some() && refs.is_empty() {
            Some("count_domain_unverified")
        } else if (source_order && closed_sources && refs.is_empty())
            || source_comparison.is_some_and(|targets| {
                targets
                    .iter()
                    .all(|(_, id)| !refs.contains(&id.to_string()))
            })
        {
            Some("search_temporal_operands_unavailable")
        } else {
            None
        };
        if let Some(reason) = missing_inputs {
            return search_inputs_unavailable(search, snapshot.frontier, reason).await;
        }
        if work_path.is_none()
            && let Some(proof) = &index.live_episode
            && proof.admitted(&refs)
            && !proof
                .check_archive(
                    &self.writer,
                    &runtime.cas_dir,
                    &index,
                    &mut relation_archive_budget,
                    deadline,
                )
                .await
        {
            proof.withhold(&mut refs);
            relation_archive_gap = true;
        }
        let physical = if work_path.is_none() {
            repository_operation_read(query.selection, &protected.facets, &index)
        } else {
            None
        };
        let mut binding_source = None;
        let mut physical_operands = Vec::new();
        if let Some(proof) = &physical {
            if let Some(operands) = proof.repository_operands()
                && operands.iter().all(|operand| {
                    operand
                        .candidate_id
                        .as_ref()
                        .is_some_and(|id| refs.contains(id))
                })
            {
                if self
                    .retained_relation_archive(
                        &proof.physical_sources,
                        &index,
                        &mut relation_archive_budget,
                        deadline,
                    )
                    .await
                {
                    physical_operands = operands;
                } else {
                    relation_archive_gap = true;
                }
            }
            if physical_operands.is_empty() {
                refs.retain(|id| !proof.contains(id));
            }
        }
        if work_path.is_none()
            && !matches!(
                query.selection,
                MemoryScopeSelection::Global | MemoryScopeSelection::Unassigned
            )
            && let Some(row) = current_operation_binding(
                search,
                &index,
                &protected.facets,
                snapshot.frontier,
                deadline,
            )
            .await
            && self
                .readable_search_row(&snapshot, row, &index, None, deadline)
                .await
                .is_ok()
            && let Some(proof) = operation_binding_read(row, &index)
        {
            let mut source = evertrace_store::query::canonical_work_binding_source(row)
                .map_err(|_| HumanGovernanceError::Store)?;
            if let Some(operands) = proof.scoped_operands(query.selection, &mut source)
                && operands.iter().all(|operand| {
                    operand
                        .candidate_id
                        .as_ref()
                        .is_some_and(|id| refs.contains(id))
                })
            {
                let assignment: BTreeSet<_>;
                let sources = if physical.is_some() && !physical_operands.is_empty() {
                    assignment = proof
                        .sources
                        .difference(&proof.physical_sources)
                        .cloned()
                        .collect();
                    &assignment
                } else {
                    &proof.sources
                };
                if sources.is_empty()
                    || self
                        .retained_relation_archive(
                            sources,
                            &index,
                            &mut relation_archive_budget,
                            deadline,
                        )
                        .await
                {
                    refs.extend(source.candidate_id.iter().cloned());
                    binding_source = Some(source);
                    if physical_operands.is_empty() {
                        physical_operands = operands;
                    }
                } else {
                    relation_archive_gap = true;
                }
            }
        }
        let lineage = if let Some(query) = &pinned_lineage {
            Box::pin(self.read_lineage(
                query,
                snapshot.frontier,
                report.as_ref(),
                &mut relation_archive_budget,
                deadline,
            ))
            .await
            .map(std::sync::Arc::new)
        } else {
            None
        };
        if let Some(lineage) = &lineage {
            refs.extend(
                lineage
                    .rows
                    .iter()
                    .filter_map(|row| row.candidate_id.clone()),
            );
        }
        let suppression = ObjectDeletionCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let blocked_task_shards = self
            .blocked_task_shards(&index, query.selection, report.as_ref(), deadline)
            .await?;
        // A Task may have readable local work even with an unavailable repository shard.
        let task_restricted = task_id.is_some()
            && blocked_task_shards
                .as_ref()
                .is_none_or(|blocked| !blocked.is_empty());
        let budget = search_budget(deadline);
        if budget.latency_us_remaining == 0 {
            return Err(HumanGovernanceError::Store);
        }
        let context = SearchContext {
            query_anchor: QueryAnchor::unavailable(),
            execution: None,
            intent: SearchIntent::HistoryLookup,
            raw_query: query.text,
            protected_query: protected.text,
            protected_facets: protected.protected_facets,
            query_facets: protected.facets,
            task_id,
            repository_id,
            worktree_id,
            suppression: SuppressionSnapshot::Current {
                generation: suppression.generation,
                ref_hashes: suppression.suppression_ref_hashes(),
            },
            budget,
        };
        let (mut semantics, mut checks, active_repository) =
            crate::search::SemanticSearchResolution::for_human_read(
                &snapshot,
                &refs,
                &index,
                &context,
                report.as_ref(),
                now_us()?,
                deadline,
                {
                    let (snapshot, index) = (&snapshot, &index);
                    move |reference: &str| {
                        let row = index.get(reference).and_then(|rows| {
                            rows.iter().copied().find(|row| {
                                row.object_id.as_deref() == Some(reference)
                                    && row.object_kind.as_deref() == Some("source_observation")
                                    && !offered_source(row)
                            })
                        });
                        async move {
                            if let Some(row) = row {
                                self.readable_search_row(snapshot, row, index, None, deadline)
                                    .await
                                    .is_ok()
                            } else {
                                false
                            }
                        }
                    }
                },
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let support_read = if let Some(anchor) = support_request.as_deref() {
            let access = crate::search::read_context::SearchReadAccess {
                writer: &self.writer,
                authority: RepositoryReadAuthority::retained(report.as_ref()),
                frontier: snapshot.frontier,
                config_hash: self.effective_config_hash,
                deadline,
                selected_task: None,
            };
            global_support_path(
                &index,
                &refs,
                anchor,
                support_evidence,
                context.budget.candidates_remaining as usize,
                &access,
            )
            .await
        } else {
            None
        };
        let support = if let Some((mut path, archives)) = support_read {
            for (reference, sources) in archives {
                let pending: BTreeSet<_> = sources
                    .difference(&relation_archive_sources)
                    .cloned()
                    .collect();
                if pending.is_empty()
                    || self
                        .retained_relation_archive(
                            &pending,
                            &index,
                            &mut relation_archive_budget,
                            deadline,
                        )
                        .await
                {
                    relation_archive_sources.extend(pending);
                } else {
                    path.edges.retain(|(_, target, kind)| {
                        kind != SUPPORT_CONTRACT_EVIDENCE || target != &reference
                    });
                    path.missing.insert(SUPPORT_CONTRACT_EVIDENCE);
                    relation_archive_gap = true;
                }
            }
            Some(std::sync::Arc::new(path))
        } else {
            None
        };
        checks.extend(relation_archive_sources.iter().cloned());
        let mut inherited_repository = active_repository.filter(|_| {
            !semantics.inherited_global_constraints.is_empty()
                && !context.query_facets.temporal_mode.has_temporal_predicate()
        });
        // The selection was already checked. Only an observed authority may
        // additionally supply inherited normative context.
        if inherited_repository.is_some() && report.is_none() {
            semantics.incomplete = true;
            inherited_repository = None;
        }
        if inherited_repository.is_none() {
            semantics.inherited_global_constraints.clear();
        }
        let semantics = std::sync::Arc::new(semantics);
        let facets = &context.query_facets;
        let wiki = if query.selection == MemoryScopeSelection::All
            && facets.answer_shape.is_none()
            && facets.record_states.is_none()
            && facets.relation_requirements.is_empty()
            && facets.temporal_qualifiers.is_empty()
            && !facets.temporal_mode.has_temporal_predicate()
            && facets.statement_role == StatementRole::Unknown
        {
            wiki_navigation_sources(
                wiki_navigation_pages(&snapshot, &index, None, deadline)?,
                &refs,
                now_us()?,
                deadline,
            )?
        } else {
            Default::default()
        };
        refs.extend(wiki.keys().cloned());
        let sequence_scope = source_sequence_scope(
            &index,
            &refs,
            &context.query_facets,
            prefix.map(|_| context.budget.candidates_remaining),
            closed_sequence,
            deadline,
        );
        if let Some(scope) = &sequence_scope {
            checks.insert(scope.source_anchor.to_string());
            if closed_sequence || scope.source_prefix_ranges.is_some() {
                checks.extend(scope.positions.keys().cloned());
            }
        }
        let (recall_sources, recall_incomplete, matched) = if event_time
            || exact_atom_history
            || work_path.is_some()
            || closed_sources
            || closed_validity
        {
            // Event clocks and closed operands do not come from live Recall or cue matches.
            Default::default()
        } else {
            let (sources, recall_checks, incomplete) = self
                .recall_source_refs(&snapshot, &index, &refs, deadline)
                .await?;
            let matched = self
                .matched_cue_sources(&snapshot, &index, &refs, &context, deadline)
                .await?;
            checks.extend(recall_checks);
            checks.extend(matched.checks.iter().cloned());
            (sources, incomplete, matched)
        };
        let mut source_references = context.query_facets.target_anchors.clone();
        source_references.extend(context.query_facets.exact_identifiers.iter().cloned());
        if index.contains_key(context.protected_query.as_str()) {
            source_references.push(context.protected_query.clone());
        }
        source_references.extend(recall_sources.iter().cloned());
        source_references.extend(matched.references.iter().chain(&matched.contexts).cloned());
        let mut canonical_sources = if work_path.is_some() {
            Vec::new() // The closed proof owns its canonical endpoints.
        } else {
            canonical_episode_sources(
                snapshot.frontier,
                &index,
                &refs,
                &source_references,
                deadline,
                false,
            )?
        };
        let scoped_operation = physical_operands
            .first()
            .filter(|row| row.object_kind.as_deref() == Some("operation"))
            .and_then(|row| row.candidate_id.clone());
        canonical_sources.extend(physical_operands);
        if let Some((anchor, Some(root), keys, _)) = &research
            && root
                .current_revision_id
                .as_ref()
                .is_some_and(|id| refs.contains(id))
        {
            if let Some(tree) = research_worktree {
                canonical_sources.push(
                    evertrace_store::query::scoped_research_source(root, root, tree, true)
                        .map_err(|_| HumanGovernanceError::Store)?,
                );
            }
            for key in keys.iter().filter(|key| *key != anchor) {
                let Some(row) = research_head(&index, key) else {
                    continue;
                };
                if !row
                    .current_revision_id
                    .as_ref()
                    .is_some_and(|id| refs.contains(id))
                {
                    continue;
                }
                let Some(tree) =
                    research_endpoint_tree(row, root, &index, research_worktree, Some(&refs))
                else {
                    continue;
                };
                canonical_sources.push(
                    evertrace_store::query::scoped_research_source(row, root, tree, true)
                        .map_err(|_| HumanGovernanceError::Store)?,
                );
            }
        }
        if let Some(read) = lineage.as_ref().or(support.as_ref()).or(work_path.as_ref()) {
            canonical_sources.extend(read.rows.iter().cloned());
        }
        let relation_sources = |targets: &[String], readable: &BTreeSet<String>| {
            let mut sources = canonical_episode_sources(
                snapshot.frontier,
                &index,
                readable,
                targets,
                deadline,
                true,
            )
            .map_err(|_| crate::search::SearchError::Corrupt)?;
            if let Some(binding) = &binding_source
                && binding
                    .candidate_id
                    .as_ref()
                    .is_some_and(|id| targets.contains(id) && readable.contains(id))
            {
                sources.push(binding.clone());
            }
            Ok(sources)
        };
        let validity_timeline = context.query_facets.answer_shape == Some(AnswerShape::Timeline)
            && context.query_facets.temporal_qualifiers.is_empty();
        let latest = context.query_facets.answer_shape == Some(AnswerShape::Latest);
        let unqualified_latest = latest && context.query_facets.temporal_qualifiers.is_empty();
        let research_timeline = validity_timeline
            && matches!(
                work_plan.as_ref(),
                Some(ScopedSearchPlan::NamedResearch { .. })
            );
        let ordering = requested_ordering(&context.query_facets.temporal_qualifiers);
        let supersession_order = ordering == Some(TemporalOrdering::Supersession);
        let sequence_order = ordering == Some(TemporalOrdering::SourceSequence);
        let sequence_query = context
            .query_facets
            .temporal_qualifiers
            .iter()
            .any(|qualifier| qualifier.source_sequence_ref().is_some());
        let time_reader = |reference: &str| {
            let contextual = semantics.states.get(reference)
                == Some(&SemanticResolution::Normative(
                    NormativeResolutionState::Active,
                ));
            if sequence_query {
                return contextual.then_some(crate::search::TemporalPosition::Object {
                    validity: None,
                    revision_order: None,
                    contextual,
                });
            }
            if !validity_query && let Some(receipt) = source_receipt(&index, reference) {
                let coverage_complete = (validity_timeline
                    || unqualified_latest
                    || supersession_order
                    || sequence_order)
                    && source_coverage_complete(&index, &receipt, None);
                let revision_order = (validity_timeline
                    || unqualified_latest
                    || supersession_order)
                    .then(|| RevisionOrderPosition {
                        anchor: receipt.source_observation_id.to_string(),
                        sequence: 0,
                    });
                let previous_revision = revision_order
                    .as_ref()
                    .and_then(|_| source_predecessor(&index, &receipt));
                return Some(crate::search::TemporalPosition::Source {
                    receipt,
                    coverage_complete,
                    previous_revision,
                    revision_order,
                });
            }
            let validity = (validity_query || validity_timeline)
                .then(|| atom_validity(&index, reference))
                .flatten();
            let revision_order = (unqualified_latest || supersession_order || research_timeline)
                .then(|| object_revision_order(&index, reference))
                .flatten();
            (validity.is_some() || revision_order.is_some()).then_some(
                crate::search::TemporalPosition::Object {
                    validity,
                    revision_order,
                    contextual,
                },
            )
        };
        let time_query = sequence_query
            || context.query_facets.temporal_mode.has_temporal_predicate()
            || context
                .query_facets
                .answer_shape
                .is_some_and(AnswerShape::uses_temporal_order);
        let mut time_refs: Option<BTreeSet<String>> = None;
        if context.query_facets.temporal_mode.has_temporal_predicate() && !sequence_query {
            for reference in &refs {
                if std::time::Instant::now() >= deadline {
                    return Err(HumanGovernanceError::Store);
                }
                if time_reader(reference).is_some_and(|position| {
                    position.matches(&context.query_facets.temporal_qualifiers) == Some(false)
                        && !position.contextual()
                        && !context.query_facets.target_anchors.iter().any(|target| {
                            target == reference
                                || index.get(reference.as_str()).is_some_and(|rows| {
                                    rows.iter()
                                        .any(|row| row.object_id.as_ref() == Some(target))
                                })
                        })
                }) {
                    time_refs
                        .get_or_insert_with(|| refs.clone())
                        .remove(reference);
                }
            }
        }
        let time_scope = time_query.then_some(crate::search::TemporalReadScope {
            revision_bridge: revision_bridge
                .as_ref()
                .map(|(anchor, witnesses)| (anchor.as_str(), witnesses)),
            frontier: snapshot.frontier,
            read: &time_reader,
            readable_refs: time_refs.as_ref(),
            // A named Run or Result is an object operand, not a source-clock observation.
            source_domain: !validity_query
                && !sequence_query
                && !matches!(
                    work_plan.as_ref(),
                    Some(ScopedSearchPlan::NamedResearch { .. })
                ),
        });
        if let Some(root) = support_request.as_deref() {
            // An exact support trace admits only the nominated operand and proven edge endpoints.
            let operands = support
                .iter()
                .flat_map(|path| {
                    path.edges
                        .iter()
                        .flat_map(|(from, to, _)| [from.as_str(), to.as_str()])
                })
                .chain(std::iter::once(root))
                .collect::<BTreeSet<_>>();
            refs.retain(|reference| operands.contains(reference.as_str()));
        }
        let follow_up = context.budget.follow_ups_remaining > 0
            && facets
                .exact_identifiers
                .iter()
                .any(|id| !valid_target_reference(id));
        let scoped_read =
            (exact_atom_history || follow_up).then_some(crate::search::NativeSearchRead {
                access: SearchReadAccess {
                    writer: &self.writer,
                    authority: RepositoryReadAuthority::retained(report.as_ref()),
                    frontier: snapshot.frontier,
                    config_hash: self.effective_config_hash,
                    deadline,
                    selected_task: None,
                },
                archive: (&runtime.cas_dir, &mut relation_archive_budget),
                discover_atom_revisions: exact_atom_history,
            });
        let mut production = crate::search::ProductionSearch::new(search.clone())
            .with_source_candidates(facets.lifecycle_boundary == LifecycleBoundary::Any)
            .with_canonical_sources(snapshot.frontier, canonical_sources)
            .with_relation_read(lineage.clone().or(support).or(work_path))
            .with_recall_sources(recall_sources)
            .with_matched_sources(matched.references, matched.contexts)
            .with_sequence_scope(sequence_scope)
            .with_semantic_resolution(std::sync::Arc::clone(&semantics))
            .with_validated_frontier(snapshot.frontier)
            .with_method_proposals(proposals);
        let mut source_nonmatches = BTreeSet::new();
        let mut exact_text_gaps = Vec::new();
        let review_text = reviews_source_text(&context);
        for reference in source_review_operands(&context, review_text) {
            match review_exact_source(
                reference,
                facets,
                review_text,
                query.selection,
                &refs,
                &index,
            ) {
                Some((ExactSourceReview::Filtered, source)) => {
                    checks.insert(source);
                    source_nonmatches.insert(reference.to_owned());
                }
                Some((ExactSourceReview::TextUnavailable, _)) => {
                    exact_text_gaps.push(reference.to_owned())
                }
                None => (),
            }
        }
        production = production.with_exact_source_nonmatches(source_nonmatches);
        let mut assignment_inputs = AssignmentInputs::new();
        if let Some(states) = &facets.record_states {
            let (selection, inputs) = Box::pin(search_state_selection(
                self,
                &snapshot,
                &context,
                states,
                &index,
                query.selection,
                scoped_operation.as_deref(),
                &refs,
                deadline,
            ))
            .await?;
            // A nonmatch still contributes to the answer. Recheck the exact revision, not its history.
            checks.extend(selection.exact_nonmatches.values().cloned());
            assignment_inputs = inputs;
            production = production.with_state_selection(selection);
        }
        production = production.with_readable_refs(snapshot.frontier, refs);
        if exact_atom_history {
            production = production.with_exact_object_kind("atom_revision");
        }
        let (mut page, projection_version) = Box::pin(production.retrieve(
            context,
            query.selection == MemoryScopeSelection::Global,
            time_scope.as_ref(),
            &relation_sources,
            scoped_read,
        ))
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
        if matched.unknown {
            page.result
                .degraded_reasons
                .insert("matched_cue_condition_unknown".into());
        }
        if !matched.omitted.is_empty() {
            page.result
                .degraded_reasons
                .insert("matched_cue_context_budget_exhausted".into());
            page.result
                .omitted_refs
                .extend(matched.omitted.iter().cloned());
        }
        // A missing excerpt stays a gap even if a different named source has a hit.
        exact_text_gaps.retain(|id| {
            !page
                .result
                .candidates
                .iter()
                .any(|candidate| candidate.matches_reference(id))
                && !page
                    .hit_window
                    .iter()
                    .flatten()
                    .any(|hit| hit.access_reference() == id)
        });
        checks.extend(exact_text_gaps.iter().cloned());
        // A quoted follow-up is outside the hit window but still depends on its original.
        if let Some(source) = page
            .grounded_view
            .as_ref()
            .and_then(|view| view.candidate_set.added_candidate_refs.first())
            .and_then(|reference| source_target_observation(reference))
        {
            relation_archive_sources.insert(source.to_string());
        }
        // Trust/report state can change without a new journal event. Recheck
        // returned and interpretation dependencies before exposing fields.
        let mut recheck = |id: &str| {
            if lineage.as_ref().is_some_and(|lineage| lineage.covers(id)) {
                return; // Exact lineage is checked together, below, against the same frontier.
            }
            if let Some(inputs) = wiki.get(id) {
                checks.extend(inputs.iter().cloned());
            } else {
                checks.insert(id.to_owned());
            }
        };
        let quoted = page.result.candidates.iter().map(|candidate| {
            if candidate.row_variant == SearchCandidateVariant::EvidenceSurface {
                candidate.source_ref.as_str()
            } else {
                candidate.candidate_id.as_str()
            }
        });
        for reference in quoted.chain(
            page.hit_window
                .iter()
                .flatten()
                .map(HumanSearchHit::access_reference),
        ) {
            if revision_bridge
                .as_ref()
                .is_some_and(|(_, witnesses)| witnesses.contains(reference))
            {
                relation_archive_sources.insert(reference.to_owned());
            }
            recheck(reference);
        }
        for id in &page.result.omitted_refs {
            if let Some((source, _, _)) =
                evertrace_domain::evidence::EvidenceSurface::parse_candidate_ref(id)
            {
                recheck(&source.to_string());
            } else {
                recheck(id);
            }
        }
        let current_report = self.search_report().await;
        let mut access_changed = if let Some(plan) = work_plan.as_ref() {
            let current = Box::pin(self.read_scoped_work(
                search,
                plan,
                (query.selection, shard_repository),
                &snapshot,
                &index,
                current_report.as_ref(),
                &mut relation_archive_budget,
                deadline,
            ))
            .await;
            current != work_proof
        } else {
            !self
                .search_checks_readable(
                    &snapshot,
                    &index,
                    &checks,
                    &mut relation_archive_budget,
                    research.is_some(),
                    physical.as_ref(),
                    deadline,
                )
                .await
                || !relation_archive_sources.is_empty()
                    && !self
                        .retained_relation_archive(
                            &relation_archive_sources,
                            &index,
                            &mut relation_archive_budget,
                            deadline,
                        )
                        .await
        };
        if !access_changed {
            access_changed = !self
                .search_assignments_readable(&snapshot, &index, &assignment_inputs, deadline)
                .await;
        }
        if let (Some(lineage), Some(query)) = (&lineage, &pinned_lineage) {
            access_changed |= Box::pin(self.read_lineage(
                query,
                snapshot.frontier,
                current_report.as_ref(),
                &mut relation_archive_budget,
                deadline,
            ))
            .await
            .as_ref()
                != Some(lineage.as_ref());
        }
        if let Ok(Some(repository)) = selected_repository
            && !self
                .search_shards_readable(
                    &[repository],
                    RepositoryReadAuthority::retained(current_report.as_ref()),
                    deadline,
                )
                .await?
        {
            access_changed = true;
        }
        access_changed |= self
            .blocked_task_shards(&index, query.selection, current_report.as_ref(), deadline)
            .await?
            != blocked_task_shards;
        if let Some(before) = start_state {
            let state = self
                .writer
                .read_handle()
                .state()
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if before != state || before.0 != snapshot.frontier {
                return Ok(cursor_unavailable(state.0, "search_cursor_conflict"));
            }
        }
        // The writer's authority read above must not wait while a search snapshot lease is held.
        let current = search
            .snapshot_after_validated_frontier(snapshot.frontier)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let policy = search_policy(current_report.as_ref());
        if binding.is_some()
            && projection_version.is_some_and(|version| current.version() != version)
        {
            return Ok(cursor_unavailable(
                current.authoritative_frontier(),
                "search_cursor_conflict",
            ));
        }
        let boundary_changed = access_changed
            || policy != search_policy(report.as_ref())
            || current.frontier() != snapshot.frontier
            || current.authoritative_frontier() != snapshot.frontier;
        if boundary_changed {
            withhold_changed_search(&mut page);
        }
        if recall_incomplete {
            page.result
                .degraded_reasons
                .insert("recall_source_context_unavailable".into());
        }
        let projection_gap =
            unavailable || recall_incomplete || matched.unknown || !matched.omitted.is_empty();
        if projection_gap {
            page.result
                .degraded_reasons
                .insert("some_projection_access_unavailable".into());
        }
        let text_gap = !boundary_changed && !exact_text_gaps.is_empty();
        if text_gap {
            page.result
                .degraded_reasons
                .insert("search_source_text_unavailable".into());
        }
        let task_restricted = task_restricted && !boundary_changed;
        if task_restricted {
            page.result
                .degraded_reasons
                .insert("source_read_restricted".into());
        }
        if relation_archive_gap {
            page.result
                .degraded_reasons
                .insert("search_relation_source_unavailable".into());
        }
        if projection_gap || text_gap || task_restricted || relation_archive_gap {
            partial_search(&mut page);
        }
        let paging = query
            .paging
            .as_ref()
            .zip(binding)
            .zip(start_state.zip(projection_version));
        finish_search_page(
            page,
            query.selection,
            paging,
            key,
            deadline,
            SearchHitInputs {
                policy,
                inherited_repository,
                blocked_task_shards,
                relation_archive_budget,
                relation_archive_sources,
                assignment_inputs,
            },
        )
    }
}
