//! Bounded production retrieval and separate request-local diagnostics.

use evertrace_domain::evidence::CaptureCompleteness;
use evertrace_domain::query::{
    AnswerShape, CountUnit, FacetParseStatus, LifecycleBoundary, Polarity, ProtectedFacet,
    QueryError, QueryFacetSet, ScopeBoundary, SourceBoundary, StatementRole, TemporalMode,
    TemporalOrdering, TemporalQualifier, valid_target_reference,
};
use evertrace_domain::revision::RevisionId;

mod diagnostic;
pub(crate) mod execution;
mod production;
pub(crate) mod protection;
pub(crate) mod read_context;
mod resolution;
mod retrieval;

pub(crate) use production::{
    NativeSearchRead, SearchStateSelection, SourceSequenceScope, TemporalPosition,
    TemporalReadScope, evidence_source_role, exact_query_reference,
};
pub(crate) use resolution::{
    CurrentRule, SemanticSearchResolution, checked_core_rule, current_rule_precondition,
    resolve_scoped_rules, scoped_rule_semantics,
};
pub(crate) use retrieval::matches_packed_snippet;

pub use diagnostic::{DiagnosticRetrieval, DiagnosticSession};
pub use production::{DiagnosticFtsFailure, ProductionSearch, SearchError};

pub(crate) const ATOM_SUPERSEDES: &str = "atom_supersedes";

const FILTER_SEPARATOR: &str = "; filter ";

pub(crate) fn exact_anchor_text<'a>(text: &str, facets: &'a QueryFacetSet) -> Option<&'a [String]> {
    let anchors = facets.target_anchors.as_slice();
    let same_text = match anchors {
        [] => false,
        [anchor] => text == anchor,
        _ => text == anchors.join(" "),
    };
    (same_text
        && anchors == facets.exact_identifiers
        && facets.parse_status == FacetParseStatus::Complete)
        .then_some(anchors)
}

pub(crate) fn closed_exact_anchors<'a>(
    text: &str,
    facets: &'a QueryFacetSet,
) -> Option<&'a [String]> {
    if facets.statement_role != StatementRole::Unknown
        || facets.source_boundary.is_some()
        || !facets.condition_literals.is_empty()
        || !facets.explicit_exclusions.is_empty()
    {
        return None;
    }
    exact_anchor_text(text, facets)
}

/// A Count of explicit source coordinates is closed only when nothing requires a wider retrieval.
pub(crate) fn exact_source_count_refs<'a>(
    raw: &str,
    text: &str,
    facets: &'a QueryFacetSet,
    protected: &std::collections::BTreeSet<ProtectedFacet>,
) -> Option<&'a [String]> {
    if facets.answer_shape != Some(AnswerShape::Count)
        || facets.count_unit() != Some(CountUnit::SourceObservation)
        || !facets.temporal_qualifiers.is_empty()
        || facets.temporal_mode.has_temporal_predicate()
    {
        return None;
    }
    exact_source_refs(raw, text, facets, protected)
}

/// An exact source predicate filters named operands, not the rest of the source's history.
pub(crate) fn exact_source_sequence_refs<'a>(
    raw: &str,
    text: &str,
    facets: &'a QueryFacetSet,
    protected: &std::collections::BTreeSet<ProtectedFacet>,
) -> Option<&'a [String]> {
    let [qualifier] = facets.temporal_qualifiers.as_slice() else {
        return None;
    };
    qualifier.source_sequence_ref()?;
    if !matches!(
        facets.answer_shape,
        Some(AnswerShape::SourceSnippet | AnswerShape::Timeline | AnswerShape::Latest)
    ) || facets.source_boundary.is_some()
        || facets.lifecycle_boundary == LifecycleBoundary::Terminal
    {
        return None;
    }
    exact_source_refs(raw, text, facets, protected)
}

pub(crate) fn exact_source_event_refs<'a>(
    raw: &str,
    text: &str,
    facets: &'a QueryFacetSet,
    protected: &std::collections::BTreeSet<ProtectedFacet>,
) -> Option<&'a [String]> {
    let [qualifier] = facets.temporal_qualifiers.as_slice() else {
        return None;
    };
    if !facets.temporal_mode.has_temporal_predicate() || !qualifier.is_event_time() {
        return None;
    }
    match facets.answer_shape {
        Some(
            AnswerShape::SourceSnippet
            | AnswerShape::EntityList
            | AnswerShape::Timeline
            | AnswerShape::Latest,
        ) => {}
        Some(AnswerShape::Count) if facets.count_unit() == Some(CountUnit::SourceObservation) => {}
        _ => return None,
    }
    closed_exact_anchors(text, facets)?;
    exact_source_refs(raw, text, facets, protected)
}

fn exact_source_refs<'a>(
    raw: &str,
    text: &str,
    facets: &'a QueryFacetSet,
    protected: &std::collections::BTreeSet<ProtectedFacet>,
) -> Option<&'a [String]> {
    let targets = &facets.target_anchors;
    (facets.parse_status == FacetParseStatus::Complete
        && facets.statement_role == StatementRole::Unknown
        && facets.polarity == Polarity::Positive
        && facets.object_kind.is_none()
        && facets.record_states.is_none()
        && facets.condition_literals.is_empty()
        && facets.relation_requirements.is_empty()
        && facets.explicit_exclusions.is_empty()
        && protected.is_empty()
        && raw == text
        && !targets.is_empty()
        && targets.iter().all(|id| source_target(id))
        && facets
            .exact_identifiers
            .iter()
            .all(|id| targets.contains(id))
        && text
            .split_whitespace()
            .eq(targets.iter().map(String::as_str)))
    .then_some(targets.as_slice())
}

pub(crate) fn unresolved_negation(facets: &QueryFacetSet) -> Option<&'static str> {
    (facets.polarity == Polarity::Negative && facets.explicit_exclusions.is_empty())
        .then_some("negative_without_exact_exclusion")
}

fn unverified_polarity(facets: &QueryFacetSet) -> bool {
    matches!(facets.polarity, Polarity::Mixed | Polarity::Unknown)
        && facets.explicit_exclusions.is_empty()
}

/// Literals are hard constraints on lexical answers, never on connecting witnesses.
pub(crate) fn lexical_answer_literals(
    facets: &QueryFacetSet,
    hard_constraint_unverified: bool,
) -> &[String] {
    if hard_constraint_unverified
        || !facets.relation_requirements.is_empty()
        || matches!(
            facets.answer_shape,
            Some(AnswerShape::Latest | AnswerShape::TemporalComparison)
        )
    {
        &[]
    } else {
        &facets.condition_literals
    }
}

fn temporal_provenance_gap(qualifiers: &[TemporalQualifier]) -> &'static str {
    if matches!(qualifiers, [qualifier] if qualifier.is_validity()) {
        "validity_interval_unverified"
    } else {
        "event_clock_provenance_unverified"
    }
}

/// Explicit temporal operands, with no remaining question text to use as lexical terms.
pub(crate) fn nominated_time_refs<'a>(
    text: &str,
    facets: &'a QueryFacetSet,
    protected: &std::collections::BTreeSet<ProtectedFacet>,
) -> Option<&'a [String]> {
    let targets = &facets.target_anchors;
    let exact_validity = facets.temporal_mode.has_temporal_predicate()
        && matches!(facets.temporal_qualifiers.as_slice(), [qualifier] if qualifier.is_validity())
        && facets.parse_status == FacetParseStatus::Complete
        && facets.polarity == Polarity::Positive
        && facets.statement_role == StatementRole::Unknown
        && facets.relation_requirements.is_empty()
        && facets.explicit_exclusions.is_empty()
        && !targets.is_empty()
        && targets
            .iter()
            .all(|id| id.parse::<evertrace_domain::revision::RevisionId>().is_ok());
    let exact = match facets.answer_shape {
        Some(AnswerShape::TemporalComparison) => targets.len() == 2,
        Some(AnswerShape::Timeline | AnswerShape::Latest) => {
            exact_validity
                || (!targets.is_empty()
                    && evertrace_domain::query::requested_ordering(&facets.temporal_qualifiers)
                        .is_some())
        }
        Some(AnswerShape::Count) => {
            exact_validity && facets.count_unit() == Some(CountUnit::ObjectRevision)
        }
        _ => false,
    };
    (exact
        && protected.is_empty()
        && facets.condition_literals.is_empty()
        && facets
            .exact_identifiers
            .iter()
            .all(|id| targets.contains(id))
        && text
            .split_whitespace()
            .eq(targets.iter().map(String::as_str)))
    .then_some(targets.as_slice())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ExplicitSearchFilters {
    pub source: Option<SourceBoundary>,
    pub statement: Option<StatementRole>,
    pub scope: Option<ScopeBoundary>,
    pub lifecycle: Option<LifecycleBoundary>,
    pub capture_completeness: Option<CaptureCompleteness>,
}

pub(crate) fn has_search_filter(input: &str) -> bool {
    input.contains(FILTER_SEPARATOR) || input.trim_end().ends_with("; filter")
}

/// Parse only the reserved suffix of the existing Search input, never the meaning of its prose.
pub(crate) fn explicit_search_filters(
    input: &str,
) -> Result<(&str, Option<ExplicitSearchFilters>), QueryError> {
    let Some((query, clauses)) = input.split_once(FILTER_SEPARATOR) else {
        return if has_search_filter(input) {
            Err(QueryError::Invalid)
        } else {
            Ok((input, None))
        };
    };
    let query = query.trim_end();
    if query.trim().is_empty() || clauses.trim().is_empty() {
        return Err(QueryError::Invalid);
    }
    let mut filters = ExplicitSearchFilters::default();
    for clause in clauses.split_ascii_whitespace() {
        let (key, value) = clause.split_once('=').ok_or(QueryError::Invalid)?;
        match key {
            "source" if filters.source.is_none() => {
                filters.source = Some(
                    serde_json::from_value(serde_json::Value::String(value.into()))
                        .map_err(|_| QueryError::Invalid)?,
                );
            }
            "statement" if filters.statement.is_none() => {
                filters.statement = Some(
                    serde_json::from_value(serde_json::Value::String(value.into()))
                        .map_err(|_| QueryError::Invalid)?,
                );
            }
            "scope" if filters.scope.is_none() => {
                let scope = if let Ok(task_id) = value.parse() {
                    ScopeBoundary::Task { task_id }
                } else if let Ok(repository_id) = value.parse() {
                    ScopeBoundary::Repository { repository_id }
                } else if let Ok(worktree_id) = value.parse() {
                    ScopeBoundary::Worktree { worktree_id }
                } else {
                    return Err(QueryError::Invalid);
                };
                filters.scope = Some(scope);
            }
            "lifecycle" if filters.lifecycle.is_none() => {
                filters.lifecycle = Some(
                    serde_json::from_value(serde_json::Value::String(value.into()))
                        .map_err(|_| QueryError::Invalid)?,
                );
            }
            "capture" if filters.capture_completeness.is_none() => {
                filters.capture_completeness = Some(
                    serde_json::from_value(serde_json::Value::String(value.into()))
                        .map_err(|_| QueryError::Invalid)?,
                );
            }
            _ => return Err(QueryError::Invalid),
        }
    }
    Ok((query, Some(filters)))
}

/// The whole request must name the relation and one stable operand. Other prose stays lexical.
pub(crate) fn explicit_atom_relation<'a>(
    input: &'a str,
    targets: &'a [String],
) -> Option<(&'a str, &'static str)> {
    use evertrace_domain::{ids::AtomId, revision::RevisionId};

    let request = input
        .trim()
        .strip_suffix('?')
        .unwrap_or(input.trim())
        .trim_end();
    let relation = |phrase: &str| {
        if phrase.eq_ignore_ascii_case("what contradicts") {
            Some("atom_contradicts")
        } else if phrase.eq_ignore_ascii_case("trace atom support") {
            Some("atom_supports")
        } else if phrase.eq_ignore_ascii_case("trace atom predecessors") {
            Some(ATOM_SUPERSEDES)
        } else {
            None
        }
    };
    let (operand, kind) = if let Some(kind) = relation(request) {
        let [target] = targets else { return None };
        (target.as_str(), kind)
    } else {
        let (verb, operand) = request.rsplit_once(char::is_whitespace)?;
        if targets.iter().any(|target| target != operand) {
            return None;
        }
        (operand, relation(verb.trim_end())?)
    };
    (operand.parse::<RevisionId>().is_ok()
        || (kind != ATOM_SUPERSEDES && operand.parse::<AtomId>().is_ok()))
    .then_some((operand, kind))
}

/// Exact phrase with one existing `refs` operand, never inferred from general prose.
fn explicit_relation_operand<'a>(
    input: &str,
    targets: &'a [String],
    phrase: &str,
) -> Option<&'a str> {
    let [target] = targets else { return None };
    let request = input.trim().trim_end_matches('?').trim_end();
    request
        .eq_ignore_ascii_case(phrase)
        .then_some(target.as_str())
}

fn explicit_relation_target<T: std::str::FromStr>(
    input: &str,
    targets: &[String],
    phrase: &str,
) -> Option<T> {
    explicit_relation_operand(input, targets, phrase)?
        .parse()
        .ok()
}

pub(crate) fn explicit_global_support(
    input: &str,
    targets: &[String],
) -> Option<evertrace_domain::revision::RevisionId> {
    explicit_relation_target(input, targets, "trace global support")
}

pub(crate) const TASK_WORKSTREAM_RELATION: &str = "task_contains_workstream";
pub(crate) const WORKSTREAM_EPISODE_RELATION: &str = "episode_to_workstream";
pub(crate) const EPISODE_ATTEMPT_RELATION: &str = "episode_to_attempt";
pub(crate) const OPERATION_EFFECT_RELATION: &str = "operation_to_scope_effect";
pub(crate) const BINDING_EFFECT_RELATION: &str = "binding_to_scope_effect";

#[derive(Clone, Copy)]
pub(crate) enum WorkRelation {
    TaskWorkstream(evertrace_domain::ids::TaskId),
    WorkstreamEpisode(evertrace_domain::ids::WorkstreamId),
    EpisodeAttempt(evertrace_domain::ids::WorkEpisodeId),
    WorkstreamAttempt(evertrace_domain::ids::WorkstreamId),
    Transition {
        id: evertrace_domain::ids::WorktreeTransitionId,
        version: Option<u32>,
        verification: bool,
    },
    SnapshotVerification {
        id: evertrace_domain::ids::WorktreeSnapshotId,
        current_only: bool,
    },
    OperationEffects(evertrace_domain::ids::OperationId, Option<u32>, bool),
    OperationBinding(evertrace_domain::ids::OperationId),
    ProcedureUsage(
        evertrace_domain::revision::RevisionId,
        ProcedureUsageRef,
        Option<ProcedureUsageEvidence>,
    ),
    Research(ResearchRelation),
}

#[derive(Clone, Copy)]
pub(crate) enum ResearchRelation {
    AttemptRun(
        evertrace_domain::ids::AttemptId,
        evertrace_domain::ids::ExperimentRunId,
    ),
    RecordedAttemptRun(RevisionId, RevisionId),
    RunResult(evertrace_domain::ids::ExperimentRunId),
    RecordedRunResult(RevisionId, RevisionId),
    RecordedAttemptRunResult(RevisionId, RevisionId, RevisionId),
    AttemptRunResult(
        evertrace_domain::ids::AttemptId,
        evertrace_domain::ids::ExperimentRunId,
    ),
}

impl ResearchRelation {
    fn current_operands(
        self,
    ) -> Option<(
        Option<evertrace_domain::ids::AttemptId>,
        evertrace_domain::ids::ExperimentRunId,
    )> {
        match self {
            Self::AttemptRun(attempt, run) | Self::AttemptRunResult(attempt, run) => {
                Some((Some(attempt), run))
            }
            Self::RunResult(run) => Some((None, run)),
            _ => None,
        }
    }

    fn recorded_operands(self) -> Option<(Option<RevisionId>, RevisionId, Option<RevisionId>)> {
        match self {
            Self::RecordedAttemptRun(attempt, run) => Some((Some(attempt), run, None)),
            Self::RecordedRunResult(run, result) => Some((None, run, Some(result))),
            Self::RecordedAttemptRunResult(attempt, run, result) => {
                Some((Some(attempt), run, Some(result)))
            }
            _ => None,
        }
    }

    pub(crate) fn is_recorded(self) -> bool {
        self.recorded_operands().is_some()
    }

    fn kinds(self) -> &'static [&'static str] {
        use read_context::{ATTEMPT_RUN_RELATION, RUN_RESULT_RELATION};
        match self {
            Self::AttemptRun(..) | Self::RecordedAttemptRun(..) => &[ATTEMPT_RUN_RELATION],
            Self::RunResult(_) | Self::RecordedRunResult(..) => &[RUN_RESULT_RELATION],
            Self::AttemptRunResult(..) | Self::RecordedAttemptRunResult(..) => {
                &[ATTEMPT_RUN_RELATION, RUN_RESULT_RELATION]
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcedureUsageRef {
    Current(evertrace_domain::ids::ProcedureUsageId),
    Exact(evertrace_domain::revision::RevisionId),
}

#[derive(Clone, Copy)]
pub(crate) enum ProcedureOutcomeRef {
    Current(evertrace_domain::ids::ResultEvidenceId),
    Exact(RevisionId),
}

#[derive(Clone, Copy)]
pub(crate) enum ProcedureUsageEvidence {
    Negative(evertrace_domain::ids::ProcedureNegativeEvidenceId),
    Outcome(ProcedureOutcomeRef),
}

impl ProcedureUsageEvidence {
    pub(super) fn relation(self) -> &'static str {
        match self {
            Self::Negative(_) => evertrace_domain::query::USAGE_NEGATIVE_EVIDENCE_RELATION,
            Self::Outcome(_) => evertrace_domain::query::USAGE_OUTCOME_RELATION,
        }
    }
}

impl WorkRelation {
    pub(crate) fn procedure_usage(targets: &[String]) -> Result<Self, ()> {
        use ProcedureUsageEvidence::{Negative, Outcome};
        let (procedure, usage, evidence) = match targets {
            [procedure, usage] => (procedure, usage, None),
            [procedure, usage, evidence] => {
                let evidence = if let Ok(id) = evidence.parse() {
                    Negative(id)
                } else if let Ok(id) = evidence.parse() {
                    Outcome(ProcedureOutcomeRef::Current(id))
                } else {
                    Outcome(ProcedureOutcomeRef::Exact(
                        evidence.parse().map_err(|_| ())?,
                    ))
                };
                (procedure, usage, Some(evidence))
            }
            _ => return Err(()),
        };
        let usage = if let Ok(id) = usage.parse() {
            ProcedureUsageRef::Current(id)
        } else {
            // Historical Usage can link to the Result it recorded, not a current review or alias.
            if matches!(
                evidence,
                Some(Negative(_) | Outcome(ProcedureOutcomeRef::Current(_)))
            ) {
                return Err(());
            }
            ProcedureUsageRef::Exact(usage.parse().map_err(|_| ())?)
        };
        Ok(Self::ProcedureUsage(
            procedure.parse().map_err(|_| ())?,
            usage,
            evidence,
        ))
    }

    fn single_operand<T: std::str::FromStr>(
        targets: &[String],
        relation: impl FnOnce(T) -> Self,
    ) -> Result<Self, ()> {
        let [target] = targets else { return Err(()) };
        target.parse().map(relation).map_err(|_| ())
    }

    pub(crate) fn parse(input: &str, targets: &[String]) -> Result<Option<Self>, ()> {
        let phrase = input.trim().trim_end_matches('?').trim_end();
        let verification = phrase.eq_ignore_ascii_case("trace worktree transition verification");
        if verification || phrase.eq_ignore_ascii_case("trace worktree transition snapshots") {
            let [operand] = targets else { return Err(()) };
            let (id, version) = evertrace_domain::query::parse_transition_revision(operand)
                .map(|(id, revision)| (id, Some(revision)))
                .or_else(|| operand.parse().ok().map(|id| (id, None)))
                .ok_or(())?;
            return Ok(Some(Self::Transition {
                id,
                version,
                verification,
            }));
        }
        if phrase.eq_ignore_ascii_case("trace worktree snapshot verification") {
            let [operand] = targets else { return Err(()) };
            return Ok(Some(Self::SnapshotVerification {
                id: operand.parse().map_err(|_| ())?,
                current_only: true,
            }));
        }
        if phrase.eq_ignore_ascii_case("trace operation effects") {
            let [operand] = targets else { return Err(()) };
            return evertrace_domain::query::parse_operation_revision(operand)
                .map(|(id, revision)| Self::OperationEffects(id, Some(revision), false))
                .or_else(|| {
                    operand
                        .parse()
                        .ok()
                        .map(|id| Self::OperationEffects(id, None, true))
                })
                .map(Some)
                .ok_or(());
        }
        if phrase.eq_ignore_ascii_case("trace procedure usage") {
            return Self::procedure_usage(targets).map(Some);
        }
        let attempt_run = phrase.eq_ignore_ascii_case("trace attempt run");
        if attempt_run || phrase.eq_ignore_ascii_case("trace attempt result") {
            let relation = match targets {
                [attempt, run] if attempt_run => {
                    if let Ok(id) = run.parse() {
                        ResearchRelation::AttemptRun(attempt.parse().map_err(|_| ())?, id)
                    } else {
                        ResearchRelation::RecordedAttemptRun(
                            attempt.parse().map_err(|_| ())?,
                            run.parse().map_err(|_| ())?,
                        )
                    }
                }
                [attempt, run] => ResearchRelation::AttemptRunResult(
                    attempt.parse().map_err(|_| ())?,
                    run.parse().map_err(|_| ())?,
                ),
                [attempt, run, result] if !attempt_run => {
                    ResearchRelation::RecordedAttemptRunResult(
                        attempt.parse().map_err(|_| ())?,
                        run.parse().map_err(|_| ())?,
                        result.parse().map_err(|_| ())?,
                    )
                }
                _ => return Err(()),
            };
            return Ok(Some(Self::Research(relation)));
        }
        if phrase.eq_ignore_ascii_case("trace run result") {
            let relation = match targets {
                [run] => ResearchRelation::RunResult(run.parse().map_err(|_| ())?),
                [run, result] => ResearchRelation::RecordedRunResult(
                    run.parse().map_err(|_| ())?,
                    result.parse().map_err(|_| ())?,
                ),
                _ => return Err(()),
            };
            return Ok(Some(Self::Research(relation)));
        }
        let relation = if phrase.eq_ignore_ascii_case("trace task workstreams") {
            Self::single_operand(targets, Self::TaskWorkstream)?
        } else if phrase.eq_ignore_ascii_case("trace workstream episode") {
            Self::single_operand(targets, Self::WorkstreamEpisode)?
        } else if phrase.eq_ignore_ascii_case("trace episode attempt") {
            Self::single_operand(targets, Self::EpisodeAttempt)?
        } else if phrase.eq_ignore_ascii_case("trace workstream attempt") {
            Self::single_operand(targets, Self::WorkstreamAttempt)?
        } else if phrase.eq_ignore_ascii_case("trace operation binding") {
            Self::single_operand(targets, Self::OperationBinding)?
        } else {
            return Ok(None);
        };
        Ok(Some(relation))
    }

    pub(crate) fn kinds(self) -> &'static [&'static str] {
        match self {
            Self::TaskWorkstream(_) => &[TASK_WORKSTREAM_RELATION],
            Self::WorkstreamEpisode(_) => &[WORKSTREAM_EPISODE_RELATION],
            Self::EpisodeAttempt(_) => &[EPISODE_ATTEMPT_RELATION],
            Self::WorkstreamAttempt(_) => &[WORKSTREAM_EPISODE_RELATION, EPISODE_ATTEMPT_RELATION],
            Self::Transition {
                verification: true, ..
            } => &[
                evertrace_domain::query::TRANSITION_TO_SNAPSHOT,
                evertrace_domain::query::SNAPSHOT_VERIFICATION_RESULT,
            ],
            Self::Transition { .. } => &read_context::LINEAGE_RELATIONS,
            Self::SnapshotVerification { .. } => {
                &[evertrace_domain::query::SNAPSHOT_VERIFICATION_RESULT]
            }
            Self::OperationEffects(..) => &[OPERATION_EFFECT_RELATION],
            Self::OperationBinding(_) => &[OPERATION_EFFECT_RELATION, BINDING_EFFECT_RELATION],
            Self::ProcedureUsage(_, _, Some(ProcedureUsageEvidence::Negative(_))) => &[
                evertrace_domain::query::PROCEDURE_USAGE_RELATION,
                evertrace_domain::query::USAGE_NEGATIVE_EVIDENCE_RELATION,
            ],
            Self::ProcedureUsage(_, _, Some(ProcedureUsageEvidence::Outcome(_))) => &[
                evertrace_domain::query::PROCEDURE_USAGE_RELATION,
                evertrace_domain::query::USAGE_OUTCOME_RELATION,
            ],
            Self::ProcedureUsage(..) => &[evertrace_domain::query::PROCEDURE_USAGE_RELATION],
            Self::Research(relation) => relation.kinds(),
        }
    }

    pub(crate) fn hops(self) -> u8 {
        match self {
            Self::Research(relation) => relation.kinds().len() as u8,
            Self::WorkstreamAttempt(_)
            | Self::OperationBinding(_)
            | Self::ProcedureUsage(_, _, Some(_))
            | Self::Transition {
                verification: true, ..
            } => 2,
            _ => 1,
        }
    }
}

pub(crate) fn source_target_observation(
    reference: &str,
) -> Option<evertrace_domain::ids::SourceObservationId> {
    use evertrace_domain::evidence::EvidenceSurface;
    reference
        .parse()
        .ok()
        .or_else(|| EvidenceSurface::parse_candidate_ref(reference).map(|(id, _, _)| id))
}

fn source_target(reference: &str) -> bool {
    source_target_observation(reference).is_some()
}

pub(crate) fn reference_excluded(exclusions: &[String], reference: &str) -> bool {
    exclusions.iter().any(|value| value == reference)
        || evertrace_domain::evidence::EvidenceSurface::parse_candidate_ref(reference)
            .is_some_and(|(source, _, _)| exclusions.contains(&source.to_string()))
}

/// Check named time and source replacement operands against their original archives.
pub(crate) fn named_temporal_archive_sources(
    facets: &QueryFacetSet,
) -> std::collections::BTreeSet<String> {
    let event_time = facets.parse_status == FacetParseStatus::Complete
        && facets.polarity == Polarity::Positive
        && facets.relation_requirements.is_empty()
        && matches!(facets.temporal_qualifiers.as_slice(), [qualifier]
            if qualifier.is_event_time() || matches!(qualifier,
                TemporalQualifier::OrderBy { domain: TemporalOrdering::EventTime }));
    if !event_time && read_context::source_bridge_targets(facets).is_none() {
        return Default::default();
    }
    let mut sources = std::collections::BTreeSet::new();
    for reference in &facets.target_anchors {
        let Some(source) = source_target_observation(reference) else {
            return Default::default();
        };
        // Exclude operands before reducing exact spans to archive roots.
        if !reference_excluded(&facets.explicit_exclusions, reference) {
            sources.insert(source.to_string());
        }
    }
    sources
}

/// Ordinary MCP uses exact Atom revision operands for these coordinates.
pub(crate) fn mcp_atom_temporal(qualifiers: &[TemporalQualifier], targets: &[String]) -> bool {
    matches!(qualifiers, [qualifier] if qualifier.is_validity()
        || (matches!(qualifier, TemporalQualifier::OrderBy { domain: TemporalOrdering::Supersession })
            && targets.iter().all(|id| id.parse::<evertrace_domain::revision::RevisionId>().is_ok())))
}

pub(crate) type ExplicitTemporalQuery = (AnswerShape, TemporalMode, TemporalQualifier);

pub(crate) fn source_sequence_coverage_bound(qualifier: &TemporalQualifier) -> Option<u64> {
    match qualifier {
        TemporalQualifier::SourceSequenceAtMost { sequence, .. } => Some(*sequence),
        TemporalQualifier::SourceSequenceBefore { sequence, .. } => {
            Some(sequence.saturating_sub(1))
        }
        _ => None,
    }
}

/// Closed selectors over raw nominated operands. Date literals describe the query, never source clock evidence.
pub(crate) fn explicit_temporal_query(
    input: &str,
    targets: &[String],
) -> Result<Option<ExplicitTemporalQuery>, QueryError> {
    use evertrace_domain::revision::RevisionId;

    let text = input.trim().trim_end_matches('?').trim_end();
    let mut words = text.split_ascii_whitespace();
    let form = words.next().unwrap_or_default();
    if ![
        "compare", "timeline", "latest", "valid", "validity", "event", "source",
    ]
    .iter()
    .any(|verb| form.eq_ignore_ascii_case(verb))
    {
        return Ok(None);
    }
    let form = form.to_ascii_lowercase();
    let operation = words.next().unwrap_or_default().to_ascii_lowercase();
    let domain = words.next().unwrap_or_default();
    let domain_word = domain.to_ascii_lowercase();
    let operand = words.next().unwrap_or_default();
    let timestamp = |value| {
        evertrace_codex::source_time::source_timestamp_us(value)
            .filter(|at| *at >= 0)
            .ok_or(QueryError::Invalid)
    };
    let source_operands = || !targets.is_empty() && targets.iter().all(|id| source_target(id));
    if form == "source" && operation == "sequence" {
        // The first exact observation names the domain, not a clock or a second source.
        let [anchor, rest @ ..] = targets else {
            return Err(QueryError::Invalid);
        };
        let source_ref = anchor.parse().map_err(|_| QueryError::Invalid)?;
        if !rest.iter().all(|id| source_target(id)) {
            return Err(QueryError::Invalid);
        }
        let (mode, qualifier) = match domain_word.as_str() {
            "at" if operand.eq_ignore_ascii_case("most") => (
                TemporalMode::Sequence,
                TemporalQualifier::SourceSequenceAtMost {
                    source_ref,
                    sequence: sequence_number(words.next().unwrap_or_default())?,
                },
            ),
            "before" => (
                TemporalMode::Before,
                TemporalQualifier::SourceSequenceBefore {
                    source_ref,
                    sequence: sequence_number(operand)?,
                },
            ),
            "after" => (
                TemporalMode::After,
                TemporalQualifier::SourceSequenceAfter {
                    source_ref,
                    sequence: sequence_number(operand)?,
                },
            ),
            _ => return Err(QueryError::Invalid),
        };
        return words
            .next()
            .is_none()
            .then_some(Some((AnswerShape::SourceSnippet, mode, qualifier)))
            .ok_or(QueryError::Invalid);
    }
    if form == "event" && operation == "time" {
        let (mode, qualifier) = match domain_word.as_str() {
            "as" if operand.eq_ignore_ascii_case("of") => (
                TemporalMode::AsOf,
                TemporalQualifier::EventTimeAsOf {
                    at_us: timestamp(words.next().unwrap_or_default())?,
                },
            ),
            "before" => (
                TemporalMode::Before,
                TemporalQualifier::EventTimeBefore {
                    at_us: timestamp(operand)?,
                },
            ),
            "after" => (
                TemporalMode::After,
                TemporalQualifier::EventTimeAfter {
                    at_us: timestamp(operand)?,
                },
            ),
            "between" => {
                let start_us = timestamp(operand)?;
                let end_us = timestamp(words.next().unwrap_or_default())?;
                if start_us >= end_us {
                    return Err(QueryError::Invalid);
                }
                (
                    TemporalMode::Interval,
                    TemporalQualifier::EventTimeInterval { start_us, end_us },
                )
            }
            "as" => return Err(QueryError::Invalid),
            _ => return Ok(None),
        };
        return (words.next().is_none() && source_operands())
            .then_some(Some((AnswerShape::SourceSnippet, mode, qualifier)))
            .ok_or(QueryError::Invalid);
    }
    let trailing = words.next().is_some();
    let revisions =
        || !targets.is_empty() && targets.iter().all(|id| id.parse::<RevisionId>().is_ok());
    let predicate = match (form.as_str(), operation.as_str(), domain_word.as_str()) {
        ("valid", "as", "of") => Some((
            TemporalMode::AsOf,
            TemporalQualifier::ValidityAsOf {
                at_us: timestamp(operand)?,
            },
        )),
        ("validity", "starts", "before") => Some((
            TemporalMode::Before,
            TemporalQualifier::ValidityStartsBefore {
                at_us: timestamp(operand)?,
            },
        )),
        ("validity", "starts", "after") => Some((
            TemporalMode::After,
            TemporalQualifier::ValidityStartsAfter {
                at_us: timestamp(operand)?,
            },
        )),
        ("validity", "overlaps", _) => {
            let (start_us, end_us) = (timestamp(domain)?, timestamp(operand)?);
            if start_us >= end_us {
                return Err(QueryError::Invalid);
            }
            Some((
                TemporalMode::Interval,
                TemporalQualifier::ValidityInterval { start_us, end_us },
            ))
        }
        _ => None,
    };
    if let Some((mode, qualifier)) = predicate {
        return (!trailing && revisions())
            .then_some(Some((AnswerShape::SourceSnippet, mode, qualifier)))
            .ok_or(QueryError::Invalid);
    }
    if operation != "by" || !matches!(form.as_str(), "compare" | "timeline" | "latest") {
        return Ok(None);
    }
    let sources = || !trailing && source_operands();
    let (mode, domain) = match (domain_word.as_str(), operand.to_ascii_lowercase().as_str()) {
        ("validity", "start") if !trailing && revisions() => {
            (TemporalMode::Any, TemporalOrdering::ValidityStart)
        }
        ("validity", "start") => return Err(QueryError::Invalid),
        ("supersession", "") if revisions() || sources() => {
            (TemporalMode::Any, TemporalOrdering::Supersession)
        }
        ("supersession", "") => return Err(QueryError::Invalid),
        ("source", "sequence") if sources() => {
            (TemporalMode::Current, TemporalOrdering::SourceSequence)
        }
        ("event", "time") if sources() => (TemporalMode::Current, TemporalOrdering::EventTime),
        ("source", "sequence") | ("event", "time") => return Err(QueryError::Invalid),
        _ => return Ok(None),
    };
    let shape = match form.as_str() {
        "compare" if matches!(targets, [left, right] if left != right) => {
            AnswerShape::TemporalComparison
        }
        "compare" => return Err(QueryError::Invalid),
        "timeline" => AnswerShape::Timeline,
        "latest" => AnswerShape::Latest,
        _ => return Ok(None),
    };
    Ok(Some((shape, mode, TemporalQualifier::OrderBy { domain })))
}

fn sequence_number(value: &str) -> Result<u64, QueryError> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(QueryError::Invalid);
    }
    value.parse().map_err(|_| QueryError::Invalid)
}

pub(crate) fn explicit_count_unit(
    input: &str,
    targets: &[String],
) -> Result<Option<evertrace_domain::query::CountUnit>, QueryError> {
    use evertrace_domain::{ids::AtomId, query::CountUnit, revision::RevisionId};

    let text = input.trim().trim_end_matches('?').trim_end();
    let (unit, valid) = if text.eq_ignore_ascii_case("count referenced source observations") {
        (
            CountUnit::SourceObservation,
            targets.iter().all(|id| source_target(id)),
        )
    } else if text.eq_ignore_ascii_case("count referenced atom revisions") {
        (
            CountUnit::ObjectRevision,
            targets
                .iter()
                .all(|id| id.parse::<AtomId>().is_ok() || id.parse::<RevisionId>().is_ok()),
        )
    } else {
        return Ok(None);
    };
    (valid && !targets.is_empty())
        .then_some(Some(unit))
        .ok_or(QueryError::Invalid)
}

const EXACT_SLOT_SEPARATOR: &str = "; exact ";

pub(crate) fn entity_list_topic(input: &str) -> Option<&str> {
    let topic = input.trim_start().strip_prefix("list entities:")?.trim();
    (!topic.is_empty()).then_some(topic)
}

/// Only explicitly delimited identifiers become required slots of an anchored search.
pub(crate) fn explicit_exact_slots(input: &str, targets: &[String]) -> Option<Vec<String>> {
    let mut fields = input.split(EXACT_SLOT_SEPARATOR);
    if targets.is_empty() || fields.next()?.trim().is_empty() {
        return None;
    }
    let mut identifiers = Vec::new();
    for field in fields {
        let identifier = field.trim().strip_prefix('`')?.strip_suffix('`')?;
        let bounded_literal = (1..=128).contains(&identifier.len())
            && identifier.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
            })
            && identifier.bytes().any(|byte| byte.is_ascii_alphanumeric());
        if !bounded_literal && !valid_target_reference(identifier) {
            return None;
        }
        if !identifiers.iter().any(|old| old == identifier) {
            identifiers.push(identifier.to_owned());
        }
        if identifiers.len() > 3 {
            return None;
        }
    }
    (!identifiers.is_empty()).then_some(identifiers)
}

#[cfg(test)]
include!("tests.rs");
