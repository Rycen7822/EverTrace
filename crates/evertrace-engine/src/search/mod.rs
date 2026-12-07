use evertrace_domain::config::SearchMode;
use evertrace_domain::evidence::CaptureCompleteness;
use evertrace_domain::query::{
    AnswerShape, LifecycleBoundary, Polarity, QueryError, QueryFacetSet, ScopeBoundary,
    SourceBoundary, StatementRole, TemporalMode, TemporalOrdering, TemporalQualifier,
    valid_target_reference,
};
use evertrace_domain::revision::RevisionId;

pub(crate) mod deep;
pub(crate) mod detail;
pub(crate) mod execution;
pub(crate) mod expand;
pub(crate) mod protection;
pub(crate) mod query;
mod resolution;

pub(crate) use resolution::scoped_rule_semantics;

pub use query::{ProductionSearch, SearchError, VitalitySearchMode, VitalitySearchOverlay};

pub(crate) const ATOM_SUPERSEDES: &str = "atom_supersedes";

pub(crate) fn evidence_source_role(
    boundary: SourceBoundary,
) -> Option<(evertrace_domain::evidence::SourceRole, &'static str)> {
    use evertrace_domain::evidence::SourceRole;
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

const FILTER_SEPARATOR: &str = "; filter ";

pub(crate) fn unresolved_negation(facets: &QueryFacetSet) -> Option<&'static str> {
    (facets.polarity == Polarity::Negative && facets.explicit_exclusions.is_empty())
        .then_some("negative_without_exact_exclusion")
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ExplicitSearchFilters {
    pub source: Option<SourceBoundary>,
    pub statement: Option<StatementRole>,
    pub scope: Option<ScopeBoundary>,
    pub lifecycle: Option<LifecycleBoundary>,
    pub capture_completeness: Option<CaptureCompleteness>,
    pub mode: Option<SearchMode>,
}

impl ExplicitSearchFilters {
    pub(crate) fn has_narrowing_filters(&self) -> bool {
        self.source.is_some()
            || self.statement.is_some()
            || self.scope.is_some()
            || self.lifecycle.is_some()
            || self.capture_completeness.is_some()
    }
}

pub(crate) fn has_search_filter(input: &str) -> bool {
    input.contains(FILTER_SEPARATOR) || input.trim_end().ends_with("; filter")
}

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
            "mode" if filters.mode.is_none() => {
                filters.mode = Some(match value {
                    "fast" => SearchMode::Fast,
                    "deep" => SearchMode::Deep,
                    _ => return Err(QueryError::Invalid),
                });
            }
            _ => return Err(QueryError::Invalid),
        }
    }
    Ok((query, Some(filters)))
}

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
    TaskWorkstream,
    WorkstreamEpisode,
    EpisodeAttempt,
    WorkstreamAttempt,
    Transition,
    OperationEffects,
    OperationBinding,
    ProcedureUsage(Option<ProcedureUsageEvidenceKind>),
}

#[derive(Clone, Copy)]
pub(crate) enum ProcedureUsageEvidenceKind {
    Negative,
    Outcome,
}

impl WorkRelation {
    pub(crate) fn procedure_usage(targets: &[String]) -> Result<Self, ()> {
        use evertrace_domain::ids::{
            ProcedureNegativeEvidenceId, ProcedureUsageId, ResultEvidenceId,
        };
        let (procedure, usage, evidence) = match targets {
            [procedure, usage] => (procedure, usage, None),
            [procedure, usage, evidence] => {
                let kind = if evidence.parse::<ProcedureNegativeEvidenceId>().is_ok() {
                    (ProcedureUsageEvidenceKind::Negative, false)
                } else if evidence.parse::<ResultEvidenceId>().is_ok() {
                    (ProcedureUsageEvidenceKind::Outcome, false)
                } else if evidence.parse::<RevisionId>().is_ok() {
                    (ProcedureUsageEvidenceKind::Outcome, true)
                } else {
                    return Err(());
                };
                (procedure, usage, Some(kind))
            }
            _ => return Err(()),
        };
        if usage.parse::<ProcedureUsageId>().is_err() {
            if matches!(evidence, Some((_, false))) {
                return Err(());
            }
            usage.parse::<RevisionId>().map_err(|_| ())?;
        }
        procedure.parse::<RevisionId>().map_err(|_| ())?;
        Ok(Self::ProcedureUsage(evidence.map(|(kind, _)| kind)))
    }

    fn single_operand<T: std::str::FromStr>(
        targets: &[String],
        relation: Self,
    ) -> Result<Self, ()> {
        let [target] = targets else { return Err(()) };
        target.parse::<T>().map(|_| relation).map_err(|_| ())
    }

    pub(crate) fn parse(input: &str, targets: &[String]) -> Result<Option<Self>, ()> {
        use evertrace_domain::ids::{
            OperationId, TaskId, WorkEpisodeId, WorkstreamId, WorktreeTransitionId,
        };
        let phrase = input.trim().trim_end_matches('?').trim_end();
        if phrase.eq_ignore_ascii_case("trace worktree transition snapshots") {
            let [operand] = targets else { return Err(()) };
            if evertrace_domain::query::parse_transition_revision(operand).is_none()
                && operand.parse::<WorktreeTransitionId>().is_err()
            {
                return Err(());
            }
            return Ok(Some(Self::Transition));
        }
        if phrase.eq_ignore_ascii_case("trace operation effects") {
            let [operand] = targets else { return Err(()) };
            if evertrace_domain::query::parse_operation_revision(operand).is_none()
                && operand.parse::<OperationId>().is_err()
            {
                return Err(());
            }
            return Ok(Some(Self::OperationEffects));
        }
        if phrase.eq_ignore_ascii_case("trace procedure usage") {
            return Self::procedure_usage(targets).map(Some);
        }
        let relation = if phrase.eq_ignore_ascii_case("trace task workstreams") {
            Self::single_operand::<TaskId>(targets, Self::TaskWorkstream)?
        } else if phrase.eq_ignore_ascii_case("trace workstream episode") {
            Self::single_operand::<WorkstreamId>(targets, Self::WorkstreamEpisode)?
        } else if phrase.eq_ignore_ascii_case("trace episode attempt") {
            Self::single_operand::<WorkEpisodeId>(targets, Self::EpisodeAttempt)?
        } else if phrase.eq_ignore_ascii_case("trace workstream attempt") {
            Self::single_operand::<WorkstreamId>(targets, Self::WorkstreamAttempt)?
        } else if phrase.eq_ignore_ascii_case("trace operation binding") {
            Self::single_operand::<OperationId>(targets, Self::OperationBinding)?
        } else {
            return Ok(None);
        };
        Ok(Some(relation))
    }

    pub(crate) fn kinds(self) -> &'static [&'static str] {
        match self {
            Self::TaskWorkstream => &[TASK_WORKSTREAM_RELATION],
            Self::WorkstreamEpisode => &[WORKSTREAM_EPISODE_RELATION],
            Self::EpisodeAttempt => &[EPISODE_ATTEMPT_RELATION],
            Self::WorkstreamAttempt => &[WORKSTREAM_EPISODE_RELATION, EPISODE_ATTEMPT_RELATION],
            Self::Transition => &[
                evertrace_domain::query::TRANSITION_FROM_SNAPSHOT,
                evertrace_domain::query::TRANSITION_TO_SNAPSHOT,
            ],
            Self::OperationEffects => &[OPERATION_EFFECT_RELATION],
            Self::OperationBinding => &[OPERATION_EFFECT_RELATION, BINDING_EFFECT_RELATION],
            Self::ProcedureUsage(Some(ProcedureUsageEvidenceKind::Negative)) => &[
                evertrace_domain::query::PROCEDURE_USAGE_RELATION,
                evertrace_domain::query::USAGE_NEGATIVE_EVIDENCE_RELATION,
            ],
            Self::ProcedureUsage(Some(ProcedureUsageEvidenceKind::Outcome)) => &[
                evertrace_domain::query::PROCEDURE_USAGE_RELATION,
                evertrace_domain::query::USAGE_OUTCOME_RELATION,
            ],
            Self::ProcedureUsage(None) => &[evertrace_domain::query::PROCEDURE_USAGE_RELATION],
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

pub(crate) type ExplicitTemporalQuery = (AnswerShape, TemporalMode, TemporalQualifier);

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
mod tests {
    use super::*;

    #[test]
    fn explicit_search_filters_parses_mode_and_rejects_invalid_or_duplicate() {
        let (query, parsed) = explicit_search_filters("deadlock fix; filter mode=deep").unwrap();
        assert_eq!(query, "deadlock fix");
        let filters = parsed.unwrap();
        assert_eq!(filters.mode, Some(SearchMode::Deep));
        assert!(!filters.has_narrowing_filters());

        let (_, combined) =
            explicit_search_filters("deadlock fix; filter mode=fast source=user").unwrap();
        let combined = combined.unwrap();
        assert_eq!(combined.mode, Some(SearchMode::Fast));
        assert_eq!(combined.source, Some(SourceBoundary::User));
        assert!(combined.has_narrowing_filters());

        assert!(explicit_search_filters("q; filter mode=turbo").is_err());
        assert!(explicit_search_filters("q; filter mode=fast mode=deep").is_err());
    }
}
