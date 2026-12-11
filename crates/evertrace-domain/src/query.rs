//! Closed, request-local retrieval contracts.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    evidence::{CaptureCompleteness, EvidenceSurface},
    ids::{
        AnyPublicId, ExecutionLaneId, JobId, OperationId, RepositoryId, SourceObservationId,
        TaskId, WorkEpisodeId, WorkstreamId, WorktreeId,
    },
    revision::RevisionId,
    semantic::SemanticResolution,
};

pub const MAX_QUERY_BYTES: usize = 8 * 1024;
const MAX_FACET_ITEMS: usize = 32;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FacetParseStatus {
    Complete,
    Partial,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedFacetKind {
    ExactIdentifier,
    ConditionLiteral,
    Exclusion,
    Relation,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedFacet {
    pub kind: ProtectedFacetKind,
    /// Index in the original request vector, before removing protected values.
    pub position: u16,
}

impl ProtectedFacet {
    pub fn locator(self) -> String {
        let field = match self.kind {
            ProtectedFacetKind::ExactIdentifier => "exact_identifiers",
            ProtectedFacetKind::ConditionLiteral => "condition_literals",
            ProtectedFacetKind::Exclusion => "explicit_exclusions",
            ProtectedFacetKind::Relation => "relation_requirements",
        };
        format!("{field}:{}", self.position)
    }

    pub fn blocks_ordinary_evidence(self) -> bool {
        matches!(
            self.kind,
            ProtectedFacetKind::ConditionLiteral | ProtectedFacetKind::Exclusion
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Polarity {
    Positive,
    Negative,
    Mixed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TemporalMode {
    Current,
    AsOf,
    Interval,
    Before,
    After,
    Sequence,
    Any,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchIntent {
    TaskPlanning,
    StageAssistance,
    FailureRecovery,
    HistoryLookup,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopeBoundary {
    Task { task_id: TaskId },
    Repository { repository_id: RepositoryId },
    Worktree { worktree_id: WorktreeId },
}

impl ScopeBoundary {
    /// Declared human-directory association, not applicability or authorization.
    pub fn directory_parent_of_task(self, task: &crate::work::Task) -> bool {
        task.scope_memberships.iter().any(|membership| match self {
            Self::Repository { repository_id } => {
                membership.repository_instance_id == Some(repository_id)
            }
            Self::Worktree { worktree_id } => {
                membership.worktree_instance_ids.contains(&worktree_id)
            }
            Self::Task { .. } => false,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceBoundary {
    User,
    Assistant,
    Tool,
    Host,
    Imported,
    ProjectPolicy,
    ObjectiveEvidence,
    AgentInferred,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerShape {
    SourceSnippet,
    EntityList,
    Count,
    Timeline,
    Latest,
    TemporalComparison,
}

impl AnswerShape {
    pub const fn uses_temporal_order(self) -> bool {
        matches!(
            self,
            Self::Timeline | Self::Latest | Self::TemporalComparison
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementRole {
    ObservedSymptom,
    DesiredOutcome,
    Hypothesis,
    DisputedClaim,
    ExplicitConstraint,
    Other,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleBoundary {
    Active,
    Terminal,
    Any,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TemporalQualifier {
    OrderBy {
        domain: TemporalOrdering,
    },
    EventTimeAsOf {
        at_us: i64,
    },
    EventTimeBefore {
        at_us: i64,
    },
    EventTimeAfter {
        at_us: i64,
    },
    EventTimeInterval {
        start_us: i64,
        end_us: i64,
    },
    ValidityAsOf {
        at_us: i64,
    },
    ValidityStartsBefore {
        at_us: i64,
    },
    ValidityStartsAfter {
        at_us: i64,
    },
    ValidityInterval {
        start_us: i64,
        end_us: i64,
    },
    SourceSequenceAtMost {
        source_ref: SourceObservationId,
        sequence: u64,
    },
    SourceSequenceBefore {
        source_ref: SourceObservationId,
        sequence: u64,
    },
    SourceSequenceAfter {
        source_ref: SourceObservationId,
        sequence: u64,
    },
}

/// The requested coordinate, never an authorization or a claim of clock accuracy.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TemporalOrdering {
    EventTime,
    SourceSequence,
    ValidityStart,
    Supersession,
}

pub fn requested_ordering(qualifiers: &[TemporalQualifier]) -> Option<TemporalOrdering> {
    match qualifiers {
        [TemporalQualifier::OrderBy { domain }] => Some(*domain),
        _ => None,
    }
}

impl TemporalQualifier {
    pub fn source_sequence_ref(&self) -> Option<SourceObservationId> {
        match self {
            Self::SourceSequenceAtMost { source_ref, .. }
            | Self::SourceSequenceBefore { source_ref, .. }
            | Self::SourceSequenceAfter { source_ref, .. } => Some(*source_ref),
            _ => None,
        }
    }

    pub fn matches_sequence(&self, value: u64) -> Option<bool> {
        match self {
            Self::SourceSequenceAtMost { sequence, .. } => Some(value <= *sequence),
            Self::SourceSequenceBefore { sequence, .. } => Some(value < *sequence),
            Self::SourceSequenceAfter { sequence, .. } => Some(value > *sequence),
            _ => None,
        }
    }

    pub fn is_validity(&self) -> bool {
        matches!(
            self,
            Self::ValidityAsOf { .. }
                | Self::ValidityInterval { .. }
                | Self::ValidityStartsBefore { .. }
                | Self::ValidityStartsAfter { .. }
                | Self::OrderBy {
                    domain: TemporalOrdering::ValidityStart
                }
        )
    }

    pub fn is_event_time(&self) -> bool {
        matches!(
            self,
            Self::EventTimeAsOf { .. }
                | Self::EventTimeInterval { .. }
                | Self::EventTimeBefore { .. }
                | Self::EventTimeAfter { .. }
                | Self::OrderBy {
                    domain: TemporalOrdering::EventTime
                }
        )
    }
}

impl TemporalMode {
    pub fn has_temporal_predicate(self) -> bool {
        matches!(
            self,
            Self::AsOf | Self::Interval | Self::Before | Self::After
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalScope {
    pub mode: TemporalMode,
    pub qualifiers: Vec<TemporalQualifier>,
}

impl TemporalScope {
    fn validate_parts(
        mode: TemporalMode,
        qualifiers: &[TemporalQualifier],
    ) -> Result<(), QueryError> {
        let valid = match (mode, qualifiers) {
            (TemporalMode::Current | TemporalMode::Any | TemporalMode::Unknown, [])
            | (TemporalMode::Current | TemporalMode::Any, [TemporalQualifier::OrderBy { .. }]) => {
                true
            }
            (
                TemporalMode::AsOf,
                [
                    TemporalQualifier::EventTimeAsOf { at_us }
                    | TemporalQualifier::ValidityAsOf { at_us },
                ],
            ) => *at_us >= 0,
            (
                TemporalMode::Interval,
                [
                    TemporalQualifier::EventTimeInterval { start_us, end_us }
                    | TemporalQualifier::ValidityInterval { start_us, end_us },
                ],
            ) => *start_us >= 0 && end_us > start_us,
            (TemporalMode::Sequence, [TemporalQualifier::SourceSequenceAtMost { .. }]) => true,
            (
                TemporalMode::Before,
                [
                    TemporalQualifier::EventTimeBefore { at_us }
                    | TemporalQualifier::ValidityStartsBefore { at_us },
                ],
            )
            | (
                TemporalMode::After,
                [
                    TemporalQualifier::EventTimeAfter { at_us }
                    | TemporalQualifier::ValidityStartsAfter { at_us },
                ],
            ) => *at_us >= 0,
            (TemporalMode::Before, [TemporalQualifier::SourceSequenceBefore { .. }])
            | (TemporalMode::After, [TemporalQualifier::SourceSequenceAfter { .. }]) => true,
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(QueryError::Invalid)
        }
    }
}

fn parse_numbered_revision<I: std::str::FromStr + std::fmt::Display>(
    value: &str,
) -> Option<(I, u32)> {
    let (id, revision) = value.rsplit_once('@')?;
    let id = id.parse::<I>().ok()?;
    let revision = revision.parse::<u32>().ok().filter(|value| *value > 0)?;
    (value == format!("{id}@{revision}")).then_some((id, revision))
}

/// Existing immutable Operation coordinates are `<public ID>@<positive revision>`.
pub fn parse_operation_revision(value: &str) -> Option<(OperationId, u32)> {
    parse_numbered_revision(value)
}

/// Immutable normalization coordinates, accepted only by the bounded stored-record readers.
pub fn parse_host_occurrence_revision(value: &str) -> Option<(crate::ids::HostOccurrenceId, u32)> {
    parse_numbered_revision(value)
}

pub fn parse_lane_revision(value: &str) -> Option<(ExecutionLaneId, u32)> {
    parse_numbered_revision(value)
}

pub fn parse_worktree_revision(value: &str) -> Option<(WorktreeId, u32)> {
    parse_numbered_revision(value)
}

pub fn parse_transition_revision(value: &str) -> Option<(crate::ids::WorktreeTransitionId, u32)> {
    parse_numbered_revision(value)
}

pub fn valid_object_reference(value: &str) -> bool {
    value.parse::<AnyPublicId>().is_ok()
        || value.parse::<crate::ids::ProcedureUsageId>().is_ok()
        || value
            .parse::<crate::ids::ProcedureNegativeEvidenceId>()
            .is_ok()
        || value.parse::<RevisionId>().is_ok()
        || parse_operation_revision(value).is_some()
        || parse_transition_revision(value).is_some()
}

pub fn valid_target_reference(value: &str) -> bool {
    value.len() <= 512
        && (valid_object_reference(value) || EvidenceSurface::parse_candidate_ref(value).is_some())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuantityConstraint {
    ResultLimit { limit: u32 },
    DistinctCount { unit: CountUnit },
}

/// A source record is not a physical execution; revisions are not logical objects.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CountUnit {
    ObjectRevision,
    SourceObservation,
}

/// A search selector for raw spans, which have no projected object kind.
pub const SEARCH_EVIDENCE_SURFACE: &str = "evidence_surface";

/// The kinds that have an ordinary searchable projection.
pub fn is_searchable_object_kind(kind: &str) -> bool {
    matches!(
        kind,
        "atom_revision"
            | "work_episode"
            | "task"
            | "workstream"
            | "attempt"
            | "operation"
            | "scope_effect"
            | "result_evidence"
            | "work_artifact"
            | "scenario"
            | "core_membership"
            | "global_support_contract"
            | "global_support_validation"
            | "procedure_revision"
            | "revision_proposal_revision"
            | "semantic_digest"
            | "wiki_projection"
    )
}

/// Hypothetical inputs for filtering readable records, not observed execution state.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchApplicabilityContext {
    pub current: crate::semantic::ConstraintState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<crate::semantic::ConstraintState>,
}

impl std::fmt::Debug for SearchApplicabilityContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SearchApplicabilityContext")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchWorkAssignment {
    pub status: crate::work::AssignmentStatus,
    /// Select this immutable binding instead of resolving one at the query's journal position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<crate::ids::WorkBindingRevisionId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRecordStates {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<crate::procedure::ProcedurePublicationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<crate::semantic::GlobalSupportState>,
    /// Recorded authority, not a source role or an access grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<crate::semantic::AtomAuthority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applicability_context: Option<SearchApplicabilityContext>,
    /// Physical pairing recorded by an exact Operation revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_pairing: Option<crate::evidence::PairingState>,
    /// Immutable physical correlation of the HostOccurrence named by the Operation revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_correlation: Option<crate::evidence::CorrelationStrength>,
    /// An Operation's recorded work assignment, not proof of physical execution or work ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_assignment: Option<SearchWorkAssignment>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryFacetSet {
    pub parse_status: FacetParseStatus,
    pub target_anchors: Vec<String>,
    pub exact_identifiers: Vec<String>,
    pub condition_literals: Vec<String>,
    pub relation_requirements: Vec<String>,
    pub polarity: Polarity,
    pub explicit_exclusions: Vec<String>,
    pub temporal_mode: TemporalMode,
    pub temporal_qualifiers: Vec<TemporalQualifier>,
    pub quantity_constraints: Vec<QuantityConstraint>,
    pub scope_boundary: Option<ScopeBoundary>,
    pub source_boundary: Option<SourceBoundary>,
    pub answer_shape: Option<AnswerShape>,
    pub statement_role: StatementRole,
    pub lifecycle_boundary: LifecycleBoundary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_states: Option<SearchRecordStates>,
    /// The source observation's recorded completeness, not inferred object or lane coverage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_completeness: Option<CaptureCompleteness>,
}

impl QueryFacetSet {
    pub fn count_unit(&self) -> Option<CountUnit> {
        self.quantity_constraints
            .iter()
            .find_map(|constraint| match constraint {
                QuantityConstraint::DistinctCount { unit } => Some(*unit),
                QuantityConstraint::ResultLimit { .. } => None,
            })
    }

    pub fn permits_evidence_surfaces(&self) -> bool {
        matches!(
            self.object_kind.as_deref(),
            None | Some(SEARCH_EVIDENCE_SURFACE)
        )
    }

    pub fn validate(&self) -> Result<(), QueryError> {
        if self
            .object_kind
            .as_deref()
            .is_some_and(|kind| kind != SEARCH_EVIDENCE_SURFACE && !is_searchable_object_kind(kind))
            || self.record_states.as_ref().is_some_and(|states| {
                if let Some(context) = &states.applicability_context {
                    context.current.validate().is_err()
                        || context
                            .previous
                            .as_ref()
                            .is_some_and(|state| state.validate().is_err())
                } else {
                    states.publication.is_none()
                        && states.support.is_none()
                        && states.authority.is_none()
                        && states.operation_pairing.is_none()
                        && states.operation_correlation.is_none()
                        && states.work_assignment.is_none()
                }
            })
        {
            return Err(QueryError::Invalid);
        }
        for values in [
            &self.target_anchors,
            &self.exact_identifiers,
            &self.condition_literals,
            &self.relation_requirements,
            &self.explicit_exclusions,
        ] {
            if values.len() > MAX_FACET_ITEMS
                || values
                    .iter()
                    .any(|value| value.is_empty() || value.len() > 512)
                || values.iter().collect::<BTreeSet<_>>().len() != values.len()
            {
                return Err(QueryError::Invalid);
            }
        }
        if self
            .target_anchors
            .iter()
            .any(|value| !valid_target_reference(value))
            || self.quantity_constraints.len() > MAX_FACET_ITEMS
            || self
                .quantity_constraints
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.quantity_constraints.len()
            || self
                .quantity_constraints
                .iter()
                .any(|value| matches!(value, QuantityConstraint::ResultLimit { limit: 0 }))
        {
            return Err(QueryError::Invalid);
        }
        let count_operands = self
            .quantity_constraints
            .iter()
            .filter(|constraint| matches!(constraint, QuantityConstraint::DistinctCount { .. }))
            .count();
        if count_operands > 1
            || (count_operands == 1 && self.answer_shape != Some(AnswerShape::Count))
            || (requested_ordering(&self.temporal_qualifiers).is_some()
                && !self
                    .answer_shape
                    .is_some_and(AnswerShape::uses_temporal_order))
            || (self.answer_shape == Some(AnswerShape::TemporalComparison)
                && (self.target_anchors.len() != 2
                    || requested_ordering(&self.temporal_qualifiers).is_none()))
        {
            return Err(QueryError::Invalid);
        }
        TemporalScope::validate_parts(self.temporal_mode, &self.temporal_qualifiers)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum SuppressionSnapshot {
    Current {
        generation: u64,
        ref_hashes: BTreeSet<String>,
    },
    Unavailable,
}

impl SuppressionSnapshot {
    pub fn validate(&self) -> Result<(), QueryError> {
        match self {
            Self::Current {
                generation: _,
                ref_hashes,
            } if ref_hashes.iter().all(|value| !value.is_empty()) => Ok(()),
            Self::Unavailable => Ok(()),
            Self::Current { .. } => Err(QueryError::Invalid),
        }
    }

    pub fn suppresses(&self, reference: &str) -> Result<bool, QueryError> {
        match self {
            Self::Current { ref_hashes, .. } => Ok(ref_hashes.contains(reference)),
            Self::Unavailable => Err(QueryError::SuppressionUnavailable),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalCompleteness {
    Complete,
    Partial,
    Conflicted,
    Unknown,
}

pub const TRANSITION_FROM_SNAPSHOT: &str = "worktree_transition_from_snapshot";
pub const TRANSITION_TO_SNAPSHOT: &str = "worktree_transition_to_snapshot";
pub const PROCEDURE_USAGE_RELATION: &str = "procedure_to_usage";
pub const USAGE_NEGATIVE_EVIDENCE_RELATION: &str = "usage_to_negative_evidence";
pub const USAGE_OUTCOME_RELATION: &str = "usage_to_verified_result";
pub const SUCCESSOR_SUPPORT_CONTRACT: &str = "successor_to_support_contract";
pub const SUPPORT_CONTRACT_EVIDENCE: &str = "support_contract_supports_revision";

pub fn relation_allowed(kind: &str) -> bool {
    matches!(
        kind,
        "atom_supersedes"
            | "atom_contradicts"
            | "task_contains_workstream"
            | "workstream_parent"
            | "workstream_dependency"
            | "attempt_to_task"
            | "attempt_to_workstream"
            | "attempt_to_episode"
            | "episode_to_task"
            | "episode_to_workstream"
            | "episode_to_attempt"
            | "result_to_raw_artifact"
            | "artifact_produced_by_operation"
            | "operation_to_scope_effect"
            | TRANSITION_FROM_SNAPSHOT
            | TRANSITION_TO_SNAPSHOT
            | PROCEDURE_USAGE_RELATION
            | USAGE_NEGATIVE_EVIDENCE_RELATION
            | USAGE_OUTCOME_RELATION
            | SUCCESSOR_SUPPORT_CONTRACT
            | SUPPORT_CONTRACT_EVIDENCE
            | "binding_to_scope_effect"
            | "binding_to_primary_task"
            | "binding_to_primary_workstream"
            | "atom_from_source_observation"
            | "atom_supports"
    )
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
/// Order within a proven revision domain, never UTC. Objects use admission order;
/// sources use bounded replacement ranks, then source sequence within each rank.
pub struct RevisionOrderPosition {
    pub anchor: String,
    pub sequence: u64,
}

impl RevisionOrderPosition {
    pub fn wire_bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len() + 18)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalLayer {
    A,
    B,
    C,
    D,
    E,
}

pub const fn production_retrieval_layer() -> RetrievalLayer {
    RetrievalLayer::A
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalBudget {
    pub candidates_remaining: u32,
    pub tokens_remaining: u32,
    pub latency_us_remaining: u64,
    pub hops_remaining: u8,
    pub follow_ups_remaining: u8,
}

impl RetrievalBudget {
    pub fn validate(&self) -> Result<(), QueryError> {
        if self.candidates_remaining == 0
            || self.tokens_remaining == 0
            || self.latency_us_remaining == 0
            || self.hops_remaining > 2
            || self.follow_ups_remaining > 1
        {
            return Err(QueryError::Invalid);
        }
        Ok(())
    }

    pub fn consume_candidate(&mut self) -> Result<(), QueryError> {
        self.candidates_remaining = self
            .candidates_remaining
            .checked_sub(1)
            .ok_or(QueryError::BudgetExhausted)?;
        Ok(())
    }

    pub fn consume_candidate_text(&mut self, bytes: usize) -> Result<(), QueryError> {
        self.consume_candidate()?;
        let tokens = u32::try_from(bytes.saturating_add(3) / 4)
            .map_err(|_| QueryError::BudgetExhausted)?
            .max(1);
        self.tokens_remaining = self
            .tokens_remaining
            .checked_sub(tokens)
            .ok_or(QueryError::BudgetExhausted)?;
        Ok(())
    }

    pub fn consume_latency(&mut self, elapsed_us: u64) -> Result<(), QueryError> {
        if let Some(remaining) = self.latency_us_remaining.checked_sub(elapsed_us) {
            self.latency_us_remaining = remaining;
            Ok(())
        } else {
            self.latency_us_remaining = 0;
            Err(QueryError::BudgetExhausted)
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryBindingStrength {
    Exact,
    ConnectionScoped,
    CwdOnly,
    Unavailable,
}

/// Native caller continuity, not a source-session or permission filter.
/// Requested scope remains in the context's scope fields and query facets.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryAnchor {
    pub runtime_session_id: Option<String>,
    pub turn_id: Option<String>,
    pub execution_lane_id: Option<ExecutionLaneId>,
    pub workstream_id: Option<WorkstreamId>,
    pub episode_id: Option<WorkEpisodeId>,
    pub episode_revision_id: Option<RevisionId>,
    pub binding_strength: QueryBindingStrength,
}

impl QueryAnchor {
    pub const fn unavailable() -> Self {
        Self {
            runtime_session_id: None,
            turn_id: None,
            execution_lane_id: None,
            workstream_id: None,
            episode_id: None,
            episode_revision_id: None,
            binding_strength: QueryBindingStrength::Unavailable,
        }
    }

    pub fn validate(&self) -> Result<(), QueryError> {
        if [&self.runtime_session_id, &self.turn_id]
            .into_iter()
            .flatten()
            .any(|value| {
                value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
            })
        {
            return Err(QueryError::Invalid);
        }
        let execution_fields = [
            self.execution_lane_id.is_some(),
            self.workstream_id.is_some(),
            self.episode_id.is_some(),
            self.episode_revision_id.is_some(),
        ];
        match self.binding_strength {
            QueryBindingStrength::Exact | QueryBindingStrength::ConnectionScoped => {
                if self.runtime_session_id.is_none() || execution_fields.contains(&false) {
                    return Err(QueryError::Invalid);
                }
            }
            QueryBindingStrength::CwdOnly | QueryBindingStrength::Unavailable => {
                if execution_fields.contains(&true)
                    || self.turn_id.is_some()
                    || (self.binding_strength == QueryBindingStrength::Unavailable
                        && self.runtime_session_id.is_some())
                {
                    return Err(QueryError::Invalid);
                }
            }
        }
        Ok(())
    }
}

/// Canonical primary-shard observations, not a permission or trust grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRepositoryState {
    pub repository: crate::repository::RepositoryInstance,
    pub worktree: Option<crate::repository::WorktreeInstance>,
    pub snapshot: Option<crate::repository::WorktreeSnapshot>,
}

impl QueryRepositoryState {
    pub fn validate(&self, episode: &crate::work::WorkEpisode) -> Result<(), QueryError> {
        self.repository
            .validate()
            .map_err(|_| QueryError::Invalid)?;
        if episode.repository_instance_id != Some(self.repository.repository_id) {
            return Err(QueryError::Invalid);
        }
        if let Some(worktree) = &self.worktree {
            worktree.validate().map_err(|_| QueryError::Invalid)?;
            if Some(worktree.worktree_instance_id) != episode.worktree_instance_id
                || worktree.repository_instance_id != self.repository.repository_id
            {
                return Err(QueryError::Invalid);
            }
        }
        if let Some(snapshot) = &self.snapshot {
            snapshot.validate().map_err(|_| QueryError::Invalid)?;
            let worktree = self.worktree.as_ref().ok_or(QueryError::Invalid)?;
            if worktree.current_snapshot_id != Some(snapshot.worktree_snapshot_id)
                || snapshot.worktree_instance_id != worktree.worktree_instance_id
            {
                return Err(QueryError::Invalid);
            }
        }
        Ok(())
    }
}

/// Receipt-derived metadata, not an execution or permission grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryCaptureContext {
    pub relevant_lane_ids: Vec<ExecutionLaneId>,
    pub relevant_capture_receipt_revision_ids: Vec<crate::ids::CaptureReceiptId>,
    pub unavailable_lane_ids: Vec<ExecutionLaneId>,
    pub summary: crate::work::CaptureSummary,
    /// Distinct declared gap ranges/markers/outages, not physical event count.
    /// None means a relevant lane's receipt could not be read.
    pub unresolved_gap_count: Option<u64>,
}

impl QueryCaptureContext {
    pub fn validate(
        &self,
        episode: &crate::work::WorkEpisode,
        anchor: &QueryAnchor,
    ) -> Result<(), QueryError> {
        use crate::work::{
            CoverageLevel, OrderingIntegrity, PairingIntegrity, PayloadIntegrity, SourceCoverage,
        };
        let mut expected = episode.execution_lane_ids.clone();
        expected.extend(anchor.execution_lane_id);
        expected.sort();
        expected.dedup();
        self.summary.validate().map_err(|_| QueryError::Invalid)?;
        if expected.is_empty()
            || self.relevant_lane_ids != expected
            || !self
                .unavailable_lane_ids
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            || self
                .unavailable_lane_ids
                .iter()
                .any(|id| expected.binary_search(id).is_err())
            || !self
                .relevant_capture_receipt_revision_ids
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            || self.relevant_capture_receipt_revision_ids.len() + self.unavailable_lane_ids.len()
                != expected.len()
            || self.unavailable_lane_ids.is_empty() != self.unresolved_gap_count.is_some()
        {
            return Err(QueryError::Invalid);
        }
        if !self.unavailable_lane_ids.is_empty()
            && (self.summary.minimum_coverage_level != CoverageLevel::Opaque
                || !self
                    .summary
                    .source_coverage_states
                    .contains(&SourceCoverage::Unavailable)
                || !self
                    .summary
                    .pairing_integrity_states
                    .contains(&PairingIntegrity::Unavailable)
                || !self
                    .summary
                    .payload_integrity_states
                    .contains(&PayloadIntegrity::Unavailable)
                || !self
                    .summary
                    .ordering_integrity_states
                    .contains(&OrderingIntegrity::Unavailable))
        {
            return Err(QueryError::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryStateConfidence {
    Candidate,
    /// The state operand has qualified observations, not proof of success or APPLY.
    Confirmed,
}

/// Native provenance from the current lane or its explicitly linked parent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryVerificationSource {
    pub attempt_revision_id: RevisionId,
    pub caller_lane_id: crate::ids::ExecutionLaneId,
    pub verification_lane_id: crate::ids::ExecutionLaneId,
    pub result_id: crate::ids::ResultEvidenceId,
    pub result_revision_id: RevisionId,
    pub work_binding_revision_id: crate::ids::WorkBindingRevisionId,
    pub operation_id: crate::ids::OperationId,
    pub operation_revision: u32,
    pub receipt_refs: Vec<crate::ids::SourceReceiptId>,
}

/// The explicit Attempt decision and its provenance, never a metric-to-pass conversion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryVerificationState {
    pub value: crate::work::AttemptVerification,
    pub confidence: QueryStateConfidence,
    pub source: Option<Box<QueryVerificationSource>>,
}

/// A declared dependency is a reference, never another primary current state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRelatedScopeShard {
    pub workstream_id: WorkstreamId,
    pub declared_by_revision_id: RevisionId,
    /// Missing or product-invisible targets retain only the already-declared ID.
    pub target: Option<QueryRelatedScopeTarget>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRelatedScopeTarget {
    pub workstream_revision_id: RevisionId,
    pub task_id: TaskId,
    pub repository_instance_id: Option<RepositoryId>,
    pub worktree_instance_id: Option<WorktreeId>,
}

/// Canonical Work revisions pinned to one read, never another state store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryExecution {
    pub frontier: u64,
    pub repository_state: Option<Box<QueryRepositoryState>>,
    pub capture_context: Option<Box<QueryCaptureContext>>,
    pub related_scope_shards: Vec<QueryRelatedScopeShard>,
    pub task: crate::work::Task,
    pub workstream: crate::work::Workstream,
    pub episode: crate::work::WorkEpisode,
    /// A canonical candidate; execution operands require `resolved_attempt`.
    pub attempt: Option<crate::work::Attempt>,
    pub verification: Option<QueryVerificationState>,
    pub work_binding: Option<crate::work::WorkBindingRevision>,
    pub checkpoint: Option<crate::work::WorkCheckpoint>,
}

impl QueryExecution {
    /// Resolved execution context, not physical Operation attribution.
    pub fn resolved_attempt(&self) -> Option<&crate::work::Attempt> {
        let attempt = self.attempt.as_ref()?;
        let binding = self.work_binding.as_ref()?;
        let primary = &binding.primary_binding;
        (binding.assignment_status == crate::work::AssignmentStatus::Resolved
            && primary.task_id == Some(self.task.task_id)
            && primary.workstream_id == Some(self.workstream.workstream_id)
            && primary.episode_id == Some(self.episode.episode_id)
            && primary.attempt_id.is_none_or(|id| id == attempt.attempt_id))
        .then_some(attempt)
    }

    pub fn validate(
        &self,
        anchor: &QueryAnchor,
        task_id: Option<TaskId>,
    ) -> Result<(), QueryError> {
        use crate::work::{AssignmentStatus, EpisodeLifecycle, WorkstreamStatus};
        anchor.validate()?;
        self.task.validate().map_err(|_| QueryError::Invalid)?;
        self.workstream
            .validate()
            .map_err(|_| QueryError::Invalid)?;
        self.episode.validate().map_err(|_| QueryError::Invalid)?;
        if self.related_scope_shards.len() != self.workstream.dependency_workstream_ids.len()
            || self
                .related_scope_shards
                .iter()
                .zip(&self.workstream.dependency_workstream_ids)
                .any(|(related, id)| {
                    related.workstream_id != *id
                        || related.declared_by_revision_id != self.workstream.revision_id
                        || related.target.as_ref().is_some_and(|target| {
                            target.task_id != self.task.task_id
                                || target.repository_instance_id.is_none()
                                    && target.worktree_instance_id.is_some()
                        })
                })
        {
            return Err(QueryError::Invalid);
        }
        if let Some(repository) = &self.repository_state {
            repository.validate(&self.episode)?;
        }
        if let Some(capture) = &self.capture_context {
            capture.validate(&self.episode, anchor)?;
        }
        if self.frontier == 0
            || !matches!(
                anchor.binding_strength,
                QueryBindingStrength::Exact | QueryBindingStrength::ConnectionScoped
            )
            || task_id != Some(self.task.task_id)
            || self.task.lifecycle.is_terminal()
            || self.workstream.task_id != self.task.task_id
            || anchor.workstream_id != Some(self.workstream.workstream_id)
            || self.workstream.status != WorkstreamStatus::Active
            || self.workstream.active_episode_id != Some(self.episode.episode_id)
            || self.episode.task_id != self.task.task_id
            || self.episode.workstream_id != self.workstream.workstream_id
            || anchor.episode_id != Some(self.episode.episode_id)
            || anchor.episode_revision_id != Some(self.episode.revision_id)
            || self.episode.lifecycle_status != EpisodeLifecycle::Open
            || self.episode.repository_instance_id != self.workstream.repository_instance_id
            || !anchor
                .execution_lane_id
                .is_some_and(|id| self.workstream.execution_lane_ids.contains(&id))
        {
            return Err(QueryError::Invalid);
        }
        if let Some(attempt) = &self.attempt {
            attempt.validate().map_err(|_| QueryError::Invalid)?;
            if attempt.task_id != self.task.task_id
                || attempt.workstream_id != self.workstream.workstream_id
                || attempt.episode_id != Some(self.episode.episode_id)
                || attempt.repository_instance_id != self.episode.repository_instance_id
                || !self.episode.attempt_ids.contains(&attempt.attempt_id)
                || !anchor
                    .execution_lane_id
                    .is_some_and(|id| attempt.execution_lane_ids.contains(&id))
                || match self.episode.worktree_instance_id {
                    Some(id) => !attempt.worktree_instance_ids.contains(&id),
                    None => !attempt.worktree_instance_ids.is_empty(),
                }
            {
                return Err(QueryError::Invalid);
            }
        }
        if let Some(binding) = &self.work_binding {
            binding.validate().map_err(|_| QueryError::Invalid)?;
            let primary = &binding.primary_binding;
            if binding.assignment_status != AssignmentStatus::Resolved
                || primary.task_id != Some(self.task.task_id)
                || primary.workstream_id != Some(self.workstream.workstream_id)
                || primary.episode_id != Some(self.episode.episode_id)
                || self.attempt.as_ref().is_some_and(|attempt| {
                    primary
                        .attempt_id
                        .is_some_and(|id| id != attempt.attempt_id)
                })
            {
                return Err(QueryError::Invalid);
            }
        }
        if let Some(verification) = &self.verification {
            let attempt = self.attempt.as_ref().ok_or(QueryError::Invalid)?;
            let confirmed = if let Some(source) = &verification.source {
                if self.resolved_attempt().is_none()
                    || source.attempt_revision_id != attempt.revision_id
                    || anchor.execution_lane_id != Some(source.caller_lane_id)
                    || source.operation_revision == 0
                    || source.receipt_refs.is_empty()
                    || !source.receipt_refs.windows(2).all(|pair| pair[0] < pair[1])
                    || !attempt.parent_verification_refs.iter().any(|reference| {
                        reference == &source.result_id.to_string()
                            || reference == &source.result_revision_id.to_string()
                    })
                    || !matches!(
                        attempt.verification,
                        crate::work::AttemptVerification::Passed
                            | crate::work::AttemptVerification::Failed
                    )
                {
                    return Err(QueryError::Invalid);
                }
                QueryStateConfidence::Confirmed
            } else {
                QueryStateConfidence::Candidate
            };
            if verification.value != attempt.verification || verification.confidence != confirmed {
                return Err(QueryError::Invalid);
            }
        }
        if let Some(checkpoint) = &self.checkpoint {
            checkpoint.validate().map_err(|_| QueryError::Invalid)?;
            if checkpoint.episode_id != self.episode.episode_id
                || checkpoint.source_watermark != self.episode.source_watermark
                || checkpoint.phase_contract != self.episode.phase_contract
                || !self
                    .episode
                    .checkpoint_refs
                    .contains(&checkpoint.stable_key())
                || self.attempt.as_ref().is_some_and(|attempt| {
                    !checkpoint.attempt_revision_refs.iter().any(|reference| {
                        reference.attempt_id == attempt.attempt_id
                            && reference.revision_id == attempt.revision_id
                    })
                })
            {
                return Err(QueryError::Invalid);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchContext {
    pub query_anchor: QueryAnchor,
    pub execution: Option<Box<QueryExecution>>,
    pub intent: SearchIntent,
    pub raw_query: String,
    pub protected_query: String,
    pub protected_facets: BTreeSet<ProtectedFacet>,
    pub query_facets: QueryFacetSet,
    pub task_id: Option<TaskId>,
    pub repository_id: Option<RepositoryId>,
    pub worktree_id: Option<WorktreeId>,
    pub suppression: SuppressionSnapshot,
    pub budget: RetrievalBudget,
}

impl SearchContext {
    pub fn unverified_hard_constraint(&self) -> bool {
        self.protected_facets
            .iter()
            .any(|facet| facet.blocks_ordinary_evidence())
    }

    pub fn validate(&self) -> Result<(), QueryError> {
        if self.raw_query.is_empty()
            || self.raw_query.len() > MAX_QUERY_BYTES
            || self.protected_query.is_empty()
            || self.protected_query.len() > MAX_QUERY_BYTES
            || self.protected_facets.len() > MAX_FACET_ITEMS * 4
            || self
                .protected_facets
                .iter()
                .any(|facet| usize::from(facet.position) >= MAX_FACET_ITEMS)
        {
            return Err(QueryError::Invalid);
        }
        self.query_anchor.validate()?;
        if let Some(execution) = &self.execution {
            execution.validate(&self.query_anchor, self.task_id)?;
        }
        self.query_facets.validate()?;
        self.suppression.validate()?;
        if self
            .query_facets
            .scope_boundary
            .is_some_and(|scope| match scope {
                ScopeBoundary::Task { task_id } => self.task_id.is_some_and(|id| id != task_id),
                ScopeBoundary::Repository { repository_id } => {
                    self.repository_id.is_some_and(|id| id != repository_id)
                }
                ScopeBoundary::Worktree { worktree_id } => {
                    self.worktree_id.is_some_and(|id| id != worktree_id)
                }
            })
        {
            return Err(QueryError::Invalid);
        }
        self.budget.validate()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchCandidateVariant {
    Object,
    EvidenceSurface,
}

/// Native revision identity at the pinned frontier, not an event timestamp.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchCurrentness {
    Current,
    Historical,
}

impl std::str::FromStr for SearchCurrentness {
    type Err = QueryError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "current" => Ok(Self::Current),
            "historical" => Ok(Self::Historical),
            _ => Err(QueryError::Invalid),
        }
    }
}

/// Position in a source revision identified by a readable source observation.
/// It is neither an event clock nor an ordering across independent sources.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSequencePosition {
    pub source_anchor: SourceObservationId,
    pub sequence: u64,
    /// Canonical archive coverage satisfies this request's source window, not global capture recall.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub coverage_complete: bool,
}

impl SourceSequencePosition {
    pub fn wire_bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len() + 19)
    }
}

/// Canonical receipt coordinates, never inferred from an indexed nonzero scalar.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceTimePosition {
    pub event_time_us: i64,
    pub recorded_at_us: i64,
    pub provenance: Option<crate::evidence::EventTimeProvenance>,
}

impl SourceTimePosition {
    pub fn validate(&self) -> bool {
        self.event_time_us >= 0
            && self.recorded_at_us >= 0
            && self.provenance.is_none_or(|value| {
                value
                    .validate(self.event_time_us, self.recorded_at_us)
                    .is_ok()
            })
    }

    fn event_window(&self) -> Option<(i128, i128)> {
        let crate::evidence::EventTimeProvenance::SourceTimestamp {
            uncertainty_us: Some(uncertainty),
            ..
        } = self.provenance?
        else {
            return None;
        };
        let point = i128::from(self.event_time_us);
        Some((
            point - i128::from(uncertainty),
            point + i128::from(uncertainty),
        ))
    }

    /// None is an unresolved predicate, not false and not zero uncertainty.
    pub fn temporal_match(&self, qualifiers: &[TemporalQualifier]) -> Option<bool> {
        if !self.validate() {
            return None;
        }
        if qualifiers.is_empty() || requested_ordering(qualifiers).is_some() {
            return Some(true);
        }
        let (lower, upper) = self.event_window()?;
        match qualifiers {
            [TemporalQualifier::EventTimeAsOf { at_us }] => {
                if upper <= i128::from(*at_us) {
                    Some(true)
                } else if lower > i128::from(*at_us) {
                    Some(false)
                } else {
                    None
                }
            }
            [TemporalQualifier::EventTimeBefore { at_us }] => {
                if upper < i128::from(*at_us) {
                    Some(true)
                } else if lower >= i128::from(*at_us) {
                    Some(false)
                } else {
                    None
                }
            }
            [TemporalQualifier::EventTimeAfter { at_us }] => {
                if lower > i128::from(*at_us) {
                    Some(true)
                } else if upper <= i128::from(*at_us) {
                    Some(false)
                } else {
                    None
                }
            }
            [TemporalQualifier::EventTimeInterval { start_us, end_us }] => {
                let (start, end) = (i128::from(*start_us), i128::from(*end_us));
                if lower >= start && upper < end {
                    Some(true)
                } else if upper < start || lower >= end {
                    Some(false)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn wire_bytes(&self) -> usize {
        // Include the enclosing candidate field name and separator, not just its value.
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len() + 15)
    }
}

pub fn validity_match(
    interval: &crate::semantic::ValidityInterval,
    qualifiers: &[TemporalQualifier],
) -> Option<bool> {
    interval.validate().ok()?;
    match qualifiers {
        [TemporalQualifier::ValidityAsOf { at_us }] => Some(interval.contains(*at_us)),
        [TemporalQualifier::ValidityStartsBefore { at_us }] => {
            Some(interval.valid_from_us < *at_us)
        }
        [TemporalQualifier::ValidityStartsAfter { at_us }] => Some(interval.valid_from_us > *at_us),
        [TemporalQualifier::ValidityInterval { start_us, end_us }] => Some(
            interval.valid_from_us < *end_us
                && interval.valid_until_us.is_none_or(|end| end > *start_us),
        ),
        _ => None,
    }
}

impl SearchCandidate {
    pub fn matches_reference(&self, reference: &str) -> bool {
        self.candidate_id == reference
            || (self.source_ref == reference
                && (self.row_variant == SearchCandidateVariant::EvidenceSurface
                    || self.currentness == Some(SearchCurrentness::Current)))
    }

    /// Current normative context is not a record in an explicitly bounded source sequence.
    pub fn is_source_order_context(&self, qualifiers: &[TemporalQualifier]) -> bool {
        matches!(qualifiers, [qualifier] if qualifier.source_sequence_ref().is_some())
            && self.object_kind.as_deref() == Some("atom_revision")
            && self.row_variant == SearchCandidateVariant::Object
            && self.currentness == Some(SearchCurrentness::Current)
            && self.semantic_resolution
                == Some(SemanticResolution::Normative(
                    crate::semantic::NormativeResolutionState::Active,
                ))
    }

    /// Ordering alone is not a filter. A time predicate needs confirmed membership.
    pub fn satisfies_temporal_scope(&self, qualifiers: &[TemporalQualifier]) -> bool {
        qualifiers.is_empty() || self.temporal_match(qualifiers) == Some(true)
    }

    pub fn temporal_match(&self, qualifiers: &[TemporalQualifier]) -> Option<bool> {
        if requested_ordering(qualifiers).is_some() {
            return Some(true);
        }
        match qualifiers {
            [qualifier] if qualifier.is_validity() => {
                validity_match(self.validity_interval.as_ref()?, qualifiers)
            }
            [qualifier] if qualifier.source_sequence_ref().is_some() => {
                qualifier.matches_sequence(self.source_sequence.as_ref()?.sequence)
            }
            _ => self.source_time.as_ref()?.temporal_match(qualifiers),
        }
    }

    pub fn temporal_wire_bytes(&self) -> usize {
        self.source_time
            .as_ref()
            .map_or(0, SourceTimePosition::wire_bytes)
            + self.validity_interval.as_ref().map_or(0, |interval| {
                serde_json::to_vec(interval).map_or(usize::MAX, |bytes| bytes.len() + 21)
            })
            + self
                .source_sequence
                .as_ref()
                .map_or(0, SourceSequencePosition::wire_bytes)
            + self
                .revision_order
                .as_ref()
                .map_or(0, RevisionOrderPosition::wire_bytes)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchCandidate {
    pub candidate_id: String,
    pub source_sequence: Option<SourceSequencePosition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_time: Option<SourceTimePosition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validity_interval: Option<crate::semantic::ValidityInterval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_order: Option<RevisionOrderPosition>,
    pub source_ref: String,
    pub row_variant: SearchCandidateVariant,
    pub currentness: Option<SearchCurrentness>,
    pub object_kind: Option<String>,
    pub text: String,
    pub source_role: Option<String>,
    pub content_trust: Option<String>,
    pub capture_completeness: Option<String>,
    pub retrieval_origins: BTreeSet<String>,
    pub instruction_authority: String,
    pub conflicted: bool,
    pub semantic_resolution: Option<SemanticResolution>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchResult {
    pub layer: RetrievalLayer,
    pub projection_frontier: u64,
    pub authoritative_frontier: u64,
    pub candidates: Vec<SearchCandidate>,
    pub completeness: RetrievalCompleteness,
    pub degraded_reasons: BTreeSet<String>,
    pub omitted_refs: BTreeSet<String>,
    pub budget: RetrievalBudget,
}

impl std::fmt::Debug for SearchContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SearchContext")
            .field("intent", &self.intent)
            .field("raw_query_bytes", &self.raw_query.len())
            .field("protected_query_bytes", &self.protected_query.len())
            .field("protected_facets", &self.protected_facets)
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

/// The already-open database incarnation, not a path supplied by a client.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadDataIdentity {
    pub database_device: u64,
    pub database_inode: u64,
    pub incarnation: u64,
}

/// Kernel facts used by read clients and CLI commands that need a frontier.
/// This does not construct diagnostics, page models or a database snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectReadState {
    pub frontier: u64,
    pub data_identity: ReadDataIdentity,
    pub effective_config_hash: String,
}

pub const METADATA_READ_LIMIT: u16 = 64;
pub const METADATA_BATCH_LIMIT: usize = 8;
pub const METADATA_REPLY_BYTES: usize = 256 * 1024;

impl ObjectReadState {
    pub fn validate(&self) -> bool {
        self.effective_config_hash.len() == 64
            && self
                .effective_config_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }
}

/// Only stored job metadata. Selection never admits or starts a job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobsReadQuery {
    pub expected_frontier: Option<u64>,
    pub expected_data_identity: Option<ReadDataIdentity>,
    pub after: Option<JobId>,
    pub job_id: Option<JobId>,
    pub limit: u16,
}

impl JobsReadQuery {
    pub fn validate(&self) -> bool {
        (1..=METADATA_READ_LIMIT).contains(&self.limit)
            && (self.after.is_none()
                || (self.expected_frontier.is_some() && self.expected_data_identity.is_some()))
            && (self.job_id.is_none() || (self.after.is_none() && self.limit == 1))
    }
}

/// Canonical stored job values, not a System page or a display model.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectReadJobs {
    pub state: ObjectReadState,
    /// Exact stored-job count for this selection at the returned frontier, not body readability.
    pub record_count: u64,
    pub records: Vec<serde_json::Value>,
    pub next_cursor: Option<JobId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<JobReadResult>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum JobReadResult {
    Backup {
        summary: serde_json::Value,
        verify_job: bool,
    },
    Gc {
        summary: serde_json::Value,
    },
    HistoryCleanupUnverified,
    Unavailable,
}

/// Native outcome before encoding the existing read response or typed wire error.
#[derive(Debug)]
pub enum MetadataReadOutcome<T> {
    Page(Box<T>),
    Conflict(u64),
    TooLarge,
}

impl ObjectReadJobs {
    pub fn validate(&self) -> bool {
        self.state.validate()
            && self.records.len() <= usize::from(METADATA_READ_LIMIT)
            && self.record_count >= self.records.len() as u64
            && self.records.iter().all(serde_json::Value::is_object)
            && self.result.as_ref().is_none_or(|result| {
                self.record_count == 1
                    && self.records.len() == 1
                    && self.next_cursor.is_none()
                    && match result {
                        JobReadResult::Backup { summary, .. } | JobReadResult::Gc { summary } => {
                            summary.is_object()
                        }
                        _ => true,
                    }
            })
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= METADATA_REPLY_BYTES)
    }
}

/// An immutable stored record needed by the Python reading surfaces, not a path or query expression.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactFieldsQuery {
    pub revision_ref: String,
}

impl ExactFieldsQuery {
    pub fn validate(&self) -> bool {
        self.revision_ref.parse::<RevisionId>().is_ok()
            || self
                .revision_ref
                .parse::<crate::ids::ProcedureNegativeEvidenceId>()
                .is_ok()
            || self
                .revision_ref
                .parse::<crate::ids::SemanticDigestId>()
                .is_ok()
    }
}

/// Closed modes of the same bounded exact-read interface; no paths or caller-defined selectors.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExactReadQuery {
    Fields(ExactFieldsQuery),
    SourceText(ExactSourceTextQuery),
    Record(ExactRecordQuery),
}

impl ExactReadQuery {
    pub fn validate(&self) -> bool {
        match self {
            Self::Fields(query) => query.validate(),
            Self::SourceText(query) => query.validate(),
            Self::Record(query) => query.validate(),
        }
    }

    pub fn lookup_ref(&self) -> &str {
        match self {
            Self::Fields(query) => &query.revision_ref,
            Self::SourceText(query) => &query.reference.revision_ref,
            Self::Record(query) => query
                .reference
                .revision_ref
                .as_deref()
                .unwrap_or(&query.reference.stable_key),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactSourceTextQuery {
    pub field: SourceTextField,
    pub reference: HumanRevisionRef,
    pub range: Option<ExactUtf8Range>,
    pub expected_data_identity: Option<ReadDataIdentity>,
    pub expected_source: Option<ExactSourceIdentity>,
}

/// Closed stored source text fields; not preview length, title policy or an arbitrary JSON path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceTextField {
    Protected,
    Presentation,
}

impl ExactSourceTextQuery {
    pub fn validate(&self) -> bool {
        let reference = &self.reference;
        !reference.stable_key.is_empty()
            && reference.stable_key.len() <= 512
            && !reference.stable_key.chars().any(char::is_control)
            && (reference
                .revision_ref
                .parse::<crate::ids::SourceObservationId>()
                .is_ok()
                || reference
                    .revision_ref
                    .parse::<crate::ids::SourceReceiptId>()
                    .is_ok())
            && self.range.as_ref().is_none_or(ExactUtf8Range::validate)
            && self
                .expected_source
                .as_ref()
                .is_none_or(ExactSourceIdentity::validate)
    }
}

/// None in a bounded exact request selects current metadata/gates only, not content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactUtf8Range {
    pub offset: u64,
    pub length: u16,
}

impl ExactUtf8Range {
    pub fn validate(&self) -> bool {
        self.validate_with_limit(HUMAN_CONTENT_LIMIT)
    }

    pub fn validate_with_limit(&self, limit: u16) -> bool {
        (4..=limit).contains(&self.length)
            && self
                .offset
                .checked_add(u64::from(self.length) + 1)
                .is_some()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactRecordQuery {
    pub reference: ExactRecordRef,
    pub field: Option<ExactRecordField>,
    pub range: Option<ExactUtf8Range>,
    pub expected_data_identity: Option<ReadDataIdentity>,
    pub expected_selection: Option<ExactFieldIdentity>,
}

/// Omitted revision binds a typed public ID or a canonical rebuildable-projection coordinate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactRecordRef {
    pub stable_key: String,
    pub revision_ref: Option<String>,
}

impl ExactRecordQuery {
    pub fn validate(&self) -> bool {
        let reference = &self.reference;
        let identity = match &reference.revision_ref {
            Some(revision) => {
                (ExactFieldsQuery {
                    revision_ref: revision.clone(),
                })
                .validate()
                    || revision.parse::<crate::ids::CaptureReceiptId>().is_ok()
                    || parse_lane_revision(revision).is_some()
                    || parse_operation_revision(revision).is_some()
                    || parse_host_occurrence_revision(revision).is_some()
                    || parse_worktree_revision(revision).is_some()
                    || parse_transition_revision(revision).is_some()
                    || revision
                        .parse::<crate::ids::WorkBindingRevisionId>()
                        .is_ok()
                    || revision.parse::<crate::ids::IntegrationEventId>().is_ok()
                    || revision.parse::<crate::ids::WorktreeSnapshotId>().is_ok()
                    || revision.parse::<crate::ids::RecoveryBundleId>().is_ok()
                    || revision.parse::<crate::ids::ScopeEffectId>().is_ok()
                    || revision.parse::<crate::ids::SourceObservationId>().is_ok()
                    || revision.parse::<crate::ids::SourceReceiptId>().is_ok()
            }
            None => {
                let key = &reference.stable_key;
                key.parse::<crate::ids::AtomId>().is_ok()
                    || key.parse::<crate::ids::ProcedureId>().is_ok()
                    || key.parse::<crate::ids::CoreMembershipId>().is_ok()
                    || key.parse::<crate::ids::RevisionProposalId>().is_ok()
                    || key.parse::<crate::ids::SemanticDigestId>().is_ok()
                    || key.parse::<crate::ids::WorkEpisodeId>().is_ok()
                    || crate::work::WorkCheckpoint::is_stable_key(key)
                    || key.parse::<crate::ids::TaskId>().is_ok()
                    || key.parse::<crate::ids::WorkstreamId>().is_ok()
                    || key.parse::<crate::ids::AttemptId>().is_ok()
                    || key.parse::<crate::ids::CompetingAttemptGroupId>().is_ok()
                    || key.parse::<crate::ids::OperationBurstId>().is_ok()
                    || key.parse::<crate::ids::OperationId>().is_ok()
                    || key.parse::<ExecutionLaneId>().is_ok()
                    || key.parse::<crate::ids::HostOccurrenceId>().is_ok()
                    || key.parse::<WorktreeId>().is_ok()
                    || key.parse::<crate::ids::WorktreeSnapshotId>().is_ok()
                    || key.parse::<crate::ids::RecoveryCaptureRequestId>().is_ok()
                    || key.parse::<crate::ids::RecoveryBundleId>().is_ok()
                    || key.parse::<crate::ids::RecoveryApplicationId>().is_ok()
                    || key.parse::<crate::ids::WorkBindingRevisionId>().is_ok()
                    || key.parse::<crate::ids::WorktreeTransitionId>().is_ok()
                    || key.parse::<crate::ids::IntegrationEventId>().is_ok()
                    || key.parse::<crate::ids::WorkArtifactId>().is_ok()
                    || key.parse::<crate::ids::ResultEvidenceId>().is_ok()
                    || key.parse::<crate::ids::RecallNeedId>().is_ok()
                    || key.parse::<crate::ids::ProcedureUsageId>().is_ok()
                    || key
                        .parse::<crate::ids::ProcedureNegativeEvidenceId>()
                        .is_ok()
                    || key.parse::<crate::ids::ScopeEffectId>().is_ok()
                    || key.parse::<crate::ids::SourceObservationId>().is_ok()
                    || key.parse::<crate::ids::SourceReceiptId>().is_ok()
            }
        };
        let range_limit = if matches!(self.field, Some(ExactRecordField::Json)) {
            HUMAN_RECORD_DETAIL_LIMIT
        } else {
            HUMAN_CONTENT_LIMIT
        };
        identity
            && !reference.stable_key.is_empty()
            && reference.stable_key.len() <= 512
            && !reference.stable_key.chars().any(char::is_control)
            && self.field.is_some() == self.range.is_some()
            && self
                .range
                .as_ref()
                .is_none_or(|range| range.validate_with_limit(range_limit))
            && self.expected_selection.as_ref().is_none_or(|selected| {
                [
                    &selected.object_ref,
                    &selected.revision_ref,
                    &selected.object_kind,
                ]
                .iter()
                .all(|value| {
                    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
                })
            })
    }
}

/// Closed stored-record fields, not an arbitrary JSON path or display algorithm.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExactRecordField {
    Json,
    Text,
    Goal,
    OpenLoop { index: u32 },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExactRecordInfo {
    Source {
        record: Box<crate::source::SourceRecordMetadata>,
        source: Box<ExactSourceIdentity>,
        source_kind: crate::evidence::EvidenceSourceKind,
        source_session_ref: String,
    },
    Semantic {
        text_bytes: Option<u64>,
    },
    /// Association from the current support map, not a grant to read the event body.
    GlobalSupport {
        current_validation: Option<RevisionId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current: Option<CurrentSupportSummary>,
    },
    /// A declared source with the same protected CAS payload, not a producer, verification or read grant.
    Artifact {
        source: Option<Box<ExactSourceIdentity>>,
    },
    /// Recall axes at the selected journal position: the folded head or the original Need revision.
    CurrentRecall {
        active_retrieval_request_id: Option<String>,
    },
    Work {
        goal_bytes: u64,
        open_loop_bytes: Vec<u64>,
    },
}

/// Authorized surviving inputs of the current valid event after Forget, never the frozen event body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentSupportSummary {
    pub dependency_generation: u64,
    pub provenance_degraded: bool,
    pub surviving_support_refs: Vec<RevisionId>,
}

impl CurrentSupportSummary {
    fn validate(&self) -> bool {
        self.dependency_generation > 0
            && !self.surviving_support_refs.is_empty()
            && self.surviving_support_refs.len() <= 256
            && self
                .surviving_support_refs
                .windows(2)
                .all(|refs| refs[0] < refs[1])
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactRecordWindow {
    pub state: ObjectReadState,
    pub selection: Option<ExactFieldIdentity>,
    pub metadata: Option<serde_json::Value>,
    pub content_state: HumanContentState,
    pub info: Option<ExactRecordInfo>,
    pub window: Option<ExactUtf8Window>,
}

impl ExactRecordWindow {
    pub fn validate(&self) -> bool {
        self.state.validate()
            && self.metadata.as_ref().is_none_or(|row| {
                row.is_object()
                    && row.get("payload_json").is_none()
                    && self.selection.as_ref().is_some_and(|selected| {
                        row["object_kind"].as_str() == Some(selected.object_kind.as_str())
                            && row["object_id"].as_str() == Some(selected.object_ref.as_str())
                            && row["current_revision_id"].as_str()
                                == Some(selected.revision_ref.as_str())
                            && row["source_event_seq"].as_u64() == Some(selected.source_event_seq)
                    })
                    && serde_json::to_vec(row)
                        .is_ok_and(|bytes| bytes.len() <= METADATA_REPLY_BYTES)
            })
            && if self.content_state == HumanContentState::Ready {
                self.selection.is_some()
                    && self.metadata.is_some()
                    && self.info.as_ref().is_some_and(|info| match info {
                        ExactRecordInfo::Source {
                            record,
                            source,
                            source_session_ref,
                            ..
                        } => {
                            record.validate()
                                && source.validate()
                                && record.observation_id == source.observation_ref
                                && record.receipt_id == source.receipt_ref
                                && record.record_identity == source.source_record_identity
                                && !source_session_ref.is_empty()
                                && source_session_ref.len() <= 1024
                                && !source_session_ref
                                    .bytes()
                                    .any(|byte| byte.is_ascii_control())
                                && self.window.is_none()
                                && self.selection.as_ref().is_some_and(|selected| {
                                    match selected.object_kind.as_str() {
                                        "source_observation" => {
                                            selected.object_ref
                                                == source.observation_ref.to_string()
                                        }
                                        "source_receipt" => {
                                            selected.object_ref == source.receipt_ref.to_string()
                                        }
                                        _ => false,
                                    }
                                })
                        }
                        ExactRecordInfo::Semantic { .. } => true,
                        ExactRecordInfo::GlobalSupport {
                            current_validation,
                            current,
                        } => self.selection.as_ref().is_some_and(|selected| {
                            let contract = selected.object_kind == "global_support_contract";
                            (contract || selected.object_kind == "global_support_validation")
                                && current.as_ref().is_none_or(|support| {
                                    self.window.is_none()
                                        && current_validation.is_some_and(|revision| {
                                            contract
                                                || selected.revision_ref == revision.to_string()
                                        })
                                        && support.validate()
                                })
                        }),
                        ExactRecordInfo::CurrentRecall {
                            active_retrieval_request_id,
                        } => {
                            self.selection
                                .as_ref()
                                .is_some_and(|selected| selected.object_kind == "recall_need")
                                && active_retrieval_request_id.as_ref().is_none_or(|id| {
                                    !id.is_empty()
                                        && id.len() <= 512
                                        && !id.chars().any(char::is_control)
                                })
                        }
                        ExactRecordInfo::Artifact { source } => {
                            self.selection
                                .as_ref()
                                .is_some_and(|selected| selected.object_kind == "work_artifact")
                                && source.as_ref().is_none_or(|source| source.validate())
                        }
                        ExactRecordInfo::Work {
                            open_loop_bytes, ..
                        } => open_loop_bytes.len() <= 64,
                    })
                    && self.window.as_ref().is_none_or(|window| {
                        window.start <= window.end
                            && window.end <= window.total_bytes
                            && window.end - window.start == window.text.len() as u64
                            && window.text.len() <= usize::from(HUMAN_RECORD_DETAIL_LIMIT)
                    })
            } else {
                self.info.is_none() && self.window.is_none()
            }
    }
}

/// Existing immutable source coordinates; no CAS locator or transferable authorization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactSourceIdentity {
    pub observation_ref: crate::ids::SourceObservationId,
    pub receipt_ref: crate::ids::SourceReceiptId,
    pub source_instance_ref: crate::evidence::SourceInstanceId,
    pub source_revision: crate::evidence::SourceRevision,
    pub source_record_identity: crate::evidence::SourceRecordIdentity,
    pub payload_fingerprint: String,
    pub protected_bytes: u64,
    pub original_bytes: u64,
}

impl ExactSourceIdentity {
    pub fn validate(&self) -> bool {
        self.protected_bytes > 0
            && crate::evidence::SourceInstanceId::parse(self.source_instance_ref.as_str()).is_ok()
            && crate::evidence::SourceRevision::parse(self.source_revision.as_str()).is_ok()
            && crate::evidence::SourceRecordIdentity::parse(self.source_record_identity.as_str())
                .is_ok()
            && self.payload_fingerprint.len() == 64
            && self
                .payload_fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }
}

/// UTF-8 boundaries are data facts; direction and next/previous cursors belong to Python.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactUtf8Window {
    pub start: u64,
    pub end: u64,
    pub total_bytes: u64,
    pub start_boundary: bool,
    pub end_boundary: bool,
    pub text: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactSourceWindow {
    pub field: SourceTextField,
    pub default_retrieval_suppressed: bool,
    pub state: ObjectReadState,
    pub selection: Option<ExactFieldIdentity>,
    pub content_state: HumanContentState,
    pub source: Option<ExactSourceIdentity>,
    pub window: Option<ExactUtf8Window>,
}

impl ExactSourceWindow {
    pub fn validate(&self) -> bool {
        self.state.validate()
            && match self.content_state {
                HumanContentState::Ready => {
                    self.selection.is_some()
                        && self
                            .source
                            .as_ref()
                            .is_some_and(ExactSourceIdentity::validate)
                        && self.window.as_ref().is_none_or(|window| {
                            window.start <= window.end
                                && window.end <= window.total_bytes
                                && window.end - window.start == window.text.len() as u64
                                && window.text.len() <= usize::from(HUMAN_CONTENT_LIMIT)
                        })
                }
                _ => {
                    !self.default_retrieval_suppressed
                        && self.source.is_none()
                        && self.window.is_none()
                }
            }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactFieldIdentity {
    pub object_kind: String,
    pub object_ref: String,
    pub revision_ref: String,
    pub source_event_seq: u64,
}

/// No field or source reference is disclosed when the access state is not ready.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExactStoredFields {
    pub state: ObjectReadState,
    pub selection: Option<ExactFieldIdentity>,
    pub content_state: HumanContentState,
    pub fields: Option<serde_json::Value>,
    pub fields_complete: bool,
    pub truncated_fields: Vec<String>,
    pub source_observation_refs: Vec<String>,
}

impl ExactStoredFields {
    pub fn validate(&self) -> bool {
        self.state.validate()
            && match self.content_state {
                HumanContentState::Ready => {
                    self.selection.is_some()
                        && (self.fields_complete == self.truncated_fields.is_empty())
                        && self.fields.as_ref().is_some_and(|fields| {
                            serde_json::to_vec(fields)
                                .is_ok_and(|bytes| bytes.len() <= usize::from(HUMAN_CONTENT_LIMIT))
                        })
                }
                _ => {
                    self.fields.is_none()
                        && !self.fields_complete
                        && self.truncated_fields.is_empty()
                        && self.source_observation_refs.is_empty()
                }
            }
    }
}

/// Two individually gated immutable values selected under one Native data binding; no field diff.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionPairFields {
    pub query: RevisionCompareQuery,
    pub object_kind: Option<HumanRevisionKind>,
    pub left: ExactStoredFields,
    pub right: ExactStoredFields,
}

impl RevisionPairFields {
    pub fn validate(&self) -> bool {
        self.query.validate().is_ok()
            && self.left.validate()
            && self.right.validate()
            && self.left.state == self.right.state
            && ((self.left.content_state == HumanContentState::Ready
                && self.right.content_state == HumanContentState::Ready)
                == self.object_kind.is_some())
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= METADATA_REPLY_BYTES)
    }
}

/// Closed metadata reads of current memory, work, review and job facts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MetadataReadQuery {
    RecallLedger {
        reference: ExactRecordRef,
        after: Option<u64>,
        limit: u16,
    },
    ProcedureUsages {
        procedure_revision_id: crate::revision::RevisionId,
        after: Option<String>,
        limit: u16,
    },
    References {
        reference: ExactRecordRef,
        after: Option<String>,
        limit: u16,
    },
    Archive {
        query: crate::source::SourceArchiveQuery,
        after: Option<crate::source::SourceArchivePosition>,
        limit: u16,
    },
    SessionEpisodes {
        session_id: String,
        source_instance_id: Option<String>,
        after: Option<String>,
        limit: u16,
        #[serde(default)]
        descending: bool,
    },
    Sources {
        query: crate::source::SourceCatalogQuery,
        after: Option<String>,
        limit: u16,
    },
    Scopes {
        query: ScopeDirectoryQuery,
        after: Option<String>,
        limit: u16,
    },
    Revisions {
        reference: HumanRevisionRef,
        after: Option<RevisionMetadataKey>,
        limit: u16,
    },
    Work {
        query: Box<MemoryOverviewQuery>,
    },
    Review {
        query: Box<MemoryOverviewQuery>,
    },
    Memories {
        query: Box<MemoryBrowseQuery>,
        after: Option<String>,
        limit: u16,
    },
    Jobs {
        after: Option<JobId>,
        job_id: Option<JobId>,
        limit: u16,
    },
}

impl MetadataReadQuery {
    pub fn limit(&self) -> u16 {
        match self {
            Self::Work { query } | Self::Review { query } => query.limit,
            Self::Memories { limit, .. }
            | Self::Jobs { limit, .. }
            | Self::Revisions { limit, .. }
            | Self::Scopes { limit, .. }
            | Self::Sources { limit, .. }
            | Self::Archive { limit, .. }
            | Self::SessionEpisodes { limit, .. }
            | Self::References { limit, .. }
            | Self::ProcedureUsages { limit, .. }
            | Self::RecallLedger { limit, .. } => *limit,
        }
    }

    fn validate(&self, batch: &MetadataBatchQuery) -> bool {
        match self {
            Self::RecallLedger {
                reference, after, ..
            } => {
                !reference.stable_key.is_empty()
                    && reference.stable_key.len() <= 512
                    && !reference.stable_key.chars().any(char::is_control)
                    && reference.revision_ref.as_ref().is_none_or(|revision| {
                        revision.parse::<crate::revision::RevisionId>().is_ok()
                    })
                    && (after.is_none()
                        || (batch.expected_frontier.is_some()
                            && batch.expected_data_identity.is_some()))
                    && batch.items.len() == 1
            }
            Self::ProcedureUsages { after, limit, .. } => {
                (1..=8).contains(limit)
                    && after.as_deref().is_none_or(valid_procedure_usage_cursor)
                    && batch.items.len() == 1
                    && batch.expected_frontier.is_some()
                    && batch.expected_data_identity.is_some()
            }
            Self::Archive {
                query,
                after,
                limit,
            } => {
                query.validate().is_ok()
                    && (1..=32).contains(limit)
                    && after.as_ref().is_none_or(|position| {
                        position.validate_for(query)
                            && batch.expected_frontier.is_some()
                            && batch.expected_data_identity.is_some()
                    })
            }
            Self::SessionEpisodes {
                session_id,
                source_instance_id,
                after,
                limit,
                descending: _,
            } => {
                !session_id.is_empty()
                    && session_id.len() <= 512
                    && !session_id.chars().any(char::is_control)
                    && source_instance_id.as_deref().is_none_or(|value| {
                        !value.is_empty()
                            && value.len() <= 1024
                            && !value.chars().any(char::is_control)
                    })
                    && (1..=32).contains(limit)
                    && after.as_deref().is_none_or(|cursor| {
                        valid_session_episodes_cursor(cursor)
                            && batch.expected_frontier.is_some()
                            && batch.expected_data_identity.is_some()
                    })
            }
            Self::References {
                reference,
                after,
                limit,
            } => {
                !reference.stable_key.is_empty()
                    && reference.stable_key.len() <= 512
                    && !reference.stable_key.chars().any(char::is_control)
                    && reference.revision_ref.as_ref().is_some_and(|revision| {
                        (ExactFieldsQuery {
                            revision_ref: revision.clone(),
                        })
                        .validate()
                            || revision.parse::<AnyPublicId>().is_ok()
                            || parse_operation_revision(revision).is_some()
                            || parse_host_occurrence_revision(revision).is_some()
                            || parse_lane_revision(revision).is_some()
                            || parse_worktree_revision(revision).is_some()
                            || parse_transition_revision(revision).is_some()
                    })
                    && (1..=32).contains(limit)
                    && after.as_ref().is_none_or(|key| {
                        !key.is_empty()
                            && key.len() <= 512
                            && !key.chars().any(char::is_control)
                            && batch.expected_frontier.is_some()
                            && batch.expected_data_identity.is_some()
                    })
            }
            Self::Sources { query, after, .. } => {
                query.validate().is_ok()
                    && after.as_ref().is_none_or(|key| {
                        !key.is_empty()
                            && key.len() <= 544
                            && !key.chars().any(char::is_control)
                            && batch.expected_frontier.is_some()
                            && batch.expected_data_identity.is_some()
                    })
            }
            Self::Scopes { query, after, .. } => {
                query.validate().is_ok()
                    && after.as_ref().is_none_or(|key| {
                        !key.is_empty()
                            && key.len() <= 512
                            && !key.chars().any(char::is_control)
                            && batch.expected_frontier.is_some()
                            && batch.expected_data_identity.is_some()
                    })
            }
            Self::Revisions {
                reference, after, ..
            } => {
                !reference.stable_key.is_empty()
                    && reference.stable_key.len() <= 512
                    && !reference.stable_key.chars().any(char::is_control)
                    && (ExactFieldsQuery {
                        revision_ref: reference.revision_ref.clone(),
                    })
                    .validate()
                    && after.as_ref().is_none_or(|key| {
                        key.validate()
                            && batch.expected_frontier.is_some()
                            && batch.expected_data_identity.is_some()
                    })
            }
            Self::Work { query } | Self::Review { query } => query.validate().is_ok(),
            Self::Memories { query, after, .. } => {
                query.validate().is_ok()
                    && after.as_ref().is_none_or(|raw| {
                        raw.len() <= 2048
                            && batch.expected_data_identity.is_some()
                            && serde_json::from_str::<MemoryBrowseCursor>(raw).is_ok_and(|cursor| {
                                Some(cursor.frontier) == batch.expected_frontier
                                    && cursor.validate_for(query).is_ok()
                            })
                    })
            }
            Self::Jobs {
                after,
                job_id,
                limit,
            } => JobsReadQuery {
                expected_frontier: batch.expected_frontier,
                expected_data_identity: batch.expected_data_identity,
                after: *after,
                job_id: *job_id,
                limit: *limit,
            }
            .validate(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataBatchQuery {
    pub expected_frontier: Option<u64>,
    pub expected_data_identity: Option<ReadDataIdentity>,
    pub items: Vec<MetadataReadQuery>,
}

impl MetadataBatchQuery {
    pub fn validate(&self) -> bool {
        (1..=METADATA_BATCH_LIMIT).contains(&self.items.len())
            && self.items.iter().all(|item| {
                (1..=METADATA_READ_LIMIT).contains(&item.limit()) && item.validate(self)
            })
            && self
                .items
                .iter()
                .map(|item| u32::from(item.limit()))
                .sum::<u32>()
                <= u32::from(METADATA_READ_LIMIT)
    }
}

/// Only stored metadata columns. Payload, body and support-reference values are not read out.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryMetadataPage {
    pub query: Box<MemoryBrowseQuery>,
    pub records: Vec<serde_json::Value>,
    pub total_count: Option<u64>,
    pub matching_count: Option<u64>,
    pub scope_available: bool,
    pub counts_complete: bool,
    pub unresolved_scope_count: u64,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MetadataReadPage {
    RecallLedger {
        page: Box<RecallLedgerPage>,
    },
    ProcedureUsages {
        page: Box<ProcedureUsageMetadataPage>,
    },
    References {
        page: Box<ReferenceMetadataPage>,
    },
    Archive {
        page: Box<crate::source::SourceArchiveMetadataPage>,
    },
    SessionEpisodes {
        page: Box<SessionEpisodesPage>,
    },
    Sources {
        page: Box<crate::source::SourceMetadataPage>,
    },
    Scopes {
        page: Box<ScopeMetadataPage>,
    },
    Revisions {
        page: Box<RevisionMetadataPage>,
    },
    Memories {
        page: Box<MemoryMetadataPage>,
    },
    Jobs {
        page: Box<ObjectReadJobs>,
    },
    Work {
        page: Box<ScopedWorkMetadata>,
    },
    Review {
        page: Box<ScopedReviewMetadata>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionMetadataKey {
    pub source_event_seq: u64,
    pub row_id: String,
}

impl RevisionMetadataKey {
    pub fn validate(&self) -> bool {
        self.source_event_seq > 0
            && !self.row_id.is_empty()
            && self.row_id.len() <= 512
            && !self.row_id.chars().any(char::is_control)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionMetadataPage {
    pub reference: HumanRevisionRef,
    pub content_state: HumanContentState,
    pub records: Vec<serde_json::Value>,
    /// Exact retained, deletion/purge-visible revision count for this object; unknown when not readable.
    pub matching_count: Option<u64>,
    pub next: Option<RevisionMetadataKey>,
}

impl RevisionMetadataPage {
    pub fn validate(&self) -> bool {
        valid_metadata_records(&self.records)
            && self.next.as_ref().is_none_or(RevisionMetadataKey::validate)
            && if self.content_state == HumanContentState::Ready {
                self.matching_count
                    .is_some_and(|count| count >= self.records.len() as u64)
                    && (self.next.is_none() || !self.records.is_empty())
            } else {
                self.records.is_empty() && self.matching_count.is_none() && self.next.is_none()
            }
    }
}

/// Canonical targets, or unresolved tokens declared by the selected source; never arbitrary client proof refs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceMetadataRecord {
    pub stable_key: String,
    pub references: Vec<String>,
    pub content_state: HumanContentState,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceMetadataPage {
    pub selection: Option<ExactFieldIdentity>,
    pub content_state: HumanContentState,
    pub records: Vec<ReferenceMetadataRecord>,
    /// Distinct declared targets/tokens. Unknown for an independently authorized Task member scan.
    pub matching_count: Option<u64>,
    /// Canonical declared-target key, or opaque position for a Task member scan.
    pub next: Option<String>,
}

pub const TASK_MEMBER_CURSOR_PREFIX: &str = "task-members:";

impl ReferenceMetadataPage {
    pub fn clear(&mut self, state: HumanContentState) {
        self.content_state = state;
        self.selection = None;
        self.records.clear();
        self.matching_count = None;
        self.next = None;
    }

    pub fn validate(&self) -> bool {
        let valid_ref = |value: &str| {
            !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
        };
        if self.content_state == HumanContentState::Ready {
            let Some(selected) = self.selection.as_ref() else {
                return false;
            };
            let members_only = selected.object_kind == "task" && self.matching_count.is_none();
            let member_id = |record: &ReferenceMetadataRecord| {
                let row = record.metadata.as_ref()?;
                if record.content_state != HumanContentState::Ready
                    || row["object_kind"].as_str() != Some("workstream")
                    || row["task_id"].as_str() != Some(selected.object_ref.as_str())
                {
                    return None;
                }
                row["object_id"].as_str()?.parse::<WorkstreamId>().ok()
            };
            let pagination = if members_only {
                self.records
                    .iter()
                    .all(|record| member_id(record).is_some())
                    && self
                        .records
                        .windows(2)
                        .all(|pair| member_id(&pair[0]) < member_id(&pair[1]))
                    && self.next.as_ref().is_none_or(|key| {
                        valid_ref(key) && key.starts_with(TASK_MEMBER_CURSOR_PREFIX)
                    })
            } else {
                let mut seen_keys = std::collections::BTreeSet::new();
                let seq_keys: Vec<(u64, &str)> = self
                    .records
                    .iter()
                    .filter_map(|record| {
                        record
                            .metadata
                            .as_ref()
                            .and_then(|row| row["source_event_seq"].as_u64())
                            .map(|seq| (seq, record.stable_key.as_str()))
                    })
                    .collect();
                self.matching_count
                    .is_some_and(|count| count >= self.records.len() as u64)
                    && self
                        .records
                        .iter()
                        .all(|record| seen_keys.insert(record.stable_key.as_str()))
                    && seq_keys.windows(2).all(|pair| pair[0] > pair[1])
                    && self.next.as_ref().is_none_or(|key| {
                        self.records
                            .last()
                            .is_some_and(|row| &row.stable_key == key)
                    })
            };
            valid_ref(&selected.object_ref)
                && valid_ref(&selected.revision_ref)
                && valid_ref(&selected.object_kind)
                && pagination
                && self.records.iter().all(|record| {
                    valid_ref(&record.stable_key)
                        && !record.references.is_empty()
                        && record.references.iter().all(|value| valid_ref(value))
                        && record.references.windows(2).all(|pair| pair[0] < pair[1])
                        && if record.content_state == HumanContentState::Ready {
                            record.metadata.as_ref().is_some_and(|row| {
                                row["row_id"].as_str() == Some(record.stable_key.as_str())
                                    && row.get("payload_json").is_none()
                            })
                        } else {
                            record.metadata.is_none()
                        }
                })
        } else {
            self.records.is_empty() && self.matching_count.is_none() && self.next.is_none()
        }
    }
}

/// Existing ledger facts through one authorized Need selection, not a request log.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecallLedgerPage {
    pub reference: ExactRecordRef,
    pub content_state: HumanContentState,
    pub records: Vec<serde_json::Value>,
    /// The bounded journal scan position, not an event time or a count of matching facts.
    pub next_scan: Option<u64>,
}

impl RecallLedgerPage {
    pub fn validate(&self) -> bool {
        self.records.len() <= usize::from(METADATA_READ_LIMIT)
            && valid_metadata_records(&self.records)
            && self
                .records
                .iter()
                .all(|row| row["source_event_seq"].as_u64().is_some())
            && (self.content_state == HumanContentState::Ready
                || (self.records.is_empty() && self.next_scan.is_none()))
    }
}

/// Verified endpoints from a bounded relation page. No completeness or count is implied by an empty partial page.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcedureUsageMetadataPage {
    pub procedure_revision_id: crate::revision::RevisionId,
    pub content_state: HumanContentState,
    pub partial: bool,
    pub records: Vec<ProcedureUsageMetadataRecord>,
    pub next_cursor: Option<String>,
}

pub fn valid_procedure_usage_cursor(token: &str) -> bool {
    token.len() == 128
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEpisodesCursor {
    Episode {
        source_watermark: u64,
        episode_id: WorkEpisodeId,
    },
    LegacyDigest {
        from_watermark: u64,
        semantic_digest_id: crate::ids::SemanticDigestId,
    },
}

impl SessionEpisodesCursor {
    pub fn encode(self) -> String {
        match self {
            Self::Episode {
                source_watermark,
                episode_id,
            } => format!("ep:{source_watermark}:{episode_id}"),
            Self::LegacyDigest {
                from_watermark,
                semantic_digest_id,
            } => format!("dg:{from_watermark}:{semantic_digest_id}"),
        }
    }

    pub fn parse(cursor: &str) -> Option<Self> {
        if cursor.is_empty() || cursor.len() > 512 || cursor.chars().any(char::is_control) {
            return None;
        }
        let (prefix, rest) = cursor.split_once(':')?;
        let (watermark_raw, id_raw) = rest.split_once(':')?;
        let watermark = watermark_raw.parse::<u64>().ok()?;
        if watermark.to_string() != watermark_raw {
            return None;
        }
        match prefix {
            "ep" => Some(Self::Episode {
                source_watermark: watermark,
                episode_id: id_raw.parse().ok()?,
            }),
            "dg" => Some(Self::LegacyDigest {
                from_watermark: watermark,
                semantic_digest_id: id_raw.parse().ok()?,
            }),
            _ => None,
        }
    }
}

pub fn valid_session_episodes_cursor(cursor: &str) -> bool {
    SessionEpisodesCursor::parse(cursor).is_some()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDigestCard {
    pub semantic_digest_id: crate::ids::SemanticDigestId,
    pub status: crate::semantic::SemanticDigestStatus,
    pub completeness: crate::semantic::SemanticCompleteness,
    pub trigger: crate::semantic::SemanticDigestTrigger,
    pub created_at_us: i64,
    pub from_watermark: u64,
    pub to_watermark: u64,
    pub decision_delta: Vec<crate::semantic::SemanticStructuredDelta>,
    pub failed_routes: Vec<crate::semantic::SemanticStructuredDelta>,
    pub outcome_delta: Vec<crate::semantic::SemanticStructuredDelta>,
    pub open_loops: Vec<crate::semantic::SemanticStructuredDelta>,
    pub resolved_items: Vec<crate::semantic::SemanticStructuredDelta>,
    pub progress_delta: Vec<crate::semantic::SemanticStructuredDelta>,
    pub omissions: Vec<crate::semantic::SemanticOmission>,
    pub selected_direct_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approach: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_insight: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_score: Option<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEpisodeTimelineItem {
    pub episode_id: WorkEpisodeId,
    pub episode_revision_id: RevisionId,
    pub phase_kind: crate::work::PhaseKind,
    pub phase_label: String,
    pub local_goal: String,
    pub lifecycle_status: crate::work::EpisodeLifecycle,
    pub boundary_status: crate::work::BoundaryStatus,
    pub source_watermark: u64,
    pub observation_count: u32,
    #[serde(default)]
    pub started_at_us: Option<i64>,
    #[serde(default)]
    pub ended_at_us: Option<i64>,
    pub digests: Vec<SessionDigestCard>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEpisodesPage {
    pub session_id: String,
    pub source_instance_id: Option<String>,
    pub state: HumanContentState,
    pub episodes: Vec<SessionEpisodeTimelineItem>,
    pub legacy_digests: Vec<SessionDigestCard>,
    pub pending_uncut_count: u32,
    pub matching_count: Option<u64>,
    pub next: Option<String>,
}

impl SessionEpisodesPage {
    pub fn len(&self) -> usize {
        self.episodes.len() + self.legacy_digests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&mut self, state: HumanContentState) {
        self.state = state;
        self.episodes.clear();
        self.legacy_digests.clear();
        self.pending_uncut_count = 0;
        self.matching_count = None;
        self.next = None;
    }

    pub fn validate(&self) -> bool {
        !self.session_id.is_empty()
            && self.session_id.len() <= 512
            && !self.session_id.chars().any(char::is_control)
            && self.source_instance_id.as_deref().is_none_or(|value| {
                !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
            })
            && self
                .next
                .as_deref()
                .is_none_or(valid_session_episodes_cursor)
            && !(!self.episodes.is_empty() && !self.legacy_digests.is_empty())
            && self.len() <= 32
            && (self.state == HumanContentState::Ready
                || (self.episodes.is_empty()
                    && self.legacy_digests.is_empty()
                    && self.pending_uncut_count == 0
                    && self.matching_count.is_none()
                    && self.next.is_none()))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcedureUsageMetadataRecord {
    pub usage_id: crate::ids::ProcedureUsageId,
    pub revision_id: crate::revision::RevisionId,
    pub stage: crate::procedure::ProcedureUsageStage,
    pub eligible: crate::procedure::ProcedureTruth,
    pub action_aligned: crate::procedure::ProcedureTruth,
    pub verifier_aligned: crate::procedure::ProcedureTruth,
    pub outcome_supported: crate::procedure::ProcedureTruth,
}

/// Scope identities and permitted input fields, not directory titles or access grants.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeMetadataRecord {
    pub stable_key: String,
    pub selection: MemoryScopeSelection,
    pub path_hint: Option<String>,
    pub branch_hint: Option<String>,
    pub lifecycle: Option<String>,
    pub repository_user_disabled: bool,
    pub repository_trust_revoked: bool,
    pub has_children: bool,
    pub goal: Option<String>,
    pub goal_state: HumanContentState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeMetadataPage {
    pub query: ScopeDirectoryQuery,
    pub parent_available: bool,
    pub names_complete: bool,
    pub records: Vec<ScopeMetadataRecord>,
    /// Exact number of matching identities under query.parent; unknown when name inputs are unreadable.
    pub matching_count: Option<u64>,
    pub next: Option<String>,
}

impl ScopeMetadataPage {
    pub fn validate(&self) -> bool {
        self.query.validate().is_ok()
            && self.next.as_ref().is_none_or(|key| {
                !key.is_empty() && key.len() <= 512 && !key.chars().any(char::is_control)
            })
            && self.records.iter().all(|row| {
                !row.stable_key.is_empty()
                    && row.stable_key.len() <= 512
                    && !row.stable_key.chars().any(char::is_control)
                    && matches!(
                        row.selection,
                        MemoryScopeSelection::Repository { .. }
                            | MemoryScopeSelection::Worktree { .. }
                            | MemoryScopeSelection::Task { .. }
                    )
                    && row.goal.as_ref().is_none_or(|goal| goal.len() <= 4096)
                    && ((row.goal_state == HumanContentState::Ready) == row.goal.is_some())
            })
            && if self.parent_available {
                self.matching_count
                    .is_none_or(|count| count >= self.records.len() as u64)
                    && (self.next.is_none() || !self.records.is_empty())
            } else {
                !self.names_complete
                    && self.records.is_empty()
                    && self.matching_count.is_none()
                    && self.next.is_none()
            }
    }
}

/// Scoped domain counts and the original input-matching derivation record, not generation explanations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedWorkMetadata {
    pub records: Vec<serde_json::Value>,
    pub scope_available: bool,
    pub counts_complete: bool,
    pub work_count: Option<u64>,
    pub open_work_count: Option<u64>,
    pub loop_count: Option<u64>,
    pub no_inputs: bool,
    pub last_run: Option<serde_json::Value>,
    pub llm_enabled: Option<bool>,
    pub episode_enrichment_enabled: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedReviewMetadata {
    pub records: Vec<serde_json::Value>,
    pub metadata_only_refs: Vec<String>,
    pub scope_available: bool,
    pub counts_complete: bool,
    pub matching_count: Option<u64>,
    pub reasons: std::collections::BTreeMap<String, InboxReviewReason>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectReadBatch {
    pub state: ObjectReadState,
    pub items: Vec<MetadataReadPage>,
}

impl ObjectReadBatch {
    pub fn validate(&self) -> bool {
        let mut count = 0;
        self.state.validate()
            && (1..=METADATA_BATCH_LIMIT).contains(&self.items.len())
            && self.items.iter().all(|item| match item {
                MetadataReadPage::RecallLedger { page } => {
                    count += page.records.len();
                    page.validate()
                }
                MetadataReadPage::ProcedureUsages { page } => {
                    count += page.records.len();
                    page.records.len() <= 8
                        && page
                            .next_cursor
                            .as_deref()
                            .is_none_or(valid_procedure_usage_cursor)
                        && (page.content_state == HumanContentState::Ready
                            || (page.records.is_empty()
                                && !page.partial
                                && page.next_cursor.is_none()))
                }
                MetadataReadPage::References { page } => {
                    count += page.records.len();
                    page.validate()
                }
                MetadataReadPage::Archive { page } => {
                    count += page.len();
                    page.validate()
                }
                MetadataReadPage::SessionEpisodes { page } => {
                    count += page.len();
                    page.validate()
                }
                MetadataReadPage::Sources { page } => {
                    count += page.records.len();
                    page.validate()
                }
                MetadataReadPage::Scopes { page } => {
                    count += page.records.len();
                    page.validate()
                }
                MetadataReadPage::Revisions { page } => {
                    count += page.records.len();
                    page.validate()
                }
                MetadataReadPage::Jobs { page } => {
                    count += page.records.len();
                    page.state == self.state && page.validate()
                }
                MetadataReadPage::Memories { page } => {
                    count += page.records.len();
                    page.query.validate().is_ok() && valid_metadata_records(&page.records)
                }
                MetadataReadPage::Work { page } => {
                    count += page.records.len();
                    valid_metadata_records(&page.records)
                        && page
                            .last_run
                            .as_ref()
                            .is_none_or(serde_json::Value::is_object)
                }
                MetadataReadPage::Review { page } => {
                    count += page.records.len();
                    valid_metadata_records(&page.records)
                }
            })
            && count <= usize::from(METADATA_READ_LIMIT)
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= METADATA_REPLY_BYTES)
    }
}

fn valid_metadata_records(records: &[serde_json::Value]) -> bool {
    records
        .iter()
        .all(|record| record.is_object() && record.get("payload_json").is_none())
}

const MAX_SEARCH_CURSOR_BYTES: usize = 80 * 1024;

pub fn valid_search_cursor(token: &str) -> bool {
    (56..=MAX_SEARCH_CURSOR_BYTES).contains(&token.len())
        && token.len().is_multiple_of(2)
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSearchPaging {
    pub limit: u16,
    pub after: Option<String>,
}

/// Literal search plus explicitly supplied typed intent. No access grants,
/// budgets, candidate boundary or completeness proof comes from the client.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSearchQuery {
    pub text: String,
    pub selection: MemoryScopeSelection,
    pub facets: QueryFacetSet,
    pub limit: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paging: Option<HumanSearchPaging>,
}
impl std::fmt::Debug for HumanSearchQuery {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HumanSearchQuery")
            .field("text_bytes", &self.text.len())
            .field("selection", &self.selection)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl HumanSearchQuery {
    pub fn validate(&self) -> Result<(), QueryError> {
        self.facets.validate()?;
        if self.text.trim().is_empty()
            || self.text.len() > MAX_QUERY_BYTES
            || !(1..=32).contains(&self.limit)
            || self.paging.as_ref().is_some_and(|paging| {
                !(1..=32).contains(&paging.limit)
                    || paging
                        .after
                        .as_deref()
                        .is_some_and(|token| !valid_search_cursor(token))
            })
            || self.selection == MemoryScopeSelection::Unassigned
            || self.facets.scope_boundary != self.selection.boundary()
            || self
                .facets
                .quantity_constraints
                .iter()
                .filter_map(|constraint| match constraint {
                    QuantityConstraint::ResultLimit { limit } => Some(*limit),
                    QuantityConstraint::DistinctCount { .. } => None,
                })
                .collect::<Vec<_>>()
                != vec![u32::from(self.limit)]
            || [
                &self.facets.exact_identifiers,
                &self.facets.condition_literals,
                &self.facets.explicit_exclusions,
            ]
            .into_iter()
            .flatten()
            .any(|value| value.len() > 512 || !self.text.contains(value))
        {
            return Err(QueryError::Invalid);
        }
        Ok(())
    }
}

/// One admitted hit's identity. The ordered window carries no display text or access grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSearchHit {
    pub candidate_id: String,
    pub source_ref: String,
    pub row_variant: SearchCandidateVariant,
    pub object_kind: Option<String>,
    pub currentness: Option<SearchCurrentness>,
}

impl HumanSearchHit {
    pub fn from_candidate(candidate: &SearchCandidate) -> Self {
        Self {
            candidate_id: candidate.candidate_id.clone(),
            source_ref: candidate.source_ref.clone(),
            row_variant: candidate.row_variant.clone(),
            object_kind: candidate.object_kind.clone(),
            currentness: candidate.currentness,
        }
    }

    pub fn access_reference(&self) -> &str {
        match self.row_variant {
            SearchCandidateVariant::Object => &self.candidate_id,
            SearchCandidateVariant::EvidenceSurface => &self.source_ref,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSearchPage {
    pub result: SearchResult,
    pub grounded_view: Option<()>,
    /// The bounded Native hit stream in admission order, independent of quote packing. Never a corpus total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_window: Option<Vec<HumanSearchHit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_page: Option<HumanSearchHitPage>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSearchHitPage {
    pub selection: MemoryScopeSelection,
    pub data_identity: ReadDataIdentity,
    pub projection_version: u64,
    pub next_cursor: Option<String>,
}

impl HumanSearchPage {
    pub fn cursor_conflict_frontier(&self) -> Option<u64> {
        (self.result.completeness == RetrievalCompleteness::Unknown
            && self
                .result
                .degraded_reasons
                .contains("search_cursor_conflict"))
        .then_some(self.result.authoritative_frontier)
    }
}

/// Metadata browsing is not an alternative text-retrieval pipeline.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryReadingKind {
    #[default]
    All,
    Summaries,
    FactsAndConstraints,
    Methods,
    References,
}

/// Explicit human browsing scope; distinct from applicability/agent binding.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemoryScopeSelection {
    #[default]
    All,
    Global,
    Unassigned,
    Task {
        task_id: TaskId,
    },
    Repository {
        repository_id: RepositoryId,
    },
    Worktree {
        worktree_id: WorktreeId,
    },
}

impl MemoryScopeSelection {
    pub const fn boundary(self) -> Option<ScopeBoundary> {
        match self {
            Self::Task { task_id } => Some(ScopeBoundary::Task { task_id }),
            Self::Repository { repository_id } => Some(ScopeBoundary::Repository { repository_id }),
            Self::Worktree { worktree_id } => Some(ScopeBoundary::Worktree { worktree_id }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeDirectoryQuery {
    pub parent: Option<ScopeBoundary>,
    pub name: String,
}

impl ScopeDirectoryQuery {
    pub fn validate(&self) -> Result<(), QueryError> {
        if self.name.len() > 256
            || self.name != self.name.trim()
            || self.name.chars().any(char::is_control)
        {
            return Err(QueryError::Invalid);
        }
        Ok(())
    }
}

/// Recording sequence and canonical native event clocks are distinct orders.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBrowseOrder {
    #[default]
    RecordedNewest,
    RecordedOldest,
    EventNewest,
    EventOldest,
}

impl MemoryBrowseOrder {
    pub fn uses_event_time(self) -> bool {
        matches!(self, Self::EventNewest | Self::EventOldest)
    }
}

/// Time on the canonical native event, not a source message timestamp or
/// the generated revision's created_at_us.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryTimeBasis {
    Event,
    Recorded,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryTimeRange {
    pub basis: MemoryTimeBasis,
    pub from_us: Option<i64>,
    pub until_us: Option<i64>,
}

impl MemoryTimeRange {
    pub fn validate(&self) -> Result<(), QueryError> {
        if (self.from_us.is_none() && self.until_us.is_none())
            || matches!((self.from_us, self.until_us), (Some(from), Some(until)) if from >= until)
        {
            Err(QueryError::Invalid)
        } else {
            Ok(())
        }
    }
    pub fn contains(&self, occurred_at_us: i64, ingested_at_us: i64) -> bool {
        let value = match self.basis {
            MemoryTimeBasis::Event => occurred_at_us,
            MemoryTimeBasis::Recorded => ingested_at_us,
        };
        self.from_us.is_none_or(|from| value >= from)
            && self.until_us.is_none_or(|until| value < until)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryVitalityState {
    Active,
    Fading,
    Dormant,
}

impl MemoryVitalityState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Fading => "fading",
            Self::Dormant => "dormant",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryBrowseQuery {
    pub selection: MemoryScopeSelection,
    pub include_global: bool,
    pub kind: MemoryReadingKind,
    pub order: MemoryBrowseOrder,
    pub epistemic_status: Option<crate::semantic::EpistemicStatus>,
    pub authority: Option<crate::semantic::AtomAuthority>,
    pub atom_lifecycle: Option<crate::semantic::AtomLifecycleStatus>,
    #[serde(default)]
    pub vitality: Option<MemoryVitalityState>,
    #[serde(default)]
    pub time_range: Option<MemoryTimeRange>,
}

/// A scoped overview is a read; it never requests summary generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryOverviewQuery {
    pub selection: MemoryScopeSelection,
    pub include_global: bool,
    pub time_range: Option<MemoryTimeRange>,
    pub limit: u16,
}

/// Current compiler output has provenance watermarks, never an asset revision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompiledProjectionKind {
    Wiki,
    Core,
}
impl CompiledProjectionKind {
    pub fn object_kind(self) -> &'static str {
        match self {
            Self::Wiki => "wiki_projection",
            Self::Core => "l3_core_projection",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompiledProjectionQuery {
    Directory {
        selection: MemoryScopeSelection,
        include_global: bool,
        projection: CompiledProjectionKind,
    },
    Entries {
        reference: String,
        selection: MemoryScopeSelection,
        include_global: bool,
    },
}
impl CompiledProjectionQuery {
    pub fn validate(&self) -> Result<(), QueryError> {
        match self {
            Self::Directory {
                selection,
                include_global,
                ..
            } => MemoryBrowseQuery {
                selection: *selection,
                include_global: *include_global,
                ..MemoryBrowseQuery::default()
            }
            .validate(),
            Self::Entries {
                reference,
                selection,
                include_global,
            } => {
                MemoryBrowseQuery {
                    selection: *selection,
                    include_global: *include_global,
                    ..MemoryBrowseQuery::default()
                }
                .validate()?;
                let valid = reference
                    .strip_prefix("projection:wiki:")
                    .is_some_and(|id| id.parse::<crate::ids::WikiProjectionId>().is_ok())
                    || reference
                        .strip_prefix("projection:core:")
                        .is_some_and(|id| id.parse::<crate::ids::CoreProjectionId>().is_ok());
                if valid {
                    Ok(())
                } else {
                    Err(QueryError::Invalid)
                }
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledProjectionMetadata {
    pub reference: String,
    pub kind: CompiledProjectionKind,
    pub compiler_version: Option<u32>,
    pub source_watermark: u64,
    /// Original input total, disclosed only when every published input may be shown.
    pub source_count: Option<u64>,
    /// Existing compiler identity under the same disclosure rule; not a readable CAS body.
    pub render_identity: Option<crate::ids::CasId>,
}

/// Bounded published-source metadata and access facts; no body or presentation summary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledSourceMetadata {
    pub revision_ref: RevisionId,
    pub contextual: bool,
    pub membership_revision: Option<RevisionId>,
    pub object_kind: String,
    pub state: HumanContentState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompiledProjectionPage {
    Directory {
        frontier: u64,
        data_identity: ReadDataIdentity,
        query: CompiledProjectionQuery,
        items: Vec<CompiledProjectionMetadata>,
        scope_available: bool,
        complete: bool,
        matching_count: Option<u64>,
        next_cursor: Option<String>,
    },
    Entries {
        frontier: u64,
        data_identity: ReadDataIdentity,
        query: CompiledProjectionQuery,
        metadata: Option<CompiledProjectionMetadata>,
        title: Option<String>,
        state: HumanContentState,
        scope_available: bool,
        complete: bool,
        matching_count: Option<u64>,
        entries: Vec<CompiledSourceMetadata>,
        next_cursor: Option<String>,
    },
}

fn valid_compiled_metadata(value: &CompiledProjectionMetadata, frontier: u64) -> bool {
    CompiledProjectionQuery::Entries {
        reference: value.reference.clone(),
        selection: MemoryScopeSelection::All,
        include_global: false,
    }
    .validate()
    .is_ok()
        && value.source_watermark <= frontier
        && match value.kind {
            CompiledProjectionKind::Wiki => {
                value.reference.starts_with("projection:wiki:")
                    && value.compiler_version.is_some_and(|v| v > 0)
                    && value.render_identity.is_some() == value.source_count.is_some()
            }
            CompiledProjectionKind::Core => {
                value.reference.starts_with("projection:core:")
                    && value.compiler_version.is_none()
                    && value.render_identity.is_none()
            }
        }
}

impl CompiledProjectionPage {
    pub fn validate(&self) -> bool {
        match self {
            Self::Directory {
                frontier,
                data_identity: _,
                query,
                items,
                scope_available,
                complete,
                matching_count,
                next_cursor,
            } => {
                let CompiledProjectionQuery::Directory { projection, .. } = query else {
                    return false;
                };
                query.validate().is_ok()
                    && items.len() <= 64
                    && (!complete || *scope_available)
                    && items.iter().all(|v| {
                        valid_compiled_metadata(v, *frontier)
                            && v.kind == *projection
                            && v.source_count.is_none()
                    })
                    && items.windows(2).all(|v| v[0].reference < v[1].reference)
                    && matching_count.is_none()
                    && next_cursor
                        .as_ref()
                        .is_none_or(|v| !v.is_empty() && v.len() <= 4096)
                    && (*scope_available
                        || items.is_empty() && matching_count.is_none() && next_cursor.is_none())
            }
            Self::Entries {
                frontier,
                data_identity: _,
                query,
                metadata,
                title,
                state,
                scope_available,
                complete,
                matching_count,
                entries,
                next_cursor,
            } => {
                let CompiledProjectionQuery::Entries { reference, .. } = query else {
                    return false;
                };
                query.validate().is_ok()
                    && entries.len() <= 8
                    && (!complete || *scope_available)
                    && metadata.as_ref().is_none_or(|v| {
                        valid_compiled_metadata(v, *frontier)
                            && v.reference == *reference
                            && v.source_count
                                .is_none_or(|count| Some(count) == *matching_count)
                    })
                    && (metadata.is_some()
                        || *state == HumanContentState::Missing && entries.is_empty())
                    && title.as_ref().is_none_or(|v| {
                        metadata
                            .as_ref()
                            .is_some_and(|v| v.kind == CompiledProjectionKind::Wiki)
                            && !v.is_empty()
                            && v.len() <= 4096
                            && entries.iter().any(|v| {
                                !v.contextual
                                    && matches!(
                                        v.state,
                                        HumanContentState::Ready | HumanContentState::TooLarge
                                    )
                            })
                    })
                    && entries.iter().all(|entry| {
                        metadata.as_ref().is_some_and(|meta| match meta.kind {
                            CompiledProjectionKind::Wiki => entry.membership_revision.is_none(),
                            CompiledProjectionKind::Core => {
                                !entry.contextual && entry.membership_revision.is_some()
                            }
                        }) && matches!(
                            entry.state,
                            HumanContentState::Ready | HumanContentState::TooLarge
                        ) && entry.object_kind
                            == if entry.contextual {
                                "work_episode"
                            } else {
                                "atom_revision"
                            }
                    })
                    && matching_count.is_none_or(|count| {
                        *complete && next_cursor.is_none() && count == entries.len() as u64
                    })
                    && next_cursor
                        .as_ref()
                        .is_none_or(|v| !v.is_empty() && v.len() <= 4096)
                    && (*scope_available
                        || entries.is_empty() && matching_count.is_none() && title.is_none())
            }
        }
    }
}

/// Stored review coordinates and facts. No body, available decisions, or presentation labels.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRecords {
    pub frontier: u64,
    pub has_failed_job: bool,
    pub records: Vec<ReviewRecord>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRecord {
    pub row_id: String,
    pub object_kind: String,
    pub object_id: Option<String>,
    pub current_revision_id: Option<String>,
    pub lifecycle: Option<String>,
    pub scope_ref: Option<String>,
    pub pending_proposal: Option<PendingProposalFacts>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PendingProposalFacts {
    pub target_kind: crate::semantic::ProposalTargetKind,
    pub operation: crate::semantic::ProposalOperation,
    pub eligibility: crate::semantic::ProposalEligibility,
    pub status: crate::semantic::ProposalStatus,
}

/// Recorded reasons from the original Inbox selector; not new approval policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InboxReviewReason {
    Proposal {
        status: crate::semantic::ProposalStatus,
        eligibility: crate::semantic::ProposalEligibility,
    },
    Support {
        state: crate::semantic::GlobalSupportState,
    },
    Negative {
        status: crate::procedure::ProcedureNegativeReviewStatus,
    },
    PublicationHold,
    Segmentation,
    Assignment {
        status: crate::work::AssignmentStatus,
    },
    Competition {
        status: crate::work::CompetingResolutionStatus,
    },
    AttemptResume,
    Lane {
        status: crate::work::LaneStatus,
        liveness: crate::work::LivenessState,
        coverage: crate::work::CoverageLevel,
        source: crate::work::SourceCoverage,
        pairing: crate::work::PairingIntegrity,
        payload: crate::work::PayloadIntegrity,
        ordering: crate::work::OrderingIntegrity,
    },
    Capture {
        coverage: crate::work::CoverageLevel,
        source: crate::work::SourceCoverage,
        pairing: crate::work::PairingIntegrity,
        payload: crate::work::PayloadIntegrity,
        ordering: crate::work::OrderingIntegrity,
        admission: crate::work::AdmissionFailureObservability,
    },
    Lineage {
        assessment: crate::repository::LineageAssessment,
    },
    Recovery {
        status: crate::repository::RecoveryRequestStatus,
    },
}

impl InboxReviewReason {
    /// Textual proposal/work previews still require their original body-read gate.
    pub fn is_metadata_only(&self) -> bool {
        !matches!(self, Self::Proposal { .. } | Self::Segmentation)
    }

    pub fn object_kind(&self) -> &'static str {
        match self {
            Self::Proposal { .. } => "revision_proposal_revision",
            Self::Support { .. } => "global_support_validation",
            Self::Negative { .. } => "procedure_negative_review",
            Self::PublicationHold => "procedure_state_event",
            Self::Segmentation => "work_episode",
            Self::Assignment { .. } => "work_binding",
            Self::Competition { .. } => "competing_attempt_group",
            Self::AttemptResume => "attempt",
            Self::Lane { .. } => "execution_lane",
            Self::Capture { .. } => "capture_receipt",
            Self::Lineage { .. } => "worktree_transition",
            Self::Recovery { .. } => "recovery_capture_request_revision",
        }
    }
}

impl MemoryOverviewQuery {
    pub fn validate(&self) -> Result<(), QueryError> {
        if !(1..=64).contains(&self.limit) {
            return Err(QueryError::Invalid);
        }
        self.browse(MemoryReadingKind::All).validate()
    }

    pub fn browse(&self, kind: MemoryReadingKind) -> MemoryBrowseQuery {
        MemoryBrowseQuery {
            selection: self.selection,
            include_global: self.include_global,
            kind,
            order: if self
                .time_range
                .as_ref()
                .is_some_and(|range| range.basis == MemoryTimeBasis::Event)
            {
                MemoryBrowseOrder::EventNewest
            } else {
                MemoryBrowseOrder::RecordedNewest
            },
            epistemic_status: None,
            authority: None,
            atom_lifecycle: None,
            vitality: None,
            time_range: self.time_range.clone(),
        }
    }
}

impl MemoryBrowseQuery {
    pub fn validate(&self) -> Result<(), QueryError> {
        if let Some(range) = &self.time_range {
            range.validate()?;
        }
        if self.include_global && self.selection.boundary().is_none() {
            return Err(QueryError::Invalid);
        }
        if !matches!(
            self.kind,
            MemoryReadingKind::All | MemoryReadingKind::FactsAndConstraints
        ) && (self.epistemic_status.is_some()
            || self.authority.is_some()
            || self.atom_lifecycle.is_some())
        {
            return Err(QueryError::Invalid);
        }
        if self.vitality.is_some()
            && !matches!(
                self.kind,
                MemoryReadingKind::All
                    | MemoryReadingKind::FactsAndConstraints
                    | MemoryReadingKind::Methods
            )
        {
            return Err(QueryError::Invalid);
        }
        Ok(())
    }
}

/// Opaque to HTTP clients; the complete query binds every continuation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryBrowseCursor {
    pub frontier: u64,
    pub query: MemoryBrowseQuery,
    pub event_time_us: Option<i64>,
    pub source_event_seq: u64,
    pub row_id: String,
}

impl MemoryBrowseCursor {
    pub fn validate_for(&self, query: &MemoryBrowseQuery) -> Result<(), QueryError> {
        if self.query != *query
            || query.order.uses_event_time() != self.event_time_us.is_some()
            || self.row_id.is_empty()
            || self.row_id.len() > 512
            || self.row_id.chars().any(char::is_control)
        {
            return Err(QueryError::Invalid);
        }
        Ok(())
    }
}

/// Shared read states; used by semantic detail, ranges and revision comparisons.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanContentState {
    Ready,
    TooLarge,
    AccessDenied,
    Missing,
    Unsupported,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanRevisionRef {
    pub stable_key: String,
    pub revision_ref: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionCompareQuery {
    pub left: HumanRevisionRef,
    pub right: HumanRevisionRef,
}

impl RevisionCompareQuery {
    pub fn validate(&self) -> Result<(), QueryError> {
        if [&self.left, &self.right].into_iter().all(|reference| {
            [&reference.stable_key, &reference.revision_ref]
                .into_iter()
                .all(|value| {
                    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
                })
        }) {
            Ok(())
        } else {
            Err(QueryError::Invalid)
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanRevisionKind {
    Atom,
    Procedure,
    CoreMembership,
    Proposal,
    Digest,
    Result,
}

pub const HUMAN_CONTENT_LIMIT: u16 = 8192;
pub const HUMAN_RECORD_DETAIL_LIMIT: u16 = u16::MAX;

#[cfg(test)]
mod window_limit_tests {
    use super::*;

    #[test]
    fn json_detail_window_allows_64k_while_text_and_source_stay_8k() {
        let rev = crate::revision::RevisionId::new_v7().to_string();
        let make_query = |field: ExactRecordField, length: u16| ExactRecordQuery {
            reference: ExactRecordRef {
                stable_key: rev.clone(),
                revision_ref: Some(rev.clone()),
            },
            field: Some(field),
            range: Some(ExactUtf8Range { offset: 0, length }),
            expected_data_identity: None,
            expected_selection: None,
        };
        assert!(make_query(ExactRecordField::Json, HUMAN_RECORD_DETAIL_LIMIT).validate());
        assert!(make_query(ExactRecordField::Text, HUMAN_CONTENT_LIMIT).validate());
        assert!(!make_query(ExactRecordField::Text, HUMAN_CONTENT_LIMIT + 1).validate());
        assert!(
            !ExactUtf8Range {
                offset: 0,
                length: HUMAN_CONTENT_LIMIT + 1,
            }
            .validate()
        );
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum QueryError {
    #[error("query contract is invalid")]
    Invalid,
    #[error("retrieval budget is exhausted")]
    BudgetExhausted,
    #[error("deletion suppression snapshot is unavailable")]
    SuppressionUnavailable,
    #[error("operator is diagnostic-only")]
    DiagnosticOnly,
    #[error("unsupported retrieval operation")]
    Unsupported,
}
