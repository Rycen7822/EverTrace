use super::*;

pub(crate) const fn negative_review_proof_limit() -> usize {
    MAX_CANDIDATES
}

struct CompiledRelativeContext {
    phase: Option<ProcedurePhase>,
    // Outer None is unknown; Some(None) is a verified current absence.
    failure_signature: Option<Option<String>>,
}

impl CompiledRelativeContext {
    fn quarantine_relevant(
        &self,
        prior: &evertrace_domain::procedure::ProcedureLocalContext,
        repository: Option<evertrace_domain::ids::RepositoryId>,
        worktree: Option<evertrace_domain::ids::WorktreeId>,
    ) -> bool {
        repository.is_none_or(|id| prior.repository_id == Some(id))
            && worktree.is_none_or(|id| prior.worktree_id == Some(id))
            && self
                .phase
                .is_none_or(|phase| prior.phase == usage_phase(phase))
            && self
                .failure_signature
                .as_ref()
                .is_none_or(|signature| &prior.failure_signature == signature)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProcedureUsageCurrentView {
    frontier: u64,
    procedures: std::collections::BTreeMap<RevisionId, ProcedureRevision>,
    current_procedures: std::collections::BTreeMap<ProcedureId, RevisionId>,
    procedure_support: std::collections::BTreeMap<RevisionId, Option<String>>,
    publications: std::collections::BTreeMap<RevisionId, (ProcedureStateEvent, u64)>,
    tasks: std::collections::BTreeMap<evertrace_domain::ids::TaskId, evertrace_domain::work::Task>,
    workstreams: std::collections::BTreeMap<
        evertrace_domain::ids::WorkstreamId,
        evertrace_domain::work::Workstream,
    >,
    bindings: std::collections::BTreeMap<
        evertrace_domain::ids::WorkBindingRevisionId,
        evertrace_domain::work::WorkBindingRevision,
    >,
    current_bindings_by_operation: std::collections::BTreeMap<
        evertrace_domain::ids::OperationId,
        evertrace_domain::ids::WorkBindingRevisionId,
    >,
    attempts: std::collections::BTreeMap<
        evertrace_domain::ids::AttemptId,
        evertrace_domain::work::Attempt,
    >,
    runs: std::collections::BTreeMap<
        evertrace_domain::ids::ExperimentRunId,
        (evertrace_domain::work::ExperimentRun, u64),
    >,
    results: std::collections::BTreeMap<RevisionId, evertrace_domain::semantic::ResultEvidence>,
    result_seqs: std::collections::BTreeMap<RevisionId, u64>,
    episodes: std::collections::BTreeMap<RevisionId, evertrace_domain::work::WorkEpisode>,
    current_episode_revisions:
        std::collections::BTreeMap<evertrace_domain::ids::WorkEpisodeId, RevisionId>,
    operations: std::collections::BTreeMap<
        evertrace_domain::ids::OperationId,
        (evertrace_domain::evidence::Operation, u64),
    >,
    observation_seqs: std::collections::BTreeMap<
        evertrace_domain::ids::SourceObservationId,
        (u64, evertrace_domain::ids::SourceReceiptId),
    >,
    receipt_times: std::collections::BTreeMap<evertrace_domain::ids::SourceReceiptId, i64>,
    observations: std::collections::BTreeMap<
        evertrace_domain::ids::SourceObservationId,
        evertrace_domain::evidence::SourceObservation,
    >,
    receipts: std::collections::BTreeMap<
        evertrace_domain::ids::SourceReceiptId,
        evertrace_domain::evidence::SourceReceipt,
    >,
    surfaces: std::collections::BTreeMap<
        evertrace_domain::ids::SourceObservationId,
        evertrace_domain::evidence::EvidenceSurface,
    >,
    legacy_returned_usages: std::collections::BTreeSet<evertrace_domain::ids::ProcedureUsageId>,
    first_returned_times: std::collections::BTreeMap<evertrace_domain::ids::ProcedureUsageId, i64>,
    host_occurrences: std::collections::BTreeMap<
        evertrace_domain::ids::HostOccurrenceId,
        (evertrace_domain::evidence::HostOccurrence, u64),
    >,
    scope_effects: std::collections::BTreeMap<
        evertrace_domain::ids::ScopeEffectId,
        evertrace_domain::evidence::ScopeEffect,
    >,
    usages: std::collections::BTreeMap<
        evertrace_domain::ids::ProcedureUsageId,
        evertrace_domain::procedure::ProcedureUsageRevision,
    >,
    usage_exposure_watermarks:
        std::collections::BTreeMap<evertrace_domain::ids::ProcedureUsageId, u64>,
    negatives: std::collections::BTreeMap<
        evertrace_domain::ids::ProcedureNegativeEvidenceId,
        evertrace_domain::procedure::ProcedureNegativeEvidence,
    >,
    negative_seqs:
        std::collections::BTreeMap<evertrace_domain::ids::ProcedureNegativeEvidenceId, u64>,
    negative_reviews: std::collections::BTreeMap<
        evertrace_domain::ids::ProcedureNegativeEvidenceId,
        evertrace_domain::procedure::ProcedureNegativeReviewEvent,
    >,
    negative_review_seqs:
        std::collections::BTreeMap<evertrace_domain::ids::ProcedureNegativeEvidenceId, u64>,
    quarantines: std::collections::BTreeMap<
        RevisionId,
        Vec<evertrace_domain::procedure::ProcedureLocalContext>,
    >,
}

impl ProcedureUsageCurrentView {
    fn compile_relative_context(
        &self,
        revision: &ProcedureRevision,
        episode: &evertrace_domain::work::WorkEpisode,
        attempt: Option<&evertrace_domain::work::Attempt>,
        constraints: &ConstraintState,
    ) -> CompiledRelativeContext {
        let completion = revision.draft.completion_expr.evaluate(constraints, None);
        let aligned = attempt.is_some_and(|attempt| {
            self.usages.values().any(|usage| {
                usage.procedure_revision_id == revision.revision_id
                    && usage.task_id == episode.task_id
                    && usage.workstream_id == episode.workstream_id
                    && self
                        .episodes
                        .get(&usage.exposure_episode_revision_id)
                        .is_some_and(|old| old.episode_id == episode.episode_id)
                    && usage.action_aligned == evertrace_domain::procedure::ProcedureTruth::True
                    && !usage.action_operation_refs.is_empty()
                    && validate_physical_usage(self, usage).is_ok_and(|(resolved, adopted)| {
                        resolved && adopted == Some(attempt.attempt_id)
                    })
            })
        });
        let phase = if completion == ConstraintTruth::True {
            Some(ProcedurePhase::AlreadyCompleted)
        } else if completion == ConstraintTruth::False
            && aligned
            && revision.draft.actions.stages.len() == 1
            && revision.draft.actions.branches.is_empty()
        {
            Some(
                if attempt.is_some_and(|attempt| {
                    attempt.verification == evertrace_domain::work::AttemptVerification::Failed
                }) {
                    ProcedurePhase::RecoverableDeviation
                } else {
                    ProcedurePhase::InProgress
                },
            )
        } else {
            None
        };
        CompiledRelativeContext {
            phase,
            failure_signature: attempt.map(|attempt| attempt.failure_signature.clone()),
        }
    }

    fn operation_after_return(
        &self,
        usage_id: evertrace_domain::ids::ProcedureUsageId,
        operation_id: &evertrace_domain::ids::OperationId,
    ) -> bool {
        let (Some(watermark), Some(returned_at), Some((operation, seq))) = (
            self.usage_exposure_watermarks.get(&usage_id),
            self.first_returned_times.get(&usage_id),
            self.operations.get(operation_id),
        ) else {
            return false;
        };
        *seq > *watermark
            && operation.input_source_observation_refs.iter().all(|id| {
                self.observation_seqs.get(id).is_some_and(|(seq, receipt)| {
                    *seq > *watermark
                        && self
                            .receipt_times
                            .get(receipt)
                            .is_some_and(|recorded_at| recorded_at > returned_at)
                })
            })
    }

    pub(crate) fn confirmed_return_events(
        &self,
        context: ProposalCommandContext,
        routed: &[JournalPayload],
        returned: &[RevisionId],
        stable_min_outcome_supported: u32,
    ) -> Result<Vec<JournalEventDraft>, SemanticServiceError> {
        use evertrace_domain::procedure::ProcedureUsageStage;
        if returned.is_empty() || returned.len() > 2 || routed.is_empty() || routed.len() > 2
            || routed.iter().any(|payload| !matches!(payload,
                JournalPayload::ProcedureUsageRecorded(usage) if usage.stage == ProcedureUsageStage::Routed))
        {
            return Err(SemanticServiceError::InvalidInput);
        }
        let mut events = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for revision in returned {
            if !seen.insert(*revision) {
                return Err(SemanticServiceError::InvalidInput);
            }
            let mut matching = routed.iter().filter_map(|payload| match payload {
                JournalPayload::ProcedureUsageRecorded(usage)
                    if usage.procedure_revision_id == *revision
                        && usage.stage == ProcedureUsageStage::Routed =>
                {
                    Some(usage)
                }
                _ => None,
            });
            let Some(original) = matching.next() else {
                // Historical exposure may share an envelope with a new route.
                // It cannot authorize a new Returned event for this request.
                continue;
            };
            if matching.next().is_some() {
                return Err(SemanticServiceError::InvalidInput);
            }
            let current = self
                .usages
                .get(&original.procedure_usage_id)
                .ok_or(SemanticServiceError::InvalidInput)?;
            if current != original.as_ref() {
                return Err(SemanticServiceError::InvalidInput);
            }
            let (_, command) = advance_procedure_usage(
                self,
                context.clone(),
                stable_min_outcome_supported,
                ProcedureUsageAdvance {
                    usage_id: original.procedure_usage_id,
                    stage: ProcedureUsageStage::Returned,
                    attempt_ids: Vec::new(),
                    action_episode_revision_ids: Vec::new(),
                    verification_episode_revision_ids: Vec::new(),
                    action_operation_refs: Vec::new(),
                    verification_operation_refs: Vec::new(),
                    work_binding_revision_refs: Vec::new(),
                    scope_effect_refs: Vec::new(),
                    evidence_refs: Vec::new(),
                },
                &ConstraintState::default(),
                None,
            )?;
            events.extend_from_slice(command.events());
        }
        Ok(events)
    }

    pub(crate) fn reroute_pending_usage(
        &self,
        context: ProposalCommandContext,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> Result<JournalCommand, SemanticServiceError> {
        if usage.stage != evertrace_domain::procedure::ProcedureUsageStage::Routed
            || self.usages.get(&usage.procedure_usage_id) != Some(usage)
        {
            return Err(SemanticServiceError::InvalidInput);
        }
        let mut next = usage.clone();
        next.usage_revision_id = RevisionId::new_v7();
        next.predecessor_revision_id = Some(usage.usage_revision_id);
        next.revision_generation = usage
            .revision_generation
            .checked_add(1)
            .ok_or(SemanticServiceError::InvalidInput)?;
        next.source_watermark = self.frontier;
        next.created_at_us = context.occurred_at_us;
        if !usage.validate_successor(&next) {
            return Err(SemanticServiceError::InvalidInput);
        }
        usage_command(context, next, None)
    }

    pub(crate) fn route_search_rows(
        &self,
        rows: &[evertrace_store::ObjectRow],
        anchor: &crate::service::McpQueryAnchor,
        context: &SearchContext,
        revisions: &[String],
    ) -> Result<ProcedureRouteResult, SemanticServiceError> {
        use evertrace_domain::{
            semantic::{ConstraintBinding, ConstraintField, ConstraintValue, ScenarioScope},
            work::{AttemptLifecycleStatus, AttemptVerification, EpisodeLifecycle},
        };
        let Some(episode) = anchor
            .episode_revision_id
            .and_then(|id| self.episodes.get(&id))
            .filter(|episode| {
                Some(episode.task_id) == anchor.task_id
                    && Some(episode.workstream_id) == anchor.workstream_id
                    && self.current_episode_revisions.get(&episode.episode_id)
                        == Some(&episode.revision_id)
                    && episode.lifecycle_status == EpisodeLifecycle::Open
            })
        else {
            return Ok(ProcedureRouteResult {
                status: "insufficient_context",
                items: vec![],
            });
        };
        // An explicit workspace is a read target, not a replacement execution.
        let mut primary_anchor = (*anchor).clone();
        primary_anchor.repository_id = episode.repository_instance_id;
        primary_anchor.worktree_id = episode.worktree_instance_id;
        let anchor = &primary_anchor;
        let scenario_scope = ScenarioScope {
            task_id: episode.task_id,
            repository_instance_id: anchor.repository_id,
            worktree_instance_id: anchor.worktree_id,
        };
        let Some(execution) = context.execution.as_deref().filter(|execution| {
            execution.frontier == self.frontier
                && execution
                    .validate(&anchor.search_anchor(), anchor.task_id)
                    .is_ok()
                && execution.episode == *episode
                && self.tasks.get(&execution.task.task_id) == Some(&execution.task)
                && self.workstreams.get(&execution.workstream.workstream_id)
                    == Some(&execution.workstream)
        }) else {
            return Ok(ProcedureRouteResult {
                status: "insufficient_context",
                items: vec![],
            });
        };
        let mut scenario: Option<evertrace_domain::semantic::Scenario> = None;
        for row in rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("scenario"))
        {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(SemanticServiceError::InvalidInput)?,
            )
            .map_err(|_| SemanticServiceError::InvalidInput)?;
            if let JournalPayload::ScenarioRecorded(value) = payload
                && value.scope == scenario_scope
                && scenario
                    .as_ref()
                    .is_none_or(|old| old.revision_generation < value.revision_generation)
            {
                scenario = Some(*value);
            }
        }
        let scenario_fresh = execution.checkpoint.is_some()
            && scenario.as_ref().is_some_and(|scenario| {
                scenario.active_lineage.active_episode_id == Some(episode.episode_id)
                    && crate::semantic::ScenarioCompiler::compile_rows(
                        self.frontier,
                        rows,
                        scenario_scope.clone(),
                        Some(scenario),
                    )
                    .is_ok_and(|update| update.is_none())
            });
        let mut constraints = ConstraintState::default();
        let active_attempt = scenario_fresh
            .then(|| {
                scenario
                    .as_ref()
                    .and_then(|scenario| scenario.active_lineage.active_attempt_id)
                    .and_then(|id| {
                        execution
                            .resolved_attempt()
                            .filter(|attempt| attempt.attempt_id == id)
                    })
                    .filter(|attempt| {
                        let checkpoint = execution.checkpoint.as_ref().expect("fresh checkpoint");
                        checkpoint.active_attempt_ids.as_slice() == [attempt.attempt_id]
                            && checkpoint.attempt_revision_refs.iter().any(|reference| {
                                reference.attempt_id == attempt.attempt_id
                                    && reference.revision_id == attempt.revision_id
                            })
                            && attempt.task_id == episode.task_id
                            && attempt.workstream_id == episode.workstream_id
                            && attempt.episode_id == Some(episode.episode_id)
                            && attempt.repository_instance_id == anchor.repository_id
                            && match anchor.worktree_id {
                                Some(id) => attempt.worktree_instance_ids.contains(&id),
                                None => {
                                    anchor.repository_id.is_none()
                                        && attempt.worktree_instance_ids.is_empty()
                                }
                            }
                            && attempt.lifecycle_status == AttemptLifecycleStatus::Active
                    })
            })
            .flatten();
        if let Some(checkpoint) = &execution.checkpoint {
            // These are typed current Work facts, not query text or guessed
            // host state. All other constraint fields remain unknown.
            let phase_kind = serde_json::to_value(checkpoint.phase_contract.phase_kind)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .ok_or(SemanticServiceError::InvalidInput)?;
            constraints.bindings = vec![
                ConstraintBinding {
                    field: ConstraintField::PhaseKind,
                    value: ConstraintValue::Text(phase_kind.clone()),
                },
                ConstraintBinding {
                    field: ConstraintField::RevisionActive,
                    value: ConstraintValue::Boolean(true),
                },
                ConstraintBinding {
                    field: ConstraintField::Phase,
                    value: ConstraintValue::Text(checkpoint.phase_contract.phase_label.clone()),
                },
            ];
        }
        if let Some(attempt) = active_attempt {
            if let Some(verification) = &execution.verification
                && verification.confidence
                    == evertrace_domain::query::QueryStateConfidence::Confirmed
            {
                constraints.bindings.push(ConstraintBinding {
                    field: ConstraintField::VerifierState,
                    value: ConstraintValue::Text(
                        match verification.value {
                            AttemptVerification::Unverified => "unverified",
                            AttemptVerification::Passed => "passed",
                            AttemptVerification::Failed => "failed",
                            AttemptVerification::Inconclusive => "inconclusive",
                        }
                        .into(),
                    ),
                });
            }
            if let Some(signature) = &attempt.failure_signature {
                constraints.bindings.push(ConstraintBinding {
                    field: ConstraintField::FailureSignature,
                    value: ConstraintValue::Text(signature.clone()),
                });
            }
        }
        if active_attempt.is_some()
            && let Some(experiment) = &execution.experiment
            && experiment.confidence == evertrace_domain::query::QueryStateConfidence::Confirmed
        {
            constraints.bindings.push(ConstraintBinding {
                field: ConstraintField::ExperimentState,
                value: ConstraintValue::Text(experiment.run.execution_status.as_str().into()),
            });
        }
        constraints.bindings.sort_by_key(|binding| binding.field);
        constraints
            .validate()
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        let competing = !scenario_fresh
            || scenario.as_ref().is_some_and(|scenario| {
                !scenario
                    .active_lineage
                    .unresolved_competing_group_ids
                    .is_empty()
                    || scenario.active_workstreams.len() > 1
            });
        let mut trace = super::alignment::StageTrace::compile_rows(rows, episode)?;
        if active_attempt.is_none() {
            trace.clear_attempt_state();
        } else if !constraints
            .bindings
            .iter()
            .any(|binding| binding.field == ConstraintField::VerifierState)
        {
            trace.clear_current_verifier_state();
        }
        let current = trace.current_for_search(&constraints);
        let candidates = revisions
            .iter()
            .enumerate()
            .filter_map(|(rank, value)| {
                let id = value.parse::<RevisionId>().ok()?;
                let revision = self.current_procedure_by_revision(id)?.clone();
                let publication = self.publications.get(&id)?.0.to_state;
                let global_support = (self
                    .procedure_support
                    .get(&id)
                    .and_then(|value| value.as_deref())
                    == Some("valid"))
                .then_some(GlobalSupportState::Valid);
                let aligned = trace.align(&revision.draft);
                let mut compiled =
                    self.compile_relative_context(&revision, episode, active_attempt, &constraints);
                if revision.draft.stage_alignment.is_some() {
                    compiled.phase = aligned.as_ref().map(|(phase, _)| *phase);
                }
                let candidate = ProcedureCandidate {
                    revision,
                    publication,
                    global_support,
                    phase: compiled.phase,
                    lexical_rank: rank as u32,
                };
                let mut item = evaluate_candidate(
                    context,
                    candidate,
                    if aligned.is_some() {
                        current.as_ref().unwrap_or(&constraints)
                    } else {
                        &constraints
                    },
                    if aligned.is_some() {
                        trace.previous()
                    } else {
                        None
                    },
                    scenario_fresh,
                    if competing {
                        ProcedureGuidanceMode::GuardrailOnly
                    } else {
                        ProcedureGuidanceMode::Normal
                    },
                )?;
                if item.actions.is_some()
                    && let Some((_, actions)) = aligned
                {
                    item.actions = Some(actions);
                }
                if self.quarantines.get(&id).is_some_and(|contexts| {
                    contexts.iter().any(|prior| {
                        compiled.quarantine_relevant(
                            prior,
                            anchor.repository_id,
                            anchor.worktree_id,
                        )
                    })
                }) {
                    item.decision = ProcedureDecision::Defer;
                    item.route_proof.decision = ProcedureDecision::Defer;
                    item.mode = ProcedureGuidanceMode::GuardrailOnly;
                    item.reason =
                        if compiled.phase.is_none() || compiled.failure_signature.is_none() {
                            "quarantine_context_unknown"
                        } else {
                            "local_quarantine"
                        };
                    item.actions = None;
                    if let Some(done) = &mut item.done {
                        done.success.clear();
                    }
                }
                Some(item)
            })
            .collect();
        Ok(select_route_result(candidates))
    }
    pub(crate) fn searchable_procedure_revisions(
        &self,
        include_probationary: bool,
    ) -> std::collections::BTreeSet<String> {
        self.current_procedures
            .values()
            .filter(|revision| {
                self.publications.get(revision).is_some_and(|(event, _)| {
                    event.to_state == ProcedurePublicationState::ActiveStable
                        || include_probationary
                            && event.to_state == ProcedurePublicationState::ActiveProbationary
                })
            })
            .map(ToString::to_string)
            .collect()
    }
    pub(crate) fn current_procedure_by_revision(
        &self,
        revision_id: RevisionId,
    ) -> Option<&ProcedureRevision> {
        let procedure = self.procedures.get(&revision_id)?;
        (self.current_procedures.get(&procedure.procedure_id) == Some(&revision_id))
            .then_some(procedure)
    }

    pub(crate) fn support_review_hold(
        &self,
        validation: &evertrace_domain::semantic::GlobalSupportValidationEvent,
        evidence_refs: Vec<String>,
    ) -> Result<Option<JournalPayload>, SemanticServiceError> {
        let revision = validation
            .successor_ref
            .parse()
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        let Some(state) = self
            .current_procedure_by_revision(revision)
            .filter(|value| value.draft.scope == ProcedureScope::Global)
            .and_then(|_| self.publications.get(&revision).map(|(state, _)| state))
            .filter(|state| {
                matches!(
                    state.to_state,
                    ProcedurePublicationState::ActiveProbationary
                        | ProcedurePublicationState::ActiveStable
                )
            })
        else {
            return Ok(None);
        };
        let impact = evertrace_store::ObjectDeletionProcedureImpact {
            current_state: state.clone(),
            trigger_refs: evidence_refs,
        };
        mark_procedure_support_review_hold(&impact, validation.created_at_us).map(Some)
    }

    pub(crate) fn procedure_support_repair_ready(&self, revision: RevisionId) -> bool {
        self.publications.get(&revision).is_some_and(|(event, _)| {
            event.to_state == ProcedurePublicationState::ReviewHold
                && matches!(
                    event.reason,
                    ProcedureStateReason::SupportPending | ProcedureStateReason::SuspectedHarm
                )
        }) && !self.has_active_harm(revision)
    }

    fn has_active_harm(&self, revision: RevisionId) -> bool {
        self.negatives.values().any(|negative| {
            negative.procedure_revision_id == revision
                && negative.level != evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective
                && self.negative_reviews.get(&negative.negative_evidence_id).is_some_and(|review| {
                    matches!(review.status, evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
                        | evertrace_domain::procedure::ProcedureNegativeReviewStatus::Upheld)
                })
        })
    }

    pub(crate) fn coverage_procedures(
        &self,
        scope: evertrace_domain::procedure::ProcedureScope,
        contexts: &std::collections::BTreeSet<(
            evertrace_domain::ids::RepositoryId,
            evertrace_domain::ids::WorktreeId,
        )>,
    ) -> impl Iterator<
        Item = (
            &ProcedureRevision,
            evertrace_domain::inventory::CapabilityEvidenceLevel,
        ),
    > {
        use evertrace_domain::inventory::CapabilityEvidenceLevel as Level;
        use evertrace_domain::procedure::{
            ProcedureCorrelationState, ProcedureTruth, ProcedureUsageStage,
        };
        let mut levels = std::collections::BTreeMap::new();
        for usage in self.usages.values().filter(|usage| {
            usage
                .local_context
                .repository_id
                .zip(usage.local_context.worktree_id)
                .is_some_and(|context| contexts.contains(&context))
                && usage.correlation_state == ProcedureCorrelationState::Resolved
                && usage.eligible == ProcedureTruth::True
        }) {
            let level = if usage.action_aligned == ProcedureTruth::True
                && usage.verifier_aligned == ProcedureTruth::True
                && usage.outcome_supported == ProcedureTruth::True
            {
                Level::OutcomeSupported
            } else if usage.action_aligned == ProcedureTruth::True {
                Level::ActionAligned
            } else if usage.stage >= ProcedureUsageStage::Routed {
                Level::Routed
            } else {
                Level::Present
            };
            levels
                .entry(usage.procedure_revision_id)
                .and_modify(|prior: &mut Level| *prior = (*prior).max(level))
                .or_insert(level);
        }
        self.current_procedures.values().filter_map(move |id| {
            let procedure = self.current_procedure_by_revision(*id)?;
            if !procedure.draft.scope.contains(&scope)
                || !self.publications.get(id).is_some_and(|(event, _)| {
                    matches!(
                        event.to_state,
                        ProcedurePublicationState::ActiveStable
                            | ProcedurePublicationState::ActiveProbationary
                    )
                })
            {
                return None;
            }
            let level = levels.get(id).copied().unwrap_or(Level::Present);
            Some((procedure, level))
        })
    }

    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, SemanticServiceError> {
        Self::from_snapshot_input(snapshot, false, false)
    }

    /// Construct the same usage reducer from a named request-local selection.
    /// The selection is deliberately not a `ProjectionSnapshot`: callers must
    /// provide the current frontier and the finite closure their operation
    /// consumes.
    pub(crate) fn from_rows(
        frontier: u64,
        rows: &[evertrace_store::ObjectRow],
    ) -> Result<Self, SemanticServiceError> {
        Self::from_rows_input(frontier, rows, false, false)
    }

    /// Candidate text is only a read filter. Every selected binding and source
    /// is subsequently decoded and checked by the normal physical validator.
    /// Retain all successors of a selected Operation's binding, including a
    /// correction that assigns it to another Task.
    pub(crate) fn execution_rows(
        current: &evertrace_store::projections::CurrentFacts,
        usage_id: evertrace_domain::ids::ProcedureUsageId,
        budget: &evertrace_store::JobBudget,
        deadline: std::time::Instant,
    ) -> Result<Option<Vec<evertrace_store::ObjectRow>>, SemanticServiceError> {
        use std::collections::BTreeSet;
        let usage_key = usage_id.to_string();
        let mut task = None;
        let mut stream = None;
        let mut procedure_id = None;
        let mut procedure_revision = None;
        let mut wanted = BTreeSet::from([usage_key.clone()]);
        let mut operation_ids = BTreeSet::new();
        let mut negative_ids = BTreeSet::new();
        let mut selected = BTreeSet::new();
        let mut bytes = 0usize;
        let mut rows = Vec::new();
        let append_source_row = |selected: &mut BTreeSet<String>,
                                 rows: &mut Vec<evertrace_store::ObjectRow>,
                                 bytes: &mut usize,
                                 selected_key: String,
                                 row: evertrace_store::ObjectRow| {
            let size = row.payload_json.as_ref().map_or(0, |payload| payload.len());
            *bytes = bytes.saturating_add(size);
            if budget.max_bytes.is_some_and(|limit| *bytes as u64 > limit)
                || rows.len() >= budget.max_items as usize
            {
                return false;
            }
            selected.insert(selected_key);
            rows.push(row);
            true
        };
        // A finite closure over these concrete Work/L0 types, not a persistent
        // cursor or a general dependency registry. Large traces remain pending.
        for _ in 0..8 {
            let mut changed = false;
            for row in current.other_data_rows() {
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                if selected.contains(&row.row_id) {
                    continue;
                }
                let Some(kind) = row.object_kind.as_deref() else {
                    continue;
                };
                if !matches!(
                    kind,
                    "procedure_revision"
                        | "procedure_state_event"
                        | "global_support_validation"
                        | "repository"
                        | "procedure_usage_revision"
                        | "procedure_negative_evidence"
                        | "procedure_negative_review"
                        | "task"
                        | "workstream"
                        | "work_binding"
                        | "attempt"
                        | "experiment_run"
                        | "result_evidence"
                        | "work_episode"
                        | "work_checkpoint"
                        | "segmentation_correction"
                        | "host_occurrence"
                        | "operation"
                        | "scope_effect"
                ) {
                    continue;
                }
                let json = row
                    .payload_json
                    .as_deref()
                    .ok_or(SemanticServiceError::InvalidInput)?;
                let exact_ref = row
                    .object_id
                    .as_ref()
                    .into_iter()
                    .chain(&row.current_revision_id)
                    .any(|id| wanted.contains(id));
                let contextual = matches!(
                    kind,
                    "workstream" | "work_binding" | "attempt" | "experiment_run" | "work_episode"
                ) && task.as_ref().is_some_and(|id: &String| json.contains(id))
                    && stream.as_ref().is_some_and(|id: &String| json.contains(id));
                let procedure_control = match kind {
                    "procedure_revision" => procedure_id.as_ref(),
                    "procedure_state_event"
                    | "procedure_negative_evidence"
                    | "global_support_validation" => procedure_revision.as_ref(),
                    _ => None,
                }
                .is_some_and(|id: &String| json.contains(id));
                let corrected_binding = kind == "work_binding"
                    && operation_ids.iter().any(|id: &String| json.contains(id));
                let negative_review = kind == "procedure_negative_review"
                    && negative_ids.iter().any(|id: &String| json.contains(id));
                if !exact_ref
                    && !contextual
                    && !corrected_binding
                    && !procedure_control
                    && !negative_review
                {
                    continue;
                }
                bytes = bytes.saturating_add(json.len());
                if budget.max_bytes.is_some_and(|limit| bytes as u64 > limit)
                    || rows.len() >= budget.max_items as usize
                {
                    return Ok(None);
                }
                let payload: JournalPayload =
                    serde_json::from_str(json).map_err(|_| SemanticServiceError::InvalidInput)?;
                match payload {
                    JournalPayload::ProcedureUsageRecorded(value) => {
                        // Only this usage's history establishes its first Returned
                        // boundary. Cohort promotion has its own bounded consumer.
                        if value.procedure_usage_id != usage_id {
                            return Err(SemanticServiceError::InvalidInput);
                        }
                        task = Some(value.task_id.to_string());
                        stream = Some(value.workstream_id.to_string());
                        procedure_revision = Some(value.procedure_revision_id.to_string());
                        wanted.insert(value.task_id.to_string());
                        wanted.insert(value.workstream_id.to_string());
                        wanted.insert(value.procedure_revision_id.to_string());
                        wanted.extend(
                            value
                                .local_context
                                .repository_id
                                .iter()
                                .map(ToString::to_string),
                        );
                        wanted.insert(value.exposure_episode_revision_id.to_string());
                        wanted.extend(
                            value
                                .work_binding_revision_refs
                                .iter()
                                .map(ToString::to_string),
                        );
                        wanted.extend(value.evidence_refs);
                    }
                    JournalPayload::ProcedureRevisionRecorded(value) => {
                        procedure_id = Some(value.procedure_id.to_string());
                    }
                    JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
                        negative_ids.insert(value.negative_evidence_id.to_string());
                    }
                    JournalPayload::WorkBindingRecorded(value) => {
                        wanted.insert(value.operation_id.to_string());
                        operation_ids.insert(value.operation_id.to_string());
                        wanted.extend(
                            value
                                .primary_binding
                                .experiment_run_id
                                .iter()
                                .map(ToString::to_string),
                        );
                        wanted.extend(value.scope_effect_refs.iter().map(ToString::to_string));
                    }
                    JournalPayload::WorkEpisodeRecorded(value) => {
                        wanted.extend(value.checkpoint_refs);
                        wanted.extend(
                            value
                                .segmentation_correction_refs
                                .iter()
                                .map(ToString::to_string),
                        );
                    }
                    JournalPayload::AttemptRecorded(value) => {
                        wanted.extend(value.experiment_run_ids.iter().map(ToString::to_string));
                        wanted.extend(value.outcome_refs);
                    }
                    JournalPayload::ExperimentRunRecorded(value) => {
                        wanted.insert(value.run_id.to_string());
                    }
                    JournalPayload::ResultEvidenceRecorded(value) => {
                        wanted.insert(value.result_evidence_id.to_string());
                        wanted.insert(value.experiment_run_id.to_string());
                    }
                    JournalPayload::OperationDerived(value) => {
                        wanted.insert(value.host_occurrence_id.to_string());
                        wanted.extend(
                            value
                                .input_source_observation_refs
                                .iter()
                                .chain(&value.result_source_observation_refs)
                                .map(ToString::to_string),
                        );
                        wanted.extend(value.scope_effect_ids.iter().map(ToString::to_string));
                    }
                    JournalPayload::HostOccurrenceNormalized(value) => {
                        wanted.extend(
                            value
                                .source_observation_refs
                                .iter()
                                .map(ToString::to_string),
                        );
                    }
                    _ => {}
                }
                selected.insert(row.row_id.clone());
                rows.push(row.clone());
                changed = true;
            }
            // Source objects are selected by their typed identities. Only a
            // selected source row crosses the canonical-row boundary used by
            // the existing reducer.
            let observation_ids = wanted
                .iter()
                .filter_map(|reference| {
                    reference
                        .parse::<evertrace_domain::ids::SourceObservationId>()
                        .ok()
                        .filter(|id| id.to_string() == *reference)
                })
                .collect::<BTreeSet<_>>();
            for &id in &observation_ids {
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                let reference = id.to_string();
                let selected_key = format!("source_observation:{reference}");
                if selected.contains(&selected_key) {
                    continue;
                }
                let Some((observation, _)) = current.source_observation(id) else {
                    continue;
                };
                let receipt_id = observation.source_receipt_ref;
                let row = current
                    .selected_source_row("source_observation", &reference)
                    .map_err(|_| SemanticServiceError::InvalidInput)?
                    .ok_or(SemanticServiceError::InvalidInput)?;
                if !append_source_row(&mut selected, &mut rows, &mut bytes, selected_key, row) {
                    return Ok(None);
                }
                wanted.insert(receipt_id.to_string());
                changed = true;
            }
            let receipt_ids = wanted
                .iter()
                .filter_map(|reference| {
                    reference
                        .parse::<evertrace_domain::ids::SourceReceiptId>()
                        .ok()
                        .filter(|id| id.to_string() == *reference)
                })
                .collect::<BTreeSet<_>>();
            for id in receipt_ids {
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                let reference = id.to_string();
                let selected_key = format!("source_receipt:{reference}");
                if selected.contains(&selected_key) || current.source_receipt(id).is_none() {
                    continue;
                }
                let row = current
                    .selected_source_row("source_receipt", &reference)
                    .map_err(|_| SemanticServiceError::InvalidInput)?
                    .ok_or(SemanticServiceError::InvalidInput)?;
                if !append_source_row(&mut selected, &mut rows, &mut bytes, selected_key, row) {
                    return Ok(None);
                }
                changed = true;
            }
            // Only receipt IDs were added above; surfaces use the same
            // observation identities selected in this pass.
            for id in observation_ids {
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                let reference = id.to_string();
                let selected_key = format!("evidence_surface:{reference}");
                if selected.contains(&selected_key) || current.evidence_surface(id).is_none() {
                    continue;
                }
                let row = current
                    .selected_source_row("evidence_surface", &reference)
                    .map_err(|_| SemanticServiceError::InvalidInput)?
                    .ok_or(SemanticServiceError::InvalidInput)?;
                if !append_source_row(&mut selected, &mut rows, &mut bytes, selected_key, row) {
                    return Ok(None);
                }
                changed = true;
            }
            if !changed && std::time::Instant::now() < deadline {
                return Ok(Some(rows));
            }
        }
        Ok(None)
    }

    pub(crate) fn from_execution_rows(
        frontier: u64,
        rows: &[evertrace_store::ObjectRow],
    ) -> Result<Self, SemanticServiceError> {
        Self::from_rows_input(frontier, rows, false, true)
    }

    /// Promotion consumes existing, validated usage outcomes, not the execution
    /// history needed to derive a new usage. Select rows before decoding bodies,
    /// while sharing current-revision and negative-review reduction below.
    pub(crate) fn from_promotion_snapshot(
        snapshot: &ProjectionSnapshot,
    ) -> Result<Self, SemanticServiceError> {
        Self::from_snapshot_input(snapshot, true, false)
    }

    pub(crate) fn from_promotion_rows(
        frontier: u64,
        rows: &[evertrace_store::ObjectRow],
    ) -> Result<Self, SemanticServiceError> {
        Self::from_rows_input(frontier, rows, true, false)
    }

    pub(crate) fn from_coverage_rows(
        frontier: u64,
        rows: &[evertrace_store::ObjectRow],
        contexts: &std::collections::BTreeSet<(
            evertrace_domain::ids::RepositoryId,
            evertrace_domain::ids::WorktreeId,
        )>,
        deadline: std::time::Instant,
    ) -> Result<Option<Self>, SemanticServiceError> {
        let repositories = contexts
            .iter()
            .map(|(repository, _)| repository.to_string())
            .collect::<std::collections::BTreeSet<_>>();
        let worktrees = contexts
            .iter()
            .map(|(_, worktree)| worktree.to_string())
            .collect::<std::collections::BTreeSet<_>>();
        let mut selected = Vec::new();
        let mut bytes = 0;
        for row in rows
            .iter()
            .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
        {
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
            if !matches!(
                row.object_kind.as_deref(),
                Some("procedure_revision" | "procedure_state_event" | "procedure_usage_revision")
            ) || row
                .repository_id
                .as_ref()
                .is_some_and(|id| !repositories.contains(id))
                || row
                    .worktree_id
                    .as_ref()
                    .is_some_and(|id| !worktrees.contains(id))
            {
                continue;
            }
            bytes += row.payload_json.as_ref().map_or(0, |payload| payload.len());
            if selected.len() == 512 || bytes > 2 * 1024 * 1024 {
                return Ok(None);
            }
            selected.push(row.clone());
        }
        Self::from_promotion_rows(frontier, &selected).map(Some)
    }

    fn from_snapshot_input(
        snapshot: &ProjectionSnapshot,
        promotion_only: bool,
        execution_inputs: bool,
    ) -> Result<Self, SemanticServiceError> {
        Self::from_rows_input(
            snapshot.frontier,
            &snapshot.rows,
            promotion_only,
            execution_inputs,
        )
    }

    fn from_rows_input(
        frontier: u64,
        rows: &[evertrace_store::ObjectRow],
        promotion_only: bool,
        execution_inputs: bool,
    ) -> Result<Self, SemanticServiceError> {
        let mut view = Self {
            frontier,
            ..Self::default()
        };
        for row in rows
            .iter()
            .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
        {
            let promotion_input = matches!(
                row.object_kind.as_deref(),
                Some(
                    "procedure_revision"
                        | "procedure_state_event"
                        | "task"
                        | "procedure_usage_revision"
                        | "procedure_negative_evidence"
                        | "procedure_negative_review"
                )
            );
            if !promotion_input
                && (promotion_only
                    || !matches!(
                        row.object_kind.as_deref(),
                        Some(
                            "workstream"
                                | "work_binding"
                                | "attempt"
                                | "experiment_run"
                                | "result_evidence"
                                | "work_episode"
                                | "host_occurrence"
                                | "operation"
                                | "source_observation"
                                | "source_receipt"
                                | "scope_effect"
                        )
                    ) && !(execution_inputs
                        && row.object_kind.as_deref() == Some("evidence_surface")))
            {
                continue;
            }
            let Some(payload_json) = row.payload_json.as_deref() else {
                return Err(SemanticServiceError::InvalidInput);
            };
            let payload: JournalPayload = serde_json::from_str(payload_json)
                .map_err(|_| SemanticServiceError::InvalidInput)?;
            match payload {
                JournalPayload::SourceObservationRecorded(value) => {
                    view.observation_seqs.insert(
                        value.source_observation_id,
                        (row.source_event_seq, value.source_receipt_ref),
                    );
                    if execution_inputs {
                        view.observations
                            .insert(value.source_observation_id, *value);
                    }
                }
                JournalPayload::SourceReceiptRecorded(value) => {
                    view.receipt_times
                        .insert(value.source_receipt_id, value.recorded_at_us);
                    if execution_inputs {
                        view.receipts.insert(value.source_receipt_id, *value);
                    }
                }
                JournalPayload::EvidenceSurfaceRecorded(value) => {
                    view.surfaces
                        .insert(value.source_observation_revision_ref, *value);
                }
                JournalPayload::ProcedureRevisionRecorded(value) => {
                    let current = view
                        .current_procedures
                        .get(&value.procedure_id)
                        .and_then(|revision_id| view.procedures.get(revision_id));
                    if current.is_some_and(|current| {
                        current.revision_generation == value.revision_generation
                            && current.revision_id != value.revision_id
                    }) {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    let replace = current.is_none_or(|current| {
                        current.revision_generation < value.revision_generation
                    });
                    view.procedure_support
                        .insert(value.revision_id, row.support_state.clone());
                    if replace {
                        view.current_procedures
                            .insert(value.procedure_id, value.revision_id);
                    }
                    view.procedures.insert(value.revision_id, *value);
                }
                JournalPayload::ProcedureStateRecorded(value) => {
                    if view
                        .publications
                        .get(&value.procedure_revision_id)
                        .is_none_or(|(_, seq)| *seq < row.source_event_seq)
                    {
                        view.publications
                            .insert(value.procedure_revision_id, (*value, row.source_event_seq));
                    }
                }
                JournalPayload::TaskRecorded(value) => {
                    if view.tasks.get(&value.task_id).is_some_and(|current| {
                        current.source_watermark == value.source_watermark
                            && current.revision_id != value.revision_id
                    }) {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    if view
                        .tasks
                        .get(&value.task_id)
                        .is_none_or(|current| current.source_watermark < value.source_watermark)
                    {
                        view.tasks.insert(value.task_id, *value);
                    }
                }
                JournalPayload::WorkstreamRecorded(value) => {
                    if view
                        .workstreams
                        .get(&value.workstream_id)
                        .is_some_and(|current| {
                            current.source_watermark == value.source_watermark
                                && current.revision_id != value.revision_id
                        })
                    {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    if view
                        .workstreams
                        .get(&value.workstream_id)
                        .is_none_or(|current| current.source_watermark < value.source_watermark)
                    {
                        view.workstreams.insert(value.workstream_id, *value);
                    }
                }
                JournalPayload::WorkBindingRecorded(value) => {
                    if view
                        .current_bindings_by_operation
                        .get(&value.operation_id)
                        .and_then(|id| view.bindings.get(id))
                        .is_some_and(|current| {
                            current.revision_generation == value.revision_generation
                                && current.work_binding_revision_id
                                    != value.work_binding_revision_id
                        })
                    {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    let replace = view
                        .current_bindings_by_operation
                        .get(&value.operation_id)
                        .and_then(|id| view.bindings.get(id))
                        .is_none_or(|current| {
                            current.revision_generation < value.revision_generation
                        });
                    if replace {
                        view.current_bindings_by_operation
                            .insert(value.operation_id, value.work_binding_revision_id);
                    }
                    view.bindings.insert(value.work_binding_revision_id, *value);
                }
                JournalPayload::AttemptRecorded(value) => {
                    let replace = view.attempts.get(&value.attempt_id).is_none_or(|current| {
                        current.revision_generation < value.revision_generation
                    });
                    if view.attempts.get(&value.attempt_id).is_some_and(|current| {
                        current.revision_generation == value.revision_generation
                            && current.revision_id != value.revision_id
                    }) {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    if replace {
                        view.attempts.insert(value.attempt_id, *value);
                    }
                }
                JournalPayload::ExperimentRunRecorded(value) => {
                    let replace = view.runs.get(&value.run_id).is_none_or(|(current, seq)| {
                        current.created_at_us < value.created_at_us
                            || current.created_at_us == value.created_at_us
                                && *seq < row.source_event_seq
                    });
                    if replace {
                        view.runs
                            .insert(value.run_id, (*value, row.source_event_seq));
                    }
                }
                JournalPayload::ResultEvidenceRecorded(value) => {
                    view.result_seqs
                        .insert(value.revision_id, row.source_event_seq);
                    view.results.insert(value.revision_id, *value);
                }
                JournalPayload::WorkEpisodeRecorded(value) => {
                    if view
                        .current_episode_revisions
                        .get(&value.episode_id)
                        .and_then(|revision| view.episodes.get(revision))
                        .is_some_and(|current| {
                            current.revision_generation == value.revision_generation
                                && current.revision_id != value.revision_id
                        })
                    {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    if view
                        .current_episode_revisions
                        .get(&value.episode_id)
                        .and_then(|revision| view.episodes.get(revision))
                        .is_none_or(|current| {
                            current.revision_generation < value.revision_generation
                        })
                    {
                        view.current_episode_revisions
                            .insert(value.episode_id, value.revision_id);
                    }
                    view.episodes.insert(value.revision_id, *value);
                }
                JournalPayload::OperationDerived(value) => {
                    if view
                        .operations
                        .get(&value.operation_id)
                        .is_none_or(|(current, seq)| {
                            current.operation_revision < value.operation_revision
                                || current.operation_revision == value.operation_revision
                                    && *seq < row.source_event_seq
                        })
                    {
                        view.operations
                            .insert(value.operation_id, (*value, row.source_event_seq));
                    }
                }
                JournalPayload::HostOccurrenceNormalized(value) => {
                    if view
                        .host_occurrences
                        .get(&value.host_occurrence_id)
                        .is_none_or(|(current, seq)| {
                            current.normalization_revision < value.normalization_revision
                                || current.normalization_revision == value.normalization_revision
                                    && *seq < row.source_event_seq
                        })
                    {
                        view.host_occurrences
                            .insert(value.host_occurrence_id, (*value, row.source_event_seq));
                    }
                }
                JournalPayload::ScopeEffectDerived(value) => {
                    view.scope_effects.insert(value.scope_effect_id, *value);
                }
                JournalPayload::ProcedureUsageRecorded(value) => {
                    if value.revision_generation == 1
                        && value.stage == evertrace_domain::procedure::ProcedureUsageStage::Returned
                    {
                        view.legacy_returned_usages.insert(value.procedure_usage_id);
                    }
                    if value.stage >= evertrace_domain::procedure::ProcedureUsageStage::Returned {
                        view.first_returned_times
                            .entry(value.procedure_usage_id)
                            .and_modify(|time| *time = (*time).min(value.created_at_us))
                            .or_insert(value.created_at_us);
                        view.usage_exposure_watermarks
                            .entry(value.procedure_usage_id)
                            .and_modify(|watermark| {
                                *watermark = (*watermark).min(value.source_watermark)
                            })
                            .or_insert(value.source_watermark);
                    }
                    if view
                        .usages
                        .get(&value.procedure_usage_id)
                        .is_some_and(|current| {
                            current.revision_generation == value.revision_generation
                                && current.usage_revision_id != value.usage_revision_id
                        })
                    {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    let replace =
                        view.usages
                            .get(&value.procedure_usage_id)
                            .is_none_or(|current| {
                                current.revision_generation < value.revision_generation
                            });
                    if replace {
                        view.usages.insert(value.procedure_usage_id, *value);
                    }
                }
                JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
                    view.negative_seqs
                        .insert(value.negative_evidence_id, row.source_event_seq);
                    view.negatives.insert(value.negative_evidence_id, *value);
                }
                JournalPayload::ProcedureNegativeReviewRecorded(value) => {
                    if view
                        .negative_reviews
                        .get(&value.negative_evidence_id)
                        .is_some_and(|current| {
                            current.review_generation == value.review_generation
                                && current.review_event_id != value.review_event_id
                        })
                    {
                        return Err(SemanticServiceError::InvalidInput);
                    }
                    let replace = view
                        .negative_reviews
                        .get(&value.negative_evidence_id)
                        .is_none_or(|current| current.review_generation < value.review_generation);
                    if replace {
                        view.negative_review_seqs
                            .insert(value.negative_evidence_id, row.source_event_seq);
                        view.negative_reviews
                            .insert(value.negative_evidence_id, *value);
                    }
                }
                _ => {}
            }
        }
        for negative in view.negatives.values() {
            if negative.level == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                && view
                    .negative_reviews
                    .get(&negative.negative_evidence_id)
                    .is_some_and(|review| {
                        matches!(
                            review.status,
                            evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
                                | evertrace_domain::procedure::ProcedureNegativeReviewStatus::Upheld
                        )
                    })
                && let Some(context) = &negative.local_context
            {
                view.quarantines
                    .entry(negative.procedure_revision_id)
                    .or_default()
                    .push(context.clone());
            }
        }
        Ok(view)
    }

    pub fn local_quarantined(
        &self,
        procedure_revision_id: RevisionId,
        context: &evertrace_domain::procedure::ProcedureLocalContext,
    ) -> bool {
        self.quarantines
            .get(&procedure_revision_id)
            .is_some_and(|values| values.iter().any(|value| value.compatible(context)))
    }

    fn has_local_quarantine(&self, procedure_revision_id: RevisionId) -> bool {
        self.quarantines
            .get(&procedure_revision_id)
            .is_some_and(|values| !values.is_empty())
    }
}

#[derive(Clone, Debug)]
pub struct ProcedureUsageAdvance {
    pub usage_id: evertrace_domain::ids::ProcedureUsageId,
    pub stage: evertrace_domain::procedure::ProcedureUsageStage,
    pub attempt_ids: Vec<evertrace_domain::ids::AttemptId>,
    pub action_episode_revision_ids: Vec<RevisionId>,
    pub verification_episode_revision_ids: Vec<RevisionId>,
    pub action_operation_refs: Vec<evertrace_domain::ids::OperationId>,
    pub verification_operation_refs: Vec<evertrace_domain::ids::OperationId>,
    pub work_binding_revision_refs: Vec<evertrace_domain::ids::WorkBindingRevisionId>,
    pub scope_effect_refs: Vec<evertrace_domain::ids::ScopeEffectId>,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ProcedureNegativeRequest {
    pub procedure_usage_id: evertrace_domain::ids::ProcedureUsageId,
    pub session_id: String,
    pub result_revision_ids: Vec<RevisionId>,
}

#[derive(Debug)]
pub enum ProcedureNegativeResolution {
    NoDelta,
    Command {
        level: evertrace_domain::procedure::ProcedureNegativeLevel,
        command: JournalCommand,
    },
}

#[derive(Clone, Debug)]
pub enum ProcedureNegativeReviewProof {
    IneffectiveResolved {
        result_revision_ids: Vec<RevisionId>,
    },
    ReplayDismissed {
        result_revision_ids: Vec<RevisionId>,
    },
    ReplayUpheld {
        result_revision_ids: Vec<RevisionId>,
    },
    SuccessorSuperseded {
        successor_usage_id: evertrace_domain::ids::ProcedureUsageId,
        result_revision_ids: Vec<RevisionId>,
    },
    RequestRevision {
        procedure_revision_id: RevisionId,
    },
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProcedureNegativeReviewDecision {
    ResolveAsIneffective,
    DismissAttribution,
    ConfirmHarm,
    RequestRevision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcedureNegativeReviewAction {
    ResolveAsIneffective,
    DismissAttribution,
    ConfirmHarm,
    SuccessorSuperseded,
}

impl ProcedureNegativeReviewAction {
    const fn reason(self) -> &'static str {
        match self {
            Self::ResolveAsIneffective => "resolve_as_ineffective",
            Self::DismissAttribution => "dismiss_attribution",
            Self::ConfirmHarm => "confirm_harm",
            Self::SuccessorSuperseded => "successor_replay_fixed",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProcedureNegativeReviewSelection {
    pub review_revision_id: RevisionId,
    pub review_status: evertrace_domain::procedure::ProcedureNegativeReviewStatus,
    pub available_decisions: Vec<ProcedureNegativeReviewDecision>,
    resolve_as_ineffective: Option<ProcedureNegativeReviewProof>,
    dismiss_attribution: Option<ProcedureNegativeReviewProof>,
    confirm_harm: Option<ProcedureNegativeReviewProof>,
    request_revision: Option<ProcedureNegativeReviewProof>,
}

impl ProcedureNegativeReviewSelection {
    pub fn proof(
        &self,
        decision: ProcedureNegativeReviewDecision,
    ) -> Option<ProcedureNegativeReviewProof> {
        match decision {
            ProcedureNegativeReviewDecision::ResolveAsIneffective => {
                self.resolve_as_ineffective.clone()
            }
            ProcedureNegativeReviewDecision::DismissAttribution => self.dismiss_attribution.clone(),
            ProcedureNegativeReviewDecision::ConfirmHarm => self.confirm_harm.clone(),
            ProcedureNegativeReviewDecision::RequestRevision => self.request_revision.clone(),
        }
    }
}

// The negative selector consumes these proof facts only; it does not require a
// complete usage view or any physical execution/source history.
struct NegativeReviewInputs<'a> {
    negatives: &'a std::collections::BTreeMap<
        evertrace_domain::ids::ProcedureNegativeEvidenceId,
        evertrace_domain::procedure::ProcedureNegativeEvidence,
    >,
    negative_seqs:
        &'a std::collections::BTreeMap<evertrace_domain::ids::ProcedureNegativeEvidenceId, u64>,
    negative_reviews: &'a std::collections::BTreeMap<
        evertrace_domain::ids::ProcedureNegativeEvidenceId,
        evertrace_domain::procedure::ProcedureNegativeReviewEvent,
    >,
    negative_review_seqs:
        &'a std::collections::BTreeMap<evertrace_domain::ids::ProcedureNegativeEvidenceId, u64>,
    usages: &'a std::collections::BTreeMap<
        evertrace_domain::ids::ProcedureUsageId,
        evertrace_domain::procedure::ProcedureUsageRevision,
    >,
    current_procedure: Option<RevisionId>,
    can_confirm_harm: bool,
    attempts: &'a std::collections::BTreeMap<
        evertrace_domain::ids::AttemptId,
        evertrace_domain::work::Attempt,
    >,
    runs: &'a std::collections::BTreeMap<
        evertrace_domain::ids::ExperimentRunId,
        (evertrace_domain::work::ExperimentRun, u64),
    >,
    results: &'a std::collections::BTreeMap<RevisionId, evertrace_domain::semantic::ResultEvidence>,
    result_seqs: &'a std::collections::BTreeMap<RevisionId, u64>,
    current_result_ids: Option<&'a [RevisionId]>,
}

impl ProcedureUsageCurrentView {
    fn negative_review_inputs(&self, revision: RevisionId) -> NegativeReviewInputs<'_> {
        NegativeReviewInputs {
            negatives: &self.negatives,
            negative_seqs: &self.negative_seqs,
            negative_reviews: &self.negative_reviews,
            negative_review_seqs: &self.negative_review_seqs,
            usages: &self.usages,
            current_procedure: self
                .procedures
                .get(&revision)
                .and_then(|v| self.current_procedures.get(&v.procedure_id))
                .copied(),
            can_confirm_harm: self
                .publications
                .get(&revision)
                .is_some_and(|(event, _)| event.can_confirm_reviewed_harm()),
            attempts: &self.attempts,
            runs: &self.runs,
            results: &self.results,
            result_seqs: &self.result_seqs,
            current_result_ids: None,
        }
    }

    pub fn select_negative_review(
        &self,
        id: evertrace_domain::ids::ProcedureNegativeEvidenceId,
    ) -> Result<ProcedureNegativeReviewSelection, SemanticServiceError> {
        let revision = self
            .negatives
            .get(&id)
            .ok_or(SemanticServiceError::InvalidInput)?
            .procedure_revision_id;
        self.negative_review_inputs(revision)
            .select_negative_review(id)
    }
    fn ineffective_proof(
        &self,
        negative: &evertrace_domain::procedure::ProcedureNegativeEvidence,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> Option<ProcedureNegativeReviewProof> {
        self.negative_review_inputs(negative.procedure_revision_id)
            .ineffective_proof(negative, usage)
    }
    fn revision_request_ready(
        &self,
        negative: &evertrace_domain::procedure::ProcedureNegativeEvidence,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> bool {
        self.negative_review_inputs(negative.procedure_revision_id)
            .revision_request_ready(negative, usage)
    }
    fn negative_result_revisions(
        &self,
        negative: &evertrace_domain::procedure::ProcedureNegativeEvidence,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> Option<Vec<RevisionId>> {
        self.negative_review_inputs(negative.procedure_revision_id)
            .negative_result_revisions(negative, usage)
    }
}

pub(crate) fn select_negative_review_facts(
    facts: &evertrace_store::projections::NegativeReviewFacts,
    id: evertrace_domain::ids::ProcedureNegativeEvidenceId,
) -> Result<ProcedureNegativeReviewSelection, SemanticServiceError> {
    NegativeReviewInputs {
        negatives: &facts.negatives,
        negative_seqs: &facts.negative_seqs,
        negative_reviews: &facts.negative_reviews,
        negative_review_seqs: &facts.negative_review_seqs,
        usages: &facts.usages,
        current_procedure: facts.current_procedure,
        can_confirm_harm: facts.can_confirm_harm,
        attempts: &facts.attempts,
        runs: &facts.runs,
        results: &facts.results,
        result_seqs: &facts.result_seqs,
        current_result_ids: Some(&facts.current_result_ids),
    }
    .select_negative_review(id)
}

impl NegativeReviewInputs<'_> {
    pub fn select_negative_review(
        &self,
        negative_evidence_id: evertrace_domain::ids::ProcedureNegativeEvidenceId,
    ) -> Result<ProcedureNegativeReviewSelection, SemanticServiceError> {
        let negative = self
            .negatives
            .get(&negative_evidence_id)
            .ok_or(SemanticServiceError::InvalidInput)?;
        let review = self
            .negative_reviews
            .get(&negative_evidence_id)
            .ok_or(SemanticServiceError::InvalidInput)?;
        if matches!(
            review.status,
            evertrace_domain::procedure::ProcedureNegativeReviewStatus::Upheld
                | evertrace_domain::procedure::ProcedureNegativeReviewStatus::Dismissed
                | evertrace_domain::procedure::ProcedureNegativeReviewStatus::Superseded
        ) {
            return Ok(ProcedureNegativeReviewSelection {
                review_revision_id: review.review_event_id,
                review_status: review.status,
                available_decisions: Vec::new(),
                resolve_as_ineffective: None,
                dismiss_attribution: None,
                confirm_harm: None,
                request_revision: None,
            });
        }
        let usage = self
            .usages
            .get(&negative.procedure_usage_id)
            .ok_or(SemanticServiceError::InvalidInput)?;
        if !negative.validate()
            || usage.procedure_revision_id != negative.procedure_revision_id
            || usage.task_id != negative.task_id
        {
            return Err(SemanticServiceError::InvalidInput);
        }
        let proof_after = self
            .negative_seqs
            .get(&negative_evidence_id)
            .copied()
            .zip(
                self.negative_review_seqs
                    .get(&negative_evidence_id)
                    .copied(),
            )
            .map(|(negative_seq, review_seq)| negative_seq.max(review_seq))
            .ok_or(SemanticServiceError::InvalidInput)?;
        let current_results = self.current_result_heads()?;
        let result_ids = self.results_for_usage(&current_results, usage, proof_after);
        let pending =
            review.status == evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending;
        let resolve_as_ineffective = (pending
            && negative.level == evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective)
            .then(|| self.ineffective_proof(negative, usage))
            .flatten();
        let dismiss_attribution = (pending
            && negative.level
                == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
            && self.uniform_passed(&result_ids))
        .then(|| ProcedureNegativeReviewProof::ReplayDismissed {
            result_revision_ids: result_ids.clone(),
        });
        let confirm_harm = (pending
            && negative.level
                == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
            && negative.local_context.is_none()
            && self.uniform_mismatch(&result_ids)
            && self.can_confirm_harm)
            .then(|| ProcedureNegativeReviewProof::ReplayUpheld {
                result_revision_ids: result_ids.clone(),
            });
        let request_revision = (pending && self.revision_request_ready(negative, usage)).then_some(
            ProcedureNegativeReviewProof::RequestRevision {
                procedure_revision_id: negative.procedure_revision_id,
            },
        );
        let mut available_decisions = Vec::with_capacity(4);
        if resolve_as_ineffective.is_some() {
            available_decisions.push(ProcedureNegativeReviewDecision::ResolveAsIneffective);
        }
        if dismiss_attribution.is_some() {
            available_decisions.push(ProcedureNegativeReviewDecision::DismissAttribution);
        }
        if confirm_harm.is_some() {
            available_decisions.push(ProcedureNegativeReviewDecision::ConfirmHarm);
        }
        if request_revision.is_some() {
            available_decisions.push(ProcedureNegativeReviewDecision::RequestRevision);
        }
        Ok(ProcedureNegativeReviewSelection {
            review_revision_id: review.review_event_id,
            review_status: review.status,
            available_decisions,
            resolve_as_ineffective,
            dismiss_attribution,
            confirm_harm,
            request_revision,
        })
    }

    fn ineffective_proof(
        &self,
        negative: &evertrace_domain::procedure::ProcedureNegativeEvidence,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> Option<ProcedureNegativeReviewProof> {
        let result_revision_ids = self.negative_result_revisions(negative, usage)?;
        let [attempt_id] = usage.attempt_ids.as_slice() else {
            return None;
        };
        let attempt = self
            .attempts
            .get(attempt_id)
            .filter(|attempt| usage.accepts_adopted_attempt(attempt))?;
        let results = result_revision_ids
            .iter()
            .map(|id| self.results.get(id))
            .collect::<Option<Vec<_>>>()?;
        (evertrace_domain::procedure::classify_negative_fact(
            usage,
            attempt,
            &negative.evidence_refs,
            &results,
        ) == Some(evertrace_domain::procedure::ProcedureNegativeFact::Ineffective))
        .then_some(ProcedureNegativeReviewProof::IneffectiveResolved {
            result_revision_ids,
        })
    }

    fn revision_request_ready(
        &self,
        negative: &evertrace_domain::procedure::ProcedureNegativeEvidence,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> bool {
        self.current_procedure == Some(negative.procedure_revision_id)
            && self.negative_result_revisions(negative, usage).is_some()
    }

    fn negative_result_revisions(
        &self,
        negative: &evertrace_domain::procedure::ProcedureNegativeEvidence,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> Option<Vec<RevisionId>> {
        let result_revision_ids = negative
            .evidence_refs
            .iter()
            .map(|reference| reference.parse::<RevisionId>().ok())
            .collect::<Option<Vec<_>>>()?;
        (!result_revision_ids.is_empty()
            && result_revision_ids.len() <= MAX_CANDIDATES
            && result_revision_ids.iter().all(|id| {
                self.results.get(id).is_some_and(|result| {
                    self.runs
                        .get(&result.experiment_run_id)
                        .is_some_and(|(run, _)| {
                            run.revision_id == result.experiment_run_revision_id
                                && run
                                    .attempt_id
                                    .is_some_and(|attempt| usage.attempt_ids.contains(&attempt))
                        })
                })
            }))
        .then_some(result_revision_ids)
    }

    fn current_result_heads(
        &self,
    ) -> Result<Vec<&evertrace_domain::semantic::ResultEvidence>, SemanticServiceError> {
        if let Some(ids) = self.current_result_ids {
            return ids
                .iter()
                .map(|id| {
                    self.results
                        .get(id)
                        .ok_or(SemanticServiceError::InvalidInput)
                })
                .collect();
        }
        evertrace_store::projections::negative_review_current_result_heads(self.results.values())
            .map_err(|_| SemanticServiceError::InvalidInput)
    }

    fn results_for_usage(
        &self,
        current_results: &[&evertrace_domain::semantic::ResultEvidence],
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
        proof_after: u64,
    ) -> Vec<RevisionId> {
        current_results
            .iter()
            .filter(|result| {
                self.result_seqs
                    .get(&result.revision_id)
                    .is_some_and(|seq| {
                        evertrace_store::projections::negative_review_result_matches(
                            *seq,
                            proof_after,
                            self.runs
                                .get(&result.experiment_run_id)
                                .and_then(|(run, _)| run.attempt_id),
                            &usage.attempt_ids,
                        )
                    })
            })
            .map(|result| result.revision_id)
            .take(MAX_CANDIDATES + 1)
            .collect()
    }

    fn uniform_passed(&self, result_ids: &[RevisionId]) -> bool {
        !result_ids.is_empty()
            && result_ids.len() <= MAX_CANDIDATES
            && result_ids.iter().all(|id| {
                self.results.get(id).is_some_and(|result| {
                    result.completeness
                        == evertrace_domain::semantic::EvidenceCompleteness::Complete
                        && result.failure.is_none()
                        && result.verifier_receipt.as_ref().is_some_and(|receipt| {
                            receipt.status == evertrace_domain::semantic::VerifierStatus::Passed
                        })
                        && self
                            .runs
                            .get(&result.experiment_run_id)
                            .is_some_and(|(run, _)| {
                                run.revision_id == result.experiment_run_revision_id
                            })
                })
            })
    }

    fn uniform_mismatch(&self, result_ids: &[RevisionId]) -> bool {
        !result_ids.is_empty()
            && result_ids.len() <= MAX_CANDIDATES
            && result_ids.iter().all(|id| {
                self.results.get(id).is_some_and(|result| {
                    matches!(
                        result.failure,
                        Some(evertrace_domain::semantic::ResultFailure::Verifier(
                            evertrace_domain::semantic::VerifierFailureCode::DeterministicReparseMismatch
                        ))
                    ) && self.runs.get(&result.experiment_run_id).is_some_and(|(run, _)| {
                        run.revision_id == result.experiment_run_revision_id
                    })
                })
            })
    }
}

#[allow(clippy::too_many_arguments)]
pub fn route_procedures_with_quarantine(
    usage_view: &ProcedureUsageCurrentView,
    local_context: &evertrace_domain::procedure::ProcedureLocalContext,
    context: &SearchContext,
    candidates: Vec<ProcedureCandidate>,
    current: &ConstraintState,
    previous: Option<&ConstraintState>,
    scenario_fresh: bool,
    unresolved_competing: bool,
    sibling_exploration: bool,
    explicit_reuse: bool,
) -> ProcedureRouteResult {
    let mut result = ProcedureRouter::route(
        context,
        candidates,
        current,
        previous,
        scenario_fresh,
        unresolved_competing,
        sibling_exploration,
        explicit_reuse,
    );
    for item in &mut result.items {
        if usage_view.local_quarantined(item.revision_id, local_context) {
            item.decision = ProcedureDecision::Defer;
            item.route_proof.decision = ProcedureDecision::Defer;
            item.mode = ProcedureGuidanceMode::GuardrailOnly;
            item.reason = "local_quarantine";
            item.actions = None;
            if let Some(done) = &mut item.done {
                done.success.clear();
            }
        }
    }
    result.items.sort_by_key(route_rank);
    let apply = result
        .items
        .iter()
        .position(|item| item.decision == ProcedureDecision::Apply)
        .map(|index| result.items.remove(index));
    let defer = result
        .items
        .into_iter()
        .find(|item| item.decision == ProcedureDecision::Defer);
    result.items = apply.into_iter().chain(defer).collect();
    if result.items.is_empty() {
        result.status = "no_applicable_procedure";
    }
    result
}

pub fn record_procedure_negative(
    view: &ProcedureUsageCurrentView,
    context: ProposalCommandContext,
    request: ProcedureNegativeRequest,
) -> Result<ProcedureNegativeResolution, SemanticServiceError> {
    let usage = view
        .usages
        .get(&request.procedure_usage_id)
        .filter(|usage| usage.action_aligned == evertrace_domain::procedure::ProcedureTruth::True)
        .ok_or(SemanticServiceError::InvalidInput)?;
    if request.result_revision_ids.is_empty() {
        return Err(SemanticServiceError::InvalidInput);
    }
    let mut result_revision_ids = request.result_revision_ids;
    result_revision_ids.sort();
    result_revision_ids.dedup();
    let result_refs = result_revision_ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if view.negatives.values().any(|negative| {
        negative.procedure_usage_id == usage.procedure_usage_id
            && negative.evidence_refs == result_refs
    }) {
        return Ok(ProcedureNegativeResolution::NoDelta);
    }
    let results = result_revision_ids
        .iter()
        .map(|id| {
            view.results
                .get(id)
                .ok_or(SemanticServiceError::InvalidInput)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if result_revision_ids.iter().any(|id| {
        view.result_seqs.get(id).is_none_or(|seq| {
            *seq <= view
                .usage_exposure_watermarks
                .get(&usage.procedure_usage_id)
                .copied()
                .unwrap_or(usage.source_watermark)
        })
    }) {
        return Err(SemanticServiceError::InvalidInput);
    }
    if results.iter().any(|result| {
        view.runs
            .get(&result.experiment_run_id)
            .is_none_or(|(run, _)| {
                run.revision_id != result.experiment_run_revision_id
                    || run
                        .attempt_id
                        .is_none_or(|attempt| !usage.attempt_ids.contains(&attempt))
            })
    }) {
        return Err(SemanticServiceError::InvalidInput);
    }
    let [attempt_id] = usage.attempt_ids.as_slice() else {
        return Err(SemanticServiceError::InvalidInput);
    };
    let attempt = view
        .attempts
        .get(attempt_id)
        .filter(|attempt| usage.accepts_adopted_attempt(attempt))
        .ok_or(SemanticServiceError::InvalidInput)?;
    let Some(fact) =
        evertrace_domain::procedure::classify_negative_fact(usage, attempt, &result_refs, &results)
    else {
        return Ok(ProcedureNegativeResolution::NoDelta);
    };
    let procedure = view
        .procedures
        .get(&usage.procedure_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let fields = procedure.draft.applicability_expr.referenced_fields();
    let localizable = usage.correlation_state
        == evertrace_domain::procedure::ProcedureCorrelationState::Resolved
        && fields.iter().all(|field| {
            matches!(
                field,
                evertrace_domain::semantic::ConstraintField::Phase
                    | evertrace_domain::semantic::ConstraintField::FailureSignature
            )
        })
        && (!fields.contains(&evertrace_domain::semantic::ConstraintField::FailureSignature)
            || usage.local_context.failure_signature.is_some());
    let cross_context_repeated = view.negatives.values().any(|negative| {
        negative.procedure_revision_id == usage.procedure_revision_id
            && negative.task_id != usage.task_id
            && negative.level == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
            && independent_task_pair(view, negative.task_id, usage.task_id)
            && view
                .negative_reviews
                .get(&negative.negative_evidence_id)
                .is_some_and(|review| {
                    matches!(
                        review.status,
                        evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
                            | evertrace_domain::procedure::ProcedureNegativeReviewStatus::Upheld
                    )
                })
            && negative
                .local_context
                .as_ref()
                .is_none_or(|context| !context.compatible(&usage.local_context))
    });
    let classification = evertrace_domain::procedure::derive_negative_classification(
        fact,
        localizable,
        cross_context_repeated,
    );
    let level = classification.level;
    let negative = evertrace_domain::procedure::ProcedureNegativeEvidence {
        negative_evidence_id: evertrace_domain::ids::ProcedureNegativeEvidenceId::new_v7(),
        level,
        procedure_revision_id: usage.procedure_revision_id,
        procedure_usage_id: usage.procedure_usage_id,
        task_id: usage.task_id,
        session_id: request.session_id,
        evidence_refs: result_refs,
        observed_effect: attempt
            .failure_signature
            .clone()
            .unwrap_or_else(|| "deterministic_reparse_mismatch".into()),
        expected_effect: attempt.strategy_contract.expected_effect.clone(),
        confounders: (level == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm)
            .then(|| "causal_attribution_unconfirmed".into())
            .into_iter()
            .collect(),
        attribution_basis: classification.attribution_basis,
        decision_source: classification.decision_source,
        local_context: classification
            .localized
            .then(|| usage.local_context.clone()),
        created_at_us: context.occurred_at_us,
    };
    if !negative.validate() {
        return Err(SemanticServiceError::InvalidInput);
    }
    let review = evertrace_domain::procedure::ProcedureNegativeReviewEvent {
        review_event_id: RevisionId::new_v7(),
        negative_evidence_id: negative.negative_evidence_id,
        predecessor_review_event_id: None,
        review_generation: 1,
        status: evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending,
        successor_usage_revision_id: None,
        reason: "initial_review".into(),
        evidence_refs: {
            let mut refs = negative.evidence_refs.clone();
            refs.push(usage.usage_revision_id.to_string());
            refs.sort();
            refs.dedup();
            refs
        },
        created_at_us: context.occurred_at_us,
    };
    let publication = match level {
        evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective => None,
        evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
            if classification.attribution_basis
                == evertrace_domain::procedure::ProcedureAttributionBasis::ResolvedLocalized =>
        {
            None
        }
        evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm => Some((
            ProcedurePublicationState::ReviewHold,
            ProcedureStateReason::SuspectedHarm,
        )),
        evertrace_domain::procedure::ProcedureNegativeLevel::ConfirmedHarm => Some((
            ProcedurePublicationState::Suspended,
            ProcedureStateReason::ConfirmedHarm,
        )),
    };
    let mut events = vec![
        JournalEventDraft::runtime(
            context.occurred_at_us,
            context.effective_config_hash,
            &context.algorithm_revision,
            JournalPayload::ProcedureNegativeEvidenceRecorded(Box::new(negative.clone())),
        ),
        JournalEventDraft::runtime(
            context.occurred_at_us,
            context.effective_config_hash,
            &context.algorithm_revision,
            JournalPayload::ProcedureNegativeReviewRecorded(Box::new(review)),
        ),
    ];
    if let Some((to_state, reason)) = publication {
        let current = view
            .publications
            .get(&usage.procedure_revision_id)
            .ok_or(SemanticServiceError::InvalidInput)?;
        if matches!(
            current.0.to_state,
            ProcedurePublicationState::ActiveProbationary | ProcedurePublicationState::ActiveStable
        ) || to_state == ProcedurePublicationState::Suspended
            && current.0.can_confirm_reviewed_harm()
        {
            events.push(JournalEventDraft::runtime(
                context.occurred_at_us,
                context.effective_config_hash,
                &context.algorithm_revision,
                JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
                    state_event_id: RevisionId::new_v7(),
                    procedure_revision_id: usage.procedure_revision_id,
                    from_state: Some(current.0.to_state),
                    to_state,
                    reason,
                    resume_state: (to_state == ProcedurePublicationState::ReviewHold)
                        .then_some(current.0.to_state),
                    evidence_refs: vec![negative.negative_evidence_id.to_string()],
                    created_at_us: context.occurred_at_us,
                })),
            ));
        }
    }
    let command =
        JournalCommand::new(context.command_id, events).map_err(SemanticServiceError::Store)?;
    Ok(ProcedureNegativeResolution::Command { level, command })
}

fn independent_task_pair(
    view: &ProcedureUsageCurrentView,
    left_id: evertrace_domain::ids::TaskId,
    right_id: evertrace_domain::ids::TaskId,
) -> bool {
    let (Some(left), Some(right)) = (view.tasks.get(&left_id), view.tasks.get(&right_id)) else {
        return false;
    };
    left_id != right_id
        && left.continuation_of_task_id.is_none()
        && left.split_from_task_id.is_none()
        && right.continuation_of_task_id.is_none()
        && right.split_from_task_id.is_none()
        && left
            .request_root_refs
            .iter()
            .all(|reference| !right.request_root_refs.contains(reference))
}

pub fn review_procedure_negative(
    view: &ProcedureUsageCurrentView,
    context: ProposalCommandContext,
    negative_evidence_id: evertrace_domain::ids::ProcedureNegativeEvidenceId,
    proof: ProcedureNegativeReviewProof,
) -> Result<JournalCommand, SemanticServiceError> {
    let current = view
        .negative_reviews
        .get(&negative_evidence_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let negative = view
        .negatives
        .get(&negative_evidence_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let usage = view
        .usages
        .get(&negative.procedure_usage_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let (action, status, mut result_revision_ids, successor_usage_id) = match proof {
        ProcedureNegativeReviewProof::IneffectiveResolved {
            result_revision_ids,
        } => (
            ProcedureNegativeReviewAction::ResolveAsIneffective,
            evertrace_domain::procedure::ProcedureNegativeReviewStatus::Dismissed,
            result_revision_ids,
            None,
        ),
        ProcedureNegativeReviewProof::ReplayDismissed {
            result_revision_ids,
        } => (
            ProcedureNegativeReviewAction::DismissAttribution,
            evertrace_domain::procedure::ProcedureNegativeReviewStatus::Dismissed,
            result_revision_ids,
            None,
        ),
        ProcedureNegativeReviewProof::ReplayUpheld {
            result_revision_ids,
        } => (
            ProcedureNegativeReviewAction::ConfirmHarm,
            evertrace_domain::procedure::ProcedureNegativeReviewStatus::Upheld,
            result_revision_ids,
            None,
        ),
        ProcedureNegativeReviewProof::SuccessorSuperseded {
            successor_usage_id,
            result_revision_ids,
        } => (
            ProcedureNegativeReviewAction::SuccessorSuperseded,
            evertrace_domain::procedure::ProcedureNegativeReviewStatus::Superseded,
            result_revision_ids,
            Some(successor_usage_id),
        ),
        ProcedureNegativeReviewProof::RequestRevision { .. } => {
            return Err(SemanticServiceError::UnsupportedTarget);
        }
    };
    result_revision_ids.sort();
    result_revision_ids.dedup();
    if result_revision_ids.is_empty() {
        return Err(SemanticServiceError::InvalidInput);
    }
    let proof_after = view
        .negative_seqs
        .get(&negative_evidence_id)
        .copied()
        .zip(
            view.negative_review_seqs
                .get(&negative_evidence_id)
                .copied(),
        )
        .map(|(negative_seq, review_seq)| negative_seq.max(review_seq))
        .ok_or(SemanticServiceError::InvalidInput)?;
    if action != ProcedureNegativeReviewAction::ResolveAsIneffective
        && result_revision_ids.iter().any(|id| {
            view.result_seqs
                .get(id)
                .is_none_or(|result_seq| *result_seq <= proof_after)
        })
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    let results = result_revision_ids
        .iter()
        .map(|id| {
            view.results
                .get(id)
                .ok_or(SemanticServiceError::InvalidInput)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let proof_usage = successor_usage_id
        .map(|id| {
            view.usages
                .get(&id)
                .ok_or(SemanticServiceError::InvalidInput)
        })
        .transpose()?
        .unwrap_or(usage);
    let tied = results.iter().all(|result| {
        view.runs
            .get(&result.experiment_run_id)
            .is_some_and(|(run, _)| {
                run.revision_id == result.experiment_run_revision_id
                    && run
                        .attempt_id
                        .is_some_and(|attempt| proof_usage.attempt_ids.contains(&attempt))
            })
    });
    let proof_valid = match action {
        ProcedureNegativeReviewAction::ResolveAsIneffective => {
            current.status == evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
                && negative.level
                    == evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective
                && result_revision_ids
                    .iter()
                    .map(ToString::to_string)
                    .eq(negative.evidence_refs.iter().cloned())
                && view
                    .ineffective_proof(negative, usage)
                    .is_some_and(|proof| {
                        matches!(proof,
                            ProcedureNegativeReviewProof::IneffectiveResolved {
                                result_revision_ids: expected,
                            } if expected == result_revision_ids)
                    })
        }
        ProcedureNegativeReviewAction::DismissAttribution => {
            current.status == evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
                && negative.level
                    == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                && results.iter().all(|result| {
                    result.completeness
                        == evertrace_domain::semantic::EvidenceCompleteness::Complete
                        && result.failure.is_none()
                        && result.verifier_receipt.as_ref().is_some_and(|receipt| {
                            receipt.status == evertrace_domain::semantic::VerifierStatus::Passed
                        })
                })
        }
        ProcedureNegativeReviewAction::ConfirmHarm => {
            current.status == evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
                && negative.level
                    == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                && negative.local_context.is_none()
                && results.iter().all(|result| {
                    matches!(
                        result.failure,
                        Some(evertrace_domain::semantic::ResultFailure::Verifier(
                            evertrace_domain::semantic::VerifierFailureCode::DeterministicReparseMismatch
                        ))
                    )
                })
                && view
                    .publications
                    .get(&negative.procedure_revision_id)
                    .is_some_and(|(state, _)| state.can_confirm_reviewed_harm())
        }
        ProcedureNegativeReviewAction::SuccessorSuperseded => {
            let old = view
                .procedures
                .get(&negative.procedure_revision_id)
                .ok_or(SemanticServiceError::InvalidInput)?;
            let successor = view
                .procedures
                .get(&proof_usage.procedure_revision_id)
                .ok_or(SemanticServiceError::InvalidInput)?;
            proof_usage.procedure_usage_id != usage.procedure_usage_id
                && proof_usage.outcome_supported
                    == evertrace_domain::procedure::ProcedureTruth::True
                && proof_usage.local_context.compatible(&usage.local_context)
                && successor.procedure_id == old.procedure_id
                && successor.parent_revision_id == Some(old.revision_id)
                && result_revision_ids
                    .iter()
                    .all(|id| proof_usage.evidence_refs.contains(&id.to_string()))
                && results.iter().all(|result| {
                    result.failure.is_none()
                        && result.verifier_receipt.as_ref().is_some_and(|receipt| {
                            receipt.status == evertrace_domain::semantic::VerifierStatus::Passed
                        })
                })
        }
    };
    if context.occurred_at_us < current.created_at_us || !tied || !proof_valid {
        return Err(SemanticServiceError::InvalidInput);
    }
    let may_resolve_hold = matches!(
        action,
        ProcedureNegativeReviewAction::DismissAttribution
            | ProcedureNegativeReviewAction::SuccessorSuperseded
    );
    let global = view
        .procedures
        .get(&negative.procedure_revision_id)
        .is_some_and(|procedure| procedure.draft.scope == ProcedureScope::Global);
    let revision = if may_resolve_hold && global {
        evertrace_store::projections::PROCEDURE_GLOBAL_OVERLAP_REVIEW_REVISION
    } else if may_resolve_hold {
        evertrace_store::projections::PROCEDURE_HARM_REVIEW_REVISION
    } else {
        &context.algorithm_revision
    };
    let event = evertrace_domain::procedure::ProcedureNegativeReviewEvent {
        review_event_id: RevisionId::new_v7(),
        negative_evidence_id,
        predecessor_review_event_id: Some(current.review_event_id),
        review_generation: current.review_generation + 1,
        status,
        successor_usage_revision_id: successor_usage_id.map(|_| proof_usage.usage_revision_id),
        reason: action.reason().into(),
        evidence_refs: result_revision_ids
            .into_iter()
            .map(|value| value.to_string())
            .collect(),
        created_at_us: context.occurred_at_us,
    };
    let mut events = vec![JournalEventDraft::runtime(
        context.occurred_at_us,
        context.effective_config_hash,
        revision,
        JournalPayload::ProcedureNegativeReviewRecorded(Box::new(event)),
    )];
    if action == ProcedureNegativeReviewAction::ConfirmHarm {
        let (state, _) = view
            .publications
            .get(&negative.procedure_revision_id)
            .filter(|(state, _)| state.can_confirm_reviewed_harm())
            .ok_or(SemanticServiceError::InvalidInput)?;
        events.push(JournalEventDraft::runtime(
            context.occurred_at_us,
            context.effective_config_hash,
            &context.algorithm_revision,
            JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
                state_event_id: RevisionId::new_v7(),
                procedure_revision_id: negative.procedure_revision_id,
                from_state: Some(state.to_state),
                to_state: ProcedurePublicationState::Suspended,
                reason: ProcedureStateReason::ConfirmedHarm,
                resume_state: None,
                evidence_refs: vec![negative.negative_evidence_id.to_string()],
                created_at_us: context.occurred_at_us,
            })),
        ));
    } else if may_resolve_hold
        && !global
        && negative.local_context.is_none()
        && view
            .publications
            .get(&negative.procedure_revision_id)
            .is_some_and(|(state, _)| {
                state.to_state == ProcedurePublicationState::ReviewHold
                    && state.reason == ProcedureStateReason::SuspectedHarm
            })
        && !view.negatives.values().any(|other| {
            other.negative_evidence_id != negative_evidence_id
                && other.procedure_revision_id == negative.procedure_revision_id
                && view
                    .negative_reviews
                    .get(&other.negative_evidence_id)
                    .is_some_and(|review| other.is_unresolved_unbounded_harm(review.status))
        })
    {
        events.push(JournalEventDraft::runtime(
            context.occurred_at_us,
            context.effective_config_hash,
            revision,
            JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
                state_event_id: RevisionId::new_v7(),
                procedure_revision_id: negative.procedure_revision_id,
                from_state: Some(ProcedurePublicationState::ReviewHold),
                to_state: ProcedurePublicationState::ActiveProbationary,
                reason: ProcedureStateReason::Manual,
                resume_state: None,
                evidence_refs: vec![negative.negative_evidence_id.to_string()],
                created_at_us: context.occurred_at_us,
            })),
        ));
    }
    JournalCommand::new(context.command_id, events).map_err(SemanticServiceError::Store)
}

pub(crate) fn mark_procedure_support_review_hold(
    impact: &evertrace_store::ObjectDeletionProcedureImpact,
    occurred_at_us: i64,
) -> Result<JournalPayload, SemanticServiceError> {
    evertrace_store::purge::mark_procedure_support_review_hold(impact, occurred_at_us)
        .map_err(|_| SemanticServiceError::InvalidInput)
}

#[derive(Debug)]
pub enum ProcedureRevisionRequestResolution {
    NoDelta {
        proposal: Box<RevisionProposal>,
    },
    Command {
        proposal: Box<RevisionProposal>,
        command: JournalCommand,
    },
}

pub fn request_procedure_revision(
    view: &ProcedureUsageCurrentView,
    semantic_view: &SemanticCurrentView,
    context: ProposalCommandContext,
    negative_evidence_id: evertrace_domain::ids::ProcedureNegativeEvidenceId,
    proof: ProcedureNegativeReviewProof,
) -> Result<ProcedureRevisionRequestResolution, SemanticServiceError> {
    let ProcedureNegativeReviewProof::RequestRevision {
        procedure_revision_id,
    } = proof
    else {
        return Err(SemanticServiceError::InvalidInput);
    };
    let negative = view
        .negatives
        .get(&negative_evidence_id)
        .filter(|negative| negative.procedure_revision_id == procedure_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let review = view
        .negative_reviews
        .get(&negative_evidence_id)
        .filter(|review| {
            review.status == evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending
        })
        .ok_or(SemanticServiceError::InvalidInput)?;
    let usage = view
        .usages
        .get(&negative.procedure_usage_id)
        .filter(|usage| {
            usage.procedure_revision_id == negative.procedure_revision_id
                && usage.task_id == negative.task_id
        })
        .ok_or(SemanticServiceError::InvalidInput)?;
    if context.occurred_at_us < review.created_at_us
        || !view.revision_request_ready(negative, usage)
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    let current = view
        .procedures
        .get(&procedure_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let mut source_refs = view
        .negative_result_revisions(negative, usage)
        .ok_or(SemanticServiceError::InvalidInput)?
        .into_iter()
        .map(|revision_id| {
            view.results
                .get(&revision_id)
                .map(|result| result.result_evidence_id.to_string())
                .ok_or(SemanticServiceError::InvalidInput)
        })
        .collect::<Result<Vec<_>, _>>()?;
    source_refs.sort();
    source_refs.dedup();
    if source_refs.is_empty() {
        return Err(SemanticServiceError::InvalidInput);
    }
    let negative_ref = negative.negative_evidence_id.to_string();
    let mut draft = current.draft.clone();
    draft.evidence_refs.extend(source_refs.clone());
    draft.evidence_refs.push(negative_ref);
    draft.evidence_refs.sort();
    draft.evidence_refs.dedup();
    draft
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    let proposal_evidence_refs = draft.evidence_refs.clone();
    let payload = ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace { draft }));
    let mut exact = semantic_view.proposals.values().filter(|proposal| {
        proposal.status == evertrace_domain::semantic::ProposalStatus::Pending
            && proposal.target_kind == ProposalTargetKind::Procedure
            && proposal.target_id == Some(ProposalTargetId::Procedure(current.procedure_id))
            && proposal.base_revision_id == Some(current.revision_id)
            && proposal.operation == evertrace_domain::semantic::ProposalOperation::Replace
            && proposal.payload == payload
            && proposal.evidence_refs == proposal_evidence_refs
            && proposal.source_cohort_refs == source_refs
            && proposal.eligibility == ProposalEligibility::ManualRequired
            && proposal.created_by == evertrace_domain::semantic::ProposalCreatedBy::User
    });
    if let Some(existing) = exact.next() {
        if exact.next().is_some() {
            return Err(SemanticServiceError::ImmutableConflict);
        }
        return Ok(ProcedureRevisionRequestResolution::NoDelta {
            proposal: Box::new(existing.clone()),
        });
    }
    let request = crate::semantic::SubmitProposalRequest {
        target_kind: ProposalTargetKind::Procedure,
        target_id: Some(ProposalTargetId::Procedure(current.procedure_id)),
        base_revision_id: Some(current.revision_id),
        operation: evertrace_domain::semantic::ProposalOperation::Replace,
        payload,
        evidence_refs: proposal_evidence_refs,
        source_cohort_refs: source_refs,
        eligibility: ProposalEligibility::ManualRequired,
        created_by: evertrace_domain::semantic::ProposalCreatedBy::User,
    };
    match crate::semantic::RevisionProposalService.submit(semantic_view, context, request)? {
        crate::semantic::ProposalResolution::Revision { value, command } => {
            Ok(ProcedureRevisionRequestResolution::Command {
                proposal: value,
                command,
            })
        }
        crate::semantic::ProposalResolution::NoDelta => {
            Err(SemanticServiceError::ImmutableConflict)
        }
    }
}

#[derive(Debug)]
pub enum ProcedureUsageResolution {
    NoDelta(evertrace_domain::procedure::ProcedureUsageRevision),
    /// The current safe route differs from an immutable historical anchor.
    /// It may be presented, but has no new usage/return eligibility.
    HistoricalRouteMismatch,
    UnprovenContext,
    Command {
        usage: evertrace_domain::procedure::ProcedureUsageRevision,
        command: JournalCommand,
    },
}

pub fn begin_procedure_usage(
    view: &ProcedureUsageCurrentView,
    context: ProposalCommandContext,
    routed: &RoutedProcedure,
    workstream_id: evertrace_domain::ids::WorkstreamId,
    exposure_episode_revision_id: RevisionId,
) -> Result<ProcedureUsageResolution, SemanticServiceError> {
    let task_id = routed
        .route_proof
        .task_id
        .ok_or(SemanticServiceError::InvalidInput)?;
    if routed.procedure_id != routed.route_proof.procedure_id
        || routed.revision_id != routed.route_proof.revision_id
        || routed.decision != routed.route_proof.decision
        || routed.publication != routed.route_proof.publication
        || routed.phase != routed.route_proof.phase
        || routed.decision == ProcedureDecision::Reject
        || routed.route_proof.eligibility == ConstraintTruth::False
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    let Some(phase) = routed.route_proof.phase else {
        return Ok(ProcedureUsageResolution::UnprovenContext);
    };
    let local_context = evertrace_domain::procedure::ProcedureLocalContext {
        repository_id: routed.route_proof.repository_id,
        worktree_id: routed.route_proof.worktree_id,
        phase: usage_phase(phase),
        failure_signature: routed.route_proof.failure_signature.clone(),
    };
    let expected_decision = match routed.decision {
        ProcedureDecision::Apply => evertrace_domain::procedure::ProcedureUsageRouteDecision::Apply,
        ProcedureDecision::Defer => evertrace_domain::procedure::ProcedureUsageRouteDecision::Defer,
        ProcedureDecision::Reject => return Err(SemanticServiceError::InvalidInput),
    };
    let procedure = view
        .procedures
        .get(&routed.revision_id)
        .filter(|value| value.procedure_id == routed.procedure_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let episode = view
        .episodes
        .get(&exposure_episode_revision_id)
        .filter(|value| value.task_id == task_id && value.workstream_id == workstream_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let decision_boundary_ref = episode.phase_contract.acceptance_boundary.clone();
    let mut matching = view.usages.values().filter(|usage| {
        usage.procedure_revision_id == routed.revision_id
            && usage.task_id == task_id
            && usage.exposure_episode_revision_id == exposure_episode_revision_id
    });
    if let Some(existing) = matching.next() {
        if matching.next().is_some()
            || existing.workstream_id != workstream_id
            || existing.decision_boundary_ref != decision_boundary_ref
        {
            return Err(SemanticServiceError::InvalidInput);
        }
        if existing.route_decision != expected_decision || existing.local_context != local_context {
            return Ok(ProcedureUsageResolution::HistoricalRouteMismatch);
        }
        return Ok(ProcedureUsageResolution::NoDelta(existing.clone()));
    }
    let task = view
        .tasks
        .get(&task_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let publication = view
        .publications
        .get(&routed.revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let workstream = view
        .workstreams
        .get(&workstream_id)
        .filter(|value| value.task_id == task_id && !value.status.is_terminal())
        .ok_or(SemanticServiceError::InvalidInput)?;
    if task.lifecycle != evertrace_domain::work::TaskLifecycle::Active
        || !task.scope_memberships.iter().any(|membership| {
            membership.repository_instance_id == local_context.repository_id
                && local_context.worktree_id.is_none_or(|worktree_id| {
                    membership.worktree_instance_ids.contains(&worktree_id)
                })
        })
        || publication.0.to_state != routed.publication
        || !matches!(
            publication.0.to_state,
            ProcedurePublicationState::ActiveProbationary | ProcedurePublicationState::ActiveStable
        )
        || view.current_episode_revisions.get(&episode.episode_id)
            != Some(&exposure_episode_revision_id)
        || episode.lifecycle_status != evertrace_domain::work::EpisodeLifecycle::Open
        || workstream.active_episode_id != Some(episode.episode_id)
        || matches!(procedure.draft.scope, ProcedureScope::Global)
            && view
                .procedure_support
                .get(&routed.revision_id)
                .and_then(|value| value.as_deref())
                != Some("valid")
        || !usage_scope_matches(procedure.draft.scope, &local_context)
        || expected_decision == evertrace_domain::procedure::ProcedureUsageRouteDecision::Apply
            && view.local_quarantined(routed.revision_id, &local_context)
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    let usage = evertrace_domain::procedure::ProcedureUsageRevision {
        procedure_usage_id: evertrace_domain::ids::ProcedureUsageId::new_v7(),
        usage_revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        revision_generation: 1,
        procedure_revision_id: routed.revision_id,
        task_id,
        workstream_id,
        exposure_episode_revision_id,
        decision_boundary_ref,
        route_decision: expected_decision,
        stage: evertrace_domain::procedure::ProcedureUsageStage::Routed,
        attempt_ids: Vec::new(),
        action_episode_revision_ids: Vec::new(),
        verification_episode_revision_ids: Vec::new(),
        action_operation_refs: Vec::new(),
        verification_operation_refs: Vec::new(),
        work_binding_revision_refs: Vec::new(),
        scope_effect_refs: Vec::new(),
        correlation_state: evertrace_domain::procedure::ProcedureCorrelationState::Resolved,
        eligible: match routed.route_proof.eligibility {
            ConstraintTruth::True => evertrace_domain::procedure::ProcedureTruth::True,
            ConstraintTruth::Unknown => evertrace_domain::procedure::ProcedureTruth::Unknown,
            ConstraintTruth::False => return Err(SemanticServiceError::InvalidInput),
        },
        action_aligned: evertrace_domain::procedure::ProcedureTruth::False,
        verifier_aligned: evertrace_domain::procedure::ProcedureTruth::Unknown,
        outcome_supported: evertrace_domain::procedure::ProcedureTruth::Unknown,
        local_context,
        source_watermark: view.frontier,
        evidence_refs: vec![episode.revision_id.to_string()],
        created_at_us: context.occurred_at_us,
    };
    let command = usage_command(context, usage.clone(), None)?;
    Ok(ProcedureUsageResolution::Command { usage, command })
}

fn usage_phase(value: ProcedurePhase) -> evertrace_domain::procedure::ProcedureUsagePhase {
    match value {
        ProcedurePhase::BeforeEntry => {
            evertrace_domain::procedure::ProcedureUsagePhase::BeforeEntry
        }
        ProcedurePhase::AtEntry => evertrace_domain::procedure::ProcedureUsagePhase::AtEntry,
        ProcedurePhase::InProgress => evertrace_domain::procedure::ProcedureUsagePhase::InProgress,
        ProcedurePhase::RecoverableDeviation => {
            evertrace_domain::procedure::ProcedureUsagePhase::RecoverableDeviation
        }
        ProcedurePhase::AlreadyCompleted => {
            evertrace_domain::procedure::ProcedureUsagePhase::AlreadyCompleted
        }
        ProcedurePhase::Incompatible => {
            evertrace_domain::procedure::ProcedureUsagePhase::Incompatible
        }
    }
}

pub fn advance_procedure_usage(
    view: &ProcedureUsageCurrentView,
    context: ProposalCommandContext,
    stable_min_outcome_supported: u32,
    request: ProcedureUsageAdvance,
    constraints: &ConstraintState,
    previous_constraints: Option<&ConstraintState>,
) -> Result<
    (
        evertrace_domain::procedure::ProcedureUsageRevision,
        JournalCommand,
    ),
    SemanticServiceError,
> {
    advance_procedure_usage_inner(
        view,
        context,
        stable_min_outcome_supported,
        request,
        constraints,
        previous_constraints,
        true,
    )
}

fn advance_procedure_usage_inner(
    view: &ProcedureUsageCurrentView,
    context: ProposalCommandContext,
    stable_min_outcome_supported: u32,
    request: ProcedureUsageAdvance,
    constraints: &ConstraintState,
    previous_constraints: Option<&ConstraintState>,
    inline_promotion: bool,
) -> Result<
    (
        evertrace_domain::procedure::ProcedureUsageRevision,
        JournalCommand,
    ),
    SemanticServiceError,
> {
    validate_promotion_threshold(stable_min_outcome_supported)?;
    let current = view
        .usages
        .get(&request.usage_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let procedure = view
        .procedures
        .get(&current.procedure_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    // An unproven temporal association must not poison the append-only usage
    // references and prevent a later, genuinely post-return action from advancing.
    if !view.legacy_returned_usages.contains(&request.usage_id)
        && request
            .action_operation_refs
            .iter()
            .chain(&request.verification_operation_refs)
            .any(|id| !view.operation_after_return(request.usage_id, id))
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    let mut next = current.clone();
    next.usage_revision_id = RevisionId::new_v7();
    next.predecessor_revision_id = Some(current.usage_revision_id);
    next.revision_generation = current
        .revision_generation
        .checked_add(1)
        .ok_or(SemanticServiceError::InvalidInput)?;
    next.stage = next.stage.max(request.stage);
    merge_sorted(&mut next.attempt_ids, request.attempt_ids);
    merge_sorted(
        &mut next.action_episode_revision_ids,
        request.action_episode_revision_ids,
    );
    merge_sorted(
        &mut next.verification_episode_revision_ids,
        request.verification_episode_revision_ids,
    );
    merge_sorted(
        &mut next.action_operation_refs,
        request.action_operation_refs,
    );
    merge_sorted(
        &mut next.verification_operation_refs,
        request.verification_operation_refs,
    );
    merge_sorted(
        &mut next.work_binding_revision_refs,
        request.work_binding_revision_refs,
    );
    merge_sorted(&mut next.scope_effect_refs, request.scope_effect_refs);
    merge_sorted(&mut next.evidence_refs, request.evidence_refs);
    next.source_watermark = view.frontier;
    if context.occurred_at_us < current.created_at_us {
        return Err(SemanticServiceError::InvalidInput);
    }
    next.created_at_us = context.occurred_at_us;
    let (resolved, adopted_attempt) = validate_physical_usage(view, &next)?;
    if adopted_attempt.is_some() {
        next.stage = next
            .stage
            .max(evertrace_domain::procedure::ProcedureUsageStage::Adopted);
    }
    next.correlation_state = if resolved {
        evertrace_domain::procedure::ProcedureCorrelationState::Resolved
    } else {
        evertrace_domain::procedure::ProcedureCorrelationState::Ambiguous
    };
    next.action_aligned = if next.action_operation_refs.is_empty() {
        evertrace_domain::procedure::ProcedureTruth::False
    } else if resolved {
        evertrace_domain::procedure::ProcedureTruth::True
    } else {
        evertrace_domain::procedure::ProcedureTruth::Ambiguous
    };
    next.verifier_aligned = if next.verification_operation_refs.is_empty() {
        evertrace_domain::procedure::ProcedureTruth::Unknown
    } else if resolved
        && adopted_attempt.is_some_and(|id| {
            view.attempts.get(&id).is_some_and(|attempt| {
                attempt.verification == evertrace_domain::work::AttemptVerification::Passed
                    && !attempt.outcome_refs.is_empty()
                    && verified_result_refs(view, &next, id, attempt)
            })
        })
        && procedure
            .draft
            .completion_expr
            .evaluate(constraints, previous_constraints)
            == ConstraintTruth::True
    {
        evertrace_domain::procedure::ProcedureTruth::True
    } else {
        evertrace_domain::procedure::ProcedureTruth::False
    };
    next.outcome_supported = if next.stage
        == evertrace_domain::procedure::ProcedureUsageStage::Outcome
        && next.action_aligned == evertrace_domain::procedure::ProcedureTruth::True
        && next.verifier_aligned == evertrace_domain::procedure::ProcedureTruth::True
        && next.correlation_state
            == evertrace_domain::procedure::ProcedureCorrelationState::Resolved
    {
        evertrace_domain::procedure::ProcedureTruth::True
    } else {
        evertrace_domain::procedure::ProcedureTruth::False
    };
    if !current.validate_successor(&next) {
        return Err(SemanticServiceError::InvalidInput);
    }
    // Retain the existing three-success selection only. Larger configured
    // cohorts are submitted explicitly, not searched with N nested loops.
    let promotion = if inline_promotion && stable_min_outcome_supported == 3 {
        promotion_event(view, &next, context.occurred_at_us)?
    } else {
        None
    };
    usage_command(context, next.clone(), promotion).map(|command| (next, command))
}

fn verified_result_refs(
    view: &ProcedureUsageCurrentView,
    usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    attempt_id: evertrace_domain::ids::AttemptId,
    attempt: &evertrace_domain::work::Attempt,
) -> bool {
    let mut found = false;
    for reference in &usage.evidence_refs {
        let Ok(revision_id) = reference.parse::<RevisionId>() else {
            continue;
        };
        let Some(result) = view.results.get(&revision_id) else {
            continue;
        };
        if view.result_seqs.get(&revision_id).is_none_or(|seq| {
            *seq <= view
                .usage_exposure_watermarks
                .get(&usage.procedure_usage_id)
                .copied()
                .unwrap_or(usage.source_watermark)
        }) {
            return false;
        }
        let Some((run, _)) = view.runs.get(&result.experiment_run_id) else {
            return false;
        };
        if run.revision_id != result.experiment_run_revision_id
            || run.attempt_id != Some(attempt_id)
            || result.verifier_receipt.as_ref().is_none_or(|receipt| {
                receipt.status != evertrace_domain::semantic::VerifierStatus::Passed
            })
            || !attempt.outcome_refs.contains(reference)
        {
            return false;
        }
        found = true;
    }
    found
}

fn merge_sorted<T: Ord>(current: &mut Vec<T>, delta: Vec<T>) {
    current.extend(delta);
    current.sort();
    current.dedup();
}

fn validate_physical_usage(
    view: &ProcedureUsageCurrentView,
    usage: &evertrace_domain::procedure::ProcedureUsageRevision,
) -> Result<(bool, Option<evertrace_domain::ids::AttemptId>), SemanticServiceError> {
    let mut operations = usage.action_operation_refs.clone();
    operations.extend(usage.verification_operation_refs.iter().copied());
    operations.sort();
    operations.dedup();
    let mut adopted_attempt = None;
    for operation_id in &operations {
        let (operation, seq) = view
            .operations
            .get(operation_id)
            .ok_or(SemanticServiceError::InvalidInput)?;
        let exposure = view
            .usage_exposure_watermarks
            .get(&usage.procedure_usage_id)
            .copied();
        if exposure.is_none_or(|watermark| {
            *seq <= watermark
                || !view
                    .legacy_returned_usages
                    .contains(&usage.procedure_usage_id)
                    && !view.operation_after_return(usage.procedure_usage_id, operation_id)
        }) {
            return Ok((false, adopted_attempt));
        }
        let Some(binding) = view.usage_binding(usage, *operation_id) else {
            return Ok((false, adopted_attempt));
        };
        let current_binding = view
            .current_bindings_by_operation
            .get(operation_id)
            .ok_or(SemanticServiceError::InvalidInput)?;
        let attempt = binding
            .primary_binding
            .attempt_id
            .and_then(|id| view.attempts.get(&id));
        let attempt_aligned = attempt.is_some_and(|attempt| usage.accepts_adopted_attempt(attempt));
        if attempt_aligned {
            let attempt_id = attempt.expect("attempt alignment checked").attempt_id;
            if adopted_attempt.is_some_and(|current| current != attempt_id) {
                return Ok((false, None));
            }
            adopted_attempt = Some(attempt_id);
        }
        let occurrence = view
            .host_occurrences
            .get(&operation.host_occurrence_id)
            .map(|(occurrence, _)| occurrence)
            .ok_or(SemanticServiceError::InvalidInput)?;
        let episode_aligned = binding
            .primary_binding
            .episode_id
            .is_some_and(|episode_id| {
                let matches_episode = |revision: &RevisionId| {
                    view.episodes.get(revision).is_some_and(|episode| {
                        episode.episode_id == episode_id
                            && episode.task_id == usage.task_id
                            && episode.workstream_id == usage.workstream_id
                    })
                };
                (!usage.action_operation_refs.contains(operation_id)
                    || usage
                        .action_episode_revision_ids
                        .iter()
                        .any(matches_episode))
                    && (!usage.verification_operation_refs.contains(operation_id)
                        || usage
                            .verification_episode_revision_ids
                            .iter()
                            .any(matches_episode))
            });
        if binding.assignment_status != evertrace_domain::work::AssignmentStatus::Resolved
            || current_binding != &binding.work_binding_revision_id
            || binding.primary_binding.task_id != Some(usage.task_id)
            || binding.primary_binding.workstream_id != Some(usage.workstream_id)
            || !attempt_aligned
            || !episode_aligned
            || operation.pairing_state != evertrace_domain::evidence::PairingState::Paired
            || occurrence.correlation_strength
                != evertrace_domain::evidence::CorrelationStrength::Exact
            || occurrence.normalization_state
                == evertrace_domain::evidence::NormalizationState::NormalizationConflicted
            || occurrence.pairing_state != evertrace_domain::evidence::PairingState::Paired
            || occurrence.possible_duplicate_group_id.is_some()
            || binding.scope_effect_refs.iter().any(|id| {
                !operation.scope_effect_ids.contains(id) || !view.scope_effects.contains_key(id)
            })
        {
            return Ok((false, adopted_attempt));
        }
    }
    if usage.scope_effect_refs.iter().any(|scope_id| {
        view.scope_effects.get(scope_id).is_none_or(|effect| {
            !operations.contains(&effect.operation_id)
                || usage.local_context.repository_id != effect.repository_instance_id
                || usage.local_context.worktree_id != effect.worktree_instance_id
                || view
                    .usage_binding(usage, effect.operation_id)
                    .is_none_or(|binding| !binding.scope_effect_refs.contains(scope_id))
        })
    }) {
        return Ok((false, adopted_attempt));
    }
    if adopted_attempt.is_none()
        || usage.attempt_ids.len() != 1
        || usage.attempt_ids.first() != adopted_attempt.as_ref()
    {
        return Ok((false, adopted_attempt));
    }
    Ok((!operations.is_empty(), adopted_attempt))
}

pub(crate) const PROMOTION_USAGE_LIMIT: usize = 4096;

pub(crate) const PROCEDURE_USAGE_JOB_KIND: &str = "procedure_usage_evaluation_v1";

/// Job/lease/audit writes are deliberately outside this input frontier. An
/// incomplete evaluation sleeps until evidence changes, including late bindings
/// and checkpoints; completing its own job cannot wake it again.
pub(crate) fn procedure_input_watermark_rows(rows: &[evertrace_store::ObjectRow]) -> u64 {
    rows.iter()
        .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
        .filter(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some(
                    "source_observation"
                        | "source_receipt"
                        | "evidence_surface"
                        | "operation"
                        | "host_occurrence"
                        | "work_binding"
                        | "attempt"
                        | "experiment_run"
                        | "result_evidence"
                        | "work_episode"
                        | "work_checkpoint"
                        | "segmentation_correction"
                        | "task"
                        | "workstream"
                        | "procedure_state_event"
                        | "procedure_negative_evidence"
                        | "procedure_negative_review"
                        | "repository"
                        | "global_support_validation"
                )
            )
        })
        .map(|row| row.source_event_seq)
        .max()
        .unwrap_or(0)
}

/// Select current usage rows using projection identities, without decoding or
/// copying every Procedure, Task and usage body before the selection deadline.
pub(crate) struct ProcedureUsageCandidates<'a> {
    pub(crate) rows: Vec<&'a evertrace_store::ObjectRow>,
    pub(crate) context_watermarks: std::collections::BTreeMap<(String, Option<String>), u64>,
}

pub(crate) fn procedure_usage_candidates(
    snapshot: &evertrace_store::projections::CurrentFacts,
    deadline: std::time::Instant,
) -> Option<ProcedureUsageCandidates<'_>> {
    let mut current = std::collections::BTreeMap::<&str, &evertrace_store::ObjectRow>::new();
    let mut context_watermarks = std::collections::BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        if row.object_kind.as_deref() != Some("procedure_usage_revision") {
            if let Some(task) = row.task_id.as_deref() {
                let watermark = context_watermarks
                    .entry((task.to_owned(), row.workstream_id.clone()))
                    .or_insert(0);
                *watermark = (*watermark).max(row.source_event_seq);
            }
            continue;
        }
        let id = row.object_id.as_deref()?;
        if current
            .get(id)
            .is_none_or(|prior| prior.source_event_seq < row.source_event_seq)
        {
            current.insert(id, row);
        }
    }
    // These source families carry task metadata in their canonical rows too.
    // Keep their original contribution when the finite execution closure is
    // unavailable and the scheduler uses this contextual fallback watermark.
    for (task, seq) in snapshot
        .source_receipts()
        .map(|(receipt, seq)| (receipt.task_id, seq))
        .chain(
            snapshot
                .evidence_surfaces()
                .map(|(surface, seq)| (surface.task_id, seq)),
        )
    {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        if let Some(task) = task {
            let watermark = context_watermarks
                .entry((task.to_string(), None))
                .or_insert(0);
            *watermark = (*watermark).max(seq);
        }
    }
    Some(ProcedureUsageCandidates {
        rows: current.into_values().collect(),
        context_watermarks,
    })
}

impl ProcedureUsageCurrentView {
    fn usage_binding(
        &self,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
        operation: evertrace_domain::ids::OperationId,
    ) -> Option<&evertrace_domain::work::WorkBindingRevision> {
        let current = self
            .bindings
            .get(self.current_bindings_by_operation.get(&operation)?)?;
        if !usage
            .work_binding_revision_refs
            .contains(&current.work_binding_revision_id)
        {
            return None;
        }
        let mut references = std::collections::BTreeSet::new();
        for id in &usage.work_binding_revision_refs {
            if self
                .bindings
                .get(id)
                .is_some_and(|binding| binding.operation_id == operation)
            {
                references.insert(*id);
            }
        }
        let mut binding = current;
        loop {
            // Retained references are audit history, never an alternative
            // authority. Every link to them must preserve the resolved owner.
            if !references.is_empty()
                && (binding.assignment_status != evertrace_domain::work::AssignmentStatus::Resolved
                    || binding.primary_binding.task_id != current.primary_binding.task_id
                    || binding.primary_binding.workstream_id
                        != current.primary_binding.workstream_id
                    || binding.primary_binding.attempt_id != current.primary_binding.attempt_id
                    || binding.primary_binding.episode_id != current.primary_binding.episode_id
                    || binding
                        .primary_binding
                        .experiment_run_id
                        .is_some_and(|id| Some(id) != current.primary_binding.experiment_run_id))
            {
                return None;
            }
            references.remove(&binding.work_binding_revision_id);
            let Some(predecessor_id) = binding.predecessor_revision_id else {
                return (references.is_empty() && binding.revision_generation == 1)
                    .then_some(current);
            };
            let predecessor = self.bindings.get(&predecessor_id)?;
            predecessor.validate_successor(binding).ok()?;
            binding = predecessor;
        }
    }

    pub(crate) fn usage_repository(
        &self,
        id: evertrace_domain::ids::ProcedureUsageId,
    ) -> Option<evertrace_domain::ids::RepositoryId> {
        self.usages
            .get(&id)
            .and_then(|usage| usage.local_context.repository_id)
    }

    pub(crate) fn pending_usage_ids(
        &self,
    ) -> impl Iterator<Item = evertrace_domain::ids::ProcedureUsageId> + '_ {
        use evertrace_domain::procedure::{
            ProcedureTruth, ProcedureUsageRouteDecision, ProcedureUsageStage,
        };
        self.usages
            .values()
            .filter(|usage| {
                usage.stage >= ProcedureUsageStage::Returned
                    && usage.route_decision == ProcedureUsageRouteDecision::Apply
                    && usage.outcome_supported != ProcedureTruth::True
                    && self.usage_publication_current(usage)
            })
            .map(|usage| usage.procedure_usage_id)
    }

    fn usage_publication_current(
        &self,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    ) -> bool {
        self.current_procedure_by_revision(usage.procedure_revision_id)
            .is_some_and(|revision| {
                (!matches!(revision.draft.scope, ProcedureScope::Global)
                    || self
                        .procedure_support
                        .get(&revision.revision_id)
                        .and_then(|value| value.as_deref())
                        == Some("valid"))
                    && self
                        .publications
                        .get(&revision.revision_id)
                        .is_some_and(|(state, _)| {
                            matches!(
                                state.to_state,
                                ProcedurePublicationState::ActiveProbationary
                                    | ProcedurePublicationState::ActiveStable
                            )
                        })
                    && !self.local_quarantined(revision.revision_id, &usage.local_context)
            })
    }

    /// Exact authored action bytes are the conservative executable subset of
    /// the existing text contract. No tool-name, phase-label or fuzzy match can
    /// stand in for a Procedure-specific action. Prose without such a witness
    /// remains unaligned, without poisoning the append-only usage references.
    fn observed_text<'a>(
        &'a self,
        id: &evertrace_domain::ids::SourceObservationId,
        cas: &evertrace_capture::CasStore,
    ) -> Option<&'a str> {
        use evertrace_domain::evidence::{
            CaptureCompleteness, ContentTrust, SourceArchiveMode, SourceRole,
        };
        let observation = self.observations.get(id)?;
        let receipt = self.receipts.get(&observation.source_receipt_ref)?;
        let surface = self.surfaces.get(id)?;
        if !matches!(observation.source_role, SourceRole::Host | SourceRole::Tool)
            || observation.content_trust != ContentTrust::Observed
            || observation.capture_completeness != CaptureCompleteness::Complete
            || receipt.capture_completeness != CaptureCompleteness::Complete
            || surface.capture_completeness != CaptureCompleteness::Complete
            || receipt.archive_mode != SourceArchiveMode::Exact
            || receipt.protected_secret_digest.is_some()
            || !receipt.redaction_spans.is_empty()
            || receipt.unsupported_record_classification.is_some()
            || receipt.protected_length > 65_536
        {
            return None;
        }
        let digest = receipt.cas_ref.parse().ok()?;
        let (bytes, _) = cas.read_bounded(&digest, 65_536, 65_536).ok()?;
        (bytes == surface.protected_text.as_bytes()).then_some(surface.protected_text.as_str())
    }

    fn archived_text<'a>(
        &'a self,
        id: &evertrace_domain::ids::SourceObservationId,
        cas: &evertrace_capture::CasStore,
    ) -> Option<&'a str> {
        use evertrace_domain::evidence::{SourceArchiveMode, SourceRole};
        let observation = self.observations.get(id)?;
        let receipt = self.receipts.get(&observation.source_receipt_ref)?;
        let surface = self.surfaces.get(id)?;
        if !matches!(observation.source_role, SourceRole::Host | SourceRole::Tool)
            || receipt.archive_mode != SourceArchiveMode::Exact
            || receipt.protected_secret_digest.is_some()
            || !receipt.redaction_spans.is_empty()
            || receipt.unsupported_record_classification.is_some()
            || receipt.protected_length > 65_536
        {
            return None;
        }
        let digest = receipt.cas_ref.parse().ok()?;
        let (bytes, _) = cas.read_bounded(&digest, 65_536, 65_536).ok()?;
        (bytes == surface.protected_text.as_bytes()).then_some(surface.protected_text.as_str())
    }

    fn work_exec_step(
        &self,
        operation: &evertrace_domain::evidence::Operation,
        step: &str,
        cas: &evertrace_capture::CasStore,
    ) -> bool {
        use evertrace_capture::process_source as ps;
        use evertrace_domain::evidence::OperationKind;
        let expected_kind = match operation.operation_kind {
            OperationKind::Other => "action",
            OperationKind::Verify => "verify",
            _ => return false,
        };
        operation.input_source_observation_refs.iter().any(|in_id| {
            let Some(obs) = self.observations.get(in_id) else {
                return false;
            };
            let Some(receipt) = self.receipts.get(&obs.source_receipt_ref) else {
                return false;
            };
            if !ps::is_work_revision(receipt.source_revision.as_str())
                || !ps::is_work_native_profile(receipt.adapter_revision, receipt.parser_revision)
            {
                return false;
            }
            let Some(launch) = self.archived_text(in_id, cas) else {
                return false;
            };
            ps::work_exec_selector_matches(launch.as_bytes(), expected_kind, step)
                && operation
                    .result_source_observation_refs
                    .iter()
                    .any(|res_id| {
                        self.archived_text(res_id, cas).is_some_and(|term| {
                            ps::same_work_execution(launch.as_bytes(), term.as_bytes())
                        })
                    })
        })
    }

    fn physical_operation(
        &self,
        operation: &evertrace_domain::evidence::Operation,
        attempt: &evertrace_domain::work::Attempt,
    ) -> Option<&evertrace_domain::work::WorkBindingRevision> {
        use evertrace_domain::evidence::{CorrelationStrength, NormalizationState, PairingState};
        let binding = self.bindings.get(
            self.current_bindings_by_operation
                .get(&operation.operation_id)?,
        )?;
        let (occurrence, _) = self.host_occurrences.get(&operation.host_occurrence_id)?;
        (binding.assignment_status == evertrace_domain::work::AssignmentStatus::Resolved
            && binding.primary_binding.task_id == Some(attempt.task_id)
            && binding.primary_binding.workstream_id == Some(attempt.workstream_id)
            && binding.primary_binding.attempt_id == Some(attempt.attempt_id)
            && binding.primary_binding.episode_id == attempt.episode_id
            && attempt.episode_id.is_some()
            && operation.pairing_state == PairingState::Paired
            && occurrence.pairing_state == PairingState::Paired
            && occurrence.correlation_strength == CorrelationStrength::Exact
            && occurrence.normalization_state != NormalizationState::NormalizationConflicted
            && occurrence.possible_duplicate_group_id.is_none())
        .then_some(binding)
    }

    #[allow(clippy::too_many_arguments)]
    fn matching_operations(
        &self,
        attempt: &evertrace_domain::work::Attempt,
        steps: &[String],
        cas: &evertrace_capture::CasStore,
        usage: evertrace_domain::ids::ProcedureUsageId,
        after: u64,
        deadline: std::time::Instant,
        terminal: Option<(
            &evertrace_domain::work::ExperimentRun,
            &evertrace_domain::semantic::ResultEvidence,
        )>,
    ) -> Option<Vec<evertrace_domain::ids::OperationId>> {
        use evertrace_domain::ids::OperationId;
        if steps.is_empty() {
            return None;
        }
        let mut prefix = Some((after, Vec::<OperationId>::new()));
        let mut verified = None;
        for step in steps {
            let extend = |(end, path): &(u64, Vec<OperationId>), require_terminal: bool| {
                let window = super::alignment::ActionWindow {
                    text: step.clone(),
                    after_sequence: *end,
                    before_sequence: None,
                };
                let candidate =
                    self.operation_in_window(attempt, &window, cas, usage, deadline, |id| {
                        !require_terminal
                            || terminal.is_some_and(|(run, result)| {
                                self.operation_matches_result(id, run, result)
                            })
                    })?;
                let mut path = path.clone();
                path.push(candidate);
                Some((self.operation_end(&self.operations[&candidate].0), path))
            };
            if terminal.is_some() {
                // Keep the earliest complete prefix both with and without a terminal match.
                // An unanchored prefix cannot displace the later proof for the actual Run.
                verified = [
                    verified.as_ref().and_then(|path| extend(path, false)),
                    prefix.as_ref().and_then(|path| extend(path, true)),
                ]
                .into_iter()
                .flatten()
                .min_by_key(|(end, _)| *end);
            }
            prefix = prefix.as_ref().and_then(|path| extend(path, false));
            if prefix.is_none() && verified.is_none() {
                return None;
            }
        }
        if terminal.is_some() { verified } else { prefix }.map(|(_, path)| path)
    }

    fn matching_windows(
        &self,
        attempt: &evertrace_domain::work::Attempt,
        windows: &[super::alignment::ActionWindow],
        cas: &evertrace_capture::CasStore,
        usage: evertrace_domain::ids::ProcedureUsageId,
        deadline: std::time::Instant,
    ) -> Option<Vec<evertrace_domain::ids::OperationId>> {
        if windows.is_empty() {
            return None;
        }
        let mut selected = Vec::new();
        for window in windows {
            selected.push(self.operation_in_window(
                attempt,
                window,
                cas,
                usage,
                deadline,
                |id| !selected.contains(id),
            )?);
        }
        Some(selected)
    }

    fn operation_in_window(
        &self,
        attempt: &evertrace_domain::work::Attempt,
        window: &super::alignment::ActionWindow,
        cas: &evertrace_capture::CasStore,
        usage: evertrace_domain::ids::ProcedureUsageId,
        deadline: std::time::Instant,
        allowed: impl Fn(&evertrace_domain::ids::OperationId) -> bool,
    ) -> Option<evertrace_domain::ids::OperationId> {
        self.operations
            .values()
            .take_while(|_| std::time::Instant::now() < deadline)
            .filter(|(operation, _)| {
                allowed(&operation.operation_id)
                    && operation.input_source_observation_refs.iter().all(|id| {
                        self.observation_seqs
                            .get(id)
                            .is_some_and(|(seq, _)| *seq > window.after_sequence)
                    })
                    && window
                        .before_sequence
                        .is_none_or(|before| self.operation_end(operation) <= before)
                    && self.operation_after_return(usage, &operation.operation_id)
                    && self.physical_operation(operation, attempt).is_some()
                    && (operation
                        .input_source_observation_refs
                        .iter()
                        .any(|id| self.observed_text(id, cas) == Some(window.text.as_str()))
                        && operation
                            .result_source_observation_refs
                            .iter()
                            .all(|id| self.observed_text(id, cas).is_some())
                        || self.work_exec_step(operation, window.text.as_str(), cas))
            })
            .min_by_key(|(operation, _)| self.operation_end(operation))
            .map(|(operation, _)| operation.operation_id)
    }

    fn operation_end(&self, operation: &evertrace_domain::evidence::Operation) -> u64 {
        operation
            .result_source_observation_refs
            .iter()
            .chain(&operation.input_source_observation_refs)
            .filter_map(|id| self.observation_seqs.get(id).map(|(seq, _)| *seq))
            .max()
            .unwrap_or(0)
    }

    fn operation_matches_result(
        &self,
        operation_id: &evertrace_domain::ids::OperationId,
        run: &evertrace_domain::work::ExperimentRun,
        result: &evertrace_domain::semantic::ResultEvidence,
    ) -> bool {
        let binding = self
            .current_bindings_by_operation
            .get(operation_id)
            .and_then(|id| self.bindings.get(id));
        if binding
            .is_none_or(|binding| binding.primary_binding.experiment_run_id != Some(run.run_id))
        {
            return false;
        }
        let Some((operation, _)) = self.operations.get(operation_id) else {
            return false;
        };
        operation.result_source_observation_refs.iter().any(|id| {
            let Some(observation) = self.observations.get(id) else {
                return false;
            };
            let receipt_id = observation.source_receipt_ref;
            // The CAS identifies bytes, not which execution produced them.
            run.terminal_evidence_refs.contains(&receipt_id)
                && self.receipts.get(&receipt_id).is_some_and(|receipt| {
                    receipt.source_observation_id == *id
                        && result
                            .raw_cas_refs
                            .iter()
                            .any(|cas| cas.to_string() == format!("cas:{}", receipt.cas_ref))
                })
        })
    }

    /// A negative needs the verifier already pinned to this use, not a search
    /// through the Attempt's other results or a missing positive outcome.
    pub(crate) fn compile_pinned_usage_failure(
        &self,
        context: ProposalCommandContext,
        usage_id: evertrace_domain::ids::ProcedureUsageId,
    ) -> Result<Option<(RevisionId, RevisionId, JournalCommand)>, SemanticServiceError> {
        use evertrace_domain::{
            procedure::{ProcedureTruth, ProcedureUsageStage},
            work::AttemptVerification,
        };
        let Some(usage) = self.usages.get(&usage_id).filter(|usage| {
            usage.stage >= ProcedureUsageStage::Completion
                && usage.action_aligned == ProcedureTruth::True
                && !usage.verification_operation_refs.is_empty()
                && self.usage_publication_current(usage)
        }) else {
            return Ok(None);
        };
        let [attempt_id] = usage.attempt_ids.as_slice() else {
            return Ok(None);
        };
        let Some(attempt) = self.attempts.get(attempt_id).filter(|attempt| {
            attempt.verification == AttemptVerification::Failed
                && usage.accepts_adopted_attempt(attempt)
        }) else {
            return Ok(None);
        };
        let mut results = usage
            .evidence_refs
            .iter()
            .filter(|reference| {
                attempt.parent_verification_refs.contains(reference)
                    && attempt.outcome_refs.contains(reference)
            })
            .filter_map(|reference| reference.parse::<RevisionId>().ok());
        let Some(result) = results.next() else {
            return Ok(None);
        };
        if results.next().is_some()
            || !matches!(validate_physical_usage(self, usage), Ok((true, Some(id))) if id == *attempt_id)
        {
            return Ok(None);
        }

        let mut sessions = usage
            .action_operation_refs
            .iter()
            .flat_map(|id| &self.operations[id].0.input_source_observation_refs)
            .map(|reference| {
                self.observations
                    .get(reference)
                    .and_then(|observation| self.receipts.get(&observation.source_receipt_ref))
                    .map(|receipt| receipt.source_session_ref.as_str())
            });
        let Some(Some(session_id)) = sessions.next() else {
            return Ok(None);
        };
        if sessions.any(|session| session != Some(session_id)) {
            return Ok(None);
        }
        let request = ProcedureNegativeRequest {
            procedure_usage_id: usage_id,
            session_id: session_id.to_owned(),
            result_revision_ids: vec![result],
        };
        match record_procedure_negative(self, context, request) {
            Ok(ProcedureNegativeResolution::Command { command, .. }) => {
                Ok(Some((usage.usage_revision_id, result, command)))
            }
            Ok(ProcedureNegativeResolution::NoDelta) | Err(SemanticServiceError::InvalidInput) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn compile_usage_command(
        &self,
        rows: &[evertrace_store::ObjectRow],
        cas: &evertrace_capture::CasStore,
        context: ProposalCommandContext,
        usage_id: evertrace_domain::ids::ProcedureUsageId,
        threshold: u32,
        deadline: std::time::Instant,
    ) -> Result<Option<JournalCommand>, SemanticServiceError> {
        use evertrace_domain::procedure::{ProcedureTruth, ProcedureUsageStage};
        let Some(usage) = self
            .usages
            .get(&usage_id)
            .filter(|usage| self.usage_publication_current(usage))
        else {
            return Ok(None);
        };
        if usage.stage < ProcedureUsageStage::Returned
            || usage.outcome_supported == ProcedureTruth::True
        {
            return Ok(None);
        }
        // Persisted ownership references are append-only. Once a usage names
        // an Attempt, stronger evidence from a sibling cannot replace it or
        // be merged into it. This only narrows selection: the same current
        // physical and semantic gates still validate all retained evidence.
        let pinned_attempt = match usage.attempt_ids.as_slice() {
            [id] => Some(*id),
            [] if usage.stage < ProcedureUsageStage::Adopted
                && usage.action_operation_refs.is_empty()
                && usage.verification_operation_refs.is_empty() =>
            {
                None
            }
            _ => return Ok(None),
        };
        let mut selected = None;
        let mut ambiguous = false;
        for attempt in self.attempts.values().filter(|attempt| {
            pinned_attempt.is_none_or(|id| id == attempt.attempt_id)
                && usage.accepts_adopted_attempt(attempt)
        }) {
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
            let Some((request, trace)) =
                self.compile_attempt_usage(rows, cas, usage, attempt, deadline)?
            else {
                continue;
            };
            match selected.as_ref().map(
                |(prior, _): &(ProcedureUsageAdvance, super::alignment::StageTrace)| {
                    prior.stage.cmp(&request.stage)
                },
            ) {
                None | Some(std::cmp::Ordering::Less) => {
                    selected = Some((request, trace));
                    ambiguous = false;
                }
                Some(std::cmp::Ordering::Equal) => ambiguous = true,
                Some(std::cmp::Ordering::Greater) => {}
            }
        }
        if ambiguous || std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        let Some((request, trace)) = selected else {
            return Ok(None);
        };
        if request.stage <= usage.stage
            && request
                .action_operation_refs
                .iter()
                .all(|id| usage.action_operation_refs.contains(id))
            && request
                .verification_operation_refs
                .iter()
                .all(|id| usage.verification_operation_refs.contains(id))
            && request
                .work_binding_revision_refs
                .iter()
                .all(|id| usage.work_binding_revision_refs.contains(id))
            && request
                .scope_effect_refs
                .iter()
                .all(|id| usage.scope_effect_refs.contains(id))
            && request
                .evidence_refs
                .iter()
                .all(|id| usage.evidence_refs.contains(id))
        {
            return Ok(None);
        }
        let empty = ConstraintState::default();
        match advance_procedure_usage_inner(
            self,
            context,
            threshold,
            request,
            trace.current().unwrap_or(&empty),
            trace.previous(),
            false,
        ) {
            Ok((_, command)) => Ok(Some(command)),
            Err(SemanticServiceError::InvalidInput) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn compile_attempt_usage(
        &self,
        rows: &[evertrace_store::ObjectRow],
        cas: &evertrace_capture::CasStore,
        usage: &evertrace_domain::procedure::ProcedureUsageRevision,
        attempt: &evertrace_domain::work::Attempt,
        deadline: std::time::Instant,
    ) -> Result<Option<(ProcedureUsageAdvance, super::alignment::StageTrace)>, SemanticServiceError>
    {
        use evertrace_domain::{
            procedure::{ProcedureTruth, ProcedureUsageStage},
            work::{AttemptExecutionStatus, AttemptVerification},
        };
        let usage_id = usage.procedure_usage_id;
        let draft = &self.procedures[&usage.procedure_revision_id].draft;
        let Some(episode) = attempt
            .episode_id
            .and_then(|id| self.current_episode_revisions.get(&id))
            .and_then(|id| self.episodes.get(id))
        else {
            return Ok(None);
        };
        let trace = super::alignment::StageTrace::compile_rows_for_attempt(
            rows,
            episode,
            attempt.attempt_id,
        )?;
        let failed = attempt.verification == AttemptVerification::Failed
            && attempt.execution_status != AttemptExecutionStatus::Interrupted
            && attempt.failure_signature.is_some()
            && usage.stage < ProcedureUsageStage::Completion;
        let (action, path_completed) = if failed
            && usage.action_aligned == ProcedureTruth::True
            && matches!(validate_physical_usage(self, usage), Ok((true, Some(id))) if id == attempt.attempt_id)
        {
            // A terminal failure can leave the success path. Keep the
            // already observed action while its actual bindings still agree.
            (usage.action_operation_refs.clone(), false)
        } else if draft.stage_alignment.is_some() {
            let Some((phase, windows)) = trace.action_windows(draft) else {
                return Ok(None);
            };
            let Some(action) = self.matching_windows(attempt, &windows, cas, usage_id, deadline)
            else {
                return Ok(None);
            };
            (action, phase == ProcedurePhase::AlreadyCompleted)
        } else {
            // Without a source-bound branch mapping there is no unique path.
            if !draft.actions.branches.is_empty() {
                return Ok(None);
            }
            let Some(action) = self.matching_operations(
                attempt,
                &draft.actions.stages,
                cas,
                usage_id,
                0,
                deadline,
                None,
            ) else {
                return Ok(None);
            };
            (action, true)
        };
        let after = action
            .iter()
            .map(|id| self.operation_end(&self.operations[id].0))
            .max()
            .unwrap_or(0);
        let mut request = ProcedureUsageAdvance {
            usage_id,
            stage: ProcedureUsageStage::Action,
            attempt_ids: vec![attempt.attempt_id],
            action_episode_revision_ids: vec![episode.revision_id],
            verification_episode_revision_ids: Vec::new(),
            action_operation_refs: action,
            verification_operation_refs: Vec::new(),
            work_binding_revision_refs: Vec::new(),
            scope_effect_refs: Vec::new(),
            evidence_refs: Vec::new(),
        };
        // The Work verdict and reparse cover different things. A failed target
        // may have a reproducible measurement without supporting an Outcome.
        let completion = match attempt.verification {
            AttemptVerification::Passed
                if path_completed
                    && trace.current().is_some_and(|state| {
                        draft.completion_expr.evaluate(state, trace.previous())
                            == ConstraintTruth::True
                    }) =>
            {
                Some(ProcedureUsageStage::Outcome)
            }
            AttemptVerification::Failed if failed => Some(ProcedureUsageStage::Completion),
            _ => None,
        };
        if let Some(stage) = completion
            && !draft.done.verify.is_empty()
        {
            for reference in &attempt.outcome_refs {
                if let Ok(id) = reference.parse::<RevisionId>()
                    && let Some(result) = self.results.get(&id)
                    && (stage == ProcedureUsageStage::Outcome
                        || result.result_scope == evertrace_domain::semantic::ResultScope::Complete
                            && attempt.parent_verification_refs.contains(reference))
                    && !self.results.values().any(|other| {
                        other.result_evidence_id == result.result_evidence_id
                            && self.result_seqs.get(&other.revision_id) > self.result_seqs.get(&id)
                    })
                    && result.completeness
                        == evertrace_domain::semantic::EvidenceCompleteness::Complete
                    && result.verifier_receipt.as_ref().is_some_and(|receipt| {
                        receipt.status == evertrace_domain::semantic::VerifierStatus::Passed
                    })
                    && let Some((run, _)) = self.runs.get(&result.experiment_run_id)
                    && run.revision_id == result.experiment_run_revision_id
                    && run.attempt_id == Some(attempt.attempt_id)
                    && run.observability == evertrace_domain::work::RunObservability::Full
                    && run.execution_status == evertrace_domain::work::RunExecutionStatus::Completed
                    && run.contract_validity == evertrace_domain::work::RunContractValidity::Valid
                    && let Some(verification) = self.matching_operations(
                        attempt,
                        &draft.done.verify,
                        cas,
                        usage_id,
                        after,
                        deadline,
                        Some((run, result)),
                    )
                {
                    request.evidence_refs.push(reference.clone());
                    merge_sorted(&mut request.verification_operation_refs, verification);
                }
            }
            if stage == ProcedureUsageStage::Completion && request.evidence_refs.len() > 1 {
                request.evidence_refs.clear();
                request.verification_operation_refs.clear();
            }
            if !request.evidence_refs.is_empty() {
                request.stage = stage;
                request
                    .verification_episode_revision_ids
                    .push(episode.revision_id);
            }
        }
        for id in request
            .action_operation_refs
            .iter()
            .chain(&request.verification_operation_refs)
        {
            let binding = &self.bindings[&self.current_bindings_by_operation[id]];
            request
                .work_binding_revision_refs
                .push(binding.work_binding_revision_id);
            request
                .scope_effect_refs
                .extend(binding.scope_effect_refs.iter().copied());
        }
        request.work_binding_revision_refs.sort();
        request.work_binding_revision_refs.dedup();
        request.scope_effect_refs.sort();
        request.scope_effect_refs.dedup();
        Ok(Some((request, trace)))
    }
}

pub(crate) struct ProcedurePromotionCohort {
    pub(crate) procedure_revision_id: RevisionId,
    pub(crate) usage_revision_refs: Vec<RevisionId>,
}

impl ProcedureUsageCurrentView {
    /// A finite, deterministic search, not proof that an unselected cohort
    /// does not exist. Prefer smaller root sets so a broad early Task cannot
    /// hide the simple {x,y}, {x}, {y}, {z}, {w} four-Task cohort.
    pub(crate) fn promotion_cohorts(
        &self,
        threshold: u32,
        occurred_at_us: i64,
        target: Option<RevisionId>,
        limit: usize,
        deadline: std::time::Instant,
    ) -> Result<Vec<ProcedurePromotionCohort>, SemanticServiceError> {
        validate_promotion_threshold(threshold)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
        let mut candidate_count = 0;
        for usage in self.usages.values() {
            if std::time::Instant::now() >= deadline {
                break;
            }
            // A nonempty group already passed this immutable view's promotion gates.
            if target.is_none_or(|id| id == usage.procedure_revision_id)
                && usage.stage == evertrace_domain::procedure::ProcedureUsageStage::Outcome
                && usage.outcome_supported == evertrace_domain::procedure::ProcedureTruth::True
                && usage.created_at_us <= occurred_at_us
                && (groups.contains_key(&usage.procedure_revision_id)
                    || self.promotion_allowed(usage.procedure_revision_id, occurred_at_us))
                && independent_tasks(self, &[usage])
            {
                groups
                    .entry(usage.procedure_revision_id)
                    .or_default()
                    .push(usage);
                candidate_count += 1;
                if candidate_count == PROMOTION_USAGE_LIMIT {
                    break;
                }
            }
        }
        let mut selected = Vec::new();
        for (procedure_revision_id, mut candidates) in groups {
            candidates.sort_by_key(|usage| {
                (
                    self.tasks[&usage.task_id].request_root_refs.len(),
                    usage.task_id,
                    usage.usage_revision_id,
                )
            });
            let mut cohort = Vec::new();
            for usage in candidates {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                cohort.push(usage);
                if !independent_tasks(self, &cohort) {
                    cohort.pop();
                }
                if cohort.len() == threshold as usize {
                    break;
                }
            }
            if cohort.len() == threshold as usize
                && cohort_promotion_event(
                    self,
                    procedure_revision_id,
                    &cohort,
                    threshold,
                    occurred_at_us,
                )?
                .is_some()
            {
                selected.push(ProcedurePromotionCohort {
                    procedure_revision_id,
                    usage_revision_refs: cohort
                        .iter()
                        .map(|usage| usage.usage_revision_id)
                        .collect(),
                });
                if selected.len() == limit {
                    break;
                }
            }
        }
        Ok(selected)
    }

    fn promotion_allowed(&self, revision_id: RevisionId, occurred_at_us: i64) -> bool {
        self.current_procedure_by_revision(revision_id)
            .is_some_and(|procedure| {
                (!matches!(procedure.draft.scope, ProcedureScope::Global)
                    || self
                        .procedure_support
                        .get(&revision_id)
                        .and_then(|value| value.as_deref())
                        == Some("valid"))
                    && self
                        .publications
                        .get(&revision_id)
                        .is_some_and(|(event, _)| {
                            event.to_state == ProcedurePublicationState::ActiveProbationary
                                && event.created_at_us <= occurred_at_us
                        })
                    && !self.has_local_quarantine(revision_id)
                    && !self.has_active_harm(revision_id)
            })
    }
}

/// Validate a specified current cohort and promote without manufacturing a
/// usage successor. Cohort selection belongs to the calling planner; None is
/// not a claim that no other qualifying cohort exists.
pub fn promote_procedure_from_cohort(
    view: &ProcedureUsageCurrentView,
    context: ProposalCommandContext,
    procedure_revision_id: RevisionId,
    stable_min_outcome_supported: u32,
    usage_revision_refs: &[RevisionId],
) -> Result<Option<JournalCommand>, SemanticServiceError> {
    validate_promotion_threshold(stable_min_outcome_supported)?;
    if usage_revision_refs.len() > 256 {
        return Err(SemanticServiceError::InvalidInput);
    }
    let current = view
        .usages
        .values()
        .map(|usage| (usage.usage_revision_id, usage))
        .collect::<std::collections::BTreeMap<_, _>>();
    let cohort = usage_revision_refs
        .iter()
        .map(|id| {
            current
                .get(id)
                .copied()
                .ok_or(SemanticServiceError::InvalidInput)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let Some(event) = cohort_promotion_event(
        view,
        procedure_revision_id,
        &cohort,
        stable_min_outcome_supported,
        context.occurred_at_us,
    )?
    else {
        return Ok(None);
    };
    JournalCommand::new(
        context.command_id,
        vec![JournalEventDraft::runtime(
            context.occurred_at_us,
            context.effective_config_hash,
            context.algorithm_revision,
            JournalPayload::ProcedureStateRecorded(Box::new(event)),
        )],
    )
    .map(Some)
    .map_err(SemanticServiceError::Store)
}

fn validate_promotion_threshold(threshold: u32) -> Result<(), SemanticServiceError> {
    if !(3..=256).contains(&threshold) {
        return Err(SemanticServiceError::InvalidInput);
    }
    Ok(())
}

fn cohort_promotion_event(
    view: &ProcedureUsageCurrentView,
    procedure_revision_id: RevisionId,
    successes: &[&evertrace_domain::procedure::ProcedureUsageRevision],
    threshold: u32,
    occurred_at_us: i64,
) -> Result<Option<ProcedureStateEvent>, SemanticServiceError> {
    let procedure = view
        .procedures
        .get(&procedure_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    if view.current_procedures.get(&procedure.procedure_id) != Some(&procedure_revision_id)
        || successes.iter().any(|usage| {
            usage.procedure_revision_id != procedure_revision_id
                || usage.outcome_supported != evertrace_domain::procedure::ProcedureTruth::True
                || usage.created_at_us > occurred_at_us
        })
        || !independent_tasks(view, successes)
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    let publication = view
        .publications
        .get(&procedure_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    if publication.0.created_at_us > occurred_at_us {
        return Err(SemanticServiceError::InvalidInput);
    }
    if successes.len() < threshold as usize
        || !view.promotion_allowed(procedure_revision_id, occurred_at_us)
    {
        return Ok(None);
    }
    let mut evidence_refs = successes
        .iter()
        .map(|usage| usage.usage_revision_id.to_string())
        .collect::<Vec<_>>();
    evidence_refs.sort();
    Ok(Some(ProcedureStateEvent {
        state_event_id: RevisionId::new_v7(),
        procedure_revision_id,
        from_state: Some(ProcedurePublicationState::ActiveProbationary),
        to_state: ProcedurePublicationState::ActiveStable,
        reason: ProcedureStateReason::ObjectiveSuccesses,
        resume_state: None,
        evidence_refs,
        created_at_us: occurred_at_us,
    }))
}

fn promotion_event(
    view: &ProcedureUsageCurrentView,
    next: &evertrace_domain::procedure::ProcedureUsageRevision,
    occurred_at_us: i64,
) -> Result<Option<ProcedureStateEvent>, SemanticServiceError> {
    if next.outcome_supported != evertrace_domain::procedure::ProcedureTruth::True
        || view.has_local_quarantine(next.procedure_revision_id)
    {
        return Ok(None);
    }
    let publication = view
        .publications
        .get(&next.procedure_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    if publication.0.to_state != ProcedurePublicationState::ActiveProbationary {
        return Ok(None);
    }
    let mut prior_successes = view
        .usages
        .values()
        .filter(|usage| {
            usage.procedure_revision_id == next.procedure_revision_id
                && usage.outcome_supported == evertrace_domain::procedure::ProcedureTruth::True
                && usage.task_id != next.task_id
        })
        .cloned()
        .collect::<Vec<_>>();
    prior_successes.sort_by_key(|usage| (usage.task_id, usage.usage_revision_id));
    prior_successes.dedup_by_key(|usage| usage.task_id);
    let mut selected = None;
    'candidate: for first in 0..prior_successes.len() {
        for second in (first + 1)..prior_successes.len() {
            let mut cohort = vec![
                prior_successes[first].clone(),
                prior_successes[second].clone(),
                next.clone(),
            ];
            cohort.sort_by_key(|usage| (usage.task_id, usage.usage_revision_id));
            if independent_tasks(view, &cohort.iter().collect::<Vec<_>>()) {
                selected = Some(cohort);
                break 'candidate;
            }
        }
    }
    let Some(successes) = selected else {
        return Ok(None);
    };
    cohort_promotion_event(
        view,
        next.procedure_revision_id,
        &successes.iter().collect::<Vec<_>>(),
        3,
        occurred_at_us,
    )
}

fn independent_tasks(
    view: &ProcedureUsageCurrentView,
    usages: &[&evertrace_domain::procedure::ProcedureUsageRevision],
) -> bool {
    let mut tasks = std::collections::BTreeSet::new();
    let mut roots = std::collections::BTreeSet::<&str>::new();
    for usage in usages {
        let Some(task) = view.tasks.get(&usage.task_id) else {
            return false;
        };
        if task.continuation_of_task_id.is_some()
            || task.split_from_task_id.is_some()
            || !tasks.insert(task.task_id)
            || task
                .request_root_refs
                .iter()
                .any(|root| roots.contains(root.as_str()))
        {
            return false;
        }
        roots.extend(task.request_root_refs.iter().map(String::as_str));
    }
    true
}

fn usage_command(
    context: ProposalCommandContext,
    usage: evertrace_domain::procedure::ProcedureUsageRevision,
    publication: Option<ProcedureStateEvent>,
) -> Result<JournalCommand, SemanticServiceError> {
    let mut events = vec![JournalEventDraft::runtime(
        context.occurred_at_us,
        context.effective_config_hash,
        &context.algorithm_revision,
        JournalPayload::ProcedureUsageRecorded(Box::new(usage)),
    )];
    if let Some(publication) = publication {
        events.push(JournalEventDraft::runtime(
            context.occurred_at_us,
            context.effective_config_hash,
            context.algorithm_revision,
            JournalPayload::ProcedureStateRecorded(Box::new(publication)),
        ));
    }
    JournalCommand::new(context.command_id, events).map_err(SemanticServiceError::Store)
}

fn usage_scope_matches(
    scope: ProcedureScope,
    context: &evertrace_domain::procedure::ProcedureLocalContext,
) -> bool {
    match scope {
        ProcedureScope::Global => true,
        ProcedureScope::Repository { repository_id } => {
            context.repository_id == Some(repository_id)
        }
        ProcedureScope::Worktree {
            repository_id,
            worktree_id,
        } => {
            context.repository_id == Some(repository_id) && context.worktree_id == Some(worktree_id)
        }
    }
}

#[cfg(test)]
mod negative_review_selection_tests {
    use super::*;
    use evertrace_domain::{
        ids::{
            AttemptId, ExperimentRunId, ProcedureNegativeEvidenceId, ProcedureUsageId,
            ResultEvidenceId, TaskId, WorkArtifactId, WorkstreamId, WorktreeSnapshotId,
        },
        procedure::{
            ProcedureAttributionBasis, ProcedureCorrelationState, ProcedureLocalContext,
            ProcedureNegativeDecisionSource, ProcedureNegativeEvidence, ProcedureNegativeLevel,
            ProcedureNegativeReviewEvent, ProcedureNegativeReviewStatus, ProcedureTruth,
            ProcedureUsagePhase, ProcedureUsageRevision, ProcedureUsageRouteDecision,
            ProcedureUsageStage,
        },
        semantic::{
            EvidenceCompleteness, MetricValue, ParserReceipt, ParserStatus, ResultEvidence,
            ResultFailure, ResultScope, VerifierFailureCode, VerifierReceipt, VerifierStatus,
        },
        work::{
            AttemptBindingStatus, ContractField, ExperimentRun, MultiCasMetricPolicy,
            RunContractValidity, RunExecutionStatus, RunObservability, RunOrigin, SeedPolicy,
            VariableDeclaration,
        },
    };

    #[test]
    fn execution_packet_counts_control_history_and_ignores_unrelated_input() {
        let (view, _) = review_view(ResultKind::Passed);
        let usage = view.usages.values().next().unwrap();
        let make_row =
            |id: String, kind: &str, payload: JournalPayload, seq| evertrace_store::ObjectRow {
                row_id: format!("usage-input:{seq}"),
                row_kind: evertrace_store::ObjectRowKind::Data,
                object_id: Some(id),
                object_kind: Some(kind.into()),
                payload_json: Some(serde_json::to_string(&payload).unwrap().into()),
                source_event_seq: seq,
                ..evertrace_store::ObjectRow::checkpoint(seq, 1)
            };
        let first = make_row(
            usage.procedure_usage_id.to_string(),
            "procedure_usage_revision",
            JournalPayload::ProcedureUsageRecorded(Box::new(usage.clone())),
            1,
        );
        let mut next = usage.clone();
        next.usage_revision_id = RevisionId::new_v7();
        next.predecessor_revision_id = Some(usage.usage_revision_id);
        next.revision_generation += 1;
        let second = make_row(
            usage.procedure_usage_id.to_string(),
            "procedure_usage_revision",
            JournalPayload::ProcedureUsageRecorded(Box::new(next)),
            2,
        );
        let bytes = first.payload_json.as_ref().unwrap().len()
            + second.payload_json.as_ref().unwrap().len();
        let mut snapshot = ProjectionSnapshot {
            frontier: 99,
            rows: vec![evertrace_store::ObjectRow::checkpoint(99, 1), first, second],
        };
        // These controls are intentionally undecodable: no unrelated body is
        // copied or consumed while collecting this target's historical closure.
        for kind in [
            "task",
            "procedure_revision",
            "procedure_usage_revision",
            "procedure_negative_evidence",
        ] {
            snapshot.rows.push(evertrace_store::ObjectRow {
                row_id: format!("unrelated:{kind}"),
                object_id: Some(RevisionId::new_v7().to_string()),
                object_kind: Some(kind.into()),
                row_kind: evertrace_store::ObjectRowKind::Data,
                payload_json: Some("invalid unrelated control".into()),
                source_event_seq: 99,
                ..evertrace_store::ObjectRow::checkpoint(99, 1)
            });
        }
        let mut budget = evertrace_store::JobBudget {
            max_items: 1,
            max_bytes: Some(bytes as u64),
            max_input_tokens: None,
            max_output_tokens: None,
            max_calls: None,
            max_wall_time_ms: 5000,
        };
        let select = |budget: &evertrace_store::JobBudget| {
            let current =
                evertrace_store::projections::CurrentFacts::try_from(snapshot.clone()).unwrap();
            ProcedureUsageCurrentView::execution_rows(
                &current,
                usage.procedure_usage_id,
                budget,
                std::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .unwrap()
        };
        assert!(select(&budget).is_none());
        budget.max_items = 2;
        assert_eq!(select(&budget).unwrap().len(), 2);
        budget.max_bytes = Some(bytes as u64 - 1);
        assert!(select(&budget).is_none());
        let _ = select;
        let current =
            evertrace_store::projections::CurrentFacts::try_from(snapshot.clone()).unwrap();
        assert!(
            ProcedureUsageCurrentView::execution_rows(
                &current,
                usage.procedure_usage_id,
                &budget,
                std::time::Instant::now()
            )
            .unwrap()
            .is_none()
        );

        let binding = evertrace_domain::work::WorkBindingRevision {
            work_binding_revision_id: evertrace_domain::ids::WorkBindingRevisionId::new_v7(),
            operation_id: evertrace_domain::ids::OperationId::new_v7(),
            revision_generation: 1,
            predecessor_revision_id: None,
            primary_binding: evertrace_domain::work::PrimaryWorkBinding {
                task_id: Some(usage.task_id),
                workstream_id: Some(usage.workstream_id),
                ..Default::default()
            },
            secondary_bindings: vec![],
            scope_effect_refs: vec![],
            assignment_status: evertrace_domain::work::AssignmentStatus::Resolved,
            evidence_refs: vec!["source:binding".into()],
            resolver_version: 1,
        };
        snapshot.rows.push(make_row(
            binding.work_binding_revision_id.to_string(),
            "work_binding",
            JournalPayload::WorkBindingRecorded(Box::new(binding.clone())),
            3,
        ));
        budget.max_items = 4;
        budget.max_bytes = Some(1_000_000);
        let current =
            evertrace_store::projections::CurrentFacts::try_from(snapshot.clone()).unwrap();
        let packet = ProcedureUsageCurrentView::execution_rows(
            &current,
            usage.procedure_usage_id,
            &budget,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .unwrap()
        .unwrap();
        assert_eq!(procedure_input_watermark_rows(&packet), 3);
        let mut corrected = binding;
        corrected.predecessor_revision_id = Some(corrected.work_binding_revision_id);
        corrected.work_binding_revision_id = evertrace_domain::ids::WorkBindingRevisionId::new_v7();
        corrected.revision_generation += 1;
        corrected.primary_binding.task_id = Some(TaskId::new_v7());
        snapshot.rows.push(make_row(
            corrected.work_binding_revision_id.to_string(),
            "work_binding",
            JournalPayload::WorkBindingRecorded(Box::new(corrected)),
            4,
        ));
        let current =
            evertrace_store::projections::CurrentFacts::try_from(snapshot.clone()).unwrap();
        let packet = ProcedureUsageCurrentView::execution_rows(
            &current,
            usage.procedure_usage_id,
            &budget,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            procedure_input_watermark_rows(&packet),
            4,
            "a reassigned binding must wake and invalidate its old target"
        );
    }

    #[test]
    fn retained_binding_history_requires_current_compatible_lineage() {
        use evertrace_domain::{
            ids::{OperationId, WorkBindingRevisionId, WorkEpisodeId},
            work::{AssignmentStatus, PrimaryWorkBinding, WorkBindingRevision},
        };
        let (mut view, _) = review_view(ResultKind::Passed);
        let mut usage = view.usages.values().next().unwrap().clone();
        let first = WorkBindingRevision {
            work_binding_revision_id: WorkBindingRevisionId::new_v7(),
            operation_id: OperationId::new_v7(),
            revision_generation: 1,
            predecessor_revision_id: None,
            primary_binding: PrimaryWorkBinding {
                task_id: Some(usage.task_id),
                workstream_id: Some(usage.workstream_id),
                attempt_id: Some(usage.attempt_ids[0]),
                episode_id: Some(WorkEpisodeId::new_v7()),
                ..Default::default()
            },
            secondary_bindings: vec![],
            scope_effect_refs: vec![],
            assignment_status: AssignmentStatus::Resolved,
            evidence_refs: vec!["source:binding".into()],
            resolver_version: 1,
        };
        let mut current = first.clone();
        current.work_binding_revision_id = WorkBindingRevisionId::new_v7();
        current.revision_generation = 2;
        current.predecessor_revision_id = Some(first.work_binding_revision_id);
        current.primary_binding.experiment_run_id = Some(ExperimentRunId::new_v7());
        first.validate_successor(&current).unwrap();
        usage.action_operation_refs = vec![first.operation_id];
        usage.work_binding_revision_refs = vec![first.work_binding_revision_id];
        view.bindings
            .insert(first.work_binding_revision_id, first.clone());
        view.bindings
            .insert(current.work_binding_revision_id, current.clone());
        view.current_bindings_by_operation
            .insert(first.operation_id, current.work_binding_revision_id);
        assert!(view.usage_binding(&usage, first.operation_id).is_none());
        usage
            .work_binding_revision_refs
            .push(current.work_binding_revision_id);
        assert_eq!(
            view.usage_binding(&usage, first.operation_id),
            Some(&current)
        );
        // Additional audit-only references in older ledgers cannot replace
        // the actual Operation's required current binding or its lineage.
        let mut audit = first.clone();
        audit.work_binding_revision_id = WorkBindingRevisionId::new_v7();
        audit.operation_id = OperationId::new_v7();
        usage
            .work_binding_revision_refs
            .push(audit.work_binding_revision_id);
        view.bindings.insert(audit.work_binding_revision_id, audit);
        assert_eq!(
            view.usage_binding(&usage, first.operation_id),
            Some(&current)
        );
        for mutate in [0, 1, 2, 3] {
            let mut invalid = first.clone();
            match mutate {
                0 => invalid.primary_binding.task_id = Some(TaskId::new_v7()),
                1 => invalid.primary_binding.attempt_id = Some(AttemptId::new_v7()),
                2 => invalid.operation_id = OperationId::new_v7(),
                _ => invalid.assignment_status = AssignmentStatus::Conflicted,
            }
            view.bindings
                .insert(first.work_binding_revision_id, invalid);
            assert!(view.usage_binding(&usage, first.operation_id).is_none());
        }
    }

    #[test]
    fn promotion_selection_does_not_spend_candidate_budget_on_unrelated_history() {
        use evertrace_domain::{
            procedure::{ProcedureDraft, ProcedureKind, ProcedureWhen},
            semantic::{ConstraintExpr, ConstraintField, ConstraintValue},
            work::{Task, TaskIdentityConfidence, TaskLifecycle, TaskScopeMembership},
        };

        let (history, _) = review_view(ResultKind::Passed);
        let template = history.usages.values().next().unwrap();
        let revision = template.procedure_revision_id;
        let procedure_id = ProcedureId::new_v7();
        let repository_id = evertrace_domain::ids::RepositoryId::new_v7();
        let condition = |value: &str| ConstraintExpr::Eq {
            field: ConstraintField::Phase,
            value: ConstraintValue::Text(value.into()),
        };
        let procedure = ProcedureRevision {
            procedure_id,
            revision_id: revision,
            parent_revision_id: None,
            revision_generation: 1,
            draft: ProcedureDraft {
                scope: ProcedureScope::Repository { repository_id },
                title: "Existing cohort".into(),
                summary: "Selection from validated outcomes".into(),
                kind: ProcedureKind::Diagnostic,
                when: ProcedureWhen {
                    goals: vec![],
                    targets: vec![],
                    signals: vec![],
                    stage: "verify".into(),
                    requires: vec![],
                    excludes: vec![],
                },
                condition_ir_version: 1,
                applicability_expr: condition("verify"),
                avoid_expr: condition("unsafe"),
                completion_expr: condition("done"),
                stage_alignment: None,
                actions: ProcedureActions {
                    stages: vec!["verify".into()],
                    branches: vec![],
                    avoid: vec![],
                },
                done: ProcedureDone {
                    success: vec!["passed".into()],
                    abort: vec!["stop".into()],
                    verify: vec!["fixed verifier".into()],
                },
                pitfalls: vec![],
                evidence_refs: vec!["existing:evidence".into()],
                support_revision_refs: vec![],
            },
            source_watermark: 1,
            created_at_us: 1,
        };
        procedure.validate().unwrap();
        let mut view = ProcedureUsageCurrentView::default();
        view.procedures.insert(revision, procedure);
        view.current_procedures.insert(procedure_id, revision);
        view.publications.insert(
            revision,
            (
                ProcedureStateEvent {
                    state_event_id: RevisionId::new_v7(),
                    procedure_revision_id: revision,
                    from_state: None,
                    to_state: ProcedurePublicationState::ActiveProbationary,
                    reason: ProcedureStateReason::Accepted,
                    resume_state: None,
                    evidence_refs: vec!["existing:evidence".into()],
                    created_at_us: 1,
                },
                1,
            ),
        );
        // Only in-memory current metadata: no thousands of persisted histories.
        let mut ids = (0..PROMOTION_USAGE_LIMIT + 3)
            .map(|_| ProcedureUsageId::new_v7())
            .collect::<Vec<_>>();
        ids.sort();
        for (index, procedure_usage_id) in ids.into_iter().enumerate() {
            let mut usage = template.clone();
            usage.procedure_usage_id = procedure_usage_id;
            usage.usage_revision_id = RevisionId::new_v7();
            usage.outcome_supported = ProcedureTruth::True;
            if index < PROMOTION_USAGE_LIMIT {
                if index % 2 == 0 {
                    usage.stage = ProcedureUsageStage::Routed;
                } else {
                    usage.procedure_revision_id = RevisionId::new_v7();
                }
            } else {
                usage.task_id = TaskId::new_v7();
                view.tasks.insert(
                    usage.task_id,
                    Task {
                        task_id: usage.task_id,
                        revision_id: RevisionId::new_v7(),
                        predecessor_revision_id: None,
                        request_root_refs: vec![format!("request:{index}")],
                        canonical_goal: "verify".into(),
                        scope_memberships: vec![TaskScopeMembership {
                            repository_instance_id: Some(repository_id),
                            worktree_instance_ids: vec![],
                        }],
                        identity_confidence: TaskIdentityConfidence::Explicit,
                        lifecycle: TaskLifecycle::Active,
                        continuation_of_task_id: None,
                        split_from_task_id: None,
                        split_into_task_ids: vec![],
                        merged_from_task_ids: vec![],
                        merged_into_task_id: None,
                        created_at_us: 1,
                        closed_at_us: None,
                        source_watermark: 1,
                    },
                );
            }
            view.usages.insert(procedure_usage_id, usage);
        }
        for target in [None, Some(revision)] {
            let cohorts = view
                .promotion_cohorts(
                    3,
                    20,
                    target,
                    1,
                    std::time::Instant::now() + std::time::Duration::from_secs(1),
                )
                .unwrap();
            assert_eq!(cohorts.len(), 1);
            assert_eq!(cohorts[0].procedure_revision_id, revision);
            assert_eq!(cohorts[0].usage_revision_refs.len(), 3);
        }
    }

    #[test]
    fn promotion_snapshot_skips_execution_bodies_before_shared_reduction() {
        let (view, _) = review_view(ResultKind::Passed);
        let mut snapshot = ProjectionSnapshot {
            frontier: 20,
            rows: [
                (
                    "procedure_usage_revision",
                    JournalPayload::ProcedureUsageRecorded(Box::new(
                        view.usages.values().next().unwrap().clone(),
                    )),
                ),
                (
                    "procedure_negative_evidence",
                    JournalPayload::ProcedureNegativeEvidenceRecorded(Box::new(
                        view.negatives.values().next().unwrap().clone(),
                    )),
                ),
                (
                    "procedure_negative_review",
                    JournalPayload::ProcedureNegativeReviewRecorded(Box::new(
                        view.negative_reviews.values().next().unwrap().clone(),
                    )),
                ),
            ]
            .into_iter()
            .map(|(kind, payload)| evertrace_store::ObjectRow {
                row_kind: evertrace_store::ObjectRowKind::Data,
                object_kind: Some(kind.into()),
                payload_json: Some(serde_json::to_string(&payload).unwrap().into()),
                ..evertrace_store::ObjectRow::checkpoint(20, 1)
            })
            .collect(),
        };
        let full = ProcedureUsageCurrentView::from_snapshot(&snapshot).unwrap();
        // A deliberately undecodable sentinel proves this unrelated body does
        // not reach serde. It is not offered as valid durable receipt evidence.
        snapshot.rows.push(evertrace_store::ObjectRow {
            row_kind: evertrace_store::ObjectRowKind::Data,
            object_kind: Some("source_receipt".into()),
            payload_json: Some("x".repeat(64 * 1024).into()),
            ..evertrace_store::ObjectRow::checkpoint(20, 1)
        });
        assert!(ProcedureUsageCurrentView::from_snapshot(&snapshot).is_err());
        let narrow = ProcedureUsageCurrentView::from_promotion_snapshot(&snapshot).unwrap();
        assert_eq!(narrow.frontier, full.frontier);
        assert_eq!(narrow.usages, full.usages);
        assert_eq!(narrow.negatives, full.negatives);
        assert_eq!(narrow.negative_reviews, full.negative_reviews);
        assert_eq!(narrow.quarantines, full.quarantines);
        assert!(narrow.receipt_times.is_empty());
        snapshot.rows.last_mut().unwrap().object_kind = Some("procedure_usage_revision".into());
        assert!(ProcedureUsageCurrentView::from_promotion_snapshot(&snapshot).is_err());
    }

    #[test]
    fn compiled_quarantine_context_distinguishes_unknown_from_known_difference() {
        let (view, negative) = review_view(ResultKind::Passed);
        let prior = view.negatives[&negative].local_context.as_ref().unwrap();
        let mut compiled = CompiledRelativeContext {
            phase: None,
            failure_signature: None,
        };
        assert!(compiled.quarantine_relevant(prior, prior.repository_id, prior.worktree_id));
        compiled.failure_signature = Some(Some("different-current-failure".into()));
        assert!(!compiled.quarantine_relevant(prior, prior.repository_id, prior.worktree_id));
        compiled.failure_signature = Some(prior.failure_signature.clone());
        compiled.phase = Some(ProcedurePhase::InProgress);
        assert!(!compiled.quarantine_relevant(prior, prior.repository_id, prior.worktree_id));
        compiled.phase = Some(ProcedurePhase::AtEntry);
        assert!(compiled.quarantine_relevant(prior, prior.repository_id, prior.worktree_id));
        compiled.phase = None;
        assert!(!compiled.quarantine_relevant(
            prior,
            Some(evertrace_domain::ids::RepositoryId::new_v7()),
            prior.worktree_id
        ));
    }

    #[test]
    fn confirmation_uses_only_this_requests_routed_revision() {
        let (view, _) = review_view(ResultKind::Passed);
        let historical = view.usages.values().next().unwrap().clone();
        let context = ProposalCommandContext {
            command_id: evertrace_domain::ids::CommandId::new_v7(),
            occurred_at_us: 20,
            effective_config_hash: [1; 32],
            algorithm_revision: "return-test-v1".into(),
        };
        assert!(
            view.confirmed_return_events(
                context.clone(),
                &[JournalPayload::ProcedureUsageRecorded(Box::new(
                    historical.clone()
                ))],
                &[historical.procedure_revision_id],
                3,
            )
            .is_err()
        );
        let mut unrelated_route = historical.clone();
        unrelated_route.stage = ProcedureUsageStage::Routed;
        unrelated_route.procedure_revision_id = RevisionId::new_v7();
        assert!(
            view.confirmed_return_events(
                context.clone(),
                &[JournalPayload::ProcedureUsageRecorded(Box::new(
                    unrelated_route
                ))],
                &[historical.procedure_revision_id],
                3,
            )
            .unwrap()
            .is_empty()
        );
        let mut old_route = historical.clone();
        old_route.stage = ProcedureUsageStage::Routed;
        assert!(
            view.confirmed_return_events(
                context,
                &[JournalPayload::ProcedureUsageRecorded(Box::new(old_route))],
                &[historical.procedure_revision_id],
                3,
            )
            .is_err()
        );
    }

    #[test]
    fn complete_current_replay_cohort_selects_one_closed_decision() {
        let (view, negative_id) = review_view(ResultKind::Passed);
        let selection = view.select_negative_review(negative_id).unwrap();
        assert_eq!(
            selection.available_decisions,
            vec![ProcedureNegativeReviewDecision::DismissAttribution]
        );
        let command = review_procedure_negative(
            &view,
            ProposalCommandContext {
                command_id: evertrace_domain::ids::CommandId::new_v7(),
                occurred_at_us: 20,
                effective_config_hash: [1; 32],
                algorithm_revision: "negative-review-test-v1".into(),
            },
            negative_id,
            selection
                .proof(ProcedureNegativeReviewDecision::DismissAttribution)
                .unwrap(),
        )
        .unwrap();
        assert!(command.events().iter().any(|event| matches!(
            &event.payload,
            JournalPayload::ProcedureNegativeReviewRecorded(review)
                if review.status == ProcedureNegativeReviewStatus::Dismissed
        )));

        let (view, negative_id) = review_view(ResultKind::Mismatch);
        let selection = view.select_negative_review(negative_id).unwrap();
        assert!(selection.available_decisions.is_empty());
        assert!(
            selection
                .proof(ProcedureNegativeReviewDecision::ConfirmHarm)
                .is_none()
        );
        let result_revision_ids = view.results.keys().copied().collect();
        assert!(
            review_procedure_negative(
                &view,
                ProposalCommandContext {
                    command_id: evertrace_domain::ids::CommandId::new_v7(),
                    occurred_at_us: 20,
                    effective_config_hash: [1; 32],
                    algorithm_revision: "negative-review-test-v1".into(),
                },
                negative_id,
                ProcedureNegativeReviewProof::ReplayUpheld {
                    result_revision_ids,
                },
            )
            .is_err()
        );

        let (mut mixed, negative_id) = review_view(ResultKind::Passed);
        let attempt_id = mixed.usages.values().next().unwrap().attempt_ids[0];
        let run_id = mixed.runs.keys().next().copied().unwrap();
        let run_revision = mixed.runs[&run_id].0.revision_id;
        let mismatch = result(run_id, run_revision, ResultKind::Mismatch);
        mixed.result_seqs.insert(mismatch.revision_id, 13);
        mixed.results.insert(mismatch.revision_id, mismatch);
        assert!(
            mixed
                .select_negative_review(negative_id)
                .unwrap()
                .available_decisions
                .is_empty()
        );
        assert_eq!(mixed.runs[&run_id].0.attempt_id, Some(attempt_id));

        let (mut terminal, negative_id) = review_view(ResultKind::Passed);
        terminal
            .negative_reviews
            .get_mut(&negative_id)
            .unwrap()
            .status = ProcedureNegativeReviewStatus::Dismissed;
        let selection = terminal.select_negative_review(negative_id).unwrap();
        assert_eq!(
            selection.review_status,
            ProcedureNegativeReviewStatus::Dismissed
        );
        assert!(selection.available_decisions.is_empty());
        assert!(
            selection
                .proof(ProcedureNegativeReviewDecision::DismissAttribution)
                .is_none()
        );
    }

    #[derive(Clone, Copy)]
    enum ResultKind {
        Passed,
        Mismatch,
    }

    fn review_view(kind: ResultKind) -> (ProcedureUsageCurrentView, ProcedureNegativeEvidenceId) {
        let mut view = ProcedureUsageCurrentView::default();
        let attempt_id = AttemptId::new_v7();
        let usage_id = ProcedureUsageId::new_v7();
        let procedure_revision_id = RevisionId::new_v7();
        let task_id = TaskId::new_v7();
        let local_context = ProcedureLocalContext {
            repository_id: None,
            worktree_id: None,
            phase: ProcedureUsagePhase::AtEntry,
            failure_signature: Some("failure".into()),
        };
        let usage = ProcedureUsageRevision {
            procedure_usage_id: usage_id,
            usage_revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            procedure_revision_id,
            task_id,
            workstream_id: WorkstreamId::new_v7(),
            exposure_episode_revision_id: RevisionId::new_v7(),
            decision_boundary_ref: "boundary".into(),
            route_decision: ProcedureUsageRouteDecision::Apply,
            stage: ProcedureUsageStage::Outcome,
            attempt_ids: vec![attempt_id],
            action_episode_revision_ids: vec![RevisionId::new_v7()],
            verification_episode_revision_ids: vec![RevisionId::new_v7()],
            action_operation_refs: Vec::new(),
            verification_operation_refs: Vec::new(),
            work_binding_revision_refs: Vec::new(),
            scope_effect_refs: Vec::new(),
            correlation_state: ProcedureCorrelationState::Resolved,
            eligible: ProcedureTruth::True,
            action_aligned: ProcedureTruth::True,
            verifier_aligned: ProcedureTruth::True,
            outcome_supported: ProcedureTruth::False,
            local_context: local_context.clone(),
            source_watermark: 1,
            evidence_refs: vec!["usage:evidence".into()],
            created_at_us: 1,
        };
        view.usages.insert(usage_id, usage);
        let run = run(attempt_id);
        let evidence = result(run.run_id, run.revision_id, kind);
        view.runs.insert(run.run_id, (run, 12));
        view.result_seqs.insert(evidence.revision_id, 12);
        view.results.insert(evidence.revision_id, evidence);
        let negative_id = ProcedureNegativeEvidenceId::new_v7();
        view.negatives.insert(
            negative_id,
            ProcedureNegativeEvidence {
                negative_evidence_id: negative_id,
                level: ProcedureNegativeLevel::SuspectedHarm,
                procedure_revision_id,
                procedure_usage_id: usage_id,
                task_id,
                session_id: "session".into(),
                evidence_refs: vec!["negative:evidence".into()],
                observed_effect: "failure".into(),
                expected_effect: "success".into(),
                confounders: vec!["replay_required".into()],
                attribution_basis: ProcedureAttributionBasis::ResolvedLocalized,
                decision_source: ProcedureNegativeDecisionSource::AdoptedAttemptFailed,
                local_context: Some(local_context),
                created_at_us: 10,
            },
        );
        let review = ProcedureNegativeReviewEvent {
            review_event_id: RevisionId::new_v7(),
            negative_evidence_id: negative_id,
            predecessor_review_event_id: None,
            review_generation: 1,
            status: ProcedureNegativeReviewStatus::Pending,
            successor_usage_revision_id: None,
            reason: "review_required".into(),
            evidence_refs: vec!["negative:evidence".into()],
            created_at_us: 11,
        };
        view.negative_seqs.insert(negative_id, 10);
        view.negative_review_seqs.insert(negative_id, 11);
        view.negative_reviews.insert(negative_id, review);
        (view, negative_id)
    }

    fn run(attempt_id: AttemptId) -> ExperimentRun {
        ExperimentRun {
            run_id: ExperimentRunId::new_v7(),
            revision_id: RevisionId::new_v7(),
            parent_revision_id: None,
            workstream_id: WorkstreamId::new_v7(),
            attempt_id: Some(attempt_id),
            attempt_binding_status: AttemptBindingStatus::Resolved,
            strategy_contract_fingerprint: [1; 32],
            origin: RunOrigin::Local,
            external_system_id: None,
            external_run_key: None,
            source_receipt_refs: Vec::new(),
            observability: RunObservability::Full,
            execution_status: RunExecutionStatus::Completed,
            contract_validity: RunContractValidity::Valid,
            experiment_contract_fingerprint: [2; 32],
            code_snapshot_id: WorktreeSnapshotId::new_v7(),
            data_fingerprint: "data".into(),
            normalized_config: vec![ContractField {
                name: "mode".into(),
                value: "test".into(),
            }],
            variable_declaration: VariableDeclaration {
                varied: Vec::new(),
                fixed: vec!["mode".into()],
                uncontrolled: Vec::new(),
            },
            comparison_key: [3; 32],
            seed_policy: SeedPolicy::Fixed,
            seed_values: vec!["1".into()],
            nondeterministic: false,
            metric_definition: "verification".into(),
            metric_extractor_version: "parser-v1".into(),
            multi_cas_metric_policy: MultiCasMetricPolicy::RejectMultipleParsed,
            environment_fingerprint: "environment".into(),
            comparison_execution_binding: None,
            work_artifact_refs: Vec::new(),
            terminal_evidence_refs: Vec::new(),
            created_at_us: 1,
            started_at_us: Some(1),
            ended_at_us: Some(2),
        }
    }

    fn result(
        run_id: ExperimentRunId,
        run_revision: RevisionId,
        kind: ResultKind,
    ) -> ResultEvidence {
        let artifact = WorkArtifactId::new_v7();
        let (verifier_receipt, completeness, failure) = match kind {
            ResultKind::Passed => (
                VerifierReceipt {
                    verifier_version: "verifier-v1".into(),
                    status: VerifierStatus::Passed,
                    failure_code: None,
                },
                EvidenceCompleteness::Complete,
                None,
            ),
            ResultKind::Mismatch => (
                VerifierReceipt {
                    verifier_version: "verifier-v1".into(),
                    status: VerifierStatus::Failed,
                    failure_code: Some(VerifierFailureCode::DeterministicReparseMismatch),
                },
                EvidenceCompleteness::Incomplete,
                Some(ResultFailure::Verifier(
                    VerifierFailureCode::DeterministicReparseMismatch,
                )),
            ),
        };
        ResultEvidence {
            result_evidence_id: ResultEvidenceId::new_v7(),
            revision_id: RevisionId::new_v7(),
            parent_revision_id: None,
            experiment_run_id: run_id,
            experiment_run_revision_id: run_revision,
            result_scope: ResultScope::Partial,
            raw_artifact_refs: vec![artifact],
            raw_cas_refs: Vec::new(),
            parsed_metric: Some(MetricValue {
                decimal: "0".into(),
                unit: "boolean".into(),
                uncertainty_decimal: None,
            }),
            parser_receipt: ParserReceipt {
                parser_version: "parser-v1".into(),
                input_artifact_refs: vec![artifact],
                input_cas_refs: Vec::new(),
                status: ParserStatus::Parsed,
                failure_code: None,
            },
            verifier_receipt: Some(verifier_receipt),
            completeness,
            failure,
            created_at_us: 12,
        }
    }
}
