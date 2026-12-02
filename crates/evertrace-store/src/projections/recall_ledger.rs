use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::{
    ids::RecallNeedId,
    recall::{
        PresentationAttemptState, RecallAgentResponse, RecallDeliveryState, RecallLedgerEvent,
        RecallNeed, RecallObligationState, RecallPresentationAttempt, RecallRetrievalOutcome,
        RetrievalOutcomeState,
    },
    revision::RevisionId,
    semantic::AtomScope,
};

use crate::{
    command::{
        JournalEventDraft, JournalPayload, RECALL_SUPPORT_RETIRED,
        RECALL_SUPPRESSED_BEFORE_DELIVERY, StoreError,
    },
    journal::JournalRow,
    objects::{ObjectRow, ObjectRowClass, ObjectRowKind},
};

pub const RECALL_NEED_KIND: &str = "recall_need";

#[derive(Clone, Default)]
pub struct RecallLedgerState {
    needs: BTreeMap<RecallNeedId, (RecallNeed, u64)>,
    presentation_attempts: BTreeSet<evertrace_domain::ids::PresentationAttemptId>,
    last_presentation_attempts:
        BTreeMap<RecallNeedId, evertrace_domain::ids::PresentationAttemptId>,
}

impl RecallLedgerState {
    pub fn apply(&mut self, event: RecallLedgerEvent, seq: u64) -> Result<(), StoreError> {
        self.apply_with_undo(event, seq, None)
    }

    pub(super) fn apply_with_undo(
        &mut self,
        event: RecallLedgerEvent,
        seq: u64,
        undo: Option<&mut super::AdmissionUndo>,
    ) -> Result<(), StoreError> {
        if !event.validate() {
            return Err(StoreError::StoreCorrupt);
        }
        match event {
            RecallLedgerEvent::NeedRecorded { need } => self.record_need(*need, seq, undo),
            RecallLedgerEvent::PresentationAttempt { attempt } => {
                let need_id = attempt.recall_need_id;
                let (need, source_seq) = self
                    .needs
                    .get_mut(&need_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                if need.recall_need_hash != attempt.recall_need_hash
                    || need.boundary_event_ref != attempt.boundary_event_ref
                    || need.obligation_state != RecallObligationState::Active
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let prev_attempt = need.active_presentation_attempt_id;
                let prev_delivery = need.delivery_state;
                let prev_seq = *source_seq;
                let claimed_undo = match attempt.state {
                    PresentationAttemptState::ClaimedForBoundary => {
                        if self
                            .presentation_attempts
                            .contains(&attempt.presentation_attempt_id)
                            || !matches!(
                                need.delivery_state,
                                RecallDeliveryState::Detected
                                    | RecallDeliveryState::Scheduled
                                    | RecallDeliveryState::FailedPreEmit
                            )
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                        let attempt_id = attempt.presentation_attempt_id;
                        self.presentation_attempts.insert(attempt_id);
                        let prev_last = self.last_presentation_attempts.insert(need_id, attempt_id);
                        need.active_presentation_attempt_id = Some(attempt_id);
                        need.delivery_state = RecallDeliveryState::ClaimedForBoundary;
                        Some((attempt_id, prev_last))
                    }
                    state => {
                        let unconfirmed_emission = need.delivery_state
                            == RecallDeliveryState::Emitted
                            && state == PresentationAttemptState::PresentationUnknown;
                        if !self
                            .presentation_attempts
                            .contains(&attempt.presentation_attempt_id)
                            || need.active_presentation_attempt_id
                                != Some(attempt.presentation_attempt_id)
                            || !(need.delivery_state == RecallDeliveryState::ClaimedForBoundary
                                || unconfirmed_emission)
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                        need.delivery_state = match state {
                            PresentationAttemptState::FailedPreEmit => {
                                RecallDeliveryState::FailedPreEmit
                            }
                            PresentationAttemptState::Emitted => RecallDeliveryState::Emitted,
                            PresentationAttemptState::HostPresented => {
                                RecallDeliveryState::HostPresented
                            }
                            PresentationAttemptState::PresentationUnknown => {
                                RecallDeliveryState::PresentationUnknown
                            }
                            PresentationAttemptState::ClaimedForBoundary => unreachable!(),
                        };
                        if state == PresentationAttemptState::FailedPreEmit {
                            need.active_presentation_attempt_id = None;
                        }
                        None
                    }
                };
                *source_seq = seq;
                if let Some(undo) = undo {
                    undo.push(move |state| {
                        if let Some((need, source_seq)) =
                            state.recall_ledger.needs.get_mut(&need_id)
                        {
                            need.active_presentation_attempt_id = prev_attempt;
                            need.delivery_state = prev_delivery;
                            *source_seq = prev_seq;
                        }
                        if let Some((attempt_id, prev_last)) = claimed_undo {
                            state
                                .recall_ledger
                                .presentation_attempts
                                .remove(&attempt_id);
                            super::restore_map_entry(
                                &mut state.recall_ledger.last_presentation_attempts,
                                need_id,
                                prev_last,
                            );
                        }
                    });
                }
                Ok(())
            }
            RecallLedgerEvent::RetrievalOutcome { outcome } => {
                let need_id = outcome.recall_need_id;
                let (need, source_seq) = self
                    .needs
                    .get_mut(&need_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                if need.recall_need_hash != outcome.recall_need_hash
                    || need.obligation_state != RecallObligationState::Active
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let prev_response = need.agent_response;
                let prev_seq = *source_seq;
                let clear_request_on_undo = match outcome.state {
                    RetrievalOutcomeState::Claimed => {
                        if need.agent_response != RecallAgentResponse::NotRetrieved
                            || need.active_retrieval_request_id.is_some()
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                        need.active_retrieval_request_id = Some(outcome.request_id);
                        need.agent_response = RecallAgentResponse::RetrievalClaimed;
                        true
                    }
                    RetrievalOutcomeState::Returned | RetrievalOutcomeState::Unknown => {
                        if need.agent_response != RecallAgentResponse::RetrievalClaimed
                            || need.active_retrieval_request_id.as_deref()
                                != Some(outcome.request_id.as_str())
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                        need.agent_response = if outcome.state == RetrievalOutcomeState::Returned {
                            RecallAgentResponse::RetrievalReturned
                        } else {
                            RecallAgentResponse::RetrievalUnknown
                        };
                        false
                    }
                };
                *source_seq = seq;
                if let Some(undo) = undo {
                    undo.push(move |state| {
                        if let Some((need, source_seq)) =
                            state.recall_ledger.needs.get_mut(&need_id)
                        {
                            if clear_request_on_undo {
                                need.active_retrieval_request_id = None;
                            }
                            need.agent_response = prev_response;
                            *source_seq = prev_seq;
                        }
                    });
                }
                Ok(())
            }
        }
    }

    fn record_need(
        &mut self,
        need: RecallNeed,
        seq: u64,
        undo: Option<&mut super::AdmissionUndo>,
    ) -> Result<(), StoreError> {
        if let Some((current, _)) = self.needs.get(&need.recall_need_id) {
            if need.parent_revision_id != Some(current.revision_id)
                || !same_need_identity(current, &need)
                || !same_delivery_and_agent_axes(current, &need)
                || !legal_obligation_successor(current, &need)
            {
                return Err(StoreError::StoreCorrupt);
            }
        } else if need.parent_revision_id.is_some()
            || need.delivery_state != RecallDeliveryState::Detected
            || need.agent_response != RecallAgentResponse::NotRetrieved
            || need.obligation_state != RecallObligationState::Active
            || need.active_presentation_attempt_id.is_some()
            || need.active_retrieval_request_id.is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
        let need_id = need.recall_need_id;
        let prev = self.needs.insert(need_id, (need, seq));
        if let Some(undo) = undo {
            undo.push(move |state| {
                super::restore_map_entry(&mut state.recall_ledger.needs, need_id, prev);
            });
        }
        Ok(())
    }

    pub fn restore(&mut self, row: &ObjectRow, need: RecallNeed) -> Result<(), StoreError> {
        if row.row_kind != ObjectRowKind::Data
            || row.row_class != Some(ObjectRowClass::Runtime)
            || row.object_family.is_some()
            || row.object_kind.as_deref() != Some(RECALL_NEED_KIND)
            || row.object_id.is_some()
            || row.current_revision_id.as_deref() != Some(need.revision_id.to_string().as_str())
            || row.row_id != format!("runtime:recall_need:{}", need.recall_need_id)
            || !need.validate()
            || self.needs.contains_key(&need.recall_need_id)
        {
            return Err(StoreError::StoreCorrupt);
        }
        let recall_need_id = need.recall_need_id;
        if let Some(attempt_id) = need.active_presentation_attempt_id {
            if !self.presentation_attempts.insert(attempt_id) {
                return Err(StoreError::StoreCorrupt);
            }
            self.last_presentation_attempts
                .insert(recall_need_id, attempt_id);
        }
        self.needs
            .insert(recall_need_id, (need, row.source_event_seq));
        Ok(())
    }

    pub fn rows(self, generation: u64) -> Result<Vec<ObjectRow>, StoreError> {
        self.needs
            .into_values()
            .map(|(need, seq)| need_row(need, seq, generation))
            .collect()
    }

    /// Current folded ledger, not an immutable historical Need revision.
    pub(super) fn current_row(
        &self,
        id: RecallNeedId,
        generation: u64,
    ) -> Result<Option<ObjectRow>, StoreError> {
        let Some((need, seq)) = self.needs.get(&id) else {
            return Ok(None);
        };
        selected_need_row(need.clone(), *seq, generation).map(Some)
    }

    pub fn values(&self) -> impl Iterator<Item = &RecallNeed> {
        self.needs.values().map(|(need, _)| need)
    }

    pub(super) fn interrupted_retrievals(
        &self,
        after: Option<RecallNeedId>,
        occurred_at_us: i64,
    ) -> Result<Vec<evertrace_domain::recall::RecallRetrievalOutcome>, StoreError> {
        use evertrace_domain::recall::RecallRetrievalOutcome;
        use std::ops::Bound::{Excluded, Unbounded};
        self.needs
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .map(|(_, (need, _))| need)
            .filter(|need| {
                need.obligation_state == RecallObligationState::Active
                    && need.agent_response == RecallAgentResponse::RetrievalClaimed
            })
            .take(32)
            .map(|need| {
                Ok(RecallRetrievalOutcome {
                    request_id: need
                        .active_retrieval_request_id
                        .clone()
                        .ok_or(StoreError::StoreCorrupt)?,
                    recall_need_id: need.recall_need_id,
                    recall_need_hash: need.recall_need_hash,
                    state: RetrievalOutcomeState::Unknown,
                    occurred_at_us,
                })
            })
            .collect()
    }

    pub(crate) fn last_presentation_attempt(
        &self,
        recall_need_id: RecallNeedId,
    ) -> Option<evertrace_domain::ids::PresentationAttemptId> {
        self.last_presentation_attempts
            .get(&recall_need_id)
            .copied()
    }
}

impl super::JournalAdmissionState {
    pub(crate) fn compile_recall_retirements<'a>(
        &self,
        body: impl Iterator<Item = (&'a JournalPayload, i64, [u8; 32])>,
        recorded: Option<&[&JournalRow]>,
    ) -> Result<Vec<JournalEventDraft>, StoreError> {
        let mut affected = BTreeMap::new();
        let mut revisions = BTreeSet::new();
        for (payload, at, config) in body {
            let JournalPayload::GlobalSupportValidationRecorded(value) = payload else {
                continue;
            };
            let Some(revision) = self.scenario_core.recall_invalidated_atom(value) else {
                continue;
            };
            let Some((atom, seq)) = self.atom_revisions.get(&revision) else {
                continue;
            };
            if atom.scope != AtomScope::Global
                || !self.recall_atom_retained(atom)
                || !self
                    .atoms
                    .get(&atom.atom_id)
                    .is_some_and(|(current, _)| current.revision_id == revision)
                || !revisions.insert(revision)
            {
                continue;
            }
            if let Some(cue) =
                self.scenario_core
                    .compile_recall_atom(atom, *seq, self.recall_conflicts())
            {
                affected.insert(cue.future_cue_contract_id, (at, config));
            }
        }
        let mut suffix = Vec::new();
        if !affected.is_empty() {
            for need in self
                .recall_ledger
                .values()
                .filter(|need| need.obligation_state == RecallObligationState::Active)
            {
                let Some(&(at, config)) = need
                    .matched_contract_ids
                    .iter()
                    .find_map(|key| affected.get(key))
                else {
                    continue;
                };
                let before_delivery = need.agent_response == RecallAgentResponse::NotRetrieved
                    && matches!(
                        need.delivery_state,
                        RecallDeliveryState::Detected
                            | RecallDeliveryState::Scheduled
                            | RecallDeliveryState::FailedPreEmit
                    );
                let reason = if before_delivery {
                    RECALL_SUPPRESSED_BEFORE_DELIVERY
                } else {
                    RECALL_SUPPORT_RETIRED
                };
                let pending_presentation =
                    need.delivery_state == RecallDeliveryState::ClaimedForBoundary;
                let pending_retrieval =
                    need.agent_response == RecallAgentResponse::RetrievalClaimed;
                let terminal_ordinal = suffix.len()
                    + usize::from(pending_presentation)
                    + usize::from(pending_retrieval);
                let mut append = |event: RecallLedgerEvent| {
                    let draft = JournalEventDraft::runtime(
                        at,
                        config,
                        reason,
                        JournalPayload::RecallLedgerRecorded(Box::new(event)),
                    );
                    if let Some(rows) = recorded
                        && rows
                            .get(suffix.len())
                            .ok_or(StoreError::StoreCorrupt)?
                            .draft()?
                            != draft
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    suffix.push(draft);
                    Ok(())
                };
                let mut current = need.clone();
                // An outstanding claim was fenced, not proved delivered. Never leave it retryable or falsely confirmed.
                if pending_presentation {
                    append(RecallLedgerEvent::PresentationAttempt {
                        attempt: RecallPresentationAttempt {
                            presentation_attempt_id: need
                                .active_presentation_attempt_id
                                .ok_or(StoreError::StoreCorrupt)?,
                            recall_need_id: need.recall_need_id,
                            recall_need_hash: need.recall_need_hash,
                            boundary_event_ref: need.boundary_event_ref.clone(),
                            state: PresentationAttemptState::PresentationUnknown,
                            occurred_at_us: at,
                        },
                    })?;
                    current.delivery_state = RecallDeliveryState::PresentationUnknown;
                }
                if pending_retrieval {
                    append(RecallLedgerEvent::RetrievalOutcome {
                        outcome: RecallRetrievalOutcome {
                            request_id: need
                                .active_retrieval_request_id
                                .clone()
                                .ok_or(StoreError::StoreCorrupt)?,
                            recall_need_id: need.recall_need_id,
                            recall_need_hash: need.recall_need_hash,
                            state: RetrievalOutcomeState::Unknown,
                            occurred_at_us: at,
                        },
                    })?;
                    current.agent_response = RecallAgentResponse::RetrievalUnknown;
                }
                let prior = recorded
                    .map(|rows| rows.get(terminal_ordinal).ok_or(StoreError::StoreCorrupt))
                    .transpose()?;
                let revision = if let Some(row) = prior {
                    let JournalPayload::RecallLedgerRecorded(event) = row.payload()? else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    let RecallLedgerEvent::NeedRecorded { need } = *event else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    need.revision_id
                } else {
                    RevisionId::new_v7()
                };
                let next = current
                    .terminal_successor(revision, RecallObligationState::Superseded)
                    .ok_or(StoreError::StoreCorrupt)?;
                append(RecallLedgerEvent::NeedRecorded {
                    need: Box::new(next),
                })?;
            }
        }
        if recorded.is_some_and(|rows| rows.len() != suffix.len()) {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(suffix)
    }

    pub(super) fn apply_recall_retirements(
        &mut self,
        events: &[JournalEventDraft],
        mut undo: Option<&mut super::AdmissionUndo>,
    ) -> Result<(), StoreError> {
        for event in events {
            let seq = self
                .frontier
                .checked_add(1)
                .ok_or(StoreError::StoreCorrupt)?;
            self.apply_payload_with_undo(event.payload.clone(), seq, undo.as_deref_mut())?;
        }
        Ok(())
    }
}

pub(crate) fn selected_need_row(
    need: RecallNeed,
    seq: u64,
    generation: u64,
) -> Result<ObjectRow, StoreError> {
    let id = need.recall_need_id;
    let mut row = need_row(need, seq, generation)?;
    // Adapt the finite read, not the persisted runtime row.
    row.object_id = Some(id.to_string());
    Ok(row)
}

fn need_row(
    need: RecallNeed,
    source_event_seq: u64,
    generation: u64,
) -> Result<ObjectRow, StoreError> {
    Ok(ObjectRow {
        row_id: format!("runtime:recall_need:{}", need.recall_need_id),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Runtime),
        object_family: None,
        object_kind: Some(RECALL_NEED_KIND.into()),
        object_id: None,
        current_revision_id: Some(need.revision_id.to_string()),
        lifecycle: Some(
            if need.obligation_state == RecallObligationState::Active {
                "active"
            } else {
                "inactive"
            }
            .into(),
        ),
        epistemic: Some("runtime_ledger".into()),
        authority: Some("none".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: need.repository_id.map(|value| value.to_string()),
        worktree_id: need.worktree_id.map(|value| value.to_string()),
        task_id: Some(need.task_id.to_string()),
        workstream_id: Some(need.workstream_id.to_string()),
        session_id: Some(need.session_id.clone()),
        payload_json: Some(
            JournalPayload::RecallLedgerRecorded(Box::new(RecallLedgerEvent::NeedRecorded {
                need: Box::new(need),
            }))
            .canonical_json()?
            .into(),
        ),
        source_event_seq,
        projection_generation: generation,
    })
}

fn same_need_identity(current: &RecallNeed, next: &RecallNeed) -> bool {
    current.recall_need_id == next.recall_need_id
        && current.session_id == next.session_id
        && current.execution_lane_id == next.execution_lane_id
        && current.task_id == next.task_id
        && current.workstream_id == next.workstream_id
        && current.episode_revision_id == next.episode_revision_id
        && current.repository_id == next.repository_id
        && current.worktree_id == next.worktree_id
        && current.boundary_event_ref == next.boundary_event_ref
        && current.created_at_us == next.created_at_us
        && current.obligation_expires_at_us == next.obligation_expires_at_us
}

fn same_delivery_and_agent_axes(current: &RecallNeed, next: &RecallNeed) -> bool {
    current.delivery_state == next.delivery_state
        && current.agent_response == next.agent_response
        && current.active_presentation_attempt_id == next.active_presentation_attempt_id
        && current.active_retrieval_request_id == next.active_retrieval_request_id
}

fn legal_obligation_successor(current: &RecallNeed, next: &RecallNeed) -> bool {
    if current.obligation_state != RecallObligationState::Active {
        return false;
    }
    if next.obligation_state == RecallObligationState::Active {
        let mutable_plan = matches!(
            current.delivery_state,
            RecallDeliveryState::Detected
                | RecallDeliveryState::Scheduled
                | RecallDeliveryState::FailedPreEmit
        ) && (current.recall_need_hash != next.recall_need_hash
            || current.recall_plan_fingerprint != next.recall_plan_fingerprint)
            && current.presentation_expires_at_us == next.presentation_expires_at_us;
        let rearm = matches!(
            current.delivery_state,
            RecallDeliveryState::Detected
                | RecallDeliveryState::Scheduled
                | RecallDeliveryState::FailedPreEmit
        ) && current.active_presentation_attempt_id.is_none()
            && current.recall_need_hash == next.recall_need_hash
            && current.recall_plan_fingerprint == next.recall_plan_fingerprint
            && current.trigger_family == next.trigger_family
            && current.source_revision_ids == next.source_revision_ids
            && current.matched_contract_ids == next.matched_contract_ids
            && current.trigger_state == next.trigger_state
            && current.source_watermark == next.source_watermark
            && current.recall_plan == next.recall_plan
            && next.presentation_expires_at_us > current.presentation_expires_at_us;
        mutable_plan || rearm
    } else {
        current.recall_need_hash == next.recall_need_hash
            && current.presentation_expires_at_us == next.presentation_expires_at_us
            && current.recall_plan_fingerprint == next.recall_plan_fingerprint
            && current.trigger_family == next.trigger_family
            && current.source_revision_ids == next.source_revision_ids
            && current.matched_contract_ids == next.matched_contract_ids
            && current.trigger_state == next.trigger_state
            && current.source_watermark == next.source_watermark
            && current.recall_plan == next.recall_plan
    }
}

pub fn need(row: &ObjectRow) -> Result<Option<RecallNeed>, StoreError> {
    if row.object_kind.as_deref() != Some(RECALL_NEED_KIND) {
        return Ok(None);
    }
    let payload_json = row
        .payload_json
        .as_deref()
        .ok_or(StoreError::StoreCorrupt)?;
    let payload: JournalPayload =
        serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
    if payload.canonical_json()? != payload_json {
        return Err(StoreError::StoreCorrupt);
    }
    let JournalPayload::RecallLedgerRecorded(event) = payload else {
        return Err(StoreError::StoreCorrupt);
    };
    let RecallLedgerEvent::NeedRecorded { need } = *event else {
        return Err(StoreError::StoreCorrupt);
    };
    if !need.validate() {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(Some(*need))
}

#[cfg(test)]
mod tests {
    use evertrace_domain::{
        ids::{ExecutionLaneId, PresentationAttemptId, RecallNeedId, TaskId, WorkstreamId},
        recall::{
            RecallAgentResponse, RecallDeliveryState, RecallLedgerEvent, RecallNeed,
            RecallObligationState, RecallPlan, RecallPresentationAttempt, RecallRetrievalOutcome,
            RecallTriggerState, RetrievalOutcomeState, TriggerFamily,
        },
        revision::RevisionId,
        work::{CheckpointVerifierState, PhaseKind},
    };

    use super::*;

    fn need() -> RecallNeed {
        let source = RevisionId::new_v7();
        RecallNeed {
            recall_need_id: RecallNeedId::new_v7(),
            revision_id: RevisionId::new_v7(),
            parent_revision_id: None,
            recall_need_hash: [0; 32],
            trigger_family: TriggerFamily::ExplicitOrRecovery,
            source_revision_ids: vec![source],
            matched_contract_ids: Vec::new(),
            session_id: "session-s22".into(),
            execution_lane_id: ExecutionLaneId::new_v7(),
            task_id: TaskId::new_v7(),
            workstream_id: WorkstreamId::new_v7(),
            episode_revision_id: source,
            repository_id: None,
            worktree_id: None,
            boundary_event_ref: "boundary:s22".into(),
            trigger_state: RecallTriggerState {
                phase_kind: PhaseKind::Deliver,
                verifier_state: CheckpointVerifierState::Passed,
                attempt_ids: Vec::new(),
                worktree_snapshot_id: None,
                binding_revision_id: None,
                scope_effect_refs: Vec::new(),
            },
            source_watermark: 1,
            recall_plan_fingerprint: [0; 32],
            recall_plan: RecallPlan {
                reason: "explicit_or_recovery".into(),
                normative_constraint_refs: Vec::new(),
                relevant_episode_revision: Some(source),
                applicable_procedure_revision: None,
                open_loops: vec!["loop:s22".into()],
                stale_delivered_objects: Vec::new(),
                supporting_evidence_refs: Vec::new(),
            },
            delivery_state: RecallDeliveryState::Detected,
            agent_response: RecallAgentResponse::NotRetrieved,
            obligation_state: RecallObligationState::Active,
            created_at_us: 1,
            presentation_expires_at_us: 10,
            obligation_expires_at_us: None,
            active_presentation_attempt_id: None,
            active_retrieval_request_id: None,
        }
        .seal()
        .unwrap()
    }

    #[test]
    fn presentation_and_retrieval_axes_are_immutable_and_rebuildable() {
        let need = need();
        let need_id = need.recall_need_id;
        let need_hash = need.recall_need_hash;
        let attempt_id = PresentationAttemptId::new_v7();
        let mut state = RecallLedgerState::default();
        state
            .apply(
                RecallLedgerEvent::NeedRecorded {
                    need: Box::new(need),
                },
                1,
            )
            .unwrap();
        assert!(
            state
                .apply(
                    RecallLedgerEvent::PresentationAttempt {
                        attempt: RecallPresentationAttempt {
                            presentation_attempt_id: attempt_id,
                            recall_need_id: need_id,
                            recall_need_hash: need_hash,
                            boundary_event_ref: "boundary:other".into(),
                            state: PresentationAttemptState::ClaimedForBoundary,
                            occurred_at_us: 2,
                        },
                    },
                    2,
                )
                .is_err()
        );
        state
            .apply(
                RecallLedgerEvent::PresentationAttempt {
                    attempt: RecallPresentationAttempt {
                        presentation_attempt_id: attempt_id,
                        recall_need_id: need_id,
                        recall_need_hash: need_hash,
                        boundary_event_ref: "boundary:s22".into(),
                        state: PresentationAttemptState::ClaimedForBoundary,
                        occurred_at_us: 2,
                    },
                },
                2,
            )
            .unwrap();
        state
            .apply(
                RecallLedgerEvent::PresentationAttempt {
                    attempt: RecallPresentationAttempt {
                        presentation_attempt_id: attempt_id,
                        recall_need_id: need_id,
                        recall_need_hash: need_hash,
                        boundary_event_ref: "boundary:s22".into(),
                        state: PresentationAttemptState::Emitted,
                        occurred_at_us: 3,
                    },
                },
                3,
            )
            .unwrap();
        let retrieval = RecallRetrievalOutcome {
            request_id: "request:s22".into(),
            recall_need_id: need_id,
            recall_need_hash: need_hash,
            state: RetrievalOutcomeState::Claimed,
            occurred_at_us: 4,
        };
        state
            .apply(
                RecallLedgerEvent::RetrievalOutcome {
                    outcome: retrieval.clone(),
                },
                4,
            )
            .unwrap();
        assert!(
            state
                .apply(
                    RecallLedgerEvent::RetrievalOutcome { outcome: retrieval },
                    5,
                )
                .is_err()
        );
        let rows = state.rows(1).unwrap();
        rows[0].validate().unwrap();
        let restored = super::need(&rows[0]).unwrap().unwrap();
        assert_eq!(restored.delivery_state, RecallDeliveryState::Emitted);
        assert_eq!(
            restored.agent_response,
            RecallAgentResponse::RetrievalClaimed
        );
    }

    #[test]
    fn need_successors_freeze_identity_axes_and_terminal_state_but_failed_emit_can_retry() {
        let initial = need();
        let mut state = RecallLedgerState::default();
        state
            .apply(
                RecallLedgerEvent::NeedRecorded {
                    need: Box::new(initial.clone()),
                },
                1,
            )
            .unwrap();
        let first = PresentationAttemptId::new_v7();
        for (seq, attempt_id, attempt_state) in [
            (2, first, PresentationAttemptState::ClaimedForBoundary),
            (3, first, PresentationAttemptState::FailedPreEmit),
            (
                4,
                PresentationAttemptId::new_v7(),
                PresentationAttemptState::ClaimedForBoundary,
            ),
        ] {
            state
                .apply(
                    RecallLedgerEvent::PresentationAttempt {
                        attempt: RecallPresentationAttempt {
                            presentation_attempt_id: attempt_id,
                            recall_need_id: initial.recall_need_id,
                            recall_need_hash: initial.recall_need_hash,
                            boundary_event_ref: initial.boundary_event_ref.clone(),
                            state: attempt_state,
                            occurred_at_us: seq,
                        },
                    },
                    u64::try_from(seq).unwrap(),
                )
                .unwrap();
            if attempt_state == PresentationAttemptState::FailedPreEmit {
                let rows = state.clone().rows(1).unwrap();
                rows[0].validate().unwrap();
                let failed = super::need(&rows[0]).unwrap().unwrap();
                assert_eq!(failed.delivery_state, RecallDeliveryState::FailedPreEmit);
                assert_eq!(failed.active_presentation_attempt_id, None);
                let mut restored = RecallLedgerState::default();
                restored.restore(&rows[0], failed).unwrap();
                assert!(
                    state
                        .apply(
                            RecallLedgerEvent::PresentationAttempt {
                                attempt: RecallPresentationAttempt {
                                    presentation_attempt_id: first,
                                    recall_need_id: initial.recall_need_id,
                                    recall_need_hash: initial.recall_need_hash,
                                    boundary_event_ref: initial.boundary_event_ref.clone(),
                                    state: PresentationAttemptState::ClaimedForBoundary,
                                    occurred_at_us: seq,
                                },
                            },
                            u64::try_from(seq).unwrap(),
                        )
                        .is_err()
                );
            }
        }
        assert_eq!(
            state.values().next().unwrap().delivery_state,
            RecallDeliveryState::ClaimedForBoundary
        );

        let mut forged = state.values().next().unwrap().clone();
        forged.parent_revision_id = Some(forged.revision_id);
        forged.revision_id = RevisionId::new_v7();
        forged.session_id = "session:forged".into();
        let forged = forged.seal().unwrap();
        assert!(
            state
                .apply(
                    RecallLedgerEvent::NeedRecorded {
                        need: Box::new(forged),
                    },
                    5,
                )
                .is_err()
        );

        let mut terminal_state = RecallLedgerState::default();
        terminal_state
            .apply(
                RecallLedgerEvent::NeedRecorded {
                    need: Box::new(initial),
                },
                1,
            )
            .unwrap();
        let mut terminal = terminal_state.values().next().unwrap().clone();
        terminal.parent_revision_id = Some(terminal.revision_id);
        terminal.revision_id = RevisionId::new_v7();
        terminal.obligation_state = RecallObligationState::Canceled;
        let terminal = terminal.seal().unwrap();
        terminal_state
            .apply(
                RecallLedgerEvent::NeedRecorded {
                    need: Box::new(terminal),
                },
                2,
            )
            .unwrap();
        let mut resurrection = terminal_state.values().next().unwrap().clone();
        resurrection.parent_revision_id = Some(resurrection.revision_id);
        resurrection.revision_id = RevisionId::new_v7();
        resurrection.obligation_state = RecallObligationState::Active;
        let resurrection = resurrection.seal().unwrap();
        assert!(
            terminal_state
                .apply(
                    RecallLedgerEvent::NeedRecorded {
                        need: Box::new(resurrection),
                    },
                    3,
                )
                .is_err()
        );
    }

    #[test]
    fn an_unclaimed_active_need_allows_one_monotonic_expiry_rearm() {
        let initial = need();
        let mut state = RecallLedgerState::default();
        state
            .apply(
                RecallLedgerEvent::NeedRecorded {
                    need: Box::new(initial.clone()),
                },
                1,
            )
            .unwrap();
        let mut rearmed = initial.clone();
        rearmed.revision_id = RevisionId::new_v7();
        rearmed.parent_revision_id = Some(initial.revision_id);
        rearmed.presentation_expires_at_us += 10;
        let rearmed = rearmed.seal().unwrap();
        state
            .apply(
                RecallLedgerEvent::NeedRecorded {
                    need: Box::new(rearmed.clone()),
                },
                2,
            )
            .unwrap();
        let mut unchanged = rearmed.clone();
        unchanged.revision_id = RevisionId::new_v7();
        unchanged.parent_revision_id = Some(rearmed.revision_id);
        let unchanged = unchanged.seal().unwrap();
        assert!(
            state
                .apply(
                    RecallLedgerEvent::NeedRecorded {
                        need: Box::new(unchanged),
                    },
                    3,
                )
                .is_err()
        );
    }

    #[test]
    fn claimed_current_object_restores_the_minimum_attempt_fence_for_outcome_delta() {
        let initial = need();
        let attempt_id = PresentationAttemptId::new_v7();
        let claim = RecallLedgerEvent::PresentationAttempt {
            attempt: RecallPresentationAttempt {
                presentation_attempt_id: attempt_id,
                recall_need_id: initial.recall_need_id,
                recall_need_hash: initial.recall_need_hash,
                boundary_event_ref: initial.boundary_event_ref.clone(),
                state: PresentationAttemptState::ClaimedForBoundary,
                occurred_at_us: 2,
            },
        };
        let mut uninterrupted = RecallLedgerState::default();
        uninterrupted
            .apply(
                RecallLedgerEvent::NeedRecorded {
                    need: Box::new(initial),
                },
                1,
            )
            .unwrap();
        uninterrupted.apply(claim, 2).unwrap();
        let row = uninterrupted.clone().rows(1).unwrap().remove(0);
        let current = super::need(&row).unwrap().unwrap();
        let mut restored = RecallLedgerState::default();
        restored.restore(&row, current).unwrap();
        let outcome = RecallLedgerEvent::PresentationAttempt {
            attempt: RecallPresentationAttempt {
                presentation_attempt_id: attempt_id,
                recall_need_id: row
                    .row_id
                    .strip_prefix("runtime:recall_need:")
                    .unwrap()
                    .parse()
                    .unwrap(),
                recall_need_hash: super::need(&row).unwrap().unwrap().recall_need_hash,
                boundary_event_ref: super::need(&row).unwrap().unwrap().boundary_event_ref,
                state: PresentationAttemptState::Emitted,
                occurred_at_us: 3,
            },
        };
        uninterrupted.apply(outcome.clone(), 3).unwrap();
        restored.apply(outcome, 3).unwrap();
        assert_eq!(restored.rows(1).unwrap(), uninterrupted.rows(1).unwrap());
    }
}
