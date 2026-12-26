package procedure

import (
	"context"
	"encoding/json"
	"slices"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// ClassifyNegativeFact classifies an observed negative outcome for a procedure usage
// matching evertrace-domain/src/procedure/usage.rs:277-354.
func ClassifyNegativeFact(
	usage model.ProcedureUsageRevision,
	attempt AttemptRecord,
	evidenceRefs []string,
	results []ResultEvidenceRecord,
) (model.ProcedureNegativeFact, bool) {
	if len(evidenceRefs) == 0 || len(results) == 0 {
		return "", false
	}
	hasVerification := false
	hasOutcome := false
	for _, ref := range evidenceRefs {
		inVer := slices.Contains(attempt.ParentVerificationRefs, ref)
		inOut := slices.Contains(attempt.OutcomeRefs, ref)
		if !inVer && !inOut {
			return "", false
		}
		if inVer {
			hasVerification = true
		}
		if inOut {
			hasOutcome = true
		}
	}
	if !hasOutcome {
		return "", false
	}

	// 1. ReplayInvariantViolation -> ConfirmedHarm (ONLY when every result has DeterministicReparseMismatch)
	if attempt.Verification == model.VerifierFailed && hasVerification {
		allMismatch := true
		for _, res := range results {
			if res.Failure == nil || !res.Failure.IsDeterministicReparseMismatch() {
				allMismatch = false
				break
			}
		}
		if allMismatch {
			return model.NegativeFactReplayInvariantViolation, true
		}
	}

	// 2. Ineffective: passed attempt, outcome_supported != True, all results passed without failure
	if attempt.Verification == model.VerifierPassed && usage.OutcomeSupported != model.ProcTruthTrue {
		allPassed := true
		for _, res := range results {
			if res.Failure != nil || res.VerifierReceipt == nil || res.VerifierReceipt.Status != VerifierStatusPassed {
				allPassed = false
				break
			}
		}
		if allPassed {
			return model.NegativeFactIneffective, true
		}
	}

	// 3. AdoptedAttemptFailed: non-interrupted failed attempt with failure_signature
	if attempt.Verification == model.VerifierFailed &&
		attempt.ExecutionStatus != ExecInterrupted &&
		attempt.FailureSignature != nil &&
		hasVerification {
		allValid := true
		for _, res := range results {
			if res.Failure != nil {
				allValid = false
				break
			}
			if res.VerifierReceipt == nil || res.VerifierReceipt.Status != VerifierStatusPassed {
				continue
			}
			// A passed reparse establishes the measurement, not the target verdict.
			ref := res.RevisionID.String()
			if !(len(results) == 1 &&
				usage.Stage == model.UsageStageCompletion &&
				len(usage.VerificationOperationRefs) > 0 &&
				res.ResultScope == ResultScopeComplete &&
				res.Completeness == model.CaptureCompletenessComplete &&
				slices.Contains(usage.EvidenceRefs, ref) &&
				slices.Contains(attempt.ParentVerificationRefs, ref) &&
				slices.Contains(attempt.OutcomeRefs, ref)) {
				allValid = false
				break
			}
		}
		if allValid {
			return model.NegativeFactAdoptedAttemptFailed, true
		}
	}

	return "", false
}

// CanConfirmReviewedHarm reports whether a procedure state event permits ConfirmHarm review adjudication.
func CanConfirmReviewedHarm(ev model.ProcedureStateEvent) bool {
	return ev.ToState == model.ProcedureReviewHold ||
		(ev.ToState == model.ProcedureSuspended && ev.Reason == model.ProcReasonManual)
}

// IsUnresolvedUnboundedHarm reports whether negative evidence represents an active
// non-localized harm that still blocks lifting a ReviewHold.
func IsUnresolvedUnboundedHarm(neg model.ProcedureNegativeEvidence, status model.ProcedureNegativeReviewStatus) bool {
	return neg.LocalContext == nil &&
		neg.Level != model.ProcNegativeIneffective &&
		(status == model.ProcNegReviewPending || status == model.ProcNegReviewUpheld)
}

// RecordNegativeRequest submits post-exposure result evidence for negative classification.
type RecordNegativeRequest struct {
	ProcedureUsageID  model.ProcedureUsageID
	SessionID         string
	ResultRevisionIDs []model.RevisionID
	NowUS             int64
}

// RecordNegativeResult describes the recorded negative evidence and any FSM state event.
type RecordNegativeResult struct {
	NoDelta    bool
	Negative   *model.ProcedureNegativeEvidence
	Review     *ProcedureNegativeReviewEvent
	StateEvent *model.ProcedureStateEvent
}

// RecordNegative performs 4-way harm classification, persists negative evidence and
// initial Pending review event, and triggers:
//   - ConfirmedHarm -> immediate Suspended(ConfirmedHarm)
//   - SuspectedHarm(CrossContextRepeated | ContextUnbounded) -> immediate ReviewHold(SuspectedHarm)
//   - SuspectedHarm(ResolvedLocalized) -> localized quarantine ONLY (no global ReviewHold)
//   - Ineffective -> no publication state transition
func (s *Service) RecordNegative(ctx context.Context, req RecordNegativeRequest) (RecordNegativeResult, error) {
	if s.store == nil || len(req.ResultRevisionIDs) == 0 || req.SessionID == "" {
		return RecordNegativeResult{}, ErrInvalidInput
	}
	resRevIDs := slices.Clone(req.ResultRevisionIDs)
	slices.Sort(resRevIDs)
	resRevIDs = slices.Compact(resRevIDs)
	resRefs := make([]string, len(resRevIDs))
	for i, id := range resRevIDs {
		resRefs[i] = id.String()
	}

	now := s.nowUS(req.NowUS)
	var out RecordNegativeResult

	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		usage, err := loadCurrentProcedureUsage(tx.ReadTx, req.ProcedureUsageID.String())
		if err != nil {
			return err
		}
		if usage.ActionAligned != model.ProcTruthTrue {
			return ErrInvalidInput
		}

		// Idempotent NoDelta if exact (usage_id, evidence_refs) already recorded.
		existingNegs, err := loadNegativesByProcRev(tx.ReadTx, usage.ProcedureRevisionID.String())
		if err != nil {
			return err
		}
		for _, row := range existingNegs {
			var prev model.ProcedureNegativeEvidence
			if err := json.Unmarshal([]byte(row.PayloadJSON), &prev); err != nil {
				return ErrStoreCorrupt
			}
			if prev.ProcedureUsageID == usage.ProcedureUsageID && slices.Equal(prev.EvidenceRefs, resRefs) {
				out = RecordNegativeResult{NoDelta: true}
				return nil
			}
		}

		exposureWM, _, err := loadUsageReturnBoundary(tx.ReadTx, usage.ProcedureUsageID.String())
		if err != nil {
			return err
		}
		if exposureWM == 0 {
			exposureWM = usage.SourceWatermark
		}

		results := make([]ResultEvidenceRecord, 0, len(resRevIDs))
		for _, id := range resRevIDs {
			res, seq, err := loadResultByRevision(tx.ReadTx, id.String())
			if err != nil {
				return ErrInvalidInput
			}
			if seq <= exposureWM {
				return ErrInvalidInput
			}
			if !slices.Contains(usage.AttemptIDs, res.AttemptID) {
				return ErrInvalidInput
			}
			results = append(results, res)
		}

		if len(usage.AttemptIDs) != 1 {
			return ErrInvalidInput
		}
		attempt, err := loadCurrentAttempt(tx.ReadTx, usage.AttemptIDs[0].String())
		if err != nil || !AcceptsAdoptedAttempt(*usage, attempt) {
			return ErrInvalidInput
		}

		fact, ok := ClassifyNegativeFact(*usage, attempt, resRefs, results)
		if !ok {
			out = RecordNegativeResult{NoDelta: true}
			return nil
		}

		procRow, err := loadProcedureByRevision(tx.ReadTx, usage.ProcedureRevisionID.String())
		if err != nil {
			return err
		}
		var procRev model.ProcedureRevision
		if err := json.Unmarshal([]byte(procRow.PayloadJSON), &procRev); err != nil {
			return ErrStoreCorrupt
		}

		// Localizability check: resolved correlation AND applicability_expr ONLY references {Phase, FailureSignature}.
		fields := procRev.Draft.ApplicabilityExpr.ReferencedFields()
		fieldsLocalizable := true
		for _, f := range fields {
			if f != model.FieldPhase && f != model.FieldFailureSignature {
				fieldsLocalizable = false
				break
			}
		}
		refsSig := slices.Contains(fields, model.FieldFailureSignature)
		localizable := usage.CorrelationState == model.ProcCorrelationResolved &&
			fieldsLocalizable &&
			(!refsSig || usage.LocalContext.FailureSignature != nil)

		// Cross-context repeated check across strictly independent root tasks.
		tasks, err := loadCurrentTasks(tx.ReadTx)
		if err != nil {
			return err
		}
		crossContextRepeated := false
		for _, row := range existingNegs {
			status := model.ProcedureNegativeReviewStatus(row.ReviewStatus)
			if status != model.ProcNegReviewPending && status != model.ProcNegReviewUpheld {
				continue
			}
			var prior model.ProcedureNegativeEvidence
			if err := json.Unmarshal([]byte(row.PayloadJSON), &prior); err != nil {
				return ErrStoreCorrupt
			}
			if prior.Level == model.ProcNegativeSuspectedHarm &&
				prior.TaskID != usage.TaskID &&
				IndependentTaskPair(tasks, prior.TaskID, usage.TaskID) &&
				(prior.LocalContext == nil || !LocalContextCompatible(*prior.LocalContext, usage.LocalContext)) {
				crossContextRepeated = true
				break
			}
		}

		cls := model.DeriveNegativeClassification(fact, localizable, crossContextRepeated)
		observed := "deterministic_reparse_mismatch"
		if attempt.FailureSignature != nil && *attempt.FailureSignature != "" {
			observed = *attempt.FailureSignature
		}
		expected := attempt.StrategyContract.ExpectedEffect
		if expected == "" {
			expected = "expected_outcome"
		}
		confounders := codec.NonNilSlice[string]{}
		if cls.Level == model.ProcNegativeSuspectedHarm {
			confounders = codec.NonNilSlice[string]{"causal_attribution_unconfirmed"}
		}
		var localCtx *model.ProcedureLocalContext
		if cls.Localized {
			cp := usage.LocalContext
			localCtx = &cp
		}

		neg := model.ProcedureNegativeEvidence{
			NegativeEvidenceID:  model.NewProcedureNegativeEvidenceID(),
			Level:               cls.Level,
			ProcedureRevisionID: usage.ProcedureRevisionID,
			ProcedureUsageID:    usage.ProcedureUsageID,
			TaskID:              usage.TaskID,
			SessionID:           req.SessionID,
			EvidenceRefs:        codec.NonNilSlice[string](resRefs),
			ObservedEffect:      observed,
			ExpectedEffect:      expected,
			Confounders:         confounders,
			AttributionBasis:    cls.AttributionBasis,
			DecisionSource:      cls.DecisionSource,
			LocalContext:        localCtx,
			CreatedAtUS:         now,
		}
		if err := neg.Validate(); err != nil {
			return err
		}

		reviewRefs := append(slices.Clone(resRefs), usage.UsageRevisionID.String())
		slices.Sort(reviewRefs)
		reviewRefs = slices.Compact(reviewRefs)
		review := ProcedureNegativeReviewEvent{
			ReviewEventID:      model.NewRevisionID(),
			NegativeEvidenceID: neg.NegativeEvidenceID,
			ReviewGeneration:   1,
			Status:             model.ProcNegReviewPending,
			Reason:             "initial_review",
			EvidenceRefs:       codec.NonNilSlice[string](reviewRefs),
			CreatedAtUS:        now,
		}

		negJSON, err := json.Marshal(neg)
		if err != nil {
			return err
		}
		revJSON, err := json.Marshal(review)
		if err != nil {
			return err
		}
		revIDStr := review.ReviewEventID.String()
		revJSONStr := string(revJSON)
		var repoStr, wtStr *string
		if usage.LocalContext.RepositoryID != nil {
			v := usage.LocalContext.RepositoryID.String()
			repoStr = &v
		}
		if usage.LocalContext.WorktreeID != nil {
			v := usage.LocalContext.WorktreeID.String()
			wtStr = &v
		}
		if err := tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  neg.NegativeEvidenceID.String(),
			ProcedureRevisionID: neg.ProcedureRevisionID.String(),
			TaskID:              neg.TaskID.String(),
			RepositoryID:        repoStr,
			WorktreeID:          wtStr,
			Level:               string(neg.Level),
			ReviewStatus:        string(review.Status),
			LatestReviewID:      &revIDStr,
			PayloadJSON:         string(negJSON),
			LatestReviewJSON:    &revJSONStr,
		}); err != nil {
			return err
		}

		out.Negative = &neg
		out.Review = &review

		// Immediate publication effect (Localized SuspectedHarm & Ineffective cause NO global FSM change).
		var targetState *model.ProcedurePublicationState
		var targetReason model.ProcedureStateReason
		switch {
		case cls.Level == model.ProcNegativeConfirmedHarm:
			st := model.ProcedureSuspended
			targetState = &st
			targetReason = model.ProcReasonConfirmedHarm
		case cls.Level == model.ProcNegativeSuspectedHarm && cls.AttributionBasis != model.AttributionResolvedLocalized:
			st := model.ProcedureReviewHold
			targetState = &st
			targetReason = model.ProcReasonSuspectedHarm
		}

		if targetState != nil {
			curState := model.ProcedurePublicationState(procRow.PublicationState)
			curStateEv, hasStateEv, err := loadCurrentProcedureStateEvent(tx.ReadTx, procRow.RevisionID)
			if err != nil {
				return err
			}
			canConfirm := hasStateEv && CanConfirmReviewedHarm(curStateEv)
			if curState == model.ProcedureActiveProbationary ||
				curState == model.ProcedureActiveStable ||
				(*targetState == model.ProcedureSuspended && canConfirm) {
				from := curState
				var resume *model.ProcedurePublicationState
				if *targetState == model.ProcedureReviewHold {
					r := curState
					resume = &r
				}
				stateEv := model.ProcedureStateEvent{
					StateEventID:        model.NewRevisionID(),
					ProcedureRevisionID: usage.ProcedureRevisionID,
					FromState:           &from,
					ToState:             *targetState,
					Reason:              targetReason,
					ResumeState:         resume,
					EvidenceRefs:        codec.NonNilSlice[string]{neg.NegativeEvidenceID.String()},
					CreatedAtUS:         now,
				}
				if err := stateEv.Validate(); err != nil {
					return err
				}
				if err := persistProcedureStateEventTx(tx, procRow, stateEv); err != nil {
					return err
				}
				out.StateEvent = &stateEv
			}
		}
		return nil
	})
	return out, err
}

// --- Negative Review Selection & Adjudication ---

type NegativeReviewDecision string

const (
	ReviewDecisionResolveAsIneffective NegativeReviewDecision = "resolve_as_ineffective"
	ReviewDecisionDismissAttribution   NegativeReviewDecision = "dismiss_attribution"
	ReviewDecisionConfirmHarm          NegativeReviewDecision = "confirm_harm"
	ReviewDecisionSuccessorSuperseded  NegativeReviewDecision = "successor_superseded"
	ReviewDecisionRequestRevision      NegativeReviewDecision = "request_revision"
)

type NegativeReviewSelection struct {
	ReviewRevisionID   model.RevisionID
	ReviewStatus       model.ProcedureNegativeReviewStatus
	AvailableDecisions []NegativeReviewDecision
	ReplayResultIDs    []model.RevisionID
}

// SelectNegativeReview inspects post-negative/post-review current result heads
// (result_seq > max(negative_seq, review_seq), cap 64) and fails closed on mixed replays.
func (s *Service) SelectNegativeReview(ctx context.Context, negID model.ProcedureNegativeEvidenceID) (NegativeReviewSelection, error) {
	if s.store == nil {
		return NegativeReviewSelection{}, ErrInvalidInput
	}
	var sel NegativeReviewSelection
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		negRow, neg, review, err := loadNegativeWithReview(rx, negID.String())
		if err != nil {
			return err
		}
		sel = NegativeReviewSelection{
			ReviewRevisionID: review.ReviewEventID,
			ReviewStatus:     review.Status,
		}
		if review.Status != model.ProcNegReviewPending {
			return nil
		}
		usage, err := loadCurrentProcedureUsage(rx, neg.ProcedureUsageID.String())
		if err != nil {
			return err
		}
		if neg.Validate() != nil || usage.ProcedureRevisionID != neg.ProcedureRevisionID || usage.TaskID != neg.TaskID {
			return ErrInvalidInput
		}

		proofAfter := uint64(negRow.UpdatedSeq)
		postResults, err := loadCurrentResultsForAttemptsAfter(rx, usage.AttemptIDs, proofAfter, MaxCandidates+1)
		if err != nil {
			return err
		}

		var available []NegativeReviewDecision
		if neg.Level == model.ProcNegativeIneffective && isIneffectiveProofValid(rx, neg, *usage) {
			available = append(available, ReviewDecisionResolveAsIneffective)
		}
		if neg.Level == model.ProcNegativeSuspectedHarm && uniformPassed(postResults) {
			available = append(available, ReviewDecisionDismissAttribution)
		}
		canConfirm := false
		if stateEv, ok, err := loadCurrentProcedureStateEvent(rx, neg.ProcedureRevisionID.String()); err == nil && ok {
			canConfirm = CanConfirmReviewedHarm(stateEv)
		}
		if neg.Level == model.ProcNegativeSuspectedHarm && neg.LocalContext == nil && uniformMismatch(postResults) && canConfirm {
			available = append(available, ReviewDecisionConfirmHarm)
		}
		if procRow, err := loadProcedureByRevision(rx, neg.ProcedureRevisionID.String()); err == nil &&
			procRow.IsCurrent && hasValidNegativeResultRevs(rx, neg, *usage) {
			available = append(available, ReviewDecisionRequestRevision)
		}

		sel.AvailableDecisions = available
		for _, r := range postResults {
			sel.ReplayResultIDs = append(sel.ReplayResultIDs, r.RevisionID)
		}
		return nil
	})
	return sel, err
}

// ReviewNegativeRequest adjudicates a pending ProcedureNegativeEvidence record.
type ReviewNegativeRequest struct {
	NegativeEvidenceID model.ProcedureNegativeEvidenceID
	Decision           NegativeReviewDecision
	ResultRevisionIDs  []model.RevisionID
	SuccessorUsageID   *model.ProcedureUsageID
	NowUS              int64
}

// ReviewNegativeResult returns the committed review event and any state transition event.
type ReviewNegativeResult struct {
	Review     ProcedureNegativeReviewEvent
	StateEvent *model.ProcedureStateEvent
}

// ReviewNegative adjudicates a pending negative review with strict replay proof checks:
//   - ResolveAsIneffective -> Dismissed
//   - DismissAttribution -> Dismissed (uniform Complete+Passed replay; lifts non-global ReviewHold -> ActiveProbationary)
//   - ConfirmHarm -> Upheld + Suspended(ConfirmedHarm) (non-localized + uniform DeterministicReparseMismatch)
//   - SuccessorSuperseded -> Superseded (child procedure's OutcomeSupported passed usage in compatible context)
func (s *Service) ReviewNegative(ctx context.Context, req ReviewNegativeRequest) (ReviewNegativeResult, error) {
	if s.store == nil || len(req.ResultRevisionIDs) == 0 {
		return ReviewNegativeResult{}, ErrInvalidInput
	}
	if req.Decision == ReviewDecisionRequestRevision {
		return ReviewNegativeResult{}, ErrUnsupportedTarget
	}
	resRevIDs := slices.Clone(req.ResultRevisionIDs)
	slices.Sort(resRevIDs)
	resRevIDs = slices.Compact(resRevIDs)
	now := s.nowUS(req.NowUS)

	var out ReviewNegativeResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		negRow, neg, curReview, err := loadNegativeWithReview(tx.ReadTx, req.NegativeEvidenceID.String())
		if err != nil {
			return err
		}
		if curReview.Status != model.ProcNegReviewPending || now < curReview.CreatedAtUS {
			return ErrInvalidInput
		}
		usage, err := loadCurrentProcedureUsage(tx.ReadTx, neg.ProcedureUsageID.String())
		if err != nil {
			return err
		}
		proofUsage := usage
		if req.SuccessorUsageID != nil {
			u, err := loadCurrentProcedureUsage(tx.ReadTx, req.SuccessorUsageID.String())
			if err != nil {
				return ErrInvalidInput
			}
			proofUsage = u
		}

		proofAfter := uint64(negRow.UpdatedSeq)
		results := make([]ResultEvidenceRecord, 0, len(resRevIDs))
		for _, id := range resRevIDs {
			res, seq, err := loadResultByRevision(tx.ReadTx, id.String())
			if err != nil {
				return ErrInvalidInput
			}
			if req.Decision != ReviewDecisionResolveAsIneffective && seq <= proofAfter {
				return ErrInvalidInput
			}
			if !slices.Contains(proofUsage.AttemptIDs, res.AttemptID) {
				return ErrInvalidInput
			}
			results = append(results, res)
		}

		var targetStatus model.ProcedureNegativeReviewStatus
		var reason string
		switch req.Decision {
		case ReviewDecisionResolveAsIneffective:
			if neg.Level != model.ProcNegativeIneffective || !isIneffectiveProofValid(tx.ReadTx, neg, *usage) {
				return ErrInvalidInput
			}
			refStrs := make([]string, len(resRevIDs))
			for i, id := range resRevIDs {
				refStrs[i] = id.String()
			}
			if !slices.Equal(refStrs, neg.EvidenceRefs) {
				return ErrInvalidInput
			}
			targetStatus = model.ProcNegReviewDismissed
			reason = "resolve_as_ineffective"

		case ReviewDecisionDismissAttribution:
			if neg.Level != model.ProcNegativeSuspectedHarm || !uniformPassed(results) {
				return ErrInvalidInput
			}
			targetStatus = model.ProcNegReviewDismissed
			reason = "dismiss_attribution"

		case ReviewDecisionConfirmHarm:
			if neg.Level != model.ProcNegativeSuspectedHarm || neg.LocalContext != nil || !uniformMismatch(results) {
				return ErrInvalidInput
			}
			stateEv, ok, err := loadCurrentProcedureStateEvent(tx.ReadTx, neg.ProcedureRevisionID.String())
			if err != nil || !ok || !CanConfirmReviewedHarm(stateEv) {
				return ErrInvalidInput
			}
			targetStatus = model.ProcNegReviewUpheld
			reason = "confirm_harm"

		case ReviewDecisionSuccessorSuperseded:
			if req.SuccessorUsageID == nil || proofUsage.ProcedureUsageID == usage.ProcedureUsageID {
				return ErrInvalidInput
			}
			oldProcRow, err := loadProcedureByRevision(tx.ReadTx, neg.ProcedureRevisionID.String())
			if err != nil {
				return ErrInvalidInput
			}
			succProcRow, err := loadProcedureByRevision(tx.ReadTx, proofUsage.ProcedureRevisionID.String())
			if err != nil {
				return ErrInvalidInput
			}
			var oldRev, succRev model.ProcedureRevision
			if json.Unmarshal([]byte(oldProcRow.PayloadJSON), &oldRev) != nil ||
				json.Unmarshal([]byte(succProcRow.PayloadJSON), &succRev) != nil {
				return ErrStoreCorrupt
			}
			if proofUsage.OutcomeSupported != model.ProcTruthTrue ||
				!LocalContextCompatible(proofUsage.LocalContext, usage.LocalContext) ||
				succRev.ProcedureID != oldRev.ProcedureID ||
				succRev.ParentRevisionID == nil || *succRev.ParentRevisionID != oldRev.RevisionID {
				return ErrInvalidInput
			}
			for _, id := range resRevIDs {
				if !slices.Contains(proofUsage.EvidenceRefs, id.String()) {
					return ErrInvalidInput
				}
			}
			for _, res := range results {
				if res.Failure != nil || res.VerifierReceipt == nil || res.VerifierReceipt.Status != VerifierStatusPassed {
					return ErrInvalidInput
				}
			}
			targetStatus = model.ProcNegReviewSuperseded
			reason = "successor_replay_fixed"

		default:
			return ErrInvalidInput
		}

		predID := curReview.ReviewEventID
		evRefs := make(codec.NonNilSlice[string], len(resRevIDs))
		for i, id := range resRevIDs {
			evRefs[i] = id.String()
		}
		var succUsageRev *model.RevisionID
		if req.SuccessorUsageID != nil {
			id := proofUsage.UsageRevisionID
			succUsageRev = &id
		}
		nextReview := ProcedureNegativeReviewEvent{
			ReviewEventID:            model.NewRevisionID(),
			NegativeEvidenceID:       req.NegativeEvidenceID,
			PredecessorReviewEventID: &predID,
			ReviewGeneration:         curReview.ReviewGeneration + 1,
			Status:                   targetStatus,
			SuccessorUsageRevisionID: succUsageRev,
			Reason:                   reason,
			EvidenceRefs:             evRefs,
			CreatedAtUS:              now,
		}
		revJSON, err := json.Marshal(nextReview)
		if err != nil {
			return err
		}
		revIDStr := nextReview.ReviewEventID.String()
		revJSONStr := string(revJSON)

		updatedNegRow := negRow
		updatedNegRow.ReviewStatus = string(targetStatus)
		updatedNegRow.LatestReviewID = &revIDStr
		updatedNegRow.LatestReviewJSON = &revJSONStr
		updatedNegRow.UpdatedSeq = 0
		if err := tx.UpsertProcedureNegativeEvidence(updatedNegRow); err != nil {
			return err
		}
		out.Review = nextReview

		procRow, err := loadProcedureByRevision(tx.ReadTx, neg.ProcedureRevisionID.String())
		if err != nil {
			return err
		}
		isGlobal := procRow.ScopeKind == string(model.ScopeGlobal)

		if req.Decision == ReviewDecisionConfirmHarm {
			from := model.ProcedurePublicationState(procRow.PublicationState)
			stateEv := model.ProcedureStateEvent{
				StateEventID:        model.NewRevisionID(),
				ProcedureRevisionID: neg.ProcedureRevisionID,
				FromState:           &from,
				ToState:             model.ProcedureSuspended,
				Reason:              model.ProcReasonConfirmedHarm,
				ResumeState:         nil,
				EvidenceRefs:        codec.NonNilSlice[string]{neg.NegativeEvidenceID.String()},
				CreatedAtUS:         now,
			}
			if err := stateEv.Validate(); err != nil {
				return err
			}
			if err := persistProcedureStateEventTx(tx, procRow, stateEv); err != nil {
				return err
			}
			out.StateEvent = &stateEv
		} else if (req.Decision == ReviewDecisionDismissAttribution || req.Decision == ReviewDecisionSuccessorSuperseded) &&
			!isGlobal && neg.LocalContext == nil {
			curStateEv, ok, err := loadCurrentProcedureStateEvent(tx.ReadTx, neg.ProcedureRevisionID.String())
			if err != nil {
				return err
			}
			if ok && curStateEv.ToState == model.ProcedureReviewHold && curStateEv.Reason == model.ProcReasonSuspectedHarm {
				otherUnresolved, err := hasOtherUnresolvedUnboundedHarm(tx.ReadTx, neg.ProcedureRevisionID.String(), neg.NegativeEvidenceID)
				if err != nil {
					return err
				}
				if !otherUnresolved {
					from := model.ProcedureReviewHold
					stateEv := model.ProcedureStateEvent{
						StateEventID:        model.NewRevisionID(),
						ProcedureRevisionID: neg.ProcedureRevisionID,
						FromState:           &from,
						ToState:             model.ProcedureActiveProbationary,
						Reason:              model.ProcReasonManual,
						ResumeState:         nil,
						EvidenceRefs:        codec.NonNilSlice[string]{neg.NegativeEvidenceID.String()},
						CreatedAtUS:         now,
					}
					if err := stateEv.Validate(); err != nil {
						return err
					}
					if err := persistProcedureStateEventTx(tx, procRow, stateEv); err != nil {
						return err
					}
					out.StateEvent = &stateEv
				}
			}
		}
		return nil
	})
	return out, err
}

// --- FSM Publication Transitions, ReviewHold & Rollback ---

// TransitionPublicationState validates and applies a 6-state FSM transition on revID.
func (s *Service) TransitionPublicationState(
	ctx context.Context,
	revID model.RevisionID,
	toState model.ProcedurePublicationState,
	reason model.ProcedureStateReason,
	evidenceRefs []string,
	nowUS int64,
) (model.ProcedureStateEvent, error) {
	if s.store == nil || len(evidenceRefs) == 0 {
		return model.ProcedureStateEvent{}, ErrInvalidInput
	}
	refs := slices.Clone(evidenceRefs)
	slices.Sort(refs)
	refs = slices.Compact(refs)
	now := s.nowUS(nowUS)

	var committed model.ProcedureStateEvent
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		procRow, err := loadProcedureByRevision(tx.ReadTx, revID.String())
		if err != nil {
			return err
		}
		if !procRow.IsCurrent {
			return ErrConflict
		}
		from := model.ProcedurePublicationState(procRow.PublicationState)
		var resume *model.ProcedurePublicationState
		if toState == model.ProcedureReviewHold {
			r := from
			resume = &r
		}
		ev := model.ProcedureStateEvent{
			StateEventID:        model.NewRevisionID(),
			ProcedureRevisionID: revID,
			FromState:           &from,
			ToState:             toState,
			Reason:              reason,
			ResumeState:         resume,
			EvidenceRefs:        codec.NonNilSlice[string](refs),
			CreatedAtUS:         now,
		}
		if err := ev.Validate(); err != nil {
			return err
		}
		if err := persistProcedureStateEventTx(tx, procRow, ev); err != nil {
			return err
		}
		committed = ev
		return nil
	})
	return committed, err
}

// RollbackResult returns the state event(s) emitted by RollbackProcedure.
type RollbackResult struct {
	RolledBackEvent model.ProcedureStateEvent
	RestoredEvent   *model.ProcedureStateEvent
}

// RollbackProcedure atomically transitions currentRevID -> RolledBack(ProcReasonRollback)
// and, if restoreParentRevID is provided (a prior Superseded revision of the same ProcedureID),
// restores it via Superseded -> ActiveProbationary(ProcReasonRollback) as the new current revision.
func (s *Service) RollbackProcedure(
	ctx context.Context,
	currentRevID model.RevisionID,
	restoreParentRevID *model.RevisionID,
	evidenceRefs []string,
	nowUS int64,
) (RollbackResult, error) {
	if s.store == nil || len(evidenceRefs) == 0 {
		return RollbackResult{}, ErrInvalidInput
	}
	refs := slices.Clone(evidenceRefs)
	slices.Sort(refs)
	refs = slices.Compact(refs)
	now := s.nowUS(nowUS)

	var out RollbackResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		curRow, err := loadProcedureByRevision(tx.ReadTx, currentRevID.String())
		if err != nil {
			return err
		}
		if !curRow.IsCurrent {
			return ErrConflict
		}
		from := model.ProcedurePublicationState(curRow.PublicationState)
		rbEv := model.ProcedureStateEvent{
			StateEventID:        model.NewRevisionID(),
			ProcedureRevisionID: currentRevID,
			FromState:           &from,
			ToState:             model.ProcedureRolledBack,
			Reason:              model.ProcReasonRollback,
			ResumeState:         nil,
			EvidenceRefs:        codec.NonNilSlice[string](refs),
			CreatedAtUS:         now,
		}
		if err := rbEv.Validate(); err != nil {
			return err
		}

		var restoredProc *store.Procedure
		var restoreEv model.ProcedureStateEvent
		if restoreParentRevID != nil {
			if *restoreParentRevID == currentRevID {
				return ErrInvalidInput
			}
			parentRow, err := loadProcedureByRevision(tx.ReadTx, restoreParentRevID.String())
			if err != nil {
				return err
			}
			if parentRow.ProcedureID != curRow.ProcedureID ||
				parentRow.PublicationState != string(model.ProcedureSuperseded) {
				return ErrConflict
			}
			pFrom := model.ProcedureSuperseded
			restoreEv = model.ProcedureStateEvent{
				StateEventID:        model.NewRevisionID(),
				ProcedureRevisionID: *restoreParentRevID,
				FromState:           &pFrom,
				ToState:             model.ProcedureActiveProbationary,
				Reason:              model.ProcReasonRollback,
				ResumeState:         nil,
				EvidenceRefs:        codec.NonNilSlice[string](refs),
				CreatedAtUS:         now,
			}
			if err := restoreEv.Validate(); err != nil {
				return err
			}
			rp := *parentRow
			rp.IsCurrent = true
			restoredProc = &rp
		}

		// When restoring a prior revision, mark currentRevID non-current so its
		// search_docs row transitions atomically to (historical, terminal).
		rolledBackProc := *curRow
		if restoredProc != nil {
			rolledBackProc.IsCurrent = false
		}
		if err := persistProcedureStateEventTx(tx, &rolledBackProc, rbEv); err != nil {
			return err
		}
		out.RolledBackEvent = rbEv

		if restoredProc != nil {
			if err := persistProcedureStateEventTx(tx, restoredProc, restoreEv); err != nil {
				return err
			}
			out.RestoredEvent = &restoreEv
		}
		return nil
	})
	return out, err
}

func uniformPassed(results []ResultEvidenceRecord) bool {
	if len(results) == 0 || len(results) > MaxCandidates {
		return false
	}
	for _, r := range results {
		if r.Completeness != model.CaptureCompletenessComplete ||
			r.Failure != nil ||
			r.VerifierReceipt == nil ||
			r.VerifierReceipt.Status != VerifierStatusPassed {
			return false
		}
	}
	return true
}

func uniformMismatch(results []ResultEvidenceRecord) bool {
	if len(results) == 0 || len(results) > MaxCandidates {
		return false
	}
	for _, r := range results {
		if r.Failure == nil || !r.Failure.IsDeterministicReparseMismatch() {
			return false
		}
	}
	return true
}

func hasValidNegativeResultRevs(r *store.ReadTx, neg model.ProcedureNegativeEvidence, usage model.ProcedureUsageRevision) bool {
	if len(neg.EvidenceRefs) == 0 || len(neg.EvidenceRefs) > MaxCandidates {
		return false
	}
	for _, ref := range neg.EvidenceRefs {
		if _, err := model.ParseRevisionID(ref); err != nil {
			return false
		}
		res, _, err := loadResultByRevision(r, ref)
		if err != nil || !slices.Contains(usage.AttemptIDs, res.AttemptID) {
			return false
		}
	}
	return true
}

func isIneffectiveProofValid(r *store.ReadTx, neg model.ProcedureNegativeEvidence, usage model.ProcedureUsageRevision) bool {
	if !hasValidNegativeResultRevs(r, neg, usage) || len(usage.AttemptIDs) != 1 {
		return false
	}
	att, err := loadCurrentAttempt(r, usage.AttemptIDs[0].String())
	if err != nil || !AcceptsAdoptedAttempt(usage, att) {
		return false
	}
	results := make([]ResultEvidenceRecord, 0, len(neg.EvidenceRefs))
	for _, ref := range neg.EvidenceRefs {
		res, _, err := loadResultByRevision(r, ref)
		if err != nil {
			return false
		}
		results = append(results, res)
	}
	fact, ok := ClassifyNegativeFact(usage, att, neg.EvidenceRefs, results)
	return ok && fact == model.NegativeFactIneffective
}

func hasOtherUnresolvedUnboundedHarm(r *store.ReadTx, procRevID string, excludeID model.ProcedureNegativeEvidenceID) (bool, error) {
	negs, err := loadNegativesByProcRev(r, procRevID)
	if err != nil {
		return false, err
	}
	for _, row := range negs {
		if row.NegativeEvidenceID == excludeID.String() {
			continue
		}
		var other model.ProcedureNegativeEvidence
		if err := json.Unmarshal([]byte(row.PayloadJSON), &other); err != nil {
			return false, ErrStoreCorrupt
		}
		if IsUnresolvedUnboundedHarm(other, model.ProcedureNegativeReviewStatus(row.ReviewStatus)) {
			return true, nil
		}
	}
	return false, nil
}
