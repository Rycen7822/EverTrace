package procedure

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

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

		if err := review.Validate(); err != nil {
			return err
		}

		negJSON, err := codec.MarshalCanonical(neg)
		if err != nil {
			return err
		}
		revJSON, err := codec.MarshalCanonical(review)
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

	ineffectiveProofIDs []model.RevisionID
	dismissProofIDs     []model.RevisionID
	confirmProofIDs     []model.RevisionID
	revisionProofIDs    []model.RevisionID
}

// ProofResultIDs returns the verified result_evidence revision IDs authorizing
// decision when decision is available in this selection (matching Rust
// ProcedureNegativeReviewSelection::proof).
func (sel NegativeReviewSelection) ProofResultIDs(decision NegativeReviewDecision) ([]model.RevisionID, bool) {
	var ids []model.RevisionID
	switch decision {
	case ReviewDecisionResolveAsIneffective:
		ids = sel.ineffectiveProofIDs
	case ReviewDecisionDismissAttribution:
		ids = sel.dismissProofIDs
	case ReviewDecisionConfirmHarm:
		ids = sel.confirmProofIDs
	case ReviewDecisionRequestRevision:
		ids = sel.revisionProofIDs
	default:
		return nil, false
	}
	if len(ids) == 0 {
		return nil, false
	}
	return slices.Clone(ids), true
}

// SelectNegativeReviewTx inspects post-negative/post-review current result heads
// inside an open ReadTx (result_seq > updated_seq, cap MaxCandidates) and fails
// closed on mixed replays.
func SelectNegativeReviewTx(rx *store.ReadTx, negID model.ProcedureNegativeEvidenceID) (NegativeReviewSelection, error) {
	if rx == nil || negID == "" {
		return NegativeReviewSelection{}, ErrInvalidInput
	}
	negRow, neg, review, err := loadNegativeWithReview(rx, negID.String())
	if err != nil {
		return NegativeReviewSelection{}, err
	}
	sel := NegativeReviewSelection{
		ReviewRevisionID: review.ReviewEventID,
		ReviewStatus:     review.Status,
	}
	if review.Status != model.ProcNegReviewPending {
		return sel, nil
	}
	usage, err := loadCurrentProcedureUsage(rx, neg.ProcedureUsageID.String())
	if err != nil {
		return NegativeReviewSelection{}, err
	}
	if neg.Validate() != nil || usage.ProcedureRevisionID != neg.ProcedureRevisionID || usage.TaskID != neg.TaskID {
		return NegativeReviewSelection{}, ErrInvalidInput
	}

	proofAfter := uint64(negRow.UpdatedSeq)
	postResults, err := loadCurrentResultsForAttemptsAfter(rx, usage.AttemptIDs, proofAfter, MaxCandidates+1)
	if err != nil {
		return NegativeReviewSelection{}, err
	}
	replayIDs := make([]model.RevisionID, 0, len(postResults))
	for _, r := range postResults {
		replayIDs = append(replayIDs, r.RevisionID)
	}
	negResultIDs, hasValidNegRevs := parseValidNegativeResultRevs(rx, neg, *usage)

	var available []NegativeReviewDecision
	if neg.Level == model.ProcNegativeIneffective && isIneffectiveProofValid(rx, neg, *usage) {
		available = append(available, ReviewDecisionResolveAsIneffective)
		sel.ineffectiveProofIDs = slices.Clone(negResultIDs)
	}
	if neg.Level == model.ProcNegativeSuspectedHarm && uniformPassed(postResults) {
		available = append(available, ReviewDecisionDismissAttribution)
		sel.dismissProofIDs = slices.Clone(replayIDs)
	}
	canConfirm := false
	if stateEv, ok, err := loadCurrentProcedureStateEvent(rx, neg.ProcedureRevisionID.String()); err == nil && ok {
		canConfirm = CanConfirmReviewedHarm(stateEv)
	}
	if neg.Level == model.ProcNegativeSuspectedHarm && neg.LocalContext == nil && uniformMismatch(postResults) && canConfirm {
		available = append(available, ReviewDecisionConfirmHarm)
		sel.confirmProofIDs = slices.Clone(replayIDs)
	}
	if procRow, err := loadProcedureByRevision(rx, neg.ProcedureRevisionID.String()); err == nil &&
		procRow.RevisionID == neg.ProcedureRevisionID.String() &&
		procRow.IsCurrent && hasValidNegRevs {
		available = append(available, ReviewDecisionRequestRevision)
		sel.revisionProofIDs = slices.Clone(negResultIDs)
	}

	sel.AvailableDecisions = available
	sel.ReplayResultIDs = replayIDs
	return sel, nil
}

// SelectNegativeReview inspects post-negative/post-review current result heads
// (result_seq > max(negative_seq, review_seq), cap 64) and fails closed on mixed replays.
func (s *Service) SelectNegativeReview(ctx context.Context, negID model.ProcedureNegativeEvidenceID) (NegativeReviewSelection, error) {
	if s.store == nil {
		return NegativeReviewSelection{}, ErrInvalidInput
	}
	var sel NegativeReviewSelection
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var sErr error
		sel, sErr = SelectNegativeReviewTx(rx, negID)
		return sErr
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

// HumanNegativeReviewRequest applies a human WebUI/governance decision inside
// the caller's open store.Tx (single-writer canonical ProcedureNegativeReviewEvent).
type HumanNegativeReviewRequest struct {
	NegativeEvidenceID model.ProcedureNegativeEvidenceID
	Decision           NegativeReviewDecision
	NowUS              int64
}

// ReviewNegativeResult returns the committed review event and any state transition event.
type ReviewNegativeResult struct {
	Review     ProcedureNegativeReviewEvent
	StateEvent *model.ProcedureStateEvent
}

// ApplyNegativeReviewTx adjudicates a pending telemetry-backed negative review
// inside the caller's open store.Tx with strict Rust v1 replay proof checks,
// canonical latest_review_json persistence, and atomic procedure FSM + search_docs sync.
func ApplyNegativeReviewTx(tx *store.Tx, req ReviewNegativeRequest) (ReviewNegativeResult, error) {
	if tx == nil || len(req.ResultRevisionIDs) == 0 {
		return ReviewNegativeResult{}, ErrInvalidInput
	}
	if req.Decision == ReviewDecisionRequestRevision {
		return ReviewNegativeResult{}, ErrUnsupportedTarget
	}
	resRevIDs := slices.Clone(req.ResultRevisionIDs)
	slices.Sort(resRevIDs)
	resRevIDs = slices.Compact(resRevIDs)
	now := req.NowUS

	negRow, neg, curReview, err := loadNegativeWithReview(tx.ReadTx, req.NegativeEvidenceID.String())
	if err != nil {
		return ReviewNegativeResult{}, err
	}
	if curReview.Status != model.ProcNegReviewPending || now < curReview.CreatedAtUS {
		return ReviewNegativeResult{}, ErrInvalidInput
	}
	usage, err := loadCurrentProcedureUsage(tx.ReadTx, neg.ProcedureUsageID.String())
	if err != nil {
		return ReviewNegativeResult{}, err
	}
	proofUsage := usage
	if req.SuccessorUsageID != nil {
		u, err := loadCurrentProcedureUsage(tx.ReadTx, req.SuccessorUsageID.String())
		if err != nil {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		proofUsage = u
	}

	proofAfter := uint64(negRow.UpdatedSeq)
	results := make([]ResultEvidenceRecord, 0, len(resRevIDs))
	for _, id := range resRevIDs {
		res, seq, err := loadResultByRevision(tx.ReadTx, id.String())
		if err != nil {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		if req.Decision != ReviewDecisionResolveAsIneffective && seq <= proofAfter {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		if !slices.Contains(proofUsage.AttemptIDs, res.AttemptID) {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		results = append(results, res)
	}

	var targetStatus model.ProcedureNegativeReviewStatus
	var reason string
	switch req.Decision {
	case ReviewDecisionResolveAsIneffective:
		if neg.Level != model.ProcNegativeIneffective || !isIneffectiveProofValid(tx.ReadTx, neg, *usage) {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		refStrs := make([]string, len(resRevIDs))
		for i, id := range resRevIDs {
			refStrs[i] = id.String()
		}
		if !slices.Equal(refStrs, neg.EvidenceRefs) {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		targetStatus = model.ProcNegReviewDismissed
		reason = "resolve_as_ineffective"

	case ReviewDecisionDismissAttribution:
		if neg.Level != model.ProcNegativeSuspectedHarm || !uniformPassed(results) {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		targetStatus = model.ProcNegReviewDismissed
		reason = "dismiss_attribution"

	case ReviewDecisionConfirmHarm:
		if neg.Level != model.ProcNegativeSuspectedHarm || neg.LocalContext != nil || !uniformMismatch(results) {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		stateEv, ok, err := loadCurrentProcedureStateEvent(tx.ReadTx, neg.ProcedureRevisionID.String())
		if err != nil || !ok || !CanConfirmReviewedHarm(stateEv) {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		targetStatus = model.ProcNegReviewUpheld
		reason = "confirm_harm"

	case ReviewDecisionSuccessorSuperseded:
		if req.SuccessorUsageID == nil || proofUsage.ProcedureUsageID == usage.ProcedureUsageID {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		oldProcRow, err := loadProcedureByRevision(tx.ReadTx, neg.ProcedureRevisionID.String())
		if err != nil {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		succProcRow, err := loadProcedureByRevision(tx.ReadTx, proofUsage.ProcedureRevisionID.String())
		if err != nil {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		var oldRev, succRev model.ProcedureRevision
		if json.Unmarshal([]byte(oldProcRow.PayloadJSON), &oldRev) != nil ||
			json.Unmarshal([]byte(succProcRow.PayloadJSON), &succRev) != nil {
			return ReviewNegativeResult{}, ErrStoreCorrupt
		}
		if proofUsage.OutcomeSupported != model.ProcTruthTrue ||
			!LocalContextCompatible(proofUsage.LocalContext, usage.LocalContext) ||
			succRev.ProcedureID != oldRev.ProcedureID ||
			succRev.ParentRevisionID == nil || *succRev.ParentRevisionID != oldRev.RevisionID {
			return ReviewNegativeResult{}, ErrInvalidInput
		}
		for _, id := range resRevIDs {
			if !slices.Contains(proofUsage.EvidenceRefs, id.String()) {
				return ReviewNegativeResult{}, ErrInvalidInput
			}
		}
		for _, res := range results {
			if res.Failure != nil || res.VerifierReceipt == nil || res.VerifierReceipt.Status != VerifierStatusPassed {
				return ReviewNegativeResult{}, ErrInvalidInput
			}
		}
		targetStatus = model.ProcNegReviewSuperseded
		reason = "successor_replay_fixed"

	default:
		return ReviewNegativeResult{}, ErrInvalidInput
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
	if err := nextReview.Validate(); err != nil {
		return ReviewNegativeResult{}, err
	}
	if err := persistNegativeReviewEventTx(tx, negRow, nextReview); err != nil {
		return ReviewNegativeResult{}, err
	}
	out := ReviewNegativeResult{Review: nextReview}

	procRow, err := loadProcedureByRevision(tx.ReadTx, neg.ProcedureRevisionID.String())
	if err != nil {
		return ReviewNegativeResult{}, err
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
			return ReviewNegativeResult{}, err
		}
		if err := persistProcedureStateEventTx(tx, procRow, stateEv); err != nil {
			return ReviewNegativeResult{}, err
		}
		out.StateEvent = &stateEv
	} else if (req.Decision == ReviewDecisionDismissAttribution || req.Decision == ReviewDecisionSuccessorSuperseded) &&
		!isGlobal && neg.LocalContext == nil {
		stateEv, err := liftReviewHoldOnDismissTx(tx, procRow, neg.NegativeEvidenceID, now, false)
		if err != nil {
			return ReviewNegativeResult{}, err
		}
		out.StateEvent = stateEv
	}
	return out, nil
}

// AdjudicateNegativeReviewTx is the single-writer tx-level entry point for
// WebUI/governance negative-evidence review inside the caller's store.Tx:
//   - Telemetry-backed negative evidence (valid ProcedureNegativeEvidence with a
//     current procedure_usages row and initial review event): delegates to
//     SelectNegativeReviewTx + ApplyNegativeReviewTx enforcing exact Rust v1
//     replay-proof rules (returning ErrNegativeReviewProofUnavailable when proof
//     is missing or mixed).
//   - Direct/unlinked/legacy rows without backing procedure_usages telemetry:
//     persists the exact same canonical ProcedureNegativeReviewEvent JSON into
//     latest_review_json, suspends on ConfirmHarm, lifts non-global ReviewHold
//     on DismissAttribution when permitted, and syncs search_docs atomically.
func AdjudicateNegativeReviewTx(tx *store.Tx, req HumanNegativeReviewRequest) (ReviewNegativeResult, error) {
	if tx == nil || req.NegativeEvidenceID == "" {
		return ReviewNegativeResult{}, ErrInvalidInput
	}
	var targetStatus model.ProcedureNegativeReviewStatus
	var reason string
	switch req.Decision {
	case ReviewDecisionResolveAsIneffective:
		targetStatus = model.ProcNegReviewDismissed
		reason = "resolve_as_ineffective"
	case ReviewDecisionDismissAttribution:
		targetStatus = model.ProcNegReviewDismissed
		reason = "dismiss_attribution"
	case ReviewDecisionConfirmHarm:
		targetStatus = model.ProcNegReviewUpheld
		reason = "confirm_harm"
	default:
		return ReviewNegativeResult{}, ErrInvalidInput
	}

	negRow, err := loadNegativeRow(tx.ReadTx, req.NegativeEvidenceID.String())
	if err != nil {
		return ReviewNegativeResult{}, err
	}
	if negRow.ReviewStatus != string(model.ProcNegReviewPending) {
		return ReviewNegativeResult{}, ErrConflict
	}

	neg, hasCanonicalNeg, hasUsage, hasReviewJSON := inspectTelemetryBackingTx(tx.ReadTx, negRow)
	if hasCanonicalNeg && hasUsage && hasReviewJSON {
		sel, err := SelectNegativeReviewTx(tx.ReadTx, req.NegativeEvidenceID)
		if err != nil {
			return ReviewNegativeResult{}, err
		}
		proofIDs, ok := sel.ProofResultIDs(req.Decision)
		if !ok {
			return ReviewNegativeResult{}, ErrNegativeReviewProofUnavailable
		}
		return ApplyNegativeReviewTx(tx, ReviewNegativeRequest{
			NegativeEvidenceID: req.NegativeEvidenceID,
			Decision:           req.Decision,
			ResultRevisionIDs:  proofIDs,
			NowUS:              req.NowUS,
		})
	}

	// Unlinked / legacy / direct-seeded row without backing procedure_usages telemetry:
	// still write canonical ProcedureNegativeReviewEvent JSON via the single writer.
	var predID *model.RevisionID
	var nextGen uint32 = 1
	if prevRev, ok, decErr := decodeNegativeReviewEvent(negRow); decErr == nil && ok && prevRev.ReviewEventID.Validate() == nil {
		id := prevRev.ReviewEventID
		predID = &id
		nextGen = max(prevRev.ReviewGeneration, 1) + 1
	} else if negRow.LatestReviewID != nil {
		if id, parseErr := model.ParseRevisionID(*negRow.LatestReviewID); parseErr == nil {
			predID = &id
			nextGen = 2
		}
	}

	evRefs := make([]string, 0, len(neg.EvidenceRefs)+1)
	for _, ref := range neg.EvidenceRefs {
		if strings.TrimSpace(ref) != "" {
			evRefs = append(evRefs, ref)
		}
	}
	if len(evRefs) == 0 {
		evRefs = append(evRefs, req.NegativeEvidenceID.String())
	}
	slices.Sort(evRefs)
	evRefs = slices.Compact(evRefs)

	nextReview := ProcedureNegativeReviewEvent{
		ReviewEventID:            model.NewRevisionID(),
		NegativeEvidenceID:       req.NegativeEvidenceID,
		PredecessorReviewEventID: predID,
		ReviewGeneration:         nextGen,
		Status:                   targetStatus,
		SuccessorUsageRevisionID: nil,
		Reason:                   reason,
		EvidenceRefs:             codec.NonNilSlice[string](evRefs),
		CreatedAtUS:              req.NowUS,
	}
	if err := persistNegativeReviewEventTx(tx, negRow, nextReview); err != nil {
		return ReviewNegativeResult{}, err
	}
	out := ReviewNegativeResult{Review: nextReview}

	procRow, err := loadProcedureByRevision(tx.ReadTx, negRow.ProcedureRevisionID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return out, nil
		}
		return ReviewNegativeResult{}, err
	}
	if procRow.RevisionID != negRow.ProcedureRevisionID || !procRow.IsCurrent {
		return out, nil
	}

	procRevID, parseErr := model.ParseRevisionID(procRow.RevisionID)
	if parseErr != nil {
		return out, nil
	}
	pubState := model.ProcedurePublicationState(procRow.PublicationState)
	if req.Decision == ReviewDecisionConfirmHarm &&
		(pubState == model.ProcedureActiveProbationary || pubState == model.ProcedureActiveStable ||
			pubState == model.ProcedureReviewHold || pubState == model.ProcedureSuspended) {
		curEv, hasCurEv, err := loadCurrentProcedureStateEvent(tx.ReadTx, procRow.RevisionID)
		if err != nil {
			return ReviewNegativeResult{}, err
		}
		if !(hasCurEv && curEv.ToState == model.ProcedureSuspended && curEv.Reason == model.ProcReasonConfirmedHarm) {
			from := pubState
			stateEv := model.ProcedureStateEvent{
				StateEventID:        model.NewRevisionID(),
				ProcedureRevisionID: procRevID,
				FromState:           &from,
				ToState:             model.ProcedureSuspended,
				Reason:              model.ProcReasonConfirmedHarm,
				ResumeState:         nil,
				EvidenceRefs:        codec.NonNilSlice[string]{req.NegativeEvidenceID.String()},
				CreatedAtUS:         req.NowUS,
			}
			if err := stateEv.Validate(); err != nil {
				return ReviewNegativeResult{}, err
			}
			if err := persistProcedureStateEventTx(tx, procRow, stateEv); err != nil {
				return ReviewNegativeResult{}, err
			}
			out.StateEvent = &stateEv
		}
	} else if req.Decision == ReviewDecisionDismissAttribution &&
		procRow.ScopeKind != string(model.ScopeGlobal) &&
		neg.LocalContext == nil {
		stateEv, err := liftReviewHoldOnDismissTx(tx, procRow, req.NegativeEvidenceID, req.NowUS, true)
		if err != nil {
			return ReviewNegativeResult{}, err
		}
		out.StateEvent = stateEv
	}
	return out, nil
}

// ResolveNegativeRevisionRefsTx resolves Rust-parity revision proposal evidence
// and source cohort references for a telemetry-backed negative evidence row
// inside an open ReadTx (returns telemetryBacked=false for unlinked/legacy rows).
func ResolveNegativeRevisionRefsTx(
	rx *store.ReadTx,
	negID model.ProcedureNegativeEvidenceID,
) (telemetryBacked bool, evidenceRefs []string, sourceCohortRefs []string, err error) {
	if rx == nil || negID == "" {
		return false, nil, nil, ErrInvalidInput
	}
	negRow, err := loadNegativeRow(rx, negID.String())
	if err != nil {
		return false, nil, nil, err
	}
	_, hasCanonicalNeg, hasUsage, hasReviewJSON := inspectTelemetryBackingTx(rx, negRow)
	if !hasCanonicalNeg || !hasUsage || !hasReviewJSON {
		return false, nil, nil, nil
	}
	sel, err := SelectNegativeReviewTx(rx, negID)
	if err != nil {
		return true, nil, nil, err
	}
	proofIDs, ok := sel.ProofResultIDs(ReviewDecisionRequestRevision)
	if !ok {
		return true, nil, nil, ErrNegativeReviewProofUnavailable
	}
	srcRefs := make([]string, 0, len(proofIDs))
	for _, revID := range proofIDs {
		res, _, err := loadResultByRevision(rx, revID.String())
		if err != nil {
			return true, nil, nil, ErrNegativeReviewProofUnavailable
		}
		srcRefs = append(srcRefs, res.ResultEvidenceID.String())
	}
	slices.Sort(srcRefs)
	srcRefs = slices.Compact(srcRefs)
	if len(srcRefs) == 0 {
		return true, nil, nil, ErrNegativeReviewProofUnavailable
	}
	evRefs := append(slices.Clone(srcRefs), negID.String())
	slices.Sort(evRefs)
	evRefs = slices.Compact(evRefs)
	return true, evRefs, srcRefs, nil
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
	req.NowUS = s.nowUS(req.NowUS)

	var out ReviewNegativeResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		var aErr error
		out, aErr = ApplyNegativeReviewTx(tx, req)
		return aErr
	})
	return out, err
}

func persistNegativeReviewEventTx(
	tx *store.Tx,
	negRow store.ProcedureNegativeEvidence,
	ev ProcedureNegativeReviewEvent,
) error {
	revJSON, err := codec.MarshalCanonical(ev)
	if err != nil {
		return err
	}
	revIDStr := ev.ReviewEventID.String()
	revJSONStr := string(revJSON)
	updatedNegRow := negRow
	updatedNegRow.ReviewStatus = string(ev.Status)
	updatedNegRow.LatestReviewID = &revIDStr
	updatedNegRow.LatestReviewJSON = &revJSONStr
	updatedNegRow.UpdatedSeq = 0
	return tx.UpsertProcedureNegativeEvidence(updatedNegRow)
}

func inspectTelemetryBackingTx(
	rx *store.ReadTx,
	negRow store.ProcedureNegativeEvidence,
) (neg model.ProcedureNegativeEvidence, hasCanonicalNeg bool, hasUsage bool, hasReviewJSON bool) {
	if json.Unmarshal([]byte(negRow.PayloadJSON), &neg) == nil &&
		neg.NegativeEvidenceID.String() == negRow.NegativeEvidenceID &&
		neg.Validate() == nil {
		hasCanonicalNeg = true
		if _, err := loadCurrentProcedureUsage(rx, neg.ProcedureUsageID.String()); err == nil {
			hasUsage = true
		}
	}
	if negRow.LatestReviewJSON != nil && *negRow.LatestReviewJSON != "" {
		hasReviewJSON = true
	}
	return neg, hasCanonicalNeg, hasUsage, hasReviewJSON
}

func liftReviewHoldOnDismissTx(
	tx *store.Tx,
	procRow *store.Procedure,
	negID model.ProcedureNegativeEvidenceID,
	now int64,
	allowUnseededStateEvent bool,
) (*model.ProcedureStateEvent, error) {
	curStateEv, ok, err := loadCurrentProcedureStateEvent(tx.ReadTx, procRow.RevisionID)
	if err != nil {
		return nil, err
	}
	heldForSuspectedHarm := ok &&
		curStateEv.ToState == model.ProcedureReviewHold &&
		curStateEv.Reason == model.ProcReasonSuspectedHarm
	if !heldForSuspectedHarm &&
		!(allowUnseededStateEvent && !ok && procRow.PublicationState == string(model.ProcedureReviewHold)) {
		return nil, nil
	}
	otherUnresolved, err := hasOtherUnresolvedUnboundedHarm(tx.ReadTx, procRow.RevisionID, negID)
	if err != nil || otherUnresolved {
		return nil, err
	}
	procRevID, err := model.ParseRevisionID(procRow.RevisionID)
	if err != nil {
		return nil, err
	}
	from := model.ProcedureReviewHold
	stateEv := model.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID(),
		ProcedureRevisionID: procRevID,
		FromState:           &from,
		ToState:             model.ProcedureActiveProbationary,
		Reason:              model.ProcReasonManual,
		ResumeState:         nil,
		EvidenceRefs:        codec.NonNilSlice[string]{negID.String()},
		CreatedAtUS:         now,
	}
	if err := stateEv.Validate(); err != nil {
		return nil, err
	}
	if err := persistProcedureStateEventTx(tx, procRow, stateEv); err != nil {
		return nil, err
	}
	return &stateEv, nil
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

func parseValidNegativeResultRevs(
	r *store.ReadTx,
	neg model.ProcedureNegativeEvidence,
	usage model.ProcedureUsageRevision,
) ([]model.RevisionID, bool) {
	if len(neg.EvidenceRefs) == 0 || len(neg.EvidenceRefs) > MaxCandidates {
		return nil, false
	}
	ids := make([]model.RevisionID, 0, len(neg.EvidenceRefs))
	for _, ref := range neg.EvidenceRefs {
		id, err := model.ParseRevisionID(ref)
		if err != nil {
			return nil, false
		}
		res, _, err := loadResultByRevision(r, ref)
		if err != nil || !slices.Contains(usage.AttemptIDs, res.AttemptID) {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

func hasValidNegativeResultRevs(r *store.ReadTx, neg model.ProcedureNegativeEvidence, usage model.ProcedureUsageRevision) bool {
	_, ok := parseValidNegativeResultRevs(r, neg, usage)
	return ok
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
		if other.Level == "" {
			other.Level = model.ProcedureNegativeLevel(row.Level)
		}
		if IsUnresolvedUnboundedHarm(other, model.ProcedureNegativeReviewStatus(row.ReviewStatus)) {
			return true, nil
		}
	}
	return false, nil
}
