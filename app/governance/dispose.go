package governance

import (
	"context"
	"errors"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

// DisposeProposalReq rejects (WaitingOn == nil) or defers (WaitingOn != nil) an open proposal.
type DisposeProposalReq struct {
	RequestID          model.RequestID
	ReviewedFrontier   uint64 // Optional; ignored under 1-step revision-based review
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedDigest     string // Optional; ignored under 1-step revision-based review
	WaitingOn          *model.ProposalWaitingOn
}

type revDisposeAuditPayload struct {
	ProposalID         string                   `json:"proposal_id"`
	ExpectedRevisionID string                   `json:"expected_revision_id"`
	WaitingOn          *model.ProposalWaitingOn `json:"waiting_on,omitempty"`
	ResultRevRef       string                   `json:"result_revision_ref"`
}

func revValidWaitingOn(w model.ProposalWaitingOn) bool {
	switch w {
	case model.WaitingOnNewEvidence,
		model.WaitingOnTargetRevisionChange,
		model.WaitingOnObjectiveVerifier,
		model.WaitingOnConflictResolution,
		model.WaitingOnManualReview:
		return true
	default:
		return false
	}
}

func (s *ReviewService) DisposeProposal(ctx context.Context, req DisposeProposalReq) (*ReviewActionResult, error) {
	if req.WaitingOn != nil && !revValidWaitingOn(*req.WaitingOn) {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid waiting_on reason")
	}

	nextStatus := model.ProposalStatusRejected
	reason := "web_rejected"
	actionName := "reject"
	var waitingSlice []model.ProposalWaitingOn
	if req.WaitingOn != nil {
		nextStatus = model.ProposalStatusDeferred
		reason = "web_deferred"
		actionName = "defer"
		waitingSlice = []model.ProposalWaitingOn{*req.WaitingOn}
	}

	return s.revRunProposalReviewTx(ctx, req.RequestID, req.ProposalID, req.ExpectedRevisionID,
		func(ev store.GovernanceAuditEvent) (*ReviewActionResult, bool) {
			if ev.Action != "reject" && ev.Action != "defer" {
				return nil, false
			}
			var saved revDisposeAuditPayload
			if codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) != nil ||
				saved.ProposalID != req.ProposalID.String() ||
				saved.ExpectedRevisionID != req.ExpectedRevisionID.String() ||
				!govOptEqual(saved.WaitingOn, req.WaitingOn) {
				return nil, false
			}
			return &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: saved.ResultRevRef,
				AuditEventRef:      ev.AuditID,
			}, true
		},
		func(tx *store.Tx, view *ProposalReviewView) (*ReviewActionResult, error) {
			if view.Missing || view.AccessDenied || view.Proposal == nil || !view.WebDispositionAvailable {
				return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_disposition_unavailable_for_proposal"}, nil
			}
			curProp := *view.Proposal
			nowUS := s.revNowUS()
			next, err := revStatusSuccessor(curProp, nextStatus, waitingSlice, ptr(reason), nowUS)
			if err != nil {
				return nil, err
			}
			if err := revUpsertProposalModel(tx, next, true, nowUS); err != nil {
				return nil, err
			}
			payload := revDisposeAuditPayload{
				ProposalID:         curProp.ProposalID.String(),
				ExpectedRevisionID: curProp.ProposalRevisionID.String(),
				WaitingOn:          req.WaitingOn,
				ResultRevRef:       next.ProposalRevisionID.String(),
			}
			auditID, _, err := tx.RecordGovernanceAudit(
				req.RequestID.String(), "web_user", actionName, string(curProp.TargetKind),
				curProp.ProposalID.String(), nil, nowUS, payload,
			)
			if err != nil {
				return nil, err
			}
			return &ReviewActionResult{
				Status:             ReviewStatusApplied,
				CurrentRevisionRef: next.ProposalRevisionID.String(),
				AuditEventRef:      auditID,
			}, nil
		},
	)
}

func revTxIdempotentReplay(
	tx *store.Tx,
	reqID model.RequestID,
	action, targetID string,
	extractRef func(payloadJSON string) (string, bool),
) (*ReviewActionResult, bool) {
	ev, err := tx.GetGovernanceAuditByRequestID(reqID.String())
	if err != nil || ev == nil {
		return nil, false
	}
	if ev.Action == action && (targetID == "" || ev.TargetID == targetID) {
		if ref, ok := extractRef(ev.PayloadJSON); ok {
			return &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: ref,
				AuditEventRef:      ev.AuditID,
			}, true
		}
	}
	return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "idempotency_conflict"}, true
}

func (s *ReviewService) revWithActionTx(
	ctx context.Context,
	fn func(tx *store.Tx) (*ReviewActionResult, error),
) (*ReviewActionResult, error) {
	var res *ReviewActionResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		out, err := fn(tx)
		if err != nil {
			return err
		}
		if out == nil || out.Status != ReviewStatusApplied {
			return &noopRollback[*ReviewActionResult]{val: out}
		}
		res = out
		return nil
	})
	var noop *noopRollback[*ReviewActionResult]
	if errors.As(err, &noop) {
		return noop.val, nil
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

type SuspendProcedureReq struct {
	RequestID           model.RequestID
	ExpectedFrontier    uint64 // 0 skips check; >0 requires exact frontier match
	ProcedureRevisionID model.RevisionID
}

type revSuspendAuditPayload struct {
	ProcedureID         string `json:"procedure_id"`
	ProcedureRevisionID string `json:"procedure_revision_id"`
	StateEventID        string `json:"state_event_id"`
	ExpectedFrontier    uint64 `json:"expected_frontier,omitempty"`
}

func (s *ReviewService) SuspendProcedure(ctx context.Context, req SuspendProcedureReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.ProcedureRevisionID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid procedure_revision_id")
	}
	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "procedure_suspend", req.ProcedureRevisionID.String(),
			func(raw string) (string, bool) {
				var saved revSuspendAuditPayload
				if codec.UnmarshalStrict([]byte(raw), &saved) != nil ||
					saved.ProcedureRevisionID != req.ProcedureRevisionID.String() ||
					saved.ExpectedFrontier != req.ExpectedFrontier {
					return "", false
				}
				return saved.StateEventID, true
			}); handled {
			return replay, nil
		}

		if req.ExpectedFrontier > 0 && uint64(tx.Seq()-1) != req.ExpectedFrontier {
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}, nil
		}

		pr, pub, isCur, err := revGetProcedureByRevision(tx, req.ProcedureRevisionID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !isCur) {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}, nil
		}
		if err != nil {
			return nil, err
		}
		if ok, err := s.revCanAccessScope(ctx, tx, pr.Draft.Scope); err != nil {
			return nil, err
		} else if !ok {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}, nil
		}
		priorEv, err := revGetCurrentProcedureStateEvent(tx, pr.RevisionID)
		if err == nil && priorEv.ToState == model.ProcedureSuspended && priorEv.Reason == model.ProcReasonManual {
			return &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: priorEv.StateEventID.String(),
			}, nil
		}
		if pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable && pub != model.ProcedureReviewHold {
			return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}, nil
		}

		nowUS := s.revNowUS()
		fromS := pub
		evRefs := []string{pr.RevisionID.String()}
		if priorEv != nil {
			evRefs = []string{priorEv.StateEventID.String()}
		}
		stateEvID, err := revTransitionProcedureTx(tx, *pr, &fromS, model.ProcedureSuspended, model.ProcReasonManual, nil, nil, evRefs, nowUS)
		if err != nil {
			return nil, err
		}
		auditID, _, err := tx.RecordGovernanceAudit(
			req.RequestID.String(), "web_user", "procedure_suspend", "procedure",
			pr.RevisionID.String(), nil, nowUS, revSuspendAuditPayload{
				ProcedureID:         pr.ProcedureID.String(),
				ProcedureRevisionID: pr.RevisionID.String(),
				StateEventID:        stateEvID.String(),
				ExpectedFrontier:    req.ExpectedFrontier,
			},
		)
		if err != nil {
			return nil, err
		}
		return &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: stateEvID.String(),
			AuditEventRef:      auditID,
		}, nil
	})
}
