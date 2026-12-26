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
	ReviewedFrontier   uint64
	ProposalID         model.RevisionProposalID
	ExpectedRevisionID model.RevisionID
	ExpectedDigest     string
	WaitingOn          *model.ProposalWaitingOn
}

type revDisposeAuditPayload struct {
	ProposalID         string                   `json:"proposal_id"`
	ExpectedRevisionID string                   `json:"expected_revision_id"`
	ReviewedFrontier   uint64                   `json:"reviewed_frontier"`
	ExpectedDigest     string                   `json:"expected_digest"`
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

	return s.revRunProposalReviewTx(ctx, req.RequestID,
		ProposalReviewQuery{
			ProposalID:         req.ProposalID,
			ExpectedRevisionID: req.ExpectedRevisionID,
			ExpectedFrontier:   req.ReviewedFrontier,
			ExpectedDigest:     req.ExpectedDigest,
		},
		func(ev store.GovernanceAuditEvent) (*ReviewActionResult, bool) { return revMatchDisposeReplay(ev, req) },
		func(view *ProposalReviewView, _ uint64) (*ReviewActionResult, func(*store.Tx, model.RevisionProposal) (*ReviewActionResult, error), error) {
			if view.Missing || view.AccessDenied || view.Proposal == nil || !view.WebDispositionAvailable {
				return &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "web_disposition_unavailable_for_proposal"}, nil, nil
			}
			return nil, func(tx *store.Tx, curProp model.RevisionProposal) (*ReviewActionResult, error) {
				nowUS := s.revNowUS()
				next, err := revStatusSuccessor(curProp, nextStatus, waitingSlice, opsPtr(reason), nowUS)
				if err != nil {
					return nil, err
				}
				if err := revUpsertProposalModel(tx, next, true, nowUS); err != nil {
					return nil, err
				}
				digest := view.ConfirmationDigest
				payload := revDisposeAuditPayload{
					ProposalID:         curProp.ProposalID.String(),
					ExpectedRevisionID: curProp.ProposalRevisionID.String(),
					ReviewedFrontier:   view.Frontier,
					ExpectedDigest:     digest,
					WaitingOn:          req.WaitingOn,
					ResultRevRef:       next.ProposalRevisionID.String(),
				}
				auditID, _, err := revRecordAudit(tx, req.RequestID.String(), "web_user", actionName, string(curProp.TargetKind), curProp.ProposalID.String(), &digest, nowUS, payload)
				if err != nil {
					return nil, err
				}
				return &ReviewActionResult{
					Status:             ReviewStatusApplied,
					CurrentRevisionRef: next.ProposalRevisionID.String(),
					AuditEventRef:      auditID,
				}, nil
			}, nil
		},
	)
}

func revMatchDisposeReplay(ev store.GovernanceAuditEvent, req DisposeProposalReq) (*ReviewActionResult, bool) {
	if ev.Action != "reject" && ev.Action != "defer" {
		return nil, false
	}
	var saved revDisposeAuditPayload
	if err := codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved); err != nil {
		return nil, false
	}
	if saved.ProposalID != req.ProposalID.String() ||
		saved.ExpectedRevisionID != req.ExpectedRevisionID.String() ||
		(req.ExpectedDigest != "" && saved.ExpectedDigest != req.ExpectedDigest) ||
		!govOptEqual(saved.WaitingOn, req.WaitingOn) {
		return nil, false
	}
	return &ReviewActionResult{
		Status:             ReviewStatusNoDelta,
		CurrentRevisionRef: saved.ResultRevRef,
		AuditEventRef:      ev.AuditID,
	}, true
}

func revTxIdempotentReplay(tx *store.Tx, reqID model.RequestID, action, targetID string, extractRef func(payloadJSON string) (string, bool)) (*ReviewActionResult, bool) {
	ev, err := revFindAuditByRequestID(tx, reqID.String())
	if err != nil || ev == nil {
		return nil, false
	}
	if ev.Action == action && ev.TargetID == targetID {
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

type revNoopRollback struct {
	res *ReviewActionResult
}

func (e *revNoopRollback) Error() string { return "governance: review noop rollback" }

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
			return &revNoopRollback{res: out}
		}
		res = out
		return nil
	})
	var noop *revNoopRollback
	if errors.As(err, &noop) {
		return noop.res, nil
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
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "procedure_suspend", req.ProcedureRevisionID.String(), func(raw string) (string, bool) {
			var saved revSuspendAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil {
				return "", false
			}
			if saved.ProcedureRevisionID != req.ProcedureRevisionID.String() || saved.ExpectedFrontier != req.ExpectedFrontier {
				return "", false
			}
			return saved.StateEventID, true
		}); handled {
			return nil, &revNoopRollback{res: replay}
		}

		preTxFrontier := uint64(tx.Seq() - 1)
		if req.ExpectedFrontier > 0 && preTxFrontier != req.ExpectedFrontier {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		pr, pub, isCur, err := revGetProcedureByRevision(tx, req.ProcedureRevisionID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !isCur) {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		ok, err := s.revCanAccessScope(ctx, tx, pr.Draft.Scope)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}}
		}
		priorEv, err := revGetCurrentProcedureStateEvent(tx, pr.RevisionID)
		if err == nil && priorEv.ToState == model.ProcedureSuspended && priorEv.Reason == model.ProcReasonManual {
			return nil, &revNoopRollback{res: &ReviewActionResult{
				Status:             ReviewStatusNoDelta,
				CurrentRevisionRef: priorEv.StateEventID.String(),
			}}
		}
		if pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable && pub != model.ProcedureReviewHold {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "procedure_suspend_unavailable"}}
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
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "web_user", "procedure_suspend", "procedure",
			pr.RevisionID.String(), nil, nowUS, revSuspendAuditPayload{
				ProcedureID:         pr.ProcedureID.String(),
				ProcedureRevisionID: pr.RevisionID.String(),
				StateEventID:        stateEvID.String(),
				ExpectedFrontier:    req.ExpectedFrontier,
			})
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
