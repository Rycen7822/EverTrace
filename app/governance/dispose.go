package governance

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/memory/procedure"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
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

type NegativeReviewDecision string

const (
	NegativeDecisionResolveAsIneffective NegativeReviewDecision = "resolve_as_ineffective"
	NegativeDecisionDismissAttribution   NegativeReviewDecision = "dismiss_attribution"
	NegativeDecisionConfirmHarm          NegativeReviewDecision = "confirm_harm"
)

type NegativeReviewReq struct {
	RequestID                model.RequestID
	ExpectedFrontier         uint64 // 0 skips check; >0 requires exact frontier match
	NegativeEvidenceID       model.ProcedureNegativeEvidenceID
	ExpectedReviewRevisionID model.RevisionID // "" skips check; non-empty requires exact latest_review_id match
	Decision                 NegativeReviewDecision
}

type NegativeRevisionReq struct {
	RequestID                model.RequestID
	ExpectedFrontier         uint64 // 0 skips check; >0 requires exact frontier match
	NegativeEvidenceID       model.ProcedureNegativeEvidenceID
	ExpectedReviewRevisionID model.RevisionID // "" skips check; non-empty requires exact latest_review_id match
	Draft                    model.ProcedureDraft
	UseCurrentDraft          bool // when true, derive Draft atomically from the negative evidence's current procedure revision
}

type revNegativeReviewAuditPayload struct {
	ReviewID                 string                 `json:"review_id"`
	Decision                 NegativeReviewDecision `json:"decision"`
	ExpectedFrontier         uint64                 `json:"expected_frontier,omitempty"`
	ExpectedReviewRevisionID string                 `json:"expected_review_revision_id,omitempty"`
}

type revNegativeRevisionAuditPayload struct {
	ProposalID               string `json:"proposal_id"`
	ProposalRevisionID       string `json:"proposal_revision_id"`
	ExpectedFrontier         uint64 `json:"expected_frontier,omitempty"`
	ExpectedReviewRevisionID string `json:"expected_review_revision_id,omitempty"`
	UseCurrentDraft          bool   `json:"use_current_draft,omitempty"`
	DraftDigest              string `json:"draft_digest,omitempty"`
}

func (s *ReviewService) revCanAccessNegativeEvidenceScope(
	ctx context.Context, r store.Reader, repoID, wtID *string, taskID, payloadJSON string,
) (bool, error) {
	var rStr, wStr string
	if repoID != nil {
		rStr = *repoID
	}
	if wtID != nil {
		wStr = *wtID
	}
	ok, err := s.revCanAccessScopeRefs(ctx, r, rStr, wStr, taskID)
	if err != nil || !ok {
		return ok, err
	}
	if payloadJSON != "" {
		var raw struct {
			LocalContext *struct {
				RepositoryID string `json:"repository_id"`
				WorktreeID   string `json:"worktree_id"`
			} `json:"local_context"`
		}
		if json.Unmarshal([]byte(payloadJSON), &raw) == nil && raw.LocalContext != nil {
			ok, err := s.revCanAccessScopeRefs(
				ctx, r, raw.LocalContext.RepositoryID, raw.LocalContext.WorktreeID, "",
			)
			if err != nil || !ok {
				return ok, err
			}
		}
	}
	return true, nil
}

func (s *ReviewService) revCloneAndProtectProcedureDraft(d model.ProcedureDraft) (model.ProcedureDraft, error) {
	raw, err := codec.MarshalCanonical(d)
	if err != nil {
		return model.ProcedureDraft{}, err
	}
	var cloned model.ProcedureDraft
	if err := codec.UnmarshalStrict(raw, &cloned); err != nil {
		return model.ProcedureDraft{}, err
	}
	revProtectProcedureDraft(&cloned, s.deviceKey)
	return cloned, nil
}

func (s *ReviewService) ReviewNegativeEvidence(ctx context.Context, req NegativeReviewReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.NegativeEvidenceID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative_evidence_id")
	}
	if req.ExpectedReviewRevisionID != "" {
		if err := req.ExpectedReviewRevisionID.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_review_revision_id")
		}
	}
	var procDecision procedure.NegativeReviewDecision
	switch req.Decision {
	case NegativeDecisionResolveAsIneffective:
		procDecision = procedure.ReviewDecisionResolveAsIneffective
	case NegativeDecisionDismissAttribution:
		procDecision = procedure.ReviewDecisionDismissAttribution
	case NegativeDecisionConfirmHarm:
		procDecision = procedure.ReviewDecisionConfirmHarm
	default:
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative review decision")
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "negative_review", req.NegativeEvidenceID.String(), func(raw string) (string, bool) {
			var saved revNegativeReviewAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil {
				return "", false
			}
			if saved.Decision != req.Decision ||
				saved.ExpectedFrontier != req.ExpectedFrontier ||
				saved.ExpectedReviewRevisionID != req.ExpectedReviewRevisionID.String() {
				return "", false
			}
			return saved.ReviewID, true
		}); handled {
			return nil, &revNoopRollback{res: replay}
		}

		preTxFrontier := uint64(tx.Seq() - 1)
		if req.ExpectedFrontier > 0 && preTxFrontier != req.ExpectedFrontier {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		negRow, err := govQueryRow(tx.Conn(), `
			SELECT procedure_revision_id, task_id, repository_id, worktree_id, level, review_status, latest_review_id, payload_json
			FROM procedure_negative_evidence WHERE negative_evidence_id = ?
		`, func(stmt *sqlite3.Stmt) (store.ProcedureNegativeEvidence, error) {
			return store.ProcedureNegativeEvidence{
				NegativeEvidenceID:  req.NegativeEvidenceID.String(),
				ProcedureRevisionID: stmt.ColumnText(0),
				TaskID:              stmt.ColumnText(1),
				RepositoryID:        govNullText(stmt, 2),
				WorktreeID:          govNullText(stmt, 3),
				Level:               stmt.ColumnText(4),
				ReviewStatus:        stmt.ColumnText(5),
				LatestReviewID:      govNullText(stmt, 6),
				PayloadJSON:         stmt.ColumnText(7),
			}, nil
		}, req.NegativeEvidenceID.String())
		if errors.Is(err, store.ErrNotFound) {
			if req.ExpectedReviewRevisionID != "" {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_source_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		if req.ExpectedReviewRevisionID != "" {
			if negRow.LatestReviewID == nil || *negRow.LatestReviewID != req.ExpectedReviewRevisionID.String() {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
		}
		if negRow.ReviewStatus != string(model.ProcNegReviewPending) {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		ok, err := s.revCanAccessNegativeEvidenceScope(
			ctx, tx, negRow.RepositoryID, negRow.WorktreeID, negRow.TaskID, negRow.PayloadJSON,
		)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{
				res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_source_unavailable"},
			}
		}

		if procRevID, parseErr := model.ParseRevisionID(negRow.ProcedureRevisionID); parseErr == nil {
			pr, _, _, pErr := revGetProcedureByRevision(tx, procRevID)
			if pErr != nil && !errors.Is(pErr, store.ErrNotFound) {
				return nil, pErr
			}
			if pErr == nil {
				ok, err := s.revCanAccessScope(ctx, tx, pr.Draft.Scope)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, &revNoopRollback{
						res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_source_unavailable"},
					}
				}
			}
		}

		nowUS := s.revNowUS()
		adj, err := procedure.AdjudicateNegativeReviewTx(tx, procedure.HumanNegativeReviewRequest{
			NegativeEvidenceID: req.NegativeEvidenceID,
			Decision:           procDecision,
			NowUS:              nowUS,
		})
		if errors.Is(err, procedure.ErrNegativeReviewProofUnavailable) {
			return nil, &revNoopRollback{
				res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_proof_unavailable"},
			}
		}
		if errors.Is(err, procedure.ErrConflict) {
			return nil, &revNoopRollback{
				res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"},
			}
		}
		if err != nil {
			return nil, err
		}
		reviewIDStr := adj.Review.ReviewEventID.String()

		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "web_user", "negative_review", "procedure_negative_evidence",
			req.NegativeEvidenceID.String(), nil, nowUS, revNegativeReviewAuditPayload{
				ReviewID:                 reviewIDStr,
				Decision:                 req.Decision,
				ExpectedFrontier:         req.ExpectedFrontier,
				ExpectedReviewRevisionID: req.ExpectedReviewRevisionID.String(),
			})
		if err != nil {
			return nil, err
		}
		return &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: reviewIDStr,
			AuditEventRef:      auditID,
		}, nil
	})
}

func (s *ReviewService) RecordNegativeRevision(ctx context.Context, req NegativeRevisionReq) (*ReviewActionResult, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if err := req.NegativeEvidenceID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid negative_evidence_id")
	}
	if req.ExpectedReviewRevisionID != "" {
		if err := req.ExpectedReviewRevisionID.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid expected_review_revision_id")
		}
	}
	var protectedDraft model.ProcedureDraft
	var draftDigest string
	if !req.UseCurrentDraft {
		if err := req.Draft.Validate(); err != nil {
			return nil, err
		}
		var err error
		protectedDraft, err = s.revCloneAndProtectProcedureDraft(req.Draft)
		if err != nil {
			return nil, err
		}
		if err := protectedDraft.Validate(); err != nil {
			return nil, err
		}
		draftDigest, err = revAuthoringRequestDigest(protectedDraft)
		if err != nil {
			return nil, err
		}
	}

	return s.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if replay, handled := revTxIdempotentReplay(tx, req.RequestID, "negative_revision", req.NegativeEvidenceID.String(), func(raw string) (string, bool) {
			var saved revNegativeRevisionAuditPayload
			if codec.UnmarshalStrict([]byte(raw), &saved) != nil {
				return "", false
			}
			if saved.ExpectedFrontier != req.ExpectedFrontier ||
				saved.ExpectedReviewRevisionID != req.ExpectedReviewRevisionID.String() ||
				saved.UseCurrentDraft != req.UseCurrentDraft ||
				saved.DraftDigest != draftDigest {
				return "", false
			}
			return saved.ProposalRevisionID, true
		}); handled {
			return nil, &revNoopRollback{res: replay}
		}

		preTxFrontier := uint64(tx.Seq() - 1)
		if req.ExpectedFrontier > 0 && preTxFrontier != req.ExpectedFrontier {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}

		type negRevisionMeta struct {
			procRevStr     string
			taskID         string
			repoID         *string
			wtID           *string
			latestReviewID *string
			payloadJSON    string
		}
		negMeta, err := govQueryRow(tx.Conn(), `
			SELECT procedure_revision_id, task_id, repository_id, worktree_id, latest_review_id, payload_json
			FROM procedure_negative_evidence WHERE negative_evidence_id = ?
		`, func(stmt *sqlite3.Stmt) (negRevisionMeta, error) {
			return negRevisionMeta{
				procRevStr:     stmt.ColumnText(0),
				taskID:         stmt.ColumnText(1),
				repoID:         govNullText(stmt, 2),
				wtID:           govNullText(stmt, 3),
				latestReviewID: govNullText(stmt, 4),
				payloadJSON:    stmt.ColumnText(5),
			}, nil
		}, req.NegativeEvidenceID.String())
		if errors.Is(err, store.ErrNotFound) {
			if req.ExpectedReviewRevisionID != "" {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		if req.ExpectedReviewRevisionID != "" {
			if negMeta.latestReviewID == nil || *negMeta.latestReviewID != req.ExpectedReviewRevisionID.String() {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
			}
		}

		ok, err := s.revCanAccessNegativeEvidenceScope(
			ctx, tx, negMeta.repoID, negMeta.wtID, negMeta.taskID, negMeta.payloadJSON,
		)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}

		procRevID, err := model.ParseRevisionID(negMeta.procRevStr)
		if err != nil {
			return nil, err
		}
		pr, _, isCur, err := revGetProcedureByRevision(tx, procRevID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}
		if err != nil {
			return nil, err
		}
		if !isCur {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusConflict, Reason: "optimistic_conflict"}}
		}
		ok, err = s.revCanAccessScope(ctx, tx, pr.Draft.Scope)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
		}

		draft := protectedDraft
		propEvRefs := []string{req.NegativeEvidenceID.String()}
		propCohortRefs := []string{req.NegativeEvidenceID.String()}
		if req.UseCurrentDraft {
			telemetryBacked, extraEvRefs, srcCohortRefs, refErr := procedure.ResolveNegativeRevisionRefsTx(
				tx.ReadTx, req.NegativeEvidenceID,
			)
			if errors.Is(refErr, procedure.ErrNegativeReviewProofUnavailable) {
				return nil, &revNoopRollback{
					res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_review_proof_unavailable"},
				}
			}
			if refErr != nil {
				return nil, refErr
			}
			draft = pr.Draft
			if telemetryBacked {
				merged := append(slices.Clone(pr.Draft.EvidenceRefs), extraEvRefs...)
				draft.EvidenceRefs = revNormalizeStrings(merged)
				propEvRefs = append([]string(nil), draft.EvidenceRefs...)
				propCohortRefs = srcCohortRefs
			}
			if err := draft.Validate(); err != nil {
				return nil, err
			}
		} else {
			ok, err := s.revCanAccessScope(ctx, tx, draft.Scope)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, &revNoopRollback{res: &ReviewActionResult{Status: ReviewStatusUnavailable, Reason: "negative_revision_source_unavailable"}}
			}
		}
		targetID := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: pr.ProcedureID}
		baseRev := pr.RevisionID
		sub, err := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:       model.ProposalTargetProcedure,
			TargetID:         &targetID,
			BaseRevisionID:   &baseRev,
			Operation:        model.ProposalOpReplace,
			Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpReplace, Draft: &draft}},
			EvidenceRefs:     propEvRefs,
			SourceCohortRefs: propCohortRefs,
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByUser,
		})
		if err != nil {
			return nil, err
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			noDeltaRes := &ReviewActionResult{Status: ReviewStatusNoDelta}
			if sub.Proposal != nil {
				noDeltaRes.CurrentRevisionRef = sub.Proposal.ProposalRevisionID.String()
			}
			return nil, &revNoopRollback{res: noDeltaRes}
		}
		nowUS := s.revNowUS()
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "web_user", "negative_revision", "procedure_negative_evidence",
			req.NegativeEvidenceID.String(), nil, nowUS, revNegativeRevisionAuditPayload{
				ProposalID:               sub.Proposal.ProposalID.String(),
				ProposalRevisionID:       sub.Proposal.ProposalRevisionID.String(),
				ExpectedFrontier:         req.ExpectedFrontier,
				ExpectedReviewRevisionID: req.ExpectedReviewRevisionID.String(),
				UseCurrentDraft:          req.UseCurrentDraft,
				DraftDigest:              draftDigest,
			})
		if err != nil {
			return nil, err
		}
		return &ReviewActionResult{
			Status:             ReviewStatusApplied,
			CurrentRevisionRef: sub.Proposal.ProposalRevisionID.String(),
			AuditEventRef:      auditID,
		}, nil
	})
}
