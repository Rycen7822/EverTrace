package recall

import (
	"context"
	"encoding/json"
	"errors"

	"evertrace/core/model"
	"evertrace/storage/store"
)

type AgentResponseOutcome uint8

const (
	ResponseCommitted AgentResponseOutcome = iota
	ResponseAlreadyReturned
	ResponseNotClaimable
	ResponseUnavailable
	ResponseRepoRestricted
)

type LedgerTransitionOpts struct {
	// ScopeBlocked overrides the default blocked-repository check when non-nil.
	ScopeBlocked func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed) (bool, error)
	Revalidate   func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (NeedValidity, error)
}

func RetireNeedTx(
	tx *store.Tx,
	row *store.RecallNeed,
	live model.RecallNeed,
	terminalState model.RecallObligationState,
	nowUS int64,
) error {
	if tx == nil || row == nil || terminalState == "" || terminalState == model.RecallObligationActive {
		return ErrInvalidInput
	}
	if row.ObligationState != string(model.RecallObligationActive) ||
		live.ObligationState != model.RecallObligationActive {
		return nil
	}
	succ, err := TerminalNeedSuccessor(live, terminalState)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(succ)
	if err != nil {
		return err
	}
	updatedRow := *row
	updatedRow.RevisionID = succ.RevisionID.String()
	updatedRow.ObligationState = string(terminalState)
	updatedRow.UpdatedSeq = 0
	updatedRow.PayloadJSON = string(payload)
	if err := tx.UpsertRecallNeed(updatedRow); err != nil {
		return err
	}
	reason := string(terminalState)
	_, err = tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
		RecallNeedID:     succ.RecallNeedID.String(),
		EventKind:        "need_recorded",
		RetirementReason: &reason,
		OccurredAtUS:     nowUS,
		PayloadJSON:      string(payload),
	})
	return err
}

func RecordAgentResponse(
	ctx context.Context,
	st *store.Store,
	needID model.RecallNeedID,
	resp model.RecallAgentResponse,
	requestID string,
	nowUS int64,
	opts LedgerTransitionOpts,
) (model.RecallNeed, AgentResponseOutcome, error) {
	if st == nil {
		return model.RecallNeed{}, ResponseNotClaimable, ErrStore
	}
	var (
		updated model.RecallNeed
		outcome = ResponseCommitted
	)
	checkBlocked := opts.ScopeBlocked
	if checkBlocked == nil {
		checkBlocked = func(c context.Context, rx *store.ReadTx, live model.RecallNeed) (bool, error) {
			return isContextOrNeedRepoBlocked(c, rx, DefaultBlockedRepoChecker{}, nil, &live)
		}
	}

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(needID.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				outcome = ResponseNotClaimable
				return nil
			}
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return ErrStoreCorrupt
		}
		if row.ObligationState != string(model.RecallObligationActive) ||
			live.ObligationState != model.RecallObligationActive {
			outcome = ResponseNotClaimable
			return nil
		}

		rowMatchesReq := row.ActiveRetrievalRequestID != nil && *row.ActiveRetrievalRequestID == requestID
		liveMatchesReq := live.ActiveRetrievalRequestID != nil && *live.ActiveRetrievalRequestID == requestID
		ownedByReq := rowMatchesReq && liveMatchesReq

		switch resp {
		case model.RecallResponseRetrievalClaimed:
			blk, bErr := checkBlocked(ctx, tx.ReadTx, live)
			if bErr != nil {
				return bErr
			}
			if blk {
				outcome = ResponseRepoRestricted
				return nil
			}
			if live.ObligationExpiresAtUS != nil && *live.ObligationExpiresAtUS <= nowUS {
				if err := RetireNeedTx(tx, row, live, model.RecallObligationExpired, nowUS); err != nil {
					return err
				}
				outcome = ResponseNotClaimable
				return nil
			}
			if opts.Revalidate != nil {
				vOut, vErr := opts.Revalidate(ctx, tx.ReadTx, live, nowUS)
				if vErr != nil {
					return vErr
				}
				switch vOut.Kind {
				case ValidityUnavailable:
					outcome = ResponseUnavailable
					return nil
				case ValidityTerminal:
					if err := RetireNeedTx(tx, row, live, vOut.TerminalState, nowUS); err != nil {
						return err
					}
					outcome = ResponseNotClaimable
					return nil
				}
			}
			if ownedByReq &&
				row.AgentResponse == string(model.RecallResponseRetrievalReturned) &&
				live.AgentResponse == model.RecallResponseRetrievalReturned {
				updated = live
				outcome = ResponseAlreadyReturned
				return nil
			}
			if ownedByReq &&
				row.AgentResponse == string(model.RecallResponseRetrievalClaimed) &&
				live.AgentResponse == model.RecallResponseRetrievalClaimed {
				updated = live
				outcome = ResponseCommitted
				return nil
			}
			if row.AgentResponse != string(model.RecallResponseNotRetrieved) ||
				live.AgentResponse != model.RecallResponseNotRetrieved ||
				row.ActiveRetrievalRequestID != nil ||
				live.ActiveRetrievalRequestID != nil {
				outcome = ResponseNotClaimable
				return nil
			}

		case model.RecallResponseRetrievalReturned:
			if !ownedByReq {
				outcome = ResponseNotClaimable
				return nil
			}
			blk, bErr := checkBlocked(ctx, tx.ReadTx, live)
			if bErr != nil {
				return bErr
			}
			if blk {
				outcome = ResponseRepoRestricted
				return nil
			}
			if row.AgentResponse == string(model.RecallResponseRetrievalReturned) &&
				live.AgentResponse == model.RecallResponseRetrievalReturned {
				updated = live
				outcome = ResponseAlreadyReturned
				return nil
			}
			if row.AgentResponse != string(model.RecallResponseRetrievalClaimed) ||
				live.AgentResponse != model.RecallResponseRetrievalClaimed {
				outcome = ResponseNotClaimable
				return nil
			}
			if live.ObligationExpiresAtUS != nil && *live.ObligationExpiresAtUS <= nowUS {
				if err := RetireNeedTx(tx, row, live, model.RecallObligationExpired, nowUS); err != nil {
					return err
				}
				outcome = ResponseNotClaimable
				return nil
			}
			if opts.Revalidate != nil {
				vOut, vErr := opts.Revalidate(ctx, tx.ReadTx, live, nowUS)
				if vErr != nil {
					return vErr
				}
				switch vOut.Kind {
				case ValidityUnavailable:
					outcome = ResponseUnavailable
					return nil
				case ValidityTerminal:
					if err := RetireNeedTx(tx, row, live, vOut.TerminalState, nowUS); err != nil {
						return err
					}
					outcome = ResponseNotClaimable
					return nil
				}
			}

		case model.RecallResponseRetrievalUnknown:
			if !ownedByReq ||
				row.AgentResponse != string(model.RecallResponseRetrievalClaimed) ||
				live.AgentResponse != model.RecallResponseRetrievalClaimed {
				outcome = ResponseNotClaimable
				return nil
			}

		default:
			return ErrInvalidInput
		}

		reqCopy := requestID
		live.AgentResponse = resp
		live.ActiveRetrievalRequestID = &reqCopy
		payload, err := json.Marshal(live)
		if err != nil {
			return err
		}
		updatedRow := *row
		updatedRow.AgentResponse = string(resp)
		updatedRow.ActiveRetrievalRequestID = &reqCopy
		updatedRow.UpdatedSeq = 0
		updatedRow.PayloadJSON = string(payload)
		if err := tx.UpsertRecallNeed(updatedRow); err != nil {
			return err
		}
		evPayload, err := json.Marshal(map[string]any{
			"request_id":     requestID,
			"recall_need_id": live.RecallNeedID.String(),
			"agent_response": string(resp),
		})
		if err != nil {
			return err
		}
		if _, err := tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
			RecallNeedID: live.RecallNeedID.String(),
			EventKind:    "retrieval_outcome",
			OccurredAtUS: nowUS,
			PayloadJSON:  string(evPayload),
		}); err != nil {
			return err
		}
		updated = live
		outcome = ResponseCommitted
		return nil
	})
	return updated, outcome, err
}

func TransitionNeedTerminal(
	ctx context.Context,
	st *store.Store,
	needID model.RecallNeedID,
	terminalState model.RecallObligationState,
	nowUS int64,
	revalidate func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (NeedValidity, error),
) error {
	if st == nil {
		return ErrStore
	}
	if terminalState == "" || terminalState == model.RecallObligationActive {
		return ErrInvalidInput
	}
	return st.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(needID.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return ErrStoreCorrupt
		}
		if row.ObligationState != string(model.RecallObligationActive) ||
			live.ObligationState != model.RecallObligationActive {
			return nil
		}
		targetState := terminalState
		if revalidate != nil {
			vOut, vErr := revalidate(ctx, tx.ReadTx, live, nowUS)
			if vErr != nil {
				return vErr
			}
			if vOut.Kind != ValidityTerminal {
				return nil
			}
			targetState = vOut.TerminalState
		}
		return RetireNeedTx(tx, row, live, targetState, nowUS)
	})
}
