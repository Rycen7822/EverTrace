package search

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// SearchDue executes `@due` active recall lookup with two-phase ledger state
// transition (`Claimed` -> `Returned` / `Unknown`) and supplemental retrieval
// while NEVER leaking unreviewed supplemental omitted_refs into next_refs.
func (s *Service) SearchDue(ctx context.Context, req DueRequest) (*SearchResult, error) {
	if s.Store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wsSpec, _ := ParseWorkspaceSpec(req.Workspace)
	anchor := applyWorkspaceToAnchor(req.Anchor, wsSpec)
	scopeLabel := formatScopeLabel(wsSpec, anchor)

	if (anchor.Strength != BindingExactClaim && anchor.Strength != BindingConnectionScoped) ||
		anchor.SessionID == "" || anchor.ExecutionLaneID == nil || anchor.EpisodeRevisionID == nil {
		return emptySearchResult(
			req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved",
		), nil
	}

	auth := s.authorizer()
	nowUS := s.clock().NowUS()

	var (
		frontier    int64
		repoBlocked bool
		matching    []model.RecallNeed
		validation  = RecallValidationOutcome{Kind: RecallValid}
	)
	err := s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, mErr := rx.GetStoreMeta()
		if mErr != nil {
			return mErr
		}
		frontier = meta.SeqCounter

		blk, bErr := checkDueScopeBlocked(ctx, rx, auth, &anchor, nil)
		if bErr != nil {
			return bErr
		}
		if blk {
			repoBlocked = true
			return nil
		}

		stmt, _, pErr := rx.Conn().Prepare(`
			SELECT payload_json
			FROM recall_needs
			WHERE session_id = ?
			  AND execution_lane_id = ?
			  AND episode_revision_id = ?
			  AND obligation_state = 'active'
			ORDER BY updated_seq DESC, recall_need_id ASC
		`)
		if pErr != nil {
			return pErr
		}
		defer stmt.Close()
		stmt.BindText(1, anchor.SessionID)
		stmt.BindText(2, anchor.ExecutionLaneID.String())
		stmt.BindText(3, anchor.EpisodeRevisionID.String())

		for stmt.Step() {
			var need model.RecallNeed
			if jErr := json.Unmarshal([]byte(stmt.ColumnText(0)), &need); jErr != nil {
				continue
			}
			if need.ObligationState != model.RecallObligationActive {
				continue
			}
			if need.ObligationExpiresAtUS != nil && *need.ObligationExpiresAtUS <= nowUS {
				continue
			}
			isNotRetrieved := need.AgentResponse == model.RecallResponseNotRetrieved
			isIdempotentRetry := req.RequestID != "" && need.ActiveRetrievalRequestID != nil &&
				*need.ActiveRetrievalRequestID == req.RequestID &&
				(need.AgentResponse == model.RecallResponseRetrievalClaimed ||
					need.AgentResponse == model.RecallResponseRetrievalReturned)
			if isNotRetrieved || isIdempotentRetry {
				matching = append(matching, need)
				if len(matching) >= 3 {
					break
				}
			}
		}
		if sErr := stmt.Err(); sErr != nil {
			return sErr
		}
		if len(matching) > 0 {
			blk, bErr := checkDueScopeBlocked(ctx, rx, auth, &anchor, matching)
			if bErr != nil {
				return bErr
			}
			if blk {
				repoBlocked = true
				return nil
			}
		}
		if len(matching) == 1 && s.RecallValidator != nil {
			vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, rx, matching[0], nowUS)
			if vErr != nil {
				return vErr
			}
			validation = vOut
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if repoBlocked {
		return emptySearchResult(
			req.RequestID, StatusNoMatch, scopeLabel, CompletenessComplete, "repository_read_restricted",
		), nil
	}
	if len(matching) == 0 {
		return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
	}
	if len(matching) > 1 {
		return emptySearchResult(
			req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessComplete, "ambiguous_recall_need",
		), nil
	}

	need := matching[0]
	switch validation.Kind {
	case RecallUnavailable:
		return emptySearchResult(
			req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete, "recall_need_not_current",
		), nil
	case RecallTerminal:
		_ = s.transitionRecallNeedTerminal(ctx, need.RecallNeedID, validation.TerminalState, nowUS)
		return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
	}

	claimReqID := req.RequestID
	if claimReqID == "" {
		claimReqID = model.NewRequestID().String()
	}

	// Phase 1 ledger commit: Claimed (unless already Returned for idempotent replay).
	alreadyReturned := req.RequestID != "" && need.ActiveRetrievalRequestID != nil &&
		*need.ActiveRetrievalRequestID == claimReqID &&
		need.AgentResponse == model.RecallResponseRetrievalReturned
	if !alreadyReturned {
		liveNeed, outcome, err := s.updateRecallAgentResponse(
			ctx, anchor, need.RecallNeedID, model.RecallResponseRetrievalClaimed, claimReqID, nowUS,
		)
		if err != nil {
			return nil, err
		}
		switch outcome {
		case RecallUpdateRepoRestricted:
			return emptySearchResult(
				req.RequestID, StatusNoMatch, scopeLabel, CompletenessComplete, "repository_read_restricted",
			), nil
		case RecallUpdateNotClaimable:
			return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
		case RecallUpdateUnavailable:
			return emptySearchResult(
				req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete, "recall_need_not_current",
			), nil
		case RecallUpdateAlreadyReturned:
			need = liveNeed
			alreadyReturned = true
		case RecallUpdateCommitted:
			need = liveNeed
		}
	}

	// Build recall_brief + supplemental search (limit=2, tokens=600, 250ms, hops=0, procedures=empty).
	planBytes, err := json.Marshal(need.RecallPlan)
	if err != nil {
		if !alreadyReturned {
			_, _, _ = s.updateRecallAgentResponse(
				ctx, anchor, need.RecallNeedID, model.RecallResponseRetrievalUnknown, claimReqID, nowUS,
			)
		}
		return nil, err
	}
	firstSrc := ""
	if len(need.SourceRevisionIDs) > 0 {
		firstSrc = need.SourceRevisionIDs[0].String()
	}
	items := []ServiceItem{
		{
			Partition:            PartitionEvidence,
			Kind:                 "recall_brief",
			ObjectRef:            need.RecallNeedID.String(),
			ObjectRevisionRef:    need.RevisionID.String(),
			SourceRevisionRef:    firstSrc,
			Scope:                scopeLabel,
			Applicability:        "revalidated_current",
			Authority:            "derived_runtime_ledger",
			ContentTrust:         model.ContentTrustObserved,
			CaptureCompleteness:  "complete",
			InstructionAuthority: model.InstructionAuthorityNone,
			Text:                 RedactOutputText(string(planBytes), s.DeviceKey),
		},
	}

	exactIDs := make([]string, len(need.SourceRevisionIDs))
	for i, id := range need.SourceRevisionIDs {
		exactIDs[i] = id.String()
	}
	suppQuery := strings.Join(exactIDs, " ")
	var warnings []string
	completeness := CompletenessComplete

	if suppQuery != "" {
		suppEngine := NewProductionSearch()
		suppEngine.Clock = s.clock()
		suppEngine.ProcedureRevisions = map[string]struct{}{}
		suppCtx, cancelSupp := context.WithTimeout(ctx, 250*time.Millisecond)
		suppErr := s.Store.WithReadTx(suppCtx, func(rx *store.ReadTx) error {
			supp, sErr := LoadCurrentSuppression(rx)
			if sErr != nil {
				completeness = CompletenessPartial
				warnings = append(warnings, "recall_supplement_unavailable")
				return nil
			}
			f := DefaultQueryFacetSet()
			f.ExactIdentifiers = exactIDs
			f.QuantityConstraints = []QuantityConstraint{{Kind: QuantityResultLimit, Limit: 2}}
			found, fErr := suppEngine.Search(suppCtx, rx, SearchContext{
				Anchor:         anchor,
				Intent:         IntentFailureRecovery,
				RawQuery:       suppQuery,
				ProtectedQuery: suppQuery,
				QueryFacets:    f,
				TaskID:         anchor.TaskID,
				RepositoryID:   anchor.RepositoryID,
				WorktreeID:     anchor.WorktreeID,
				Suppression:    supp,
				Budget: RetrievalBudget{
					CandidatesRemaining: 2,
					TokensRemaining:     600,
					LatencyUSRemaining:  250_000,
					HopsRemaining:       0,
				},
			})
			if fErr != nil {
				completeness = CompletenessPartial
				warnings = append(warnings, "recall_supplement_unavailable")
				return nil
			}
			cands := found.Candidates
			if len(cands) > 2 {
				cands = cands[:2]
			}
			authCands, _, aErr := auth.AuthorizeCandidates(suppCtx, rx, anchor.RepositoryID, cands)
			if aErr != nil {
				completeness = CompletenessPartial
				return nil
			}
			for _, c := range authCands {
				items = append(items, candidateToServiceItem(c, scopeLabel, s.DeviceKey))
			}
			// Security invariant: NEVER copy unreviewed found.OmittedRefs into next_refs!
			if len(found.DegradedReasons) > 0 || len(found.OmittedRefs) > 0 || len(authCands) < len(cands) {
				completeness = CompletenessPartial
			}
			warnings = append(warnings, sortedSetKeys(found.DegradedReasons)...)
			return nil
		})
		suppCtxErr := suppCtx.Err()
		cancelSupp()
		if suppErr != nil || (ctx.Err() == nil && errors.Is(suppCtxErr, context.DeadlineExceeded)) {
			completeness = CompletenessPartial
			if !slices.Contains(warnings, "recall_supplement_unavailable") {
				warnings = append(warnings, "recall_supplement_unavailable")
			}
		}
	}

	// Phase 2 ledger commit: Returned.
	if !alreadyReturned {
		liveNeed, outcome, err := s.updateRecallAgentResponse(
			ctx, anchor, need.RecallNeedID, model.RecallResponseRetrievalReturned, claimReqID, nowUS,
		)
		if err != nil {
			return nil, err
		}
		switch outcome {
		case RecallUpdateRepoRestricted:
			return emptySearchResult(
				req.RequestID, StatusNoMatch, scopeLabel, CompletenessComplete, "repository_read_restricted",
			), nil
		case RecallUpdateNotClaimable:
			return emptySearchResult(req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete), nil
		case RecallUpdateUnavailable:
			return emptySearchResult(
				req.RequestID, StatusNoRecallNeeded, scopeLabel, CompletenessComplete, "recall_need_not_current",
			), nil
		case RecallUpdateCommitted, RecallUpdateAlreadyReturned:
			need = liveNeed
			items[0].ObjectRevisionRef = need.RevisionID.String()
		}
	}

	nextRefs := append([]string(nil), need.RecallPlan.SupportingEvidenceRefs...)
	sort.Strings(nextRefs)
	nextRefs = dedupSorted(nextRefs)
	status := StatusOk
	if completeness != CompletenessComplete {
		status = StatusPartial
	}
	if warnings == nil {
		warnings = []string{}
	}
	return &SearchResult{
		RequestID:    req.RequestID,
		Status:       status,
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: completeness,
		Items:        items,
		Warnings:     warnings,
		Truncated:    len(nextRefs) > 0,
		NextRefs:     nextRefs,
		Frontier:     frontier,
	}, nil
}

// checkDueScopeBlocked resolves controlling repositories via ResolveScopeClosure
// across BOTH anchor (RepositoryID, WorktreeID, TaskID, WorkstreamID,
// EpisodeRevisionID) AND every matched RecallNeed (RepositoryID, WorktreeID,
// TaskID, WorkstreamID, EpisodeRevisionID), returning true if any controlling
// repository is invalid, disabled, trust-revoked, or purged.
func checkDueScopeBlocked(
	ctx context.Context,
	rx *store.ReadTx,
	auth ReadAuthorizer,
	anchor *QueryAnchor,
	needs []model.RecallNeed,
) (bool, error) {
	var repoStrs, wtStrs, taskStrs []string
	var conn *sqlite3.Conn
	if rx != nil {
		conn = rx.Conn()
	}
	appendHints := func(kind, objID, revID string) error {
		if conn == nil || (objID == "" && revID == "") {
			return nil
		}
		rH, wH, tH, err := lookupObjectScopeHints(ctx, conn, kind, objID, revID)
		if err != nil {
			return err
		}
		repoStrs = append(repoStrs, rH...)
		wtStrs = append(wtStrs, wH...)
		taskStrs = append(taskStrs, tH...)
		return nil
	}

	if anchor != nil {
		if anchor.RepositoryID != nil {
			repoStrs = append(repoStrs, anchor.RepositoryID.String())
		}
		if anchor.WorktreeID != nil {
			wtStrs = append(wtStrs, anchor.WorktreeID.String())
		}
		if anchor.TaskID != nil {
			taskStrs = append(taskStrs, anchor.TaskID.String())
		}
		if anchor.EpisodeRevisionID != nil {
			if err := appendHints("work_episode", "", anchor.EpisodeRevisionID.String()); err != nil {
				return false, err
			}
		}
		if anchor.WorkstreamID != nil {
			if err := appendHints("workstream", anchor.WorkstreamID.String(), ""); err != nil {
				return false, err
			}
		}
	}

	for i := range needs {
		need := &needs[i]
		if need.RepositoryID != nil {
			repoStrs = append(repoStrs, need.RepositoryID.String())
		}
		if need.WorktreeID != nil {
			wtStrs = append(wtStrs, need.WorktreeID.String())
		}
		if need.TaskID != "" {
			taskStrs = append(taskStrs, need.TaskID.String())
		}
		if need.EpisodeRevisionID != "" {
			if err := appendHints("work_episode", "", need.EpisodeRevisionID.String()); err != nil {
				return false, err
			}
		}
		if need.WorkstreamID != "" {
			if err := appendHints("workstream", need.WorkstreamID.String(), ""); err != nil {
				return false, err
			}
		}
	}

	cl, err := ResolveScopeClosure(ctx, rx, repoStrs, wtStrs, taskStrs)
	if err != nil {
		return false, err
	}
	if cl.InvalidRepo {
		return true, nil
	}
	if len(cl.AllRepos) == 0 || auth == nil {
		return false, nil
	}
	blocked, err := auth.BlockedRepositories(ctx, rx, sortedRepoIDKeys(cl.AllRepos))
	if err != nil {
		return false, err
	}
	return len(blocked) > 0, nil
}

func (s *Service) recallLedger() RecallLedgerWriter {
	if s.RecallLedger != nil {
		return s.RecallLedger
	}
	if lw, ok := s.RecallValidator.(RecallLedgerWriter); ok {
		return lw
	}
	return nil
}

func (s *Service) revalidateNeedFn() func(
	ctx context.Context,
	rx *store.ReadTx,
	live model.RecallNeed,
	nowUS int64,
) (RecallValidationOutcome, error) {
	if s.RecallValidator == nil {
		return nil
	}
	return s.RecallValidator.RevalidateForDelivery
}

// --- Recall Ledger Write Helpers (delegate to RecallLedgerWriter when wired) ---

func retireRecallNeedTx(
	tx *store.Tx,
	row *store.RecallNeed,
	live model.RecallNeed,
	terminalState model.RecallObligationState,
	nowUS int64,
) error {
	if terminalState == "" || terminalState == model.RecallObligationActive {
		return ErrInvalidQuery
	}
	if row.ObligationState != string(model.RecallObligationActive) ||
		live.ObligationState != model.RecallObligationActive {
		return nil
	}
	parent := live.RevisionID
	live.ParentRevisionID = &parent
	live.RevisionID = model.NewRevisionID()
	live.ObligationState = terminalState
	if err := live.Seal(); err != nil {
		return err
	}
	payload, err := json.Marshal(live)
	if err != nil {
		return err
	}
	updatedRow := *row
	updatedRow.RevisionID = live.RevisionID.String()
	updatedRow.ObligationState = string(terminalState)
	updatedRow.UpdatedSeq = 0
	updatedRow.PayloadJSON = string(payload)
	if err := tx.UpsertRecallNeed(updatedRow); err != nil {
		return err
	}
	reason := string(terminalState)
	_, err = tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
		RecallNeedID:     live.RecallNeedID.String(),
		EventKind:        "need_recorded",
		RetirementReason: &reason,
		OccurredAtUS:     nowUS,
		PayloadJSON:      string(payload),
	})
	return err
}

func (s *Service) updateRecallAgentResponse(
	ctx context.Context,
	anchor QueryAnchor,
	needID model.RecallNeedID,
	resp model.RecallAgentResponse,
	requestID string,
	nowUS int64,
) (model.RecallNeed, RecallAgentResponseOutcome, error) {
	scopeBlocked := func(c context.Context, rx *store.ReadTx, live model.RecallNeed) (bool, error) {
		return checkDueScopeBlocked(c, rx, s.authorizer(), &anchor, []model.RecallNeed{live})
	}
	if lw := s.recallLedger(); lw != nil {
		return lw.RecordAgentResponse(
			ctx, s.Store, needID, resp, requestID, nowUS, scopeBlocked, s.revalidateNeedFn(),
		)
	}

	var (
		updated model.RecallNeed
		outcome = RecallUpdateCommitted
	)
	err := s.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(needID.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				outcome = RecallUpdateNotClaimable
				return nil
			}
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return ErrCorrupt
		}
		// Never resurrect or mutate a non-active need.
		if row.ObligationState != string(model.RecallObligationActive) ||
			live.ObligationState != model.RecallObligationActive {
			outcome = RecallUpdateNotClaimable
			return nil
		}

		rowMatchesReq := row.ActiveRetrievalRequestID != nil && *row.ActiveRetrievalRequestID == requestID
		liveMatchesReq := live.ActiveRetrievalRequestID != nil && *live.ActiveRetrievalRequestID == requestID
		ownedByReq := rowMatchesReq && liveMatchesReq

		switch resp {
		case model.RecallResponseRetrievalClaimed:
			blk, bErr := scopeBlocked(ctx, tx.ReadTx, live)
			if bErr != nil {
				return bErr
			}
			if blk {
				outcome = RecallUpdateRepoRestricted
				return nil
			}
			if live.ObligationExpiresAtUS != nil && *live.ObligationExpiresAtUS <= nowUS {
				if err := retireRecallNeedTx(tx, row, live, model.RecallObligationExpired, nowUS); err != nil {
					return err
				}
				outcome = RecallUpdateNotClaimable
				return nil
			}
			if s.RecallValidator != nil {
				vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, tx.ReadTx, live, nowUS)
				if vErr != nil {
					return vErr
				}
				switch vOut.Kind {
				case RecallUnavailable:
					outcome = RecallUpdateUnavailable
					return nil
				case RecallTerminal:
					if err := retireRecallNeedTx(tx, row, live, vOut.TerminalState, nowUS); err != nil {
						return err
					}
					outcome = RecallUpdateNotClaimable
					return nil
				}
			}
			if ownedByReq &&
				row.AgentResponse == string(model.RecallResponseRetrievalReturned) &&
				live.AgentResponse == model.RecallResponseRetrievalReturned {
				updated = live
				outcome = RecallUpdateAlreadyReturned
				return nil
			}
			if ownedByReq &&
				row.AgentResponse == string(model.RecallResponseRetrievalClaimed) &&
				live.AgentResponse == model.RecallResponseRetrievalClaimed {
				updated = live
				outcome = RecallUpdateCommitted
				return nil
			}
			if row.AgentResponse != string(model.RecallResponseNotRetrieved) ||
				live.AgentResponse != model.RecallResponseNotRetrieved ||
				row.ActiveRetrievalRequestID != nil ||
				live.ActiveRetrievalRequestID != nil {
				outcome = RecallUpdateNotClaimable
				return nil
			}

		case model.RecallResponseRetrievalReturned:
			if !ownedByReq {
				outcome = RecallUpdateNotClaimable
				return nil
			}
			blk, bErr := scopeBlocked(ctx, tx.ReadTx, live)
			if bErr != nil {
				return bErr
			}
			if blk {
				outcome = RecallUpdateRepoRestricted
				return nil
			}
			if row.AgentResponse == string(model.RecallResponseRetrievalReturned) &&
				live.AgentResponse == model.RecallResponseRetrievalReturned {
				updated = live
				outcome = RecallUpdateAlreadyReturned
				return nil
			}
			if row.AgentResponse != string(model.RecallResponseRetrievalClaimed) ||
				live.AgentResponse != model.RecallResponseRetrievalClaimed {
				outcome = RecallUpdateNotClaimable
				return nil
			}
			if live.ObligationExpiresAtUS != nil && *live.ObligationExpiresAtUS <= nowUS {
				if err := retireRecallNeedTx(tx, row, live, model.RecallObligationExpired, nowUS); err != nil {
					return err
				}
				outcome = RecallUpdateNotClaimable
				return nil
			}
			if s.RecallValidator != nil {
				vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, tx.ReadTx, live, nowUS)
				if vErr != nil {
					return vErr
				}
				switch vOut.Kind {
				case RecallUnavailable:
					outcome = RecallUpdateUnavailable
					return nil
				case RecallTerminal:
					if err := retireRecallNeedTx(tx, row, live, vOut.TerminalState, nowUS); err != nil {
						return err
					}
					outcome = RecallUpdateNotClaimable
					return nil
				}
			}

		case model.RecallResponseRetrievalUnknown:
			if !ownedByReq ||
				row.AgentResponse != string(model.RecallResponseRetrievalClaimed) ||
				live.AgentResponse != model.RecallResponseRetrievalClaimed {
				outcome = RecallUpdateNotClaimable
				return nil
			}

		default:
			return ErrInvalidQuery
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
		outcome = RecallUpdateCommitted
		return nil
	})
	return updated, outcome, err
}

func (s *Service) transitionRecallNeedTerminal(
	ctx context.Context,
	needID model.RecallNeedID,
	terminalState model.RecallObligationState,
	nowUS int64,
) error {
	if lw := s.recallLedger(); lw != nil {
		return lw.TransitionNeedTerminal(
			ctx, s.Store, needID, terminalState, nowUS, s.revalidateNeedFn(),
		)
	}
	if terminalState == "" || terminalState == model.RecallObligationActive {
		return ErrInvalidQuery
	}
	return s.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		row, err := tx.GetRecallNeed(needID.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return ErrCorrupt
		}
		if row.ObligationState != string(model.RecallObligationActive) ||
			live.ObligationState != model.RecallObligationActive {
			return nil
		}
		targetState := terminalState
		if s.RecallValidator != nil {
			vOut, vErr := s.RecallValidator.RevalidateForDelivery(ctx, tx.ReadTx, live, nowUS)
			if vErr != nil {
				return vErr
			}
			if vOut.Kind != RecallTerminal {
				return nil
			}
			targetState = vOut.TerminalState
		}
		return retireRecallNeedTx(tx, row, live, targetState, nowUS)
	})
}
