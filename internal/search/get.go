package search

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"evertrace/internal/model"
	"evertrace/internal/store"
)

// Get retrieves full redacted detail for a ref (or `history:<file>` code edit
// chain), expanding the ±1 grounded provenance window (<= 4 × 800B, next_refs <= 8)
// for atom_revision and semantic_digest, truncating payloads > 8192B, and
// recording strong vitality use.
func (s *Service) Get(ctx context.Context, req GetRequest) (*GetResult, error) {
	if s.Store == nil {
		return nil, ErrStore
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wsSpec, err := ParseWorkspaceSpec(req.Workspace)
	if err != nil {
		return emptyGetResult(
			req.RequestID, StatusInvalidInput, req.Workspace, CompletenessUnknown, "invalid_workspace",
		), nil
	}
	anchor := applyWorkspaceToAnchor(req.Anchor, wsSpec)
	scopeLabel := formatScopeLabel(wsSpec, anchor)

	// Reject unresolved passive non-@active scopes fail-closed.
	if wsSpec.Kind != WorkspaceActive && anchor.RepositoryID == nil && anchor.WorktreeID == nil {
		return emptyGetResult(
			req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved",
		), nil
	}

	if fileQuery, isHistory := ParseHistoryQuery(req.Input); isHistory {
		return s.getCodeEvolutionChain(ctx, req.RequestID, anchor, scopeLabel, fileQuery)
	}

	identifier := strings.TrimSpace(req.Input)
	if identifier == "" {
		return emptyGetResult(
			req.RequestID, StatusInvalidInput, scopeLabel, CompletenessUnknown, "invalid_identifier",
		), nil
	}

	auth := s.authorizer()
	nowUS := s.clock().NowUS()

	var (
		obj             *resolvedObject
		scopeUnresolved bool
		notFound        bool
		restricted      bool
		forgottenSrc    bool
		windowItems     []ServiceItem
		overflowRefs    []string
	)
	err = s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var sErr error
		scopeUnresolved, restricted, sErr = resolveGetScope(ctx, rx, &anchor, auth)
		if sErr != nil || scopeUnresolved || restricted {
			return sErr
		}
		var rErr error
		obj, rErr = resolveGetObject(rx, identifier)
		if rErr != nil {
			if errors.Is(rErr, store.ErrNotFound) {
				notFound = true
				return nil
			}
			return rErr
		}
		if obj.repoID == nil && obj.wtID != nil && *obj.wtID != "" {
			wtRepos, wtInv, wErr := resolveWorktreeRepoIDs(ctx, rx, []string{*obj.wtID})
			if wErr != nil {
				return wErr
			}
			if wtInv[*obj.wtID] {
				restricted = true
				return nil
			}
			rids := wtRepos[*obj.wtID]
			if len(rids) == 0 {
				if anchor.RepositoryID != nil {
					restricted = true
					return nil
				}
			} else if len(rids) == 1 {
				r := rids[0].String()
				obj.repoID = &r
			}
		}
		if anchor.RepositoryID != nil {
			if obj.repoID != nil && *obj.repoID != "" {
				objRepoID, pErr := model.ParseRepositoryID(*obj.repoID)
				if pErr != nil || objRepoID != *anchor.RepositoryID {
					restricted = true
					return nil
				}
			} else if obj.taskID != nil && *obj.taskID != "" {
				if tid, pErr := model.ParseTaskID(*obj.taskID); pErr == nil {
					taskRepos, _, tInv, tErr := resolveTaskScopeOwnership(ctx, rx, tid)
					if tErr != nil {
						return tErr
					}
					if tInv {
						restricted = true
						return nil
					}
					if len(taskRepos) > 0 {
						if _, ok := taskRepos[*anchor.RepositoryID]; !ok {
							restricted = true
							return nil
						}
					}
				}
			}
		}
		allowed, aErr := auth.AuthorizeObject(
			ctx, rx, anchor.RepositoryID, obj.kind, obj.objectRef, obj.revisionRef, obj.repoID,
		)
		if aErr != nil {
			return aErr
		}
		if !allowed {
			restricted = true
			return nil
		}
		var ex exclusionChecker
		if ex.isHashSuppressed(rx, obj.suppressionH) {
			forgottenSrc = true
		}

		// Expand ±1 grounded evidence window for atom_revision and semantic_digest.
		if !forgottenSrc && (obj.kind == "atom_revision" || obj.kind == "semantic_digest") {
			var anchorObs []model.SourceObservationID
			var extraRefs []string
			if obj.atomObj != nil {
				anchorObs, extraRefs = extractAnchorObsFromAtom(*obj.atomObj)
			} else if obj.digestObj != nil {
				anchorObs, extraRefs = extractAnchorObsFromDigest(*obj.digestObj)
			}
			repoForWindow := anchor.RepositoryID
			if repoForWindow == nil && obj.repoID != nil {
				if rid, pErr := model.ParseRepositoryID(*obj.repoID); pErr == nil {
					repoForWindow = &rid
				}
			}
			wItems, oRefs, wErr := expandGroundedEvidenceWindow(
				ctx, rx, repoForWindow, scopeLabel, anchorObs, extraRefs, auth, s.DeviceKey,
			)
			if wErr != nil {
				return wErr
			}
			windowItems = wItems
			overflowRefs = oRefs
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if scopeUnresolved {
		return emptyGetResult(
			req.RequestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved",
		), nil
	}
	if restricted {
		return emptyGetResult(
			req.RequestID, StatusNotFound, scopeLabel, CompletenessComplete, "source_read_restricted",
		), nil
	}
	if notFound {
		return emptyGetResult(req.RequestID, StatusNotFound, scopeLabel, CompletenessComplete), nil
	}

	cleanPayload := RedactOutputText(obj.payloadText, s.DeviceKey)
	payloadOmitted := false
	if len(cleanPayload) > GetPayloadMaxBytes {
		cleanPayload = ""
		payloadOmitted = true
	}

	warnings := make([]string, 0, 2)
	if payloadOmitted {
		warnings = append(warnings, "payload_available_by_local_object_ref")
	}
	if forgottenSrc {
		warnings = append(warnings, "source_retained_object_forgotten")
	}

	// Strong vitality feedback (wakes dormant atoms/procedures unless source was forgotten).
	if !forgottenSrc && s.VitalityRecorder != nil && obj.objectRef != "" {
		switch obj.kind {
		case "atom_revision":
			_ = s.VitalityRecorder.RecordStrongUse(ctx, "atom", obj.objectRef, true, nowUS)
		case "procedure_revision":
			_ = s.VitalityRecorder.RecordStrongUse(ctx, "procedure", obj.objectRef, true, nowUS)
		}
	}

	items := make([]ServiceItem, 0, 1+len(windowItems))
	items = append(items, ServiceItem{
		Partition:            obj.partition,
		Kind:                 obj.kind,
		ObjectRef:            obj.objectRef,
		ObjectRevisionRef:    obj.revisionRef,
		SourceRevisionRef:    obj.sourceRevRef,
		Scope:                scopeLabel,
		Authority:            obj.authority,
		ContentTrust:         obj.contentTrust,
		CaptureCompleteness:  obj.completeness,
		InstructionAuthority: model.InstructionAuthorityNone,
		Text:                 cleanPayload,
	})
	items = append(items, windowItems...)

	if overflowRefs == nil {
		overflowRefs = []string{}
	}
	return &GetResult{
		RequestID:    req.RequestID,
		Status:       StatusOk,
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: CompletenessComplete,
		Items:        items,
		Warnings:     warnings,
		Truncated:    payloadOmitted,
		NextRefs:     overflowRefs,
	}, nil
}

// resolveGetScope resolves a worktree-only anchor to its owning repository and
// enforces BlockedRepositories (disabled / trust-revoked / purged) read gates
// across anchor.RepositoryID, anchor.WorktreeID, and anchor.TaskID closure.
func resolveGetScope(
	ctx context.Context,
	rx *store.ReadTx,
	anchor *QueryAnchor,
	auth ReadAuthorizer,
) (scopeUnresolved bool, restricted bool, err error) {
	norm, err := resolveNormalizedScope(ctx, rx, anchor, auth, scopeResolveMode{
		strictWorktree:    true,
		mapDeadlineToFlag: false,
	})
	if err != nil {
		return false, false, err
	}
	return norm.scopeUnresolved, norm.repoBlocked, nil
}

func (s *Service) getCodeEvolutionChain(
	ctx context.Context,
	requestID string,
	anchor QueryAnchor,
	scopeLabel string,
	fileQuery string,
) (*GetResult, error) {
	if len(fileQuery) == 0 || len(fileQuery) > 256 {
		return emptyGetResult(
			requestID, StatusInvalidInput, scopeLabel, CompletenessComplete, "invalid_history_query",
		), nil
	}
	auth := s.authorizer()
	var (
		scopeUnresolved bool
		restricted      bool
		steps           []CodeEvolutionStep
	)
	err := s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var sErr error
		scopeUnresolved, restricted, sErr = resolveGetScope(ctx, rx, &anchor, auth)
		if sErr != nil || scopeUnresolved || restricted {
			return sErr
		}
		var cErr error
		steps, cErr = collectCodeEvolutionChain(
			ctx, rx, anchor.RepositoryID, fileQuery, auth, s.DeviceKey, CodeEvolutionMaxSteps,
		)
		return cErr
	})
	if err != nil {
		return nil, err
	}
	if scopeUnresolved {
		return emptyGetResult(
			requestID, StatusScopeUnresolved, scopeLabel, CompletenessUnknown, "scope_unresolved",
		), nil
	}
	if restricted {
		return emptyGetResult(
			requestID, StatusNotFound, scopeLabel, CompletenessComplete, "source_read_restricted",
		), nil
	}
	if len(steps) == 0 {
		return emptyGetResult(requestID, StatusNoMatch, scopeLabel, CompletenessComplete), nil
	}

	nextRefs := make([]string, 0, min(len(steps), CodeEvolutionMaxNextRefs))
	for i := len(steps) - 1; i >= 0 && len(nextRefs) < CodeEvolutionMaxNextRefs; i-- {
		nextRefs = append(nextRefs, steps[i].ObsRef)
	}
	payloadBytes, err := json.Marshal(map[string]any{
		"file_query": fileQuery,
		"step_count": len(steps),
		"steps":      steps,
	})
	if err != nil {
		return nil, err
	}
	firstSrc := ""
	if len(nextRefs) > 0 {
		firstSrc = nextRefs[0]
	}
	return &GetResult{
		RequestID:    requestID,
		Status:       StatusOk,
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: CompletenessComplete,
		Items: []ServiceItem{
			{
				Partition:            PartitionEvidence,
				Kind:                 "code_evolution_chain",
				ObjectRef:            "history:" + fileQuery,
				SourceRevisionRef:    firstSrc,
				Scope:                scopeLabel,
				ContentTrust:         model.ContentTrustObserved,
				CaptureCompleteness:  "complete",
				InstructionAuthority: model.InstructionAuthorityNone,
				Text:                 string(payloadBytes),
			},
		},
		Warnings:  []string{},
		Truncated: false,
		NextRefs:  nextRefs,
	}, nil
}

func emptyGetResult(
	requestID string,
	status ServiceStatus,
	scope string,
	comp RetrievalCompleteness,
	warnings ...string,
) *GetResult {
	w := append([]string(nil), warnings...)
	if w == nil {
		w = []string{}
	}
	return &GetResult{
		RequestID:    requestID,
		Status:       status,
		Scope:        scope,
		Freshness:    "current",
		Completeness: comp,
		Items:        []ServiceItem{},
		Warnings:     w,
		Truncated:    false,
		NextRefs:     []string{},
	}
}
