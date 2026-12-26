package search

import (
	"context"
	"errors"

	"evertrace/core/model"
	"evertrace/core/security"
	"github.com/ncruces/go-sqlite3"
)

func candidateToServiceItem(c SearchCandidate, scopeLabel string, key *security.DeviceKey) ServiceItem {
	kind := c.ObjectKind
	if kind == "" {
		kind = string(c.RowVariant)
	}
	trust := model.ContentTrust(c.ContentTrust)
	if trust == "" {
		if c.RowVariant == CandidateEvidenceSurface {
			trust = model.ContentTrustObserved
		} else {
			trust = trustForAuthority(c.Authority)
		}
	}
	var app string
	if c.SemanticResolution != nil && c.SemanticResolution.Normative != nil {
		app = string(*c.SemanticResolution.Normative)
	}
	return ServiceItem{
		Partition:            partitionForKind(kind),
		Kind:                 kind,
		ObjectRef:            c.SourceRef,
		ObjectRevisionRef:    c.CandidateID,
		SourceRevisionRef:    c.SourceRef,
		Scope:                scopeLabel,
		Applicability:        app,
		Authority:            c.Authority,
		ContentTrust:         trust,
		CaptureCompleteness:  c.CaptureCompleteness,
		InstructionAuthority: model.InstructionAuthorityNone,
		Text:                 RedactOutputText(c.Text, key),
		Conflicted:           c.Conflicted,
	}
}

func buildSearchResult(
	requestID string,
	scopeLabel string,
	cwdOnly bool,
	dormantFallback bool,
	found *EngineResult,
	items []ServiceItem,
	classificationOmitted map[string]struct{},
	blockedCandidates map[string]struct{},
) *SearchResult {
	degraded := make(map[string]struct{}, len(found.DegradedReasons))
	for k := range found.DegradedReasons {
		degraded[k] = struct{}{}
	}
	for _, it := range items {
		if it.Authority == "project_policy" && it.Applicability == "support_unavailable" {
			degraded["project_policy_support_unavailable"] = struct{}{}
		}
	}

	_, trimmed := degraded["retrieval_budget_exhausted"]
	unproven := trimmed ||
		found.Completeness == CompletenessUnknown ||
		found.Budget.LatencyUSRemaining == 0 ||
		hasAnyKey(degraded,
			"search_deadline_exhausted",
			"source_read_restricted",
			"project_policy_support_unavailable",
		)

	omitted := make(map[string]struct{}, len(found.OmittedRefs)+len(classificationOmitted))
	for k := range found.OmittedRefs {
		omitted[k] = struct{}{}
	}
	for k := range classificationOmitted {
		omitted[k] = struct{}{}
	}
	for blk := range blockedCandidates {
		delete(omitted, blk)
	}

	var status ServiceStatus
	switch {
	case unproven || len(omitted) > 0:
		status = StatusPartial
	case found.Completeness == CompletenessConflicted && len(found.Candidates) > 0:
		status = StatusConflict
	case len(degraded) > 0:
		status = StatusPartial
	case len(items) == 0:
		status = StatusNoMatch
	default:
		status = StatusOk
	}

	completeness := found.Completeness
	if completeness == CompletenessComplete && status == StatusPartial {
		completeness = CompletenessPartial
	}

	warnings := sortedSetKeys(degraded)
	if cwdOnly {
		warnings = append(warnings, "cwd_only_scope")
	}
	if dormantFallback {
		warnings = append(warnings, "dormant_fallback_results")
	}
	if warnings == nil {
		warnings = []string{}
	}

	nextRefs := sortedSetKeys(omitted)
	if len(nextRefs) > SearchMaxNextRefs {
		nextRefs = nextRefs[:SearchMaxNextRefs]
	}
	if nextRefs == nil {
		nextRefs = []string{}
	}

	return &SearchResult{
		RequestID:    requestID,
		Status:       status,
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: completeness,
		Items:        items,
		Warnings:     warnings,
		Truncated:    trimmed || len(omitted) > 0,
		NextRefs:     nextRefs,
	}
}

func applyWorkspaceToAnchor(anchor QueryAnchor, ws WorkspaceSpec) QueryAnchor {
	out := anchor
	switch ws.Kind {
	case WorkspaceRepository:
		out.RepositoryID = ws.RepositoryID
		out.WorktreeID = nil
		out.TaskID = nil
		out.WorkstreamID = nil
		out.EpisodeRevisionID = nil
	case WorkspaceWorktree:
		if out.WorktreeID == nil || ws.WorktreeID == nil || *out.WorktreeID != *ws.WorktreeID {
			out.RepositoryID = nil
		}
		out.WorktreeID = ws.WorktreeID
		out.TaskID = nil
		out.WorkstreamID = nil
		out.EpisodeRevisionID = nil
	}
	return out
}

func formatScopeLabel(ws WorkspaceSpec, anchor QueryAnchor) string {
	switch ws.Kind {
	case WorkspaceRepository:
		if ws.RepositoryID != nil {
			return ws.RepositoryID.String()
		}
	case WorkspaceWorktree:
		if ws.WorktreeID != nil {
			return ws.WorktreeID.String()
		}
	case WorkspacePathHint:
		return ws.PathHint
	}
	if anchor.WorktreeID != nil {
		return anchor.WorktreeID.String()
	}
	if anchor.RepositoryID != nil {
		return anchor.RepositoryID.String()
	}
	if anchor.TaskID != nil {
		return anchor.TaskID.String()
	}
	return "@active"
}

func isSearchDeadlineErr(parentCtx context.Context, phaseCtxErr, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrDeadlineExhausted) {
		return true
	}
	if parentCtx != nil && parentCtx.Err() != nil {
		return false
	}
	return errors.Is(phaseCtxErr, context.DeadlineExceeded) || errors.Is(err, sqlite3.INTERRUPT)
}

func emptySearchResult(requestID string, status ServiceStatus, scope string, comp RetrievalCompleteness, warnings ...string) *SearchResult {
	w := append([]string(nil), warnings...)
	if w == nil {
		w = []string{}
	}
	return &SearchResult{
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

func hasAnyKey(m map[string]struct{}, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
