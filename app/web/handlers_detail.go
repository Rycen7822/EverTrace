package web

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"evertrace/app/governance"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type readDetailReq struct {
	Kind       string  `json:"kind"`
	Reference  string  `json:"reference"`
	Revision   *string `json:"revision,omitempty"`
	Surface    string  `json:"surface"`
	ObjectKind string  `json:"object_kind"`
}

func (s *Server) handleReadDetail(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readDetailReq](raw)
	if err != nil {
		return nil, err
	}
	if req.Surface != "explorer" && req.Surface != "inbox" && req.Surface != "system" {
		return nil, errInvalidInput()
	}
	if len(req.ObjectKind) == 0 || len(req.ObjectKind) > 64 || !validRef(req.Reference) {
		return nil, errInvalidInput()
	}
	rev := derefStr(req.Revision)
	if req.Revision != nil && !validRef(rev) {
		return nil, errInvalidInput()
	}
	if req.ObjectKind == "job" || strings.HasPrefix(req.Reference, "runtime:job:") {
		return nil, errInvalidInput()
	}
	if req.Surface == "inbox" && req.ObjectKind == "revision_proposal_revision" {
		return s.handleReadProposalReviewDetail(ctx, req.Reference, rev)
	}
	if req.ObjectKind == "source_receipt" || req.ObjectKind == "source_observation" {
		return s.handleReadSourceDetail(ctx, req.Reference, rev, req.ObjectKind, req.Surface)
	}
	return s.handleReadObjectDetail(ctx, req.Reference, rev, req.ObjectKind, req.Surface)
}

func (s *Server) handleReadSourceDetail(ctx context.Context, ref, rev, objKind, surface string) (any, error) {
	var (
		frontier   uint64
		rec        *store.SourceRecord
		suppressed bool
		catalogDir string
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		rec, err = lookupSourceRecord(rx, ref, rev)
		if err != nil || rec == nil {
			return err
		}
		allowed, err := rx.IsSourceRecordReadable(rec)
		if err != nil {
			return err
		}
		if !allowed {
			rec = nil
			return nil
		}
		if rec.SuppressionRefHash != nil {
			if supps, err := rx.ListSuppressionHashes(); err == nil {
				for _, sh := range supps {
					if sh.RefHash == *rec.SuppressionRefHash {
						suppressed = true
						break
					}
				}
			}
		}
		if sessPage, err := rx.ListSourceCatalog(store.SourceCatalogQuery{
			SourceInstanceID: rec.SourceInstanceID, IncludeSubagents: true, Limit: 2,
		}); err == nil && len(sessPage.Items) == 1 && sessPage.Items[0].SourceRevision == rec.SourceRevision {
			catalogDir = derefStr(sessPage.Items[0].WorkspaceHint)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	if rec == nil {
		return map[string]any{"found": false, "frontier": strconv.FormatUint(frontier, 10), "selection": nil}, nil
	}

	previewText := s.readSourceRecordText(ctx, *rec, sourcePreviewMaxBytes)
	presentation := "unavailable"
	if previewText != "" {
		if int64(len(previewText)) == rec.ProtectedLength && rec.ProtectedLength <= sourcePreviewMaxBytes {
			presentation = "inline"
		} else {
			presentation = "preview"
		}
	}

	var obsMeta struct {
		ContentTrust string `json:"content_trust"`
		Completeness string `json:"completeness"`
	}
	_ = json.Unmarshal([]byte(rec.ObservationJSON), &obsMeta)

	dirPath := catalogDir
	if dirPath == "" && previewText != "" {
		dirPath = ExtractInlineDirectory(previewText, rec.SourceKind, presentation, rec.SourceSessionRef, rec.ProtectedLength)
	}
	var parsed *JSONLTurnView
	if previewText != "" {
		p := ParseHumanJSONL(previewText, false)
		parsed = &p
	}

	displayRef := rec.SourceObservationID
	if objKind == "source_receipt" {
		displayRef = rec.SourceReceiptID
	}
	var srcPrev any
	if presentation == "inline" || presentation == "preview" {
		srcPrev = previewText
	}
	return map[string]any{
		"found":          true,
		"frontier":       strconv.FormatUint(frontier, 10),
		"source_preview": srcPrev,
		"item": map[string]any{
			"stable_key": displayRef, "object_ref": displayRef, "revision_ref": displayRef,
			"display_ref": displayRef, "export_ref": displayRef, "object_kind": objKind, "is_source_record": true,
		},
		"evidence": map[string]any{
			"parsed": parsed, "suppressed": suppressed, "presentation": presentation,
			"protected_length": rec.ProtectedLength, "source_kind": rec.SourceKind,
			"source_role": sourceRoleFromRecord(*rec), "content_trust": firstNonEmpty(obsMeta.ContentTrust, "observed"),
			"observation_role": rec.ObservationRole, "completeness": firstNonEmpty(obsMeta.Completeness, "complete"),
			"archive_mode": rec.ArchiveMode,
		},
		"source_context": map[string]any{
			"event_time_us": rec.EventTimeUS, "recorded_at_us": rec.RecordedAtUS,
			"session": rec.SourceSessionRef, "directory_path": dirPath,
		},
		"selection": detailSelection(displayRef, displayRef, displayRef, objKind, surface),
	}, nil
}

func detailSelection(key, revision, object, kind, surface string) map[string]any {
	return map[string]any{"key": key, "revision": revision, "object": object, "kind": kind, "surface": surface}
}

func (s *Server) handleReadObjectDetail(ctx context.Context, ref, rev, objKind, surface string) (any, error) {
	if !isOpenableKind(objKind) {
		return nil, errInvalidInput()
	}
	target := firstNonEmpty(rev, ref)
	var out map[string]any
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier := uint64(max(meta.SeqCounter, 0))
		switch objKind {
		case "atom_revision":
			out, err = s.readAtomDetailTx(rx, target, objKind, surface, frontier)
		case "procedure_revision":
			out, err = s.readProcedureDetailTx(rx, target, objKind, surface, frontier)
		case "core_membership":
			out, err = readCoreMembershipDetailTx(rx, target, objKind, surface, frontier)
		case "work_episode":
			out, err = s.readWorkEpisodeDetailTx(ctx, rx, target, objKind, surface, frontier)
		case "semantic_digest":
			out, err = readSemanticDigestDetailTx(rx, target, objKind, surface, frontier)
		case "revision_proposal_revision":
			out, err = readProposalDetailTx(rx, target, objKind, surface, frontier)
		}
		if err == nil && out == nil {
			out = map[string]any{"found": false, "frontier": strconv.FormatUint(frontier, 10), "selection": nil}
		}
		return err
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) readAtomDetailTx(rx *store.ReadTx, target, objKind, surface string, frontier uint64) (map[string]any, error) {
	row, a, err := lookupAtomByRef(rx, target)
	if err != nil || a == nil {
		return nil, err
	}
	if ok, err := isModelScopeReadableTx(rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID), a.Scope); err != nil || !ok {
		return nil, err
	}
	vitState, vitReason, vitFade := s.lookupVitality(rx, "atom", a.AtomID.String())
	if vitReason == "" && vitState == "dormant" {
		vitReason = "idle_expired"
	}
	canCorrect := surface == "explorer" && row.IsCurrent && a.LifecycleStatus == model.AtomLifecycleActive &&
		(a.Scope.Kind == model.ScopeTask || a.Scope.Kind == model.ScopeWorktree || a.Scope.Kind == model.ScopeRepository)
	stableKey := "atom:" + a.AtomID.String()
	return map[string]any{
		"found":         true,
		"frontier":      strconv.FormatUint(frontier, 10),
		"semantic_text": a.Value.Text,
		"item": map[string]any{
			"stable_key": stableKey, "object_ref": a.AtomID.String(), "revision_ref": a.RevisionID.String(),
			"display_ref": a.RevisionID.String(), "export_ref": a.AtomID.String(), "object_kind": objKind,
			"support_state": derefStr(row.SupportState), "is_current": row.IsCurrent,
			"vitality_state": vitState, "vitality_reason": vitReason, "vitality_fade_pct": vitFade,
		},
		"detail_kind":    "atom",
		"atom":           a,
		"scope_display":  resolveScopeDisplayTx(rx, a.Scope),
		"source_digests": enrichSourceDigestsTx(rx, a.EvidenceRefs),
		"can_correct":    canCorrect,
		"can_wake":       vitState == "dormant",
		"can_forget":     true,
		"show_content":   true,
		"show_revisions": true,
		"selection":      detailSelection(stableKey, a.RevisionID.String(), a.AtomID.String(), objKind, surface),
	}, nil
}

func (s *Server) readProcedureDetailTx(rx *store.ReadTx, target, objKind, surface string, frontier uint64) (map[string]any, error) {
	row, pr, err := lookupProcedureByRef(rx, target)
	if err != nil || pr == nil {
		return nil, err
	}
	if ok, err := isModelScopeReadableTx(rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), "", pr.Draft.Scope); err != nil || !ok {
		return nil, err
	}
	pubState := row.PublicationState
	vitState, vitReason, vitFade := s.lookupVitality(rx, "procedure", pr.ProcedureID.String())
	if vitReason == "" && vitState == "dormant" {
		vitReason = "idle_expired"
	}
	canSuspend := surface == "explorer" && row.IsCurrent &&
		(pubState == "active_probationary" || pubState == "active_stable" || pubState == "review_hold")
	stableKey := "procedure:" + pr.ProcedureID.String()
	return map[string]any{
		"found":         true,
		"frontier":      strconv.FormatUint(frontier, 10),
		"semantic_text": pr.Draft.Summary,
		"item": map[string]any{
			"stable_key": stableKey, "object_ref": pr.ProcedureID.String(), "revision_ref": pr.RevisionID.String(),
			"display_ref": pr.RevisionID.String(), "export_ref": pr.ProcedureID.String(), "object_kind": objKind,
			"publication_state": pubState, "support_state": derefStr(row.SupportState), "is_current": row.IsCurrent,
			"vitality_state": vitState, "vitality_reason": vitReason, "vitality_fade_pct": vitFade,
		},
		"detail_kind":    "procedure",
		"procedure":      pr,
		"scope_display":  resolveScopeDisplayTx(rx, pr.Draft.Scope),
		"source_digests": enrichSourceDigestsTx(rx, pr.Draft.EvidenceRefs),
		"can_suspend":    canSuspend,
		"can_wake":       vitState == "dormant",
		"can_forget":     true,
		"show_content":   true,
		"show_revisions": true,
		"selection":      detailSelection(stableKey, pr.RevisionID.String(), pr.ProcedureID.String(), objKind, surface),
	}, nil
}

func readCoreMembershipDetailTx(rx *store.ReadTx, target, objKind, surface string, frontier uint64) (map[string]any, error) {
	row, cm, err := lookupCoreMembershipByRef(rx, target)
	if err != nil || cm == nil {
		return nil, err
	}
	if ok, err := rx.IsRepositoryReadable(derefStr(row.RepositoryID)); err != nil || !ok {
		return nil, err
	}
	if ok, err := rx.IsRepositoryReadable(cm.ScopeIdentity.RepositoryID.String()); err != nil || !ok {
		return nil, err
	}
	stableKey := "core_membership:" + cm.CoreMembershipID.String()
	return map[string]any{
		"found":    true,
		"frontier": strconv.FormatUint(frontier, 10),
		"item": map[string]any{
			"stable_key": stableKey, "object_ref": cm.CoreMembershipID.String(), "revision_ref": cm.MembershipRevisionID.String(),
			"display_ref": cm.MembershipRevisionID.String(), "export_ref": cm.CoreMembershipID.String(), "object_kind": objKind,
		},
		"detail_kind":     "core_membership",
		"core_membership": cm,
		"can_forget":      true,
		"show_content":    true,
		"show_revisions":  true,
		"selection":       detailSelection(stableKey, cm.MembershipRevisionID.String(), cm.CoreMembershipID.String(), objKind, surface),
	}, nil
}

func (s *Server) readWorkEpisodeDetailTx(
	ctx context.Context, rx *store.ReadTx, target, objKind, surface string, frontier uint64,
) (map[string]any, error) {
	row, ep, err := lookupWorkEpisodeByRef(rx, target)
	if err != nil || ep == nil {
		return nil, err
	}
	if ok, err := rx.IsScopeReadable(
		derefStr(row.RepositoryID), derefStr(row.WorktreeID), firstNonEmpty(row.TaskID, ep.TaskID.String()),
	); err != nil || !ok {
		return nil, err
	}
	var digests []episodeDigestCard
	for _, dRef := range ep.SemanticDigestRefs[:min(len(ep.SemanticDigestRefs), 4)] {
		if dRow, d, err := lookupDigestByID(rx, dRef); err == nil && d != nil {
			if ok, err := isDigestReadableTx(rx, dRow, d); err == nil && ok {
				digests = append(digests, buildEpisodeDigestCard(*dRow, false))
			}
		}
	}
	type epTurn struct {
		ObsRef    string        `json:"obs_ref"`
		Parsed    JSONLTurnView `json:"parsed"`
		Truncated bool          `json:"truncated,omitempty"`
	}
	var turns []epTurn
	for _, obsRef := range ep.SourceObservationRefs[:min(len(ep.SourceObservationRefs), 24)] {
		rec, err := lookupSourceRecord(rx, obsRef.String(), obsRef.String())
		if err != nil || rec == nil {
			continue
		}
		if ok, err := rx.IsSourceRecordReadable(rec); err != nil || !ok {
			continue
		}
		txt := s.readSourceRecordText(ctx, *rec, 2048)
		if txt == "" {
			continue
		}
		parsed := ParseHumanJSONL(txt, false)
		if parsed.IsMeta && parsed.Role == "system" {
			continue
		}
		turns = append(turns, epTurn{
			ObsRef: obsRef.String(), Parsed: parsed, Truncated: rec.ProtectedLength > int64(len(txt)),
		})
	}
	stableKey := "work_episode:" + ep.RevisionID.String()
	return map[string]any{
		"found":    true,
		"frontier": strconv.FormatUint(frontier, 10),
		"item": map[string]any{
			"stable_key": stableKey, "object_ref": ep.EpisodeID.String(), "revision_ref": ep.RevisionID.String(),
			"display_ref": ep.RevisionID.String(), "export_ref": ep.EpisodeID.String(), "object_kind": objKind,
		},
		"detail_kind":  "work_episode",
		"work_episode": ep,
		"digests":      digests,
		"turns":        turns,
		"show_content": true,
		"selection":    detailSelection(stableKey, ep.RevisionID.String(), ep.EpisodeID.String(), objKind, surface),
	}, nil
}

type digestDeltaSpec struct {
	shortTitle string
	title      string
	items      []model.SemanticStructuredDelta
}

func digestDeltaSpecs(app model.SemanticDigestApplication) []digestDeltaSpec {
	return []digestDeltaSpec{
		{"决定", "关键决定", app.DecisionDelta},
		{"未走通", "未走通路径", app.FailedRoutes},
		{"结果", "产出结果", app.OutcomeDelta},
		{"未解决", "未解决事项", app.OpenLoops},
		{"已解决", "已解决事项", app.ResolvedItems},
		{"进展", "阶段进展", app.ProgressDelta},
	}
}

func readSemanticDigestDetailTx(rx *store.ReadTx, target, objKind, surface string, frontier uint64) (map[string]any, error) {
	row, d, err := lookupDigestByID(rx, target)
	if err != nil || d == nil {
		return nil, err
	}
	if ok, err := isDigestReadableTx(rx, row, d); err != nil || !ok {
		return nil, err
	}
	epLabel, epGoal := "", ""
	if d.EpisodeRevisionID != nil {
		if _, ep, err := lookupWorkEpisodeByRef(rx, d.EpisodeRevisionID.String()); err == nil && ep != nil {
			epLabel, epGoal = ep.PhaseContract.PhaseLabel, ep.PhaseContract.LocalGoal
		}
	}
	id := d.SemanticDigestID.String()
	stableKey := "semantic_digest:" + id
	return map[string]any{
		"found":    true,
		"frontier": strconv.FormatUint(frontier, 10),
		"item": map[string]any{
			"stable_key": stableKey, "object_ref": id, "revision_ref": id,
			"display_ref": id, "export_ref": id, "object_kind": objKind,
		},
		"detail_kind":        "digest",
		"digest":             d,
		"episode_label":      epLabel,
		"episode_local_goal": epGoal,
		"show_content":       true,
		"show_revisions":     true,
		"selection":          detailSelection(stableKey, id, id, objKind, surface),
	}, nil
}

func readProposalDetailTx(rx *store.ReadTx, target, objKind, surface string, frontier uint64) (map[string]any, error) {
	row, p, err := lookupProposalByRef(rx, target)
	if err != nil || p == nil {
		return nil, err
	}
	if ok, err := isProposalReadableTx(rx, row, p); err != nil || !ok {
		return nil, err
	}
	scopeDisp := ""
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		scopeDisp = resolveScopeDisplayTx(rx, p.Payload.Atom.Draft.Scope)
	} else if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
		scopeDisp = resolveScopeDisplayTx(rx, p.Payload.Procedure.Draft.Scope)
	}
	stableKey := "proposal:" + p.ProposalRevisionID.String()
	return map[string]any{
		"found":    true,
		"frontier": strconv.FormatUint(frontier, 10),
		"item": map[string]any{
			"stable_key": stableKey, "object_ref": p.ProposalID.String(), "revision_ref": p.ProposalRevisionID.String(),
			"display_ref": p.ProposalRevisionID.String(), "export_ref": p.ProposalID.String(), "object_kind": objKind,
			"target_kind": string(p.TargetKind),
		},
		"detail_kind":    "proposal_history",
		"proposal":       p,
		"scope_display":  scopeDisp,
		"source_digests": enrichSourceDigestsTx(rx, p.EvidenceRefs),
		"show_content":   true,
		"show_revisions": true,
		"selection":      detailSelection(stableKey, p.ProposalRevisionID.String(), p.ProposalID.String(), objKind, surface),
	}, nil
}

func formatFingerprintHex(fp [32]byte) string {
	return hex.EncodeToString(fp[:])
}

func formatActionResultJSON(res *governance.ReviewActionResult, err error) (any, error) {
	if err != nil {
		var domErr *model.DomainError
		if errors.As(err, &domErr) && (domErr.Code == model.ErrorInvalidInput ||
			domErr.Code == model.ErrorConflict || domErr.Code == model.ErrorUntrusted ||
			domErr.Code == model.ErrorNotFound || domErr.Code == model.ErrorMaintenanceMode) {
			return nil, err
		}
		return map[string]any{"status": "unknown"}, nil
	}
	if res == nil {
		return map[string]any{"status": "unknown"}, nil
	}
	return res, nil
}
