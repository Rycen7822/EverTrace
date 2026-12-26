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

func (s *Server) handleReadDetail(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "reference", "frontier", "revision", "surface", "object_kind", "usage_after") {
		return nil, errInvalidInput()
	}
	for _, reqKey := range []string{"kind", "reference", "frontier", "revision", "surface", "object_kind"} {
		if _, ok := payload[reqKey]; !ok {
			return nil, errInvalidInput()
		}
	}
	reqFrontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	surface, ok := payload["surface"].(string)
	if !ok || (surface != "explorer" && surface != "inbox" && surface != "system") {
		return nil, errInvalidInput()
	}
	objKind, ok := payload["object_kind"].(string)
	if !ok || len(objKind) == 0 || len(objKind) > 64 {
		return nil, errInvalidInput()
	}
	if !validRef(payload["reference"], false) || !validRef(payload["revision"], true) {
		return nil, errInvalidInput()
	}
	ref := payload["reference"].(string)
	rev, _ := payload["revision"].(string)

	var usageAfter string
	if rawUA, hasUA := payload["usage_after"]; hasUA {
		if (surface != "inbox" || objKind != "revision_proposal_revision") &&
			(surface != "explorer" || objKind != "procedure_revision") {
			return nil, errInvalidInput()
		}
		if !validUUID7(rev) {
			return nil, errInvalidInput()
		}
		if rawUA != nil {
			sUA, ok := rawUA.(string)
			if !ok || (!validUsageCursor(sUA) && !validUUID7(sUA)) {
				return nil, errInvalidInput()
			}
			usageAfter = sUA
		}
	}

	if objKind == "job" || strings.HasPrefix(ref, "runtime:job:") {
		return nil, errInvalidInput()
	}

	if surface == "inbox" && objKind == "revision_proposal_revision" {
		return s.handleReadProposalReviewDetail(ctx, ref, rev, *reqFrontier, usageAfter)
	}

	if objKind == "source_receipt" || objKind == "source_observation" {
		return s.handleReadSourceDetail(ctx, ref, rev, objKind, surface, *reqFrontier)
	}

	return s.handleReadObjectDetail(ctx, ref, rev, objKind, surface, *reqFrontier, usageAfter)
}

func (s *Server) handleReadSourceDetail(
	ctx context.Context,
	ref, rev, objKind, surface string,
	reqFrontier uint64,
) (any, error) {
	var (
		frontier     uint64
		rec          *store.SourceRecord
		suppressed   bool
		catalogDir   string
		previewText  string
		sourceRole   string
		contentTrust string
		completeness string
		presentation string
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if frontier < reqFrontier {
			return store.ErrConflict
		}
		rec, err = lookupSourceRecord(rx, ref, rev)
		if err != nil || rec == nil {
			return err
		}
		allowed, aErr := rx.IsSourceRecordReadable(rec)
		if aErr != nil {
			return aErr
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
			SourceInstanceID: rec.SourceInstanceID,
			IncludeSubagents: true,
			Limit:            2,
		}); err == nil && len(sessPage.Items) == 1 && sessPage.Items[0].SourceRevision == rec.SourceRevision {
			if sessPage.Items[0].WorkspaceHint != nil {
				catalogDir = *sessPage.Items[0].WorkspaceHint
			}
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	if rec == nil {
		htmlStr, err := s.renderTemplate("detail.html", DetailData{Item: nil})
		if err != nil {
			return nil, err
		}
		return map[string]any{"html": htmlStr, "source_preview": nil, "semantic_text": nil, "selection": nil}, nil
	}

	previewText = s.readSourceRecordText(ctx, *rec, sourcePreviewMaxBytes)
	presentation = "unavailable"
	if previewText != "" {
		if int64(len(previewText)) == rec.ProtectedLength && rec.ProtectedLength <= sourcePreviewMaxBytes {
			presentation = "inline"
		} else {
			presentation = "preview"
		}
	}

	sourceRole = sourceRoleFromRecord(*rec)
	contentTrust = "observed"
	completeness = "complete"
	var obsMap map[string]any
	if json.Unmarshal([]byte(rec.ObservationJSON), &obsMap) == nil {
		if ct, ok := obsMap["content_trust"].(string); ok && ct != "" {
			contentTrust = ct
		}
		if cc, ok := obsMap["completeness"].(string); ok && cc != "" {
			completeness = cc
		}
	}

	dirPath := catalogDir
	if dirPath == "" && previewText != "" {
		dirPath = ExtractInlineDirectory(previewText, rec.SourceKind, presentation, rec.SourceSessionRef, rec.ProtectedLength)
	}

	var parsed *JSONLTurnView
	openRaw := true
	if previewText != "" {
		p := ParseHumanJSONL(previewText, false)
		parsed = &p
		openRaw = p.IsRaw
	}

	var evTS, recTS, dispTS *int64
	if rec.EventTimeUS > 0 {
		v := rec.EventTimeUS
		evTS = &v
		dispTS = &v
	}
	if rec.RecordedAtUS > 0 {
		v := rec.RecordedAtUS
		recTS = &v
		if dispTS == nil {
			dispTS = &v
		}
	}

	displayRef := rec.SourceObservationID
	if objKind == "source_receipt" {
		displayRef = rec.SourceReceiptID
	}
	vm := DetailData{
		Item: &DetailItemView{
			StableKey:      displayRef,
			ObjectRef:      displayRef,
			RevisionRef:    displayRef,
			DisplayRef:     displayRef,
			ExportRef:      displayRef,
			ObjectKind:     objKind,
			IsSourceRecord: true,
			Layer:          MemoryLayer(objKind, ""),
		},
		Evidence: &EvidenceDetailView{
			Parsed:                     parsed,
			DefaultRetrievalSuppressed: suppressed,
			PresentationKind:           presentation,
			OpenRawDetails:             openRaw,
			ProtectedLength:            rec.ProtectedLength,
			SourceKind:                 rec.SourceKind,
			SourceRole:                 sourceRole,
			ContentTrust:               contentTrust,
			ObservationRole:            rec.ObservationRole,
			CaptureCompleteness:        completeness,
			ArchiveMode:                rec.ArchiveMode,
		},
		SourceContext: &SourceContextView{
			Time: SourceTimeView{
				EventTimeUS:   evTS,
				RecordedAtUS:  recTS,
				DisplayTimeUS: dispTS,
			},
			Session:       rec.SourceSessionRef,
			DirectoryPath: dirPath,
		},
	}
	htmlStr, err := s.renderTemplate("detail.html", vm)
	if err != nil {
		return nil, err
	}
	var srcPrev any
	if presentation == "inline" || presentation == "preview" {
		srcPrev = previewText
	}
	return map[string]any{
		"html":           htmlStr,
		"source_preview": srcPrev,
		"semantic_text":  nil,
		"selection": map[string]any{
			"key":      displayRef,
			"revision": displayRef,
			"object":   displayRef,
			"kind":     objKind,
			"surface":  surface,
		},
	}, nil
}

type objectDetailResult struct {
	vm           DetailData
	semanticText any
	selection    any
}

func detailSelection(key, revision, object, kind, surface string) map[string]any {
	return map[string]any{
		"key":      key,
		"revision": revision,
		"object":   object,
		"kind":     kind,
		"surface":  surface,
	}
}

func (s *Server) handleReadObjectDetail(
	ctx context.Context,
	ref, rev, objKind, surface string,
	reqFrontier uint64,
	usageAfter string,
) (any, error) {
	if !isOpenableKind(objKind) {
		return nil, errInvalidInput()
	}

	target := rev
	if target == "" {
		target = ref
	}

	var res objectDetailResult
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier := uint64(max(meta.SeqCounter, 0))
		if frontier < reqFrontier {
			return store.ErrConflict
		}

		switch objKind {
		case "atom_revision":
			res, err = s.readAtomDetailTx(rx, target, objKind, surface, frontier)
		case "procedure_revision":
			res, err = s.readProcedureDetailTx(rx, target, objKind, surface, frontier, usageAfter)
		case "core_membership":
			res, err = readCoreMembershipDetailTx(rx, target, objKind, surface)
		case "work_episode":
			res, err = s.readWorkEpisodeDetailTx(ctx, rx, target, objKind, surface)
		case "semantic_digest":
			res, err = readSemanticDigestDetailTx(rx, target, objKind, surface)
		case "revision_proposal_revision":
			res, err = readProposalDetailTx(rx, target, objKind, surface)
		}
		return err
	})
	if err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	htmlStr, err := s.renderTemplate("detail.html", res.vm)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":           htmlStr,
		"source_preview": nil,
		"semantic_text":  res.semanticText,
		"selection":      res.selection,
	}, nil
}

func (s *Server) readAtomDetailTx(
	rx *store.ReadTx,
	target, objKind, surface string,
	frontier uint64,
) (objectDetailResult, error) {
	row, a, err := lookupAtomByRef(rx, target)
	if err != nil || a == nil {
		return objectDetailResult{}, err
	}
	allowed, err := isModelScopeReadableTx(
		rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID), a.Scope,
	)
	if err != nil || !allowed {
		return objectDetailResult{}, err
	}
	isCur, suppState := row.IsCurrent, derefStr(row.SupportState)
	vitState, vitReason, vitFade := s.lookupVitality(rx, "atom", a.AtomID.String())
	if vitReason == "" {
		vitReason = "idle_expired"
	}

	badges := []LabeledBadge{
		{Label: "性质", Value: string(a.Kind)},
		{Label: "状态", Value: string(a.LifecycleStatus)},
	}
	if a.EpistemicStatus != "" && a.EpistemicStatus != model.EpistemicNotApplicable {
		badges = append(badges, LabeledBadge{Label: "真值", Value: string(a.EpistemicStatus)})
	}
	if suppState != "" {
		badges = append(badges, LabeledBadge{Label: "支持", Value: suppState})
	}

	var corr *AtomCorrectionView
	if surface == "explorer" && isCur && a.LifecycleStatus == model.AtomLifecycleActive &&
		(a.Scope.Kind == model.ScopeTask || a.Scope.Kind == model.ScopeWorktree || a.Scope.Kind == model.ScopeRepository) {
		objStr := ""
		if a.Value.Object != nil {
			objStr = *a.Value.Object
		}
		corr = &AtomCorrectionView{
			AtomID:     a.AtomID.String(),
			RevisionID: a.RevisionID.String(),
			Frontier:   strconv.FormatUint(frontier, 10),
			RequestID:  newUUIDv7String(),
			Text:       a.Value.Text,
			Subject:    a.Value.Subject,
			Predicate:  a.Value.Predicate,
			Object:     objStr,
		}
	}
	var wakeAct *ObjectActionView
	if vitState == "dormant" {
		wakeAct = &ObjectActionView{Kind: "atom", ID: a.AtomID.String()}
	}

	stableKey := "atom:" + a.AtomID.String()
	return objectDetailResult{
		vm: DetailData{
			Item: &DetailItemView{
				StableKey:       stableKey,
				ObjectRef:       a.AtomID.String(),
				RevisionRef:     a.RevisionID.String(),
				DisplayRef:      a.RevisionID.String(),
				ExportRef:       a.AtomID.String(),
				ObjectKind:      objKind,
				Layer:           MemoryLayer(objKind, ""),
				Badges:          badges,
				VitalityState:   vitState,
				VitalityFadePct: vitFade,
				VitalityReason:  vitReason,
			},
			Detail: &DetailMetaView{State: "ready"},
			Semantic: &SemanticContentView{
				Kind:          "atom",
				SourceDigests: enrichSourceDigestsTx(rx, a.EvidenceRefs),
				Atom:          buildAtomContentView(*a, resolveScopeDisplayTx(rx, a.Scope)),
			},
			AtomCorrection:           corr,
			ShowDetailContentButtons: true,
			ShowRevisionsButton:      true,
			WakeAction:               wakeAct,
			ForgetAction:             &ObjectActionView{Kind: "atom", ID: a.AtomID.String()},
		},
		semanticText: a.Value.Text,
		selection:    detailSelection(stableKey, a.RevisionID.String(), a.AtomID.String(), objKind, surface),
	}, nil
}

func (s *Server) readProcedureDetailTx(
	rx *store.ReadTx,
	target, objKind, surface string,
	frontier uint64,
	usageAfter string,
) (objectDetailResult, error) {
	row, pr, err := lookupProcedureByRef(rx, target)
	if err != nil || pr == nil {
		return objectDetailResult{}, err
	}
	allowed, err := isModelScopeReadableTx(rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), "", pr.Draft.Scope)
	if err != nil || !allowed {
		return objectDetailResult{}, err
	}
	pubState, suppState, isCur := row.PublicationState, derefStr(row.SupportState), row.IsCurrent
	vitState, vitReason, vitFade := s.lookupVitality(rx, "procedure", pr.ProcedureID.String())
	if vitReason == "" {
		vitReason = "idle_expired"
	}

	var badges []LabeledBadge
	if pubState != "" {
		badges = append(badges, LabeledBadge{Label: "发布", Value: pubState})
	}
	if suppState != "" {
		badges = append(badges, LabeledBadge{Label: "支持", Value: suppState})
	}

	var suspendAct *SuspendActionView
	if surface == "explorer" && isCur &&
		(pubState == "active_probationary" || pubState == "active_stable" || pubState == "review_hold") {
		suspendAct = &SuspendActionView{
			RevisionRef: pr.RevisionID.String(),
			Frontier:    strconv.FormatUint(frontier, 10),
			RequestID:   newUUIDv7String(),
		}
	}
	var wakeAct *ObjectActionView
	if vitState == "dormant" {
		wakeAct = &ObjectActionView{Kind: "procedure", ID: pr.ProcedureID.String()}
	}

	stableKey := "procedure:" + pr.ProcedureID.String()
	return objectDetailResult{
		vm: DetailData{
			Item: &DetailItemView{
				StableKey:       stableKey,
				ObjectRef:       pr.ProcedureID.String(),
				RevisionRef:     pr.RevisionID.String(),
				DisplayRef:      pr.RevisionID.String(),
				ExportRef:       pr.ProcedureID.String(),
				ObjectKind:      objKind,
				Layer:           MemoryLayer(objKind, ""),
				Badges:          badges,
				VitalityState:   vitState,
				VitalityFadePct: vitFade,
				VitalityReason:  vitReason,
			},
			Detail: &DetailMetaView{State: "ready"},
			Semantic: &SemanticContentView{
				Kind:          "procedure",
				SourceDigests: enrichSourceDigestsTx(rx, pr.Draft.EvidenceRefs),
				Procedure:     buildProcedureDraftContentView(pr.Draft, resolveScopeDisplayTx(rx, pr.Draft.Scope)),
			},
			ProcedureUsage: &ProcedureUsagePageView{
				Title:               "方法生命周期与证据",
				Review:              false,
				Loaded:              true,
				Continuing:          usageAfter != "",
				Frontier:            strconv.FormatUint(frontier, 10),
				ShowProbationBanner: pubState != "" || suppState != "",
				PublicationState:    pubState,
				SupportState:        suppState,
			},
			ShowDetailContentButtons: true,
			ShowRevisionsButton:      true,
			SuspendAction:            suspendAct,
			WakeAction:               wakeAct,
			ForgetAction:             &ObjectActionView{Kind: "procedure", ID: pr.ProcedureID.String()},
		},
		semanticText: pr.Draft.Summary,
		selection:    detailSelection(stableKey, pr.RevisionID.String(), pr.ProcedureID.String(), objKind, surface),
	}, nil
}

func readCoreMembershipDetailTx(rx *store.ReadTx, target, objKind, surface string) (objectDetailResult, error) {
	row, cm, err := lookupCoreMembershipByRef(rx, target)
	if err != nil || cm == nil {
		return objectDetailResult{}, err
	}
	allowed, err := rx.IsRepositoryReadable(derefStr(row.RepositoryID))
	if err != nil || !allowed {
		return objectDetailResult{}, err
	}
	allowed, err = rx.IsRepositoryReadable(cm.ScopeIdentity.RepositoryID.String())
	if err != nil || !allowed {
		return objectDetailResult{}, err
	}
	stableKey := "core_membership:" + cm.CoreMembershipID.String()
	return objectDetailResult{
		vm: DetailData{
			Item: &DetailItemView{
				StableKey:   stableKey,
				ObjectRef:   cm.CoreMembershipID.String(),
				RevisionRef: cm.MembershipRevisionID.String(),
				DisplayRef:  cm.MembershipRevisionID.String(),
				ExportRef:   cm.CoreMembershipID.String(),
				ObjectKind:  objKind,
				Layer:       MemoryLayer(objKind, ""),
			},
			Detail: &DetailMetaView{State: "ready"},
			Semantic: &SemanticContentView{
				Kind:           "core_membership",
				CoreMembership: buildCoreMembershipContentView(*cm),
			},
			ShowDetailContentButtons: true,
			ShowRevisionsButton:      true,
			ForgetAction:             &ObjectActionView{Kind: "core_membership", ID: cm.CoreMembershipID.String()},
		},
		selection: detailSelection(stableKey, cm.MembershipRevisionID.String(), cm.CoreMembershipID.String(), objKind, surface),
	}, nil
}

func (s *Server) readWorkEpisodeDetailTx(
	ctx context.Context,
	rx *store.ReadTx,
	target, objKind, surface string,
) (objectDetailResult, error) {
	row, ep, err := lookupWorkEpisodeByRef(rx, target)
	if err != nil || ep == nil {
		return objectDetailResult{}, err
	}
	taskID := row.TaskID
	if taskID == "" {
		taskID = ep.TaskID.String()
	}
	allowed, err := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), taskID)
	if err != nil || !allowed {
		return objectDetailResult{}, err
	}
	stableKey := "work_episode:" + ep.RevisionID.String()
	return objectDetailResult{
		vm: DetailData{
			Item: &DetailItemView{
				StableKey:   stableKey,
				ObjectRef:   ep.EpisodeID.String(),
				RevisionRef: ep.RevisionID.String(),
				DisplayRef:  ep.RevisionID.String(),
				ExportRef:   ep.EpisodeID.String(),
				ObjectKind:  objKind,
				Layer:       MemoryLayer(objKind, ""),
			},
			Detail: &DetailMetaView{State: "ready"},
			Semantic: &SemanticContentView{
				Kind:        "work_episode",
				WorkEpisode: s.buildWorkEpisodeContentView(ctx, rx, *ep),
			},
			ShowDetailContentButtons: true,
		},
		selection: detailSelection(stableKey, ep.RevisionID.String(), ep.EpisodeID.String(), objKind, surface),
	}, nil
}

func readSemanticDigestDetailTx(rx *store.ReadTx, target, objKind, surface string) (objectDetailResult, error) {
	row, d, err := lookupDigestByID(rx, target)
	if err != nil || d == nil {
		return objectDetailResult{}, err
	}
	allowed, err := isDigestReadableTx(rx, row, d)
	if err != nil || !allowed {
		return objectDetailResult{}, err
	}
	epLabel, epGoal := "", ""
	if d.EpisodeRevisionID != nil {
		if _, ep, eErr := lookupWorkEpisodeByRef(rx, d.EpisodeRevisionID.String()); eErr == nil && ep != nil {
			epLabel = ep.PhaseContract.PhaseLabel
			epGoal = ep.PhaseContract.LocalGoal
		}
	}
	id := d.SemanticDigestID.String()
	stableKey := "semantic_digest:" + id
	return objectDetailResult{
		vm: DetailData{
			Item: &DetailItemView{
				StableKey:   stableKey,
				ObjectRef:   id,
				RevisionRef: id,
				DisplayRef:  id,
				ExportRef:   id,
				ObjectKind:  objKind,
				Layer:       MemoryLayer(objKind, ""),
			},
			Detail: &DetailMetaView{State: "ready"},
			Semantic: &SemanticContentView{
				Kind:   "digest",
				Digest: buildDigestContentView(*d, epLabel, epGoal),
			},
			ShowDetailContentButtons: true,
			ShowRevisionsButton:      true,
		},
		selection: detailSelection(stableKey, id, id, objKind, surface),
	}, nil
}

func readProposalDetailTx(rx *store.ReadTx, target, objKind, surface string) (objectDetailResult, error) {
	row, p, err := lookupProposalByRef(rx, target)
	if err != nil || p == nil {
		return objectDetailResult{}, err
	}
	allowed, err := isProposalReadableTx(rx, row, p)
	if err != nil || !allowed {
		return objectDetailResult{}, err
	}
	scopeDisp := ""
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		scopeDisp = resolveScopeDisplayTx(rx, p.Payload.Atom.Draft.Scope)
	} else if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
		scopeDisp = resolveScopeDisplayTx(rx, p.Payload.Procedure.Draft.Scope)
	}
	stableKey := "proposal:" + p.ProposalRevisionID.String()
	return objectDetailResult{
		vm: DetailData{
			Item: &DetailItemView{
				StableKey:   stableKey,
				ObjectRef:   p.ProposalID.String(),
				RevisionRef: p.ProposalRevisionID.String(),
				DisplayRef:  p.ProposalRevisionID.String(),
				ExportRef:   p.ProposalID.String(),
				ObjectKind:  objKind,
				Layer:       MemoryLayer(objKind, string(p.TargetKind)),
			},
			IsProposalDetail:         true,
			Detail:                   &DetailMetaView{State: "ready"},
			ProposalHistory:          buildProposalHistoryData(*p, scopeDisp, enrichSourceDigestsTx(rx, p.EvidenceRefs)),
			ShowDetailContentButtons: true,
			ShowRevisionsButton:      true,
		},
		selection: detailSelection(stableKey, p.ProposalRevisionID.String(), p.ProposalID.String(), objKind, surface),
	}, nil
}

func formatFingerprintHex(fp [32]byte) string {
	return hex.EncodeToString(fp[:])
}

func formatActionResultJSON(res *governance.ReviewActionResult, err error) (any, error) {
	if err != nil {
		var domErr *model.DomainError
		if isExplicitDomainErr(err, &domErr) {
			return nil, err
		}
		return map[string]any{"status": "unknown"}, nil
	}
	if res == nil {
		return map[string]any{"status": "unknown"}, nil
	}
	return res, nil
}

func isExplicitDomainErr(err error, dst **model.DomainError) bool {
	if err == nil {
		return false
	}
	var domErr *model.DomainError
	if errors.As(err, &domErr) {
		*dst = domErr
		return domErr.Code == model.ErrorInvalidInput ||
			domErr.Code == model.ErrorConflict ||
			domErr.Code == model.ErrorUntrusted ||
			domErr.Code == model.ErrorNotFound ||
			domErr.Code == model.ErrorMaintenanceMode
	}
	return false
}
