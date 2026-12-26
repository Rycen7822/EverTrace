package web

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"evertrace/app/governance"
	"evertrace/core/codec"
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

	var (
		frontier     uint64
		vm           DetailData
		semanticText any
		selection    any
	)

	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if frontier < reqFrontier {
			return store.ErrConflict
		}

		switch objKind {
		case "atom_revision":
			row, a, err := lookupAtomByRef(rx, target)
			if err != nil || a == nil {
				return err
			}
			allowed, aErr := isModelScopeReadableTx(
				rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID), a.Scope,
			)
			if aErr != nil || !allowed {
				return aErr
			}
			isCur, suppState := row.IsCurrent, derefStr(row.SupportState)
			vitState, vitReason, vitFade := s.lookupVitality(rx, "atom", a.AtomID.String())
			if vitReason == "" {
				vitReason = "idle_expired"
			}
			scopeDisp := resolveScopeDisplayTx(rx, a.Scope)
			srcDigests := enrichSourceDigestsTx(rx, a.EvidenceRefs)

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

			vm = DetailData{
				Item: &DetailItemView{
					StableKey:       "atom:" + a.AtomID.String(),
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
					SourceDigests: srcDigests,
					Atom:          buildAtomContentView(*a, scopeDisp),
				},
				AtomCorrection:           corr,
				ShowDetailContentButtons: true,
				ShowRevisionsButton:      true,
				WakeAction:               wakeAct,
				ForgetAction:             &ObjectActionView{Kind: "atom", ID: a.AtomID.String()},
			}
			semanticText = a.Value.Text
			selection = map[string]any{
				"key": vm.Item.StableKey, "revision": a.RevisionID.String(),
				"object": a.AtomID.String(), "kind": objKind, "surface": surface,
			}

		case "procedure_revision":
			row, pr, err := lookupProcedureByRef(rx, target)
			if err != nil || pr == nil {
				return err
			}
			allowed, aErr := isModelScopeReadableTx(rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), "", pr.Draft.Scope)
			if aErr != nil || !allowed {
				return aErr
			}
			pubState, suppState, isCur := row.PublicationState, derefStr(row.SupportState), row.IsCurrent
			vitState, vitReason, vitFade := s.lookupVitality(rx, "procedure", pr.ProcedureID.String())
			if vitReason == "" {
				vitReason = "idle_expired"
			}
			scopeDisp := resolveScopeDisplayTx(rx, pr.Draft.Scope)
			srcDigests := enrichSourceDigestsTx(rx, pr.Draft.EvidenceRefs)

			var badges []LabeledBadge
			if pubState != "" {
				badges = append(badges, LabeledBadge{Label: "发布", Value: pubState})
			}
			if suppState != "" {
				badges = append(badges, LabeledBadge{Label: "支持", Value: suppState})
			}

			usageLedger := buildProcedureUsageLedger(rx, pr.RevisionID.String(), usageAfter)
			negRows, _ := rx.ListProcedureNegativesByRevision(pr.RevisionID.String(), 16)
			negs := make([]NegativeCardView, 0, len(negRows))
			for _, nr := range negRows {
				negs = append(negs, buildNegativeCardView(nr, frontier))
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

			vm = DetailData{
				Item: &DetailItemView{
					StableKey:       "procedure:" + pr.ProcedureID.String(),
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
					SourceDigests: srcDigests,
					Procedure:     buildProcedureDraftContentView(pr.Draft, scopeDisp),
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
					Usage:               usageLedger,
					Negatives:           negs,
				},
				ShowDetailContentButtons: true,
				ShowRevisionsButton:      true,
				SuspendAction:            suspendAct,
				WakeAction:               wakeAct,
				ForgetAction:             &ObjectActionView{Kind: "procedure", ID: pr.ProcedureID.String()},
			}
			semanticText = pr.Draft.Summary
			selection = map[string]any{
				"key": vm.Item.StableKey, "revision": pr.RevisionID.String(),
				"object": pr.ProcedureID.String(), "kind": objKind, "surface": surface,
			}

		case "core_membership":
			row, cm, err := lookupCoreMembershipByRef(rx, target)
			if err != nil || cm == nil {
				return err
			}
			allowed, aErr := rx.IsRepositoryReadable(derefStr(row.RepositoryID))
			if aErr != nil || !allowed {
				return aErr
			}
			allowed, aErr = rx.IsRepositoryReadable(cm.ScopeIdentity.RepositoryID.String())
			if aErr != nil || !allowed {
				return aErr
			}
			vm = DetailData{
				Item: &DetailItemView{
					StableKey:   "core_membership:" + cm.CoreMembershipID.String(),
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
			}
			selection = map[string]any{
				"key": vm.Item.StableKey, "revision": cm.MembershipRevisionID.String(),
				"object": cm.CoreMembershipID.String(), "kind": objKind, "surface": surface,
			}

		case "work_episode":
			row, ep, err := lookupWorkEpisodeByRef(rx, target)
			if err != nil || ep == nil {
				return err
			}
			taskID := row.TaskID
			if taskID == "" {
				taskID = ep.TaskID.String()
			}
			allowed, aErr := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), taskID)
			if aErr != nil || !allowed {
				return aErr
			}
			vm = DetailData{
				Item: &DetailItemView{
					StableKey:   "work_episode:" + ep.RevisionID.String(),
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
			}
			selection = map[string]any{
				"key": vm.Item.StableKey, "revision": ep.RevisionID.String(),
				"object": ep.EpisodeID.String(), "kind": objKind, "surface": surface,
			}

		case "semantic_digest":
			row, d, err := lookupDigestByID(rx, target)
			if err != nil || d == nil {
				return err
			}
			allowed, aErr := isDigestReadableTx(rx, row, d)
			if aErr != nil || !allowed {
				return aErr
			}
			epLabel, epGoal := "", ""
			if d.EpisodeRevisionID != nil {
				if _, ep, eErr := lookupWorkEpisodeByRef(rx, d.EpisodeRevisionID.String()); eErr == nil && ep != nil {
					epLabel = ep.PhaseContract.PhaseLabel
					epGoal = ep.PhaseContract.LocalGoal
				}
			}
			vm = DetailData{
				Item: &DetailItemView{
					StableKey:   "semantic_digest:" + d.SemanticDigestID.String(),
					ObjectRef:   d.SemanticDigestID.String(),
					RevisionRef: d.SemanticDigestID.String(),
					DisplayRef:  d.SemanticDigestID.String(),
					ExportRef:   d.SemanticDigestID.String(),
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
			}
			selection = map[string]any{
				"key": vm.Item.StableKey, "revision": d.SemanticDigestID.String(),
				"object": d.SemanticDigestID.String(), "kind": objKind, "surface": surface,
			}

		case "revision_proposal_revision":
			row, p, err := lookupProposalByRef(rx, target)
			if err != nil || p == nil {
				return err
			}
			allowed, aErr := isProposalReadableTx(rx, row, p)
			if aErr != nil || !allowed {
				return aErr
			}
			scopeDisp := ""
			if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
				scopeDisp = resolveScopeDisplayTx(rx, p.Payload.Atom.Draft.Scope)
			} else if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
				scopeDisp = resolveScopeDisplayTx(rx, p.Payload.Procedure.Draft.Scope)
			}
			srcDigests := enrichSourceDigestsTx(rx, p.EvidenceRefs)
			vm = DetailData{
				Item: &DetailItemView{
					StableKey:   "proposal:" + p.ProposalRevisionID.String(),
					ObjectRef:   p.ProposalID.String(),
					RevisionRef: p.ProposalRevisionID.String(),
					DisplayRef:  p.ProposalRevisionID.String(),
					ExportRef:   p.ProposalID.String(),
					ObjectKind:  objKind,
					Layer:       MemoryLayer(objKind, string(p.TargetKind)),
				},
				IsProposalDetail:         true,
				Detail:                   &DetailMetaView{State: "ready"},
				ProposalHistory:          buildProposalHistoryData(*p, scopeDisp, srcDigests),
				ShowDetailContentButtons: true,
				ShowRevisionsButton:      true,
			}
			selection = map[string]any{
				"key": vm.Item.StableKey, "revision": p.ProposalRevisionID.String(),
				"object": p.ProposalID.String(), "kind": objKind, "surface": surface,
			}

		case "procedure_negative_evidence":
			row, err := lookupNegativeEvidenceByRef(rx, target)
			if err != nil || row == nil || row.NegativeEvidenceID != target {
				return err
			}
			allowed, aErr := isNegativeEvidenceReadableTx(rx, row)
			if aErr != nil || !allowed {
				return aErr
			}
			var ev model.ProcedureNegativeEvidence
			_ = codec.UnmarshalStrict([]byte(row.PayloadJSON), &ev)
			vm = DetailData{
				Item: &DetailItemView{
					StableKey:   row.NegativeEvidenceID,
					ObjectRef:   row.NegativeEvidenceID,
					RevisionRef: row.NegativeEvidenceID,
					DisplayRef:  row.NegativeEvidenceID,
					ExportRef:   row.NegativeEvidenceID,
					ObjectKind:  objKind,
				},
				Detail: &DetailMetaView{State: "ready"},
				Semantic: &SemanticContentView{
					Kind: "procedure_negative",
					ProcedureNegative: &NegativeEvidenceDetailView{
						Card:                buildNegativeCardView(*row, frontier),
						ProcedureRevisionID: row.ProcedureRevisionID,
						EvidenceRefs:        append([]string(nil), ev.EvidenceRefs...),
					},
				},
			}
			selection = map[string]any{
				"key": row.NegativeEvidenceID, "revision": row.NegativeEvidenceID,
				"object": row.NegativeEvidenceID, "kind": objKind, "surface": surface,
			}

		case "procedure_negative_review":
			row, err := lookupNegativeEvidenceByRef(rx, target)
			if err != nil || row == nil {
				return err
			}
			allowed, aErr := isNegativeEvidenceReadableTx(rx, row)
			if aErr != nil || !allowed {
				return aErr
			}
			parsedRevID, parsedStatus, reason, createdPtr := parseNegativeReviewJSON(row.LatestReviewJSON)
			revID := target
			if row.LatestReviewID != nil && *row.LatestReviewID != "" {
				revID = *row.LatestReviewID
			} else if parsedRevID != "" {
				revID = parsedRevID
			}
			status := row.ReviewStatus
			if status == "" {
				status = parsedStatus
			}
			vm = DetailData{
				Item: &DetailItemView{
					StableKey:   revID,
					ObjectRef:   revID,
					RevisionRef: revID,
					DisplayRef:  revID,
					ExportRef:   revID,
					ObjectKind:  objKind,
				},
				Detail: &DetailMetaView{State: "ready"},
				Semantic: &SemanticContentView{
					Kind: "procedure_negative_review",
					ProcedureNegativeReview: &NegativeReviewDetailView{
						ReviewEventID:      revID,
						Status:             status,
						Reason:             reason,
						NegativeEvidenceID: row.NegativeEvidenceID,
						CreatedAtUS:        createdPtr,
					},
				},
			}
			selection = map[string]any{
				"key": revID, "revision": revID, "object": revID, "kind": objKind, "surface": surface,
			}
		}
		return nil
	})
	if err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	htmlStr, err := s.renderTemplate("detail.html", vm)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":           htmlStr,
		"source_preview": nil,
		"semantic_text":  semanticText,
		"selection":      selection,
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
