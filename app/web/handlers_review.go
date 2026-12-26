package web

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func (s *Server) handleReadInbox(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "after", "expected_frontier", "view") {
		return nil, errInvalidInput()
	}
	expectedFrontier, afterStr, _, err := parseReadPagingEnvelope(payload, "expected_frontier", true)
	if err != nil {
		return nil, err
	}
	view := "pending"
	if rawView, exists := payload["view"]; exists && rawView != nil {
		v, ok := rawView.(string)
		if !ok || (v != "pending" && v != "automatic") {
			return nil, errInvalidInput()
		}
		view = v
	}
	automatic := view == "automatic"
	surface := "inbox"
	if automatic {
		surface = "explorer"
	}

	page, err := s.review.ReadInbox(ctx, governance.InboxQuery{
		Automatic:          automatic,
		AfterProposalRevID: afterStr,
		Limit:              64,
	})
	if err != nil {
		return nil, err
	}
	if expectedFrontier != nil && page.Frontier < *expectedFrontier {
		return map[string]any{"conflict": true}, nil
	}

	items := make([]ObservationListItemView, 0, len(page.Items))
	for _, entry := range page.Items {
		p := entry.Proposal
		prev := buildPreviewForProposal(p)
		pillLabel, pillTone := pillForObjectKind("revision_proposal_revision", string(p.TargetKind))
		title := prev.Title
		if title == "" {
			title = pillLabel + " · " + ShortRef(p.ProposalID.String())
		}
		created := FormatUUID7Time(p.ProposalRevisionID.String(), false)
		if created == "" {
			created = FormatUUID7Time(p.ProposalID.String(), false)
		}
		items = append(items, ObservationListItemView{
			RowID:             "proposal:" + p.ProposalRevisionID.String(),
			CurrentRevisionID: p.ProposalRevisionID.String(),
			ObjectKind:        "revision_proposal_revision",
			ObjectID:          p.ProposalID.String(),
			Proposal: &ListProposalSummary{
				Status:      string(p.Status),
				Operation:   string(p.Operation),
				Eligibility: string(p.Eligibility),
				TargetKind:  string(p.TargetKind),
			},
			PillTone:     pillTone,
			PillLabel:    pillLabel,
			ExplicitAdd:  entry.ExplicitAdd || prev.ExplicitAdd,
			SubtypeBadge: prev.Badge,
			Lifecycle:    string(p.Status),
			Title:        title,
			Excerpt:      prev.Excerpt,
			ReviewReason: &ReviewReasonView{
				Kind:        "proposal",
				Status:      string(p.Status),
				Eligibility: string(p.Eligibility),
			},
			ScopeTooltip: p.ProposalID.String(),
			CreatedLabel: created,
			DisplayRef:   p.ProposalID.String(),
		})
	}

	var nextCursor any
	if page.HasMore && len(page.Items) > 0 {
		nextCursor = page.Items[len(page.Items)-1].Proposal.ProposalRevisionID.String()
	}

	htmlStr, err := s.renderTemplate("observations.html", ObservationsData{
		Surface:   surface,
		Automatic: automatic,
		Continued: afterStr != "" || nextCursor != nil,
		Items:     items,
	})
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"html":        htmlStr,
		"frontier":    strconv.FormatUint(page.Frontier, 10),
		"next_cursor": nextCursor,
		"count":       len(items),
		"degraded":    page.HasFailedJob,
	}, nil
}

func toDiffFieldValue(v any) DiffFieldValueView {
	if v == nil {
		return DiffFieldValueView{Kind: "none"}
	}
	switch x := v.(type) {
	case string:
		if x == "" {
			return DiffFieldValueView{Kind: "none"}
		}
		return DiffFieldValueView{Kind: "string", Text: x}
	case *string:
		if x == nil || *x == "" {
			return DiffFieldValueView{Kind: "none"}
		}
		return DiffFieldValueView{Kind: "string", Text: *x}
	case []string:
		if len(x) == 0 {
			return DiffFieldValueView{Kind: "none"}
		}
		items := make([]DiffListItemView, len(x))
		for i, s := range x {
			items[i] = DiffListItemView{Text: s}
		}
		return DiffFieldValueView{Kind: "list", Items: items}
	case codec.NonNilSlice[string]:
		return toDiffFieldValue([]string(x))
	case int, int64, uint32, uint64, bool:
		return DiffFieldValueView{Kind: "scalar", Text: strconv.FormatInt(asInt64OrZero(x), 10)}
	default:
		b, err := json.Marshal(v)
		if err == nil && (string(b) == "null" || string(b) == "[]" || string(b) == "{}") {
			return DiffFieldValueView{Kind: "none"}
		}
		return DiffFieldValueView{Kind: "json", JSONVal: v}
	}
}

func asInt64OrZero(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case uint32:
		return int64(x)
	case uint64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	default:
		return 0
	}
}

type labeledVal struct {
	label string
	val   any
}

func atomDraftReviewFields(d model.AtomDraft) []labeledVal {
	return []labeledVal{
		{"规范正文", d.Value.Text},
		{"主体", d.Value.Subject},
		{"关系", d.Value.Predicate},
		{"对象", d.Value.Object},
		{"结构化限定", d.Value.Qualifiers},
		{"关键修订引用", revIDsToStrings(d.Value.CriticalRevisionRefs)},
		{"类型", string(d.Kind)},
		{"认识状态", string(d.EpistemicStatus)},
		{"范围", d.Scope},
		{"适用条件", d.ApplicabilityExpr},
		{"有效期", d.ValidityInterval},
		{"未来提示生命周期条件", d.FutureCueLifecycleExprs},
		{"记录的来源属性", []model.AtomProvenance(d.Provenance)},
		{"来源观察", obsIDsToStrings(d.SourceObservationRefs)},
		{"证据引用", []string(d.EvidenceRefs)},
		{"替代的修订", revIDsToStrings(d.SupersedesRevisionRefs)},
		{"支持修订", revIDsToStrings(d.SupportsRevisionRefs)},
		{"矛盾修订", revIDsToStrings(d.ContradictsRevisionRefs)},
	}
}

func procedureReviewFields(d model.ProcedureDraft) []labeledVal {
	return []labeledVal{
		{"标题", d.Title},
		{"适用场景（Description）", d.Summary},
		{"类型", string(d.Kind)},
		{"范围", d.Scope},
		{"适用描述", d.When},
		{"条件 IR 版本", d.ConditionIRVersion},
		{"适用条件", d.ApplicabilityExpr},
		{"回避条件", d.AvoidExpr},
		{"完成条件", d.CompletionExpr},
		{"步骤", []string(d.Actions.Stages)},
		{"分支", d.Actions.Branches},
		{"应避免的做法", []string(d.Actions.Avoid)},
		{"步骤对齐", d.StageAlignment},
		{"完成标准", []string(d.Done.Success)},
		{"中止条件", []string(d.Done.Abort)},
		{"验证方式", []string(d.Done.Verify)},
		{"注意事项", []string(d.Pitfalls)},
		{"证据引用", []string(d.EvidenceRefs)},
		{"支持修订", revIDsToStrings(d.SupportRevisionRefs)},
	}
}

func diffLabeledVals(before, after []labeledVal) []ProposalChangeRow {
	oldMap := make(map[string]any, len(before))
	for _, lv := range before {
		oldMap[lv.label] = lv.val
	}
	var rows []ProposalChangeRow
	for _, lv := range after {
		oldVal := oldMap[lv.label]
		if !reflect.DeepEqual(oldVal, lv.val) {
			rows = append(rows, ProposalChangeRow{
				Label:  lv.label,
				Before: toDiffFieldValue(oldVal),
				After:  toDiffFieldValue(lv.val),
			})
		}
	}
	return rows
}

func diffAtomBaseToDraft(base model.Atom, draft model.AtomDraft) []ProposalChangeRow {
	return diffLabeledVals(atomDraftReviewFields(atomAsDraft(base)), atomDraftReviewFields(draft))
}

func diffAtomDrafts(before, after model.AtomDraft) []ProposalChangeRow {
	return diffLabeledVals(atomDraftReviewFields(before), atomDraftReviewFields(after))
}

func diffProcedureDrafts(before, after model.ProcedureDraft) []ProposalChangeRow {
	return diffLabeledVals(procedureReviewFields(before), procedureReviewFields(after))
}

func (s *Server) buildProposalReviewData(
	ctx context.Context,
	view *governance.ProposalReviewView,
	usageAfter string,
) *ProposalReviewData {
	p := view.Proposal
	if p == nil {
		st := "missing"
		if view.AccessDenied {
			st = "access_denied"
		}
		return &ProposalReviewData{
			Frontier:      strconv.FormatUint(view.Frontier, 10),
			ProposalState: st,
		}
	}

	targetIDStr := ""
	if p.TargetID != nil {
		targetIDStr = p.TargetID.String()
	}
	baseRevStr := ""
	if p.BaseRevisionID != nil {
		baseRevStr = p.BaseRevisionID.String()
	}

	summary := ProposalSummaryView{
		ProposalID:        p.ProposalID.String(),
		CurrentRevisionID: p.ProposalRevisionID.String(),
		Fingerprint:       formatFingerprintHex(p.Fingerprint),
		Operation:         string(p.Operation),
		TargetKind:        string(p.TargetKind),
		TargetID:          targetIDStr,
		BaseRevisionID:    baseRevStr,
		Status:            string(p.Status),
		Eligibility:       string(p.Eligibility),
		SourceCohortRefs:  append([]string(nil), p.SourceCohortRefs...),
	}

	reviewReasonRaw := ""
	if p.ReviewReason != nil {
		reviewReasonRaw = *p.ReviewReason
	}
	reviewReasonLabel := FormatReviewReason(reviewReasonRaw)
	headerDeepDream := strings.HasPrefix(reviewReasonRaw, "deep_dream")
	ddBadge := "深度整理"
	if reviewReasonRaw == "deep_dream_merged" {
		ddBadge = "深度整理已合并"
	}

	baseKind := ""
	switch p.TargetKind {
	case model.ProposalTargetAtom:
		baseKind = "atom_revision"
	case model.ProposalTargetProcedure:
		baseKind = "procedure_revision"
	}

	var (
		srcDigests   []SourceDigestPillView
		scopeDisplay string
		usageLedger  *ProcedureUsageLedgerView
		splitScopes  []string
		baseAtomDisp string
		baseProcDisp string
		coreAncDisp  string
		coreLDisp    string
		coreRDisp    string
	)
	var draftScope *model.Scope
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		sc := p.Payload.Atom.Draft.Scope
		draftScope = &sc
	} else if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
		sc := p.Payload.Procedure.Draft.Scope
		draftScope = &sc
	} else if view.BaseAtom != nil {
		sc := view.BaseAtom.Scope
		draftScope = &sc
	} else if view.BaseProcedure != nil {
		sc := view.BaseProcedure.Draft.Scope
		draftScope = &sc
	}
	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		srcDigests = enrichSourceDigestsTx(rx, p.EvidenceRefs)
		if draftScope != nil {
			scopeDisplay = resolveScopeDisplayTx(rx, *draftScope)
		}
		if p.TargetKind == model.ProposalTargetAtom && p.Payload.Atom != nil {
			for _, sd := range p.Payload.Atom.Drafts {
				splitScopes = append(splitScopes, resolveScopeDisplayTx(rx, sd.Scope))
			}
		}
		if view.BaseAtom != nil {
			baseAtomDisp = resolveScopeDisplayTx(rx, view.BaseAtom.Scope)
		}
		if p.TargetKind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil && baseRevStr != "" {
			usageLedger = buildProcedureUsageLedger(rx, baseRevStr, usageAfter)
		}
		if view.BaseProcedure != nil {
			baseProcDisp = resolveScopeDisplayTx(rx, view.BaseProcedure.Draft.Scope)
		}
		if view.CoreAnchor != nil {
			coreAncDisp = resolveScopeDisplayTx(rx, view.CoreAnchor.Scope)
		}
		if view.CoreConflictPair != nil {
			coreLDisp = resolveScopeDisplayTx(rx, view.CoreConflictPair.Left.Scope)
			coreRDisp = resolveScopeDisplayTx(rx, view.CoreConflictPair.Right.Scope)
		}
		return nil
	})

	globalCreation := false
	openTechDetails := false
	if draftScope != nil {
		if draftScope.Kind == model.ScopeGlobal {
			openTechDetails = true
			if p.Operation == model.ProposalOpCreate && p.TargetKind == model.ProposalTargetAtom {
				globalCreation = true
			}
		}
	}

	isExplicitAdd := p.Payload.Kind == model.ProposalTargetAtom &&
		p.Payload.Atom != nil && p.Payload.Atom.Draft != nil &&
		slices.Contains(p.Payload.Atom.Draft.Provenance, model.ProvenanceAgentClaimed)

	draftEvSet := make(map[string]struct{})
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		for _, r := range p.Payload.Atom.Draft.EvidenceRefs {
			draftEvSet[r] = struct{}{}
		}
	} else if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
		for _, r := range p.Payload.Procedure.Draft.EvidenceRefs {
			draftEvSet[r] = struct{}{}
		}
	}
	var extraCohort []string
	for _, r := range p.SourceCohortRefs {
		if _, dup := draftEvSet[r]; !dup {
			extraCohort = append(extraCohort, r)
		}
	}

	waiting := make([]string, len(p.WaitingOn))
	for i, w := range p.WaitingOn {
		waiting[i] = string(w)
	}

	primaryEv := ""
	if len(p.EvidenceRefs) > 0 {
		primaryEv = p.EvidenceRefs[0]
	}

	body := &ProposalReviewBodyView{
		PayloadKind:            string(p.Payload.Kind),
		PrimaryEvidenceRef:     primaryEv,
		ProposalEvidenceRefs:   append([]string(nil), p.EvidenceRefs...),
		ExtraCohortRefs:        extraCohort,
		SourceRefTotal:         len(p.EvidenceRefs) + len(extraCohort),
		ReviewReason:           reviewReasonRaw,
		WaitingOn:              waiting,
		PlainAcceptEligible:    view.PlainAcceptEligible,
		MergeAndAcceptEligible: view.MergeAndAcceptEligible,
	}
	if view.Reauthorization != nil {
		body.Reauthorization = &ReauthorizationView{
			DeletedObjectID:    view.Reauthorization.Target.ObjectRef(),
			DeletionGeneration: view.Reauthorization.DeletionGeneration,
			PurgeJobAuditRef:   view.Reauthorization.PurgeJobAuditRef,
		}
	}

	var (
		baseComp       *ProposalBaseComparisonView
		atomEdit       *AtomEditFormView
		procEdit       *ProcedureEditFormView
		baseContent    *SemanticContentView
		coreAnchor     *SemanticContentView
		coreAnchorAuth string
		corePair       []CoreReviewPairSideView
	)

	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		ap := p.Payload.Atom
		if ap != nil {
			body.Reason = ap.Reason
			body.MergedRevisionRefs = revIDsToStrings(ap.MergedRevisionRefs)
			if ap.Draft != nil {
				body.SupportRepairRefs = revIDsToStrings(ap.Draft.SupportsRevisionRefs)
				body.AtomDraft = &SemanticContentView{
					Kind:                "atom_draft",
					HideProposalHeading: true,
					OpenTechDetails:     openTechDetails,
					SourceDigests:       srcDigests,
					Atom:                buildAtomDraftContentView(*ap.Draft, scopeDisplay),
				}
				if view.BaseAtom != nil && view.Reauthorization == nil {
					baseComp = &ProposalBaseComparisonView{
						State:   "ready",
						Changes: diffAtomBaseToDraft(*view.BaseAtom, *ap.Draft),
					}
				}
				if view.WebEditAvailable {
					objStr := ""
					if ap.Draft.Value.Object != nil {
						objStr = *ap.Draft.Value.Object
					}
					atomEdit = &AtomEditFormView{
						Text:      ap.Draft.Value.Text,
						Subject:   ap.Draft.Value.Subject,
						Predicate: ap.Draft.Value.Predicate,
						Object:    objStr,
					}
				}
			}
			for i, sd := range ap.Drafts {
				body.AtomSplitDrafts = append(body.AtomSplitDrafts, SemanticContentView{
					Kind:                "atom_draft",
					HideProposalHeading: true,
					Atom:                buildAtomDraftContentView(sd, splitScopes[i]),
				})
			}
		}
		if view.BaseAtom != nil {
			baseContent = &SemanticContentView{
				Kind: "atom",
				Atom: buildAtomContentView(*view.BaseAtom, baseAtomDisp),
			}
		}

	case model.ProposalTargetProcedure:
		pp := p.Payload.Procedure
		if pp != nil {
			body.Reason = pp.Reason
			body.MergedRevisionRefs = revIDsToStrings(pp.MergedRevisionRefs)
			if pp.Draft != nil {
				body.SupportRepairRefs = revIDsToStrings(pp.Draft.SupportRevisionRefs)
				body.ProcedureDraft = &SemanticContentView{
					Kind:                "procedure_draft",
					HideProposalHeading: true,
					SourceDigests:       srcDigests,
					Procedure:           buildProcedureDraftContentView(*pp.Draft, scopeDisplay),
				}
				body.Coverage = ProcedureCoverageView{
					Available:               true,
					IncrementalBaseRevision: baseRevStr,
				}
				if view.BaseProcedure != nil && view.Reauthorization == nil {
					baseComp = &ProposalBaseComparisonView{
						State:   "ready",
						Changes: diffProcedureDrafts(view.BaseProcedure.Draft, *pp.Draft),
					}
				}
				if baseRevStr != "" {
					body.BaseUsage = ProcedureUsagePageView{
						Title:      "精确基准的使用台账",
						Review:     true,
						Loaded:     true,
						Continuing: usageAfter != "",
						Frontier:   strconv.FormatUint(view.Frontier, 10),
						Usage:      usageLedger,
					}
				}
				if view.WebEditAvailable {
					procEdit = &ProcedureEditFormView{
						Title:       pp.Draft.Title,
						Summary:     pp.Draft.Summary,
						Aligned:     pp.Draft.StageAlignment != nil,
						Stages:      append([]string(nil), pp.Draft.Actions.Stages...),
						DoneSuccess: append([]string(nil), pp.Draft.Done.Success...),
						DoneAbort:   append([]string(nil), pp.Draft.Done.Abort...),
						DoneVerify:  append([]string(nil), pp.Draft.Done.Verify...),
					}
				}
			}
		}
		if view.BaseProcedure != nil {
			baseContent = &SemanticContentView{
				Kind:      "procedure",
				Procedure: buildProcedureDraftContentView(view.BaseProcedure.Draft, baseProcDisp),
			}
		}

	case model.ProposalTargetCoreMembership:
		cm := p.Payload.CoreMembership
		if cm != nil {
			scopeID := cm.ScopeIdentity.RepositoryID.String()
			body.CoreChange = &CoreMembershipProposalChangeView{
				ScopeKind:                 string(cm.ScopeIdentity.Kind),
				ScopeID:                   scopeID,
				Action:                    string(cm.Action),
				AtomRevisionID:            cm.AtomRevisionID.String(),
				Reason:                    cm.Reason,
				CurrentAtomRevisionID:     cm.CurrentAtomRevisionID.String(),
				ReplacementAtomRevisionID: cm.ReplacementAtomRevisionID.String(),
				LeftAtomRevisionID:        cm.LeftAtomRevisionID.String(),
				RightAtomRevisionID:       cm.RightAtomRevisionID.String(),
			}
			if view.CoreAnchor != nil {
				coreAnchorAuth = string(view.CoreAnchor.Authority)
				coreAnchor = &SemanticContentView{
					Kind: "atom",
					Atom: buildAtomContentView(*view.CoreAnchor, coreAncDisp),
				}
			}
			if view.CoreConflictPair != nil {
				leftLabel, rightLabel := "左侧 Atom", "右侧 Atom"
				if cm.Action == model.CoreActionReplace {
					leftLabel, rightLabel = "原成员绑定的 Atom", "拟加入的 Atom"
				}
				leftAcc, rightAcc := "", ""
				if p := view.CoreConflictPair.Left.UserAuthorizationProvenance; p != nil && p.AcceptanceEventRef != nil {
					leftAcc = *p.AcceptanceEventRef
				}
				if p := view.CoreConflictPair.Right.UserAuthorizationProvenance; p != nil && p.AcceptanceEventRef != nil {
					rightAcc = *p.AcceptanceEventRef
				}
				corePair = []CoreReviewPairSideView{
					{
						Label: leftLabel, SideLabel: "左侧",
						RevisionID:                 view.CoreConflictPair.Left.RevisionID.String(),
						Authority:                  string(view.CoreConflictPair.Left.Authority),
						AcceptedProposalRevisionID: leftAcc,
						Content: SemanticContentView{
							Kind: "atom",
							Atom: buildAtomContentView(view.CoreConflictPair.Left, coreLDisp),
						},
					},
					{
						Label: rightLabel, SideLabel: "右侧",
						RevisionID:                 view.CoreConflictPair.Right.RevisionID.String(),
						Authority:                  string(view.CoreConflictPair.Right.Authority),
						AcceptedProposalRevisionID: rightAcc,
						Content: SemanticContentView{
							Kind: "atom",
							Atom: buildAtomContentView(view.CoreConflictPair.Right, coreRDisp),
						},
					},
				}
			}
		}
	}

	acceptAction, acceptLabel, isCoreResolve := resolveProposalAcceptButton(p, view, globalCreation)
	acceptReqID := ""
	if view.WebAcceptAvailable {
		acceptReqID = newUUIDv7String()
	}
	dispReqID := ""
	if view.WebDispositionAvailable {
		dispReqID = newUUIDv7String()
	}

	return &ProposalReviewData{
		Summary:               summary,
		Layer:                 MemoryLayer("revision_proposal_revision", string(p.TargetKind)),
		Frontier:              strconv.FormatUint(view.Frontier, 10),
		IsExplicitAdd:         isExplicitAdd,
		HeaderDeepDream:       headerDeepDream,
		DeepDreamBadgeLabel:   ddBadge,
		ReviewReasonLabel:     reviewReasonLabel,
		BaseKind:              baseKind,
		CanLinkBaseRevision:   baseRevStr != "" && baseKind != "" && view.Reauthorization == nil,
		Review:                body,
		ProposalState:         "ready",
		BaseComparison:        baseComp,
		GlobalCreation:        globalCreation,
		SupportRepair:         view.WebSupportRepair,
		ProcedureRepair:       view.WebSupportRepair && p.TargetKind == model.ProposalTargetProcedure,
		CoreAnchor:            coreAnchor,
		CoreAnchorAuthority:   coreAnchorAuth,
		CoreReviewPair:        corePair,
		ConfirmationDigest:    view.ConfirmationDigest,
		AcceptanceRequestID:   acceptReqID,
		DispositionRequestID:  dispReqID,
		IsCoreResolveConflict: isCoreResolve,
		AcceptAction:          acceptAction,
		AcceptButtonLabel:     acceptLabel,
		AtomEdit:              atomEdit,
		ProcedureEdit:         procEdit,
		BaseContent:           baseContent,
		OpenBaseDetails:       view.WebSupportRepair || (acceptReqID != "" && p.Operation == model.ProposalOpDeprecate),
	}
}

func resolveProposalAcceptButton(
	p *model.RevisionProposal,
	view *governance.ProposalReviewView,
	globalCreation bool,
) (action, label string, isCoreResolve bool) {
	if view.Reauthorization != nil {
		return "reauthorize", "确认再授权并发布", false
	}
	if view.WebSupportRepair {
		return "support_replace", "确认换证并发布", false
	}
	if p.Payload.Kind == model.ProposalTargetCoreMembership && p.Payload.CoreMembership != nil {
		switch p.Payload.CoreMembership.Action {
		case model.CoreActionDeprecate:
			return "withdraw_core", "确认撤回授权并移出 Core", false
		case model.CoreActionReplace:
			return "replace_core", "确认替换 Core 成员", false
		case model.CoreActionDeclareConflict:
			return "declare_core_conflict", "确认记录 Core 冲突", false
		case model.CoreActionResolveConflict:
			return "resolve_core_conflict", "", true
		}
	}
	if globalCreation {
		return "create_global", "确认新建全局 Atom", false
	}
	if p.Operation == model.ProposalOpMerge {
		return "merge", "确认合并并接受", false
	}
	if p.Operation == model.ProposalOpDeprecate {
		if p.TargetKind == model.ProposalTargetProcedure {
			return "deprecate", "确认弃用此 Procedure", false
		}
		return "deprecate", "确认弃用此 Atom", false
	}
	return string(p.Operation), "确认接受提案", false
}

func (s *Server) handleReadProposalReviewDetail(
	ctx context.Context,
	proposalRef, revRef string,
	reqFrontier uint64,
	usageAfter string,
) (any, error) {
	if !validPrefixedID(proposalRef, "proposal:") || !validUUID7(revRef) {
		return nil, errInvalidInput()
	}
	propID, err := model.ParseRevisionProposalID(proposalRef)
	if err != nil {
		return nil, errInvalidInput()
	}
	revID, err := model.ParseRevisionID(revRef)
	if err != nil {
		return nil, errInvalidInput()
	}

	view, err := s.review.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: revID,
		ExpectedFrontier:   reqFrontier,
	})
	if err != nil {
		return nil, err
	}
	if view.Conflict || (usageAfter != "" && view.Frontier != reqFrontier) {
		return map[string]any{"conflict": true}, nil
	}

	prData := s.buildProposalReviewData(ctx, view, usageAfter)
	obsVM := ObservationDetailData{
		Item: &ObservationDetailItemView{
			Category:   "proposal",
			ObjectKind: "revision_proposal_revision",
			Headline:   "待审核提案",
			TitleRef:   revRef,
			DisplayRef: proposalRef,
		},
		Surface:        "inbox",
		ProposalReview: prData,
	}
	htmlStr, err := s.renderTemplate("observation_detail.html", obsVM)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":           htmlStr,
		"source_preview": nil,
		"semantic_text":  nil,
		"selection": map[string]any{
			"key":      "proposal:" + revRef,
			"revision": revRef,
			"object":   proposalRef,
			"kind":     "revision_proposal_revision",
			"surface":  "inbox",
		},
	}, nil
}

func (s *Server) handleReadProposalConfirmation(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind", "proposal_id", "revision", "frontier", "review_digest") {
		return nil, errInvalidInput()
	}
	propID, revID, err := parseProposalCoordinates(payload["proposal_id"], payload["revision"])
	if err != nil {
		return nil, err
	}
	frontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	if !validHex64(payload["review_digest"]) {
		return nil, errInvalidInput()
	}
	if *frontier == 0 {
		return map[string]any{
			"confirmation":   "conflict",
			"edit_available": false,
		}, nil
	}
	digest := payload["review_digest"].(string)

	view, err := s.review.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: revID,
		ExpectedFrontier:   *frontier,
		ExpectedDigest:     digest,
	})
	if err != nil {
		return nil, err
	}
	confirmation := "unavailable"
	if view.Conflict {
		confirmation = "conflict"
	} else if view.Proposal != nil && view.ConfirmationDigest == digest {
		confirmation = "matches"
	}
	return map[string]any{
		"confirmation":   confirmation,
		"edit_available": confirmation == "matches" && view.WebEditAvailable,
	}, nil
}

func parseCreationScope(v any) (ref string, scope model.Scope, rawMap map[string]any, err error) {
	m, ok := v.(map[string]any)
	if !ok {
		return "", model.Scope{}, nil, errInvalidInput()
	}
	kind, _ := m["kind"].(string)
	switch kind {
	case "task":
		if !hasExactKeys(m, "kind", "task_id") || !validPrefixedID(m["task_id"], "task:") {
			return "", model.Scope{}, nil, errInvalidInput()
		}
		tid := m["task_id"].(string)
		return tid, model.TaskScope(model.TaskID(tid)), map[string]any{"kind": "task", "task_id": tid}, nil
	case "repository":
		if !hasExactKeys(m, "kind", "repository_instance_id") || !validPrefixedID(m["repository_instance_id"], "repo:") {
			return "", model.Scope{}, nil, errInvalidInput()
		}
		rid := m["repository_instance_id"].(string)
		return rid, model.RepositoryScope(model.RepositoryID(rid)), map[string]any{"kind": "repository", "repository_instance_id": rid}, nil
	default:
		return "", model.Scope{}, nil, errInvalidInput()
	}
}

func (s *Server) handleReadProposalCreationForm(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind", "scope", "frontier") {
		return nil, errInvalidInput()
	}
	ref, scope, scopeMap, err := parseCreationScope(payload["scope"])
	if err != nil {
		return nil, err
	}
	frontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	if *frontier == 0 {
		return map[string]any{"conflict": true}, nil
	}
	chk, err := s.review.ReadCreationScope(ctx, scope)
	if err != nil {
		return nil, err
	}
	if !chk.Available || chk.Frontier < *frontier {
		return map[string]any{"conflict": true}, nil
	}
	var scopeDisplay string
	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		scopeDisplay = resolveScopeDisplayTx(rx, scope)
		return nil
	})
	htmlStr, err := s.renderTemplate("proposal_creation.html", ProposalCreationData{
		Scope:        scopeMap,
		ScopeKind:    string(scope.Kind),
		ScopeDisplay: scopeDisplay,
		Reference:    ref,
		Frontier:     strconv.FormatUint(chk.Frontier, 10),
		RequestID:    newUUIDv7String(),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"html": htmlStr}, nil
}

func parseWebAtomEdit(v any) (model.WebAtomEdit, map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok || !hasExactKeys(m, "text", "subject", "predicate", "object") {
		return model.WebAtomEdit{}, nil, errInvalidInput()
	}
	text, ok1 := m["text"].(string)
	subj, ok2 := m["subject"].(string)
	pred, ok3 := m["predicate"].(string)
	if !ok1 || !ok2 || !ok3 {
		return model.WebAtomEdit{}, nil, errInvalidInput()
	}
	var objPtr *string
	if m["object"] != nil {
		s, ok := m["object"].(string)
		if !ok {
			return model.WebAtomEdit{}, nil, errInvalidInput()
		}
		objPtr = &s
	}
	return model.WebAtomEdit{
		Text: text, Subject: subj, Predicate: pred, Object: objPtr,
	}, map[string]any{"text": text, "subject": subj, "predicate": pred, "object": m["object"]}, nil
}

func parseWebProcedureEdit(v any) (model.WebProcedureEdit, map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok || !hasExactKeys(m, "title", "summary", "stages", "done") {
		return model.WebProcedureEdit{}, nil, errInvalidInput()
	}
	title, ok1 := m["title"].(string)
	summary, ok2 := m["summary"].(string)
	if !ok1 || !ok2 {
		return model.WebProcedureEdit{}, nil, errInvalidInput()
	}
	stages, ok := parseStringSlice(m["stages"])
	if !ok {
		return model.WebProcedureEdit{}, nil, errInvalidInput()
	}
	doneMap, ok := m["done"].(map[string]any)
	if !ok || !hasExactKeys(doneMap, "success", "abort", "verify") {
		return model.WebProcedureEdit{}, nil, errInvalidInput()
	}
	succ, okS := parseStringSlice(doneMap["success"])
	abort, okA := parseStringSlice(doneMap["abort"])
	verify, okV := parseStringSlice(doneMap["verify"])
	if !okS || !okA || !okV {
		return model.WebProcedureEdit{}, nil, errInvalidInput()
	}
	return model.WebProcedureEdit{
		Title:   title,
		Summary: summary,
		Stages:  codec.NonNilSlice[string](stages),
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string](succ),
			Abort:   codec.NonNilSlice[string](abort),
			Verify:  codec.NonNilSlice[string](verify),
		},
	}, map[string]any{
		"title": title, "summary": summary, "stages": stages,
		"done": map[string]any{"success": succ, "abort": abort, "verify": verify},
	}, nil
}

func parseStringSlice(v any) ([]string, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func (s *Server) handleReadProposalEdit(ctx context.Context, kind string, payload map[string]any) (any, error) {
	editKey := strings.TrimPrefix(kind, "proposal_")
	if !hasExactKeys(payload, "kind", "proposal_id", "revision", "frontier", "review_digest", editKey) {
		return nil, errInvalidInput()
	}
	propID, revID, err := parseProposalCoordinates(payload["proposal_id"], payload["revision"])
	if err != nil {
		return nil, err
	}
	frontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	if !validHex64(payload["review_digest"]) {
		return nil, errInvalidInput()
	}
	if *frontier == 0 {
		return map[string]any{"conflict": true}, nil
	}

	view, err := s.review.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: revID,
		ExpectedFrontier:   *frontier,
		ExpectedDigest:     payload["review_digest"].(string),
	})
	if err != nil {
		return nil, err
	}
	if view.Conflict {
		return map[string]any{"conflict": true}, nil
	}
	if view.Proposal == nil {
		return map[string]any{"unavailable": true}, nil
	}

	baseRev := ""
	if view.Proposal.BaseRevisionID != nil {
		baseRev = view.Proposal.BaseRevisionID.String()
	}

	if editKey == "atom_edit" {
		edit, editMap, err := parseWebAtomEdit(payload[editKey])
		if err != nil {
			return nil, err
		}
		preview, err := s.review.PreviewAtomEdit(ctx, governance.AtomEditPreviewReq{
			ProposalID:         propID,
			ExpectedRevisionID: revID,
			ExpectedFrontier:   *frontier,
			Edit:               edit,
		})
		avail := preview != nil && preview.EditedAtomDraft != nil &&
			view.Proposal.Payload.Atom != nil && view.Proposal.Payload.Atom.Draft != nil
		return s.renderProposalEditPreview(err, avail, func() ProposalEditData {
			var scopeDisp string
			_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
				scopeDisp = resolveScopeDisplayTx(rx, preview.EditedAtomDraft.Scope)
				return nil
			})
			return ProposalEditData{
				Target:     "atom",
				KindLabel:  "Atom",
				ProposalID: propID.String(),
				Revision:   revID.String(),
				Base:       baseRev,
				Frontier:   strconv.FormatUint(preview.Frontier, 10),
				Digest:     preview.ConfirmationDigest,
				RequestID:  newUUIDv7String(),
				Edit:       editMap,
				Changes:    diffAtomDrafts(*view.Proposal.Payload.Atom.Draft, *preview.EditedAtomDraft),
				CandidateContent: SemanticContentView{
					Kind: "atom_draft",
					Atom: buildAtomDraftContentView(*preview.EditedAtomDraft, scopeDisp),
				},
			}
		})
	}

	edit, editMap, err := parseWebProcedureEdit(payload[editKey])
	if err != nil {
		return nil, err
	}
	preview, err := s.review.PreviewProcedureEdit(ctx, governance.ProcedureEditPreviewReq{
		ProposalID:         propID,
		ExpectedRevisionID: revID,
		ExpectedFrontier:   *frontier,
		Edit:               edit,
	})
	avail := preview != nil && preview.EditedProcedureDraft != nil &&
		view.Proposal.Payload.Procedure != nil && view.Proposal.Payload.Procedure.Draft != nil
	return s.renderProposalEditPreview(err, avail, func() ProposalEditData {
		var scopeDisp string
		_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			scopeDisp = resolveScopeDisplayTx(rx, preview.EditedProcedureDraft.Scope)
			return nil
		})
		return ProposalEditData{
			Target:     "procedure",
			KindLabel:  "Procedure",
			ProposalID: propID.String(),
			Revision:   revID.String(),
			Base:       baseRev,
			Frontier:   strconv.FormatUint(preview.Frontier, 10),
			Digest:     preview.ConfirmationDigest,
			RequestID:  newUUIDv7String(),
			Edit:       editMap,
			Changes:    diffProcedureDrafts(*view.Proposal.Payload.Procedure.Draft, *preview.EditedProcedureDraft),
			CandidateContent: SemanticContentView{
				Kind:      "procedure_draft",
				Procedure: buildProcedureDraftContentView(*preview.EditedProcedureDraft, scopeDisp),
			},
			Coverage: ProcedureCoverageView{Edited: true, Available: true, IncrementalBaseRevision: baseRev},
		}
	})
}

func (s *Server) renderProposalEditPreview(
	previewErr error,
	available bool,
	buildData func() ProposalEditData,
) (any, error) {
	if previewErr != nil {
		var domErr *model.DomainError
		if errors.As(previewErr, &domErr) && domErr.Code == model.ErrorConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, previewErr
	}
	if !available {
		return map[string]any{"unavailable": true}, nil
	}
	htmlStr, err := s.renderTemplate("proposal_edit.html", buildData())
	if err != nil {
		return nil, err
	}
	return map[string]any{"html": htmlStr}, nil
}

func parseProposalCoordinates(propRaw, revRaw any) (model.RevisionProposalID, model.RevisionID, error) {
	if !validPrefixedID(propRaw, "proposal:") || !validUUID7(revRaw) {
		return "", "", errInvalidInput()
	}
	pID, err := model.ParseRevisionProposalID(propRaw.(string))
	if err != nil {
		return "", "", errInvalidInput()
	}
	rID, err := model.ParseRevisionID(revRaw.(string))
	if err != nil {
		return "", "", errInvalidInput()
	}
	return pID, rID, nil
}

type proposalActionHeader struct {
	requestID model.RequestID
	propID    model.RevisionProposalID
	revID     model.RevisionID
	frontier  uint64
	digest    string
}

func parseProposalActionHeader(payload map[string]any) (proposalActionHeader, error) {
	if !validUUID7(payload["request_id"]) || !validHex64(payload["review_digest"]) {
		return proposalActionHeader{}, errInvalidInput()
	}
	propID, revID, err := parseProposalCoordinates(payload["proposal_id"], payload["revision"])
	if err != nil {
		return proposalActionHeader{}, err
	}
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return proposalActionHeader{}, err
	}
	return proposalActionHeader{
		requestID: model.RequestID(payload["request_id"].(string)),
		propID:    propID,
		revID:     revID,
		frontier:  *frontier,
		digest:    payload["review_digest"].(string),
	}, nil
}

type negativeActionHeader struct {
	requestID model.RequestID
	negID     model.ProcedureNegativeEvidenceID
	revID     model.RevisionID
	frontier  uint64
}

func parseNegativeActionHeader(payload map[string]any) (negativeActionHeader, error) {
	if !validUUID7(payload["request_id"]) || !validUUID7(payload["review_revision"]) ||
		!validPrefixedID(payload["negative_evidence_id"], "pneg:") {
		return negativeActionHeader{}, errInvalidInput()
	}
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return negativeActionHeader{}, err
	}
	return negativeActionHeader{
		requestID: model.RequestID(payload["request_id"].(string)),
		negID:     model.ProcedureNegativeEvidenceID(payload["negative_evidence_id"].(string)),
		revID:     model.RevisionID(payload["review_revision"].(string)),
		frontier:  *frontier,
	}, nil
}

func (s *Server) handleProposalAccept(ctx context.Context, payload map[string]any) (any, error) {
	allowed := []string{
		"request_id", "proposal_id", "revision", "frontier", "review_digest",
		"atom_edit", "procedure_edit", "reauthorize", "keep_core_atom",
	}
	if !hasOnlyKeys(payload, allowed...) {
		return nil, errInvalidInput()
	}
	hdr, err := parseProposalActionHeader(payload)
	if err != nil {
		return nil, err
	}

	_, hasAtomEdit := payload["atom_edit"]
	_, hasProcEdit := payload["procedure_edit"]
	reauth, hasReauth := payload["reauthorize"]
	keepRaw, hasKeep := payload["keep_core_atom"]

	if hasAtomEdit && hasProcEdit {
		return nil, errInvalidInput()
	}
	if hasReauth {
		b, ok := reauth.(bool)
		if !ok || !b || hasAtomEdit || hasProcEdit || hasKeep {
			return nil, errInvalidInput()
		}
	}
	var keepPtr *model.RevisionID
	if hasKeep {
		if hasAtomEdit || hasProcEdit || hasReauth || !validUUID7(keepRaw) {
			return nil, errInvalidInput()
		}
		kID, err := model.ParseRevisionID(keepRaw.(string))
		if err != nil {
			return nil, errInvalidInput()
		}
		keepPtr = &kID
	}

	req := governance.AcceptProposalReq{
		RequestID:          hdr.requestID,
		ReviewedFrontier:   hdr.frontier,
		ProposalID:         hdr.propID,
		ExpectedRevisionID: hdr.revID,
		ExpectedDigest:     hdr.digest,
		Reauthorize:        hasReauth,
		KeepCoreAtom:       keepPtr,
	}
	if hasAtomEdit {
		ae, _, err := parseWebAtomEdit(payload["atom_edit"])
		if err != nil {
			return nil, err
		}
		req.AtomEdit = &ae
	}
	if hasProcEdit {
		pe, _, err := parseWebProcedureEdit(payload["procedure_edit"])
		if err != nil {
			return nil, err
		}
		req.ProcedureEdit = &pe
	}

	res, err := s.review.AcceptProposal(ctx, req)
	return formatActionResultJSON(res, err)
}

func (s *Server) handleProposalDisposition(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "request_id", "proposal_id", "revision", "frontier", "review_digest", "decision") {
		return nil, errInvalidInput()
	}
	hdr, err := parseProposalActionHeader(payload)
	if err != nil {
		return nil, err
	}
	decMap, ok := payload["decision"].(map[string]any)
	if !ok {
		return nil, errInvalidInput()
	}
	var waitingPtr *model.ProposalWaitingOn
	switch decMap["kind"] {
	case "reject":
		if !hasExactKeys(decMap, "kind") {
			return nil, errInvalidInput()
		}
	case "defer":
		if !hasExactKeys(decMap, "kind", "waiting_on") {
			return nil, errInvalidInput()
		}
		wStr, ok := decMap["waiting_on"].(string)
		if !ok {
			return nil, errInvalidInput()
		}
		switch wStr {
		case "new_evidence", "target_revision_change", "objective_verifier", "conflict_resolution", "manual_review":
			w := model.ProposalWaitingOn(wStr)
			waitingPtr = &w
		default:
			return nil, errInvalidInput()
		}
	default:
		return nil, errInvalidInput()
	}

	res, err := s.review.DisposeProposal(ctx, governance.DisposeProposalReq{
		RequestID:          hdr.requestID,
		ReviewedFrontier:   hdr.frontier,
		ProposalID:         hdr.propID,
		ExpectedRevisionID: hdr.revID,
		ExpectedDigest:     hdr.digest,
		WaitingOn:          waitingPtr,
	})
	return formatActionResultJSON(res, err)
}

func (s *Server) handleNegativeReview(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "request_id", "negative_evidence_id", "review_revision", "frontier", "decision") {
		return nil, errInvalidInput()
	}
	hdr, err := parseNegativeActionHeader(payload)
	if err != nil {
		return nil, err
	}
	dec, ok := payload["decision"].(string)
	if !ok || (dec != "resolve_as_ineffective" && dec != "dismiss_attribution" && dec != "confirm_harm") {
		return nil, errInvalidInput()
	}
	res, err := s.review.ReviewNegativeEvidence(ctx, governance.NegativeReviewReq{
		RequestID:                hdr.requestID,
		ExpectedFrontier:         hdr.frontier,
		NegativeEvidenceID:       hdr.negID,
		ExpectedReviewRevisionID: hdr.revID,
		Decision:                 governance.NegativeReviewDecision(dec),
	})
	return formatActionResultJSON(res, err)
}

func (s *Server) handleNegativeRevision(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "request_id", "negative_evidence_id", "review_revision", "frontier") {
		return nil, errInvalidInput()
	}
	hdr, err := parseNegativeActionHeader(payload)
	if err != nil {
		return nil, err
	}
	res, err := s.review.RecordNegativeRevision(ctx, governance.NegativeRevisionReq{
		RequestID:                hdr.requestID,
		ExpectedFrontier:         hdr.frontier,
		NegativeEvidenceID:       hdr.negID,
		ExpectedReviewRevisionID: hdr.revID,
		UseCurrentDraft:          true,
	})
	return formatActionResultJSON(res, err)
}

func (s *Server) handleProcedureSuspend(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "request_id", "revision", "frontier") {
		return nil, errInvalidInput()
	}
	if !validUUID7(payload["request_id"]) || !validUUID7(payload["revision"]) {
		return nil, errInvalidInput()
	}
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return nil, err
	}
	res, err := s.review.SuspendProcedure(ctx, governance.SuspendProcedureReq{
		RequestID:           model.RequestID(payload["request_id"].(string)),
		ExpectedFrontier:    *frontier,
		ProcedureRevisionID: model.RevisionID(payload["revision"].(string)),
	})
	return formatActionResultJSON(res, err)
}

func (s *Server) handleProposalCorrection(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "request_id", "frontier", "content", "atom_id", "base_revision_id") {
		return nil, errInvalidInput()
	}
	if !validUUID7(payload["request_id"]) || !validPrefixedID(payload["atom_id"], "atom:") || !validUUID7(payload["base_revision_id"]) {
		return nil, errInvalidInput()
	}
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return nil, err
	}
	content, _, err := parseWebAtomEdit(payload["content"])
	if err != nil {
		return nil, err
	}
	res, err := s.review.CorrectAtom(ctx, governance.CorrectAtomReq{
		RequestID:        model.RequestID(payload["request_id"].(string)),
		ExpectedFrontier: *frontier,
		AtomID:           model.AtomID(payload["atom_id"].(string)),
		BaseRevisionID:   model.RevisionID(payload["base_revision_id"].(string)),
		Content:          content,
	})
	return formatActionResultJSON(res, err)
}

func parseProcedureSeedInput(repoID model.RepositoryID, v any) (governance.CreateProcedureSeedReq, error) {
	m, ok := v.(map[string]any)
	if !ok || !hasExactKeys(m, "kind", "title", "description", "excludes") {
		return governance.CreateProcedureSeedReq{}, errInvalidInput()
	}
	kindStr, ok := m["kind"].(string)
	if !ok || (kindStr != "workflow" && kindStr != "diagnostic" && kindStr != "guardrail") {
		return governance.CreateProcedureSeedReq{}, errInvalidInput()
	}
	title, ok1 := m["title"].(string)
	desc, ok2 := m["description"].(string)
	if !ok1 || !ok2 {
		return governance.CreateProcedureSeedReq{}, errInvalidInput()
	}
	title = strings.TrimSpace(title)
	desc = strings.TrimSpace(desc)
	if title == "" || desc == "" {
		return governance.CreateProcedureSeedReq{}, errInvalidInput()
	}
	rawExcl, ok := parseStringSlice(m["excludes"])
	if !ok {
		return governance.CreateProcedureSeedReq{}, errInvalidInput()
	}
	var cleanExcl []string
	for _, line := range rawExcl {
		if t := strings.TrimSpace(line); t != "" {
			cleanExcl = append(cleanExcl, t)
			if len(cleanExcl) >= 8 {
				break
			}
		}
	}
	return governance.CreateProcedureSeedReq{
		RepositoryID: repoID,
		Kind:         model.ProcedureKind(kindStr),
		Title:        title,
		Description:  desc,
		Stage:        "implement",
		Goals:        []string{title},
		Excludes:     cleanExcl,
		Stages:       []string{},
	}, nil
}

func (s *Server) handleProposalCreation(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "request_id", "frontier", "content", "scope", "kind") {
		return nil, errInvalidInput()
	}
	if !validUUID7(payload["request_id"]) {
		return nil, errInvalidInput()
	}
	_, scope, _, err := parseCreationScope(payload["scope"])
	if err != nil {
		return nil, err
	}
	kindStr, ok := payload["kind"].(string)
	if !ok || (kindStr != "constraint" && kindStr != "claim" && kindStr != "procedure_seed") {
		return nil, errInvalidInput()
	}
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return nil, err
	}
	reqID := model.RequestID(payload["request_id"].(string))

	if kindStr == "procedure_seed" {
		if scope.Kind != model.ScopeRepository {
			return nil, errInvalidInput()
		}
		seedReq, err := parseProcedureSeedInput(scope.RepositoryID, payload["content"])
		if err != nil {
			return nil, err
		}
		seedReq.RequestID = reqID
		seedReq.ExpectedFrontier = *frontier
		res, err := s.review.CreateProcedureSeed(ctx, seedReq)
		return formatActionResultJSON(res, err)
	}

	content, _, err := parseWebAtomEdit(payload["content"])
	if err != nil {
		return nil, err
	}
	res, err := s.review.CreateAtom(ctx, governance.CreateAtomReq{
		RequestID:        reqID,
		ExpectedFrontier: *frontier,
		Scope:            scope,
		Kind:             governance.HumanCreationKind(kindStr),
		Content:          content,
	})
	return formatActionResultJSON(res, err)
}
