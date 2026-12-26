package governance

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/store"
)

var ProtectedOrganizePatchKeys = [9]string{
	"authority",
	"user_authorization_provenance",
	"policy_authority_provenance",
	"trust",
	"authorized_scope_ceiling",
	"acceptance",
	"acceptance_event",
	"reviewer",
	"reviewer_identity",
}

var revProtectedPatchKeySet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(ProtectedOrganizePatchKeys))
	for _, k := range ProtectedOrganizePatchKeys {
		m[k] = struct{}{}
	}
	return m
}()

func ContainsProtectedPatchKey(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if _, banned := revProtectedPatchKeySet[k]; banned {
				return true
			}
			if ContainsProtectedPatchKey(val) {
				return true
			}
		}
	case []any:
		for _, elem := range x {
			if ContainsProtectedPatchKey(elem) {
				return true
			}
		}
	}
	return false
}

func ClassifyAddedMemory(text string) (kind model.AtomKind, predicate string) {
	type rule struct {
		keywords  []string
		kind      model.AtomKind
		predicate string
	}
	rules := []rule{
		{
			keywords: []string{
				"preference", "prefer ", "constraint", "must ", "never ", "always ",
				"do not ", "don't ", "forbid", "single source of truth",
				"偏好", "必须", "禁止", "不要", "规范", "约束", "始终",
			},
			kind:      model.AtomKindConstraint,
			predicate: "requires",
		},
		{
			keywords: []string{
				"decision", "decided", "settled on", "architecture",
				"决策", "决定", "选定", "方案",
			},
			kind:      model.AtomKindDecision,
			predicate: "decides",
		},
		{
			keywords: []string{
				"pitfall", "gotcha", "avoid ", "broken", "failed", "bug", "error",
				"避坑", "踩坑", "报错", "失败",
			},
			kind:      model.AtomKindFailure,
			predicate: "warns",
		},
	}
	lower := strings.ToLower(text)
	for _, r := range rules {
		for _, kw := range r.keywords {
			if strings.Contains(lower, kw) {
				return r.kind, r.predicate
			}
		}
	}
	return model.AtomKindFact, "records"
}

func BuildAgentAddedAtomDraft(
	protectedText string,
	repoName string,
	scope model.Scope,
	obsRef string,
	occurredAtUS int64,
) *model.AtomDraft {
	text := revSanitizeSingleLine(protectedText, model.MaxAtomValueTextBytes)
	if text == "" {
		return nil
	}
	kind, predicate := ClassifyAddedMemory(text)
	rawSubject := revExtractAddedSubject(text)
	subject := rawSubject
	if repoName != "" && !strings.Contains(strings.ToLower(rawSubject), strings.ToLower(repoName)) {
		subject = revSanitizeSingleLine(repoName+": "+rawSubject, 128)
	} else {
		subject = revSanitizeSingleLine(rawSubject, 128)
	}
	if subject == "" {
		subject = revSanitizeSingleLine(text, 72)
	}
	epistemic := model.EpistemicUnverified
	if kind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	}
	draft := model.AtomDraft{
		Kind:            kind,
		EpistemicStatus: epistemic,
		Value: model.AtomValue{
			Text:                 text,
			Subject:              subject,
			Predicate:            predicate,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   scope,
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: occurredAtUS},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string]{obsRef},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := draft.ValidateUnprivileged(); err != nil {
		return nil
	}
	return &draft
}

func revExtractAddedSubject(text string) string {
	idxASCII := strings.IndexByte(text, ':')
	idxCJK := strings.Index(text, "：")
	splitIdx := -1
	if idxASCII >= 0 && (idxCJK < 0 || idxASCII < idxCJK) {
		splitIdx = idxASCII
	} else if idxCJK >= 0 {
		splitIdx = idxCJK
	}
	if splitIdx >= 0 {
		head := strings.TrimSpace(text[:splitIdx])
		if len(head) >= 4 && len(head) <= 96 {
			return head
		}
	}
	end := revFloorUTF8Boundary(text, min(72, len(text)))
	return strings.TrimRightFunc(text[:end], unicode.IsSpace)
}

func revFloorUTF8Boundary(s string, maxBytes int) int {
	if maxBytes >= len(s) {
		return len(s)
	}
	if maxBytes <= 0 {
		return 0
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return maxBytes
}

func revSanitizeSingleLine(raw string, maxBytes int) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	pendingSpace := false
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if b.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		rLen := utf8.RuneLen(r)
		if rLen < 0 {
			continue
		}
		need := rLen
		if pendingSpace {
			need++
		}
		if b.Len()+need > maxBytes {
			break
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

type MCPAddRequest struct {
	RequestID    model.RequestID
	TaskID       *model.TaskID
	RepositoryID *model.RepositoryID
	WorktreeID   *model.WorktreeID
	ScopeLabel   string
	SessionID    string
	TurnID       string
	ToolUseID    string
	ExactClaim   bool
	Input        string
	Refs         []string
}

type MCPOrganizeRequest struct {
	RequestID    model.RequestID
	TaskID       *model.TaskID
	RepositoryID *model.RepositoryID
	WorktreeID   *model.WorktreeID
	ScopeLabel   string
	CwdOnly      bool
	Input        string
	Refs         []string
}

type MCPActionOutcomeItem struct {
	Kind              string
	ObjectRef         string
	ObjectRevisionRef string
	SourceRevisionRef string
	Scope             string
	Authority         string
	ContentTrust      model.ContentTrust
	Completeness      string
	Text              string
}

type MCPActionOutcome struct {
	Status         string
	Scope          string
	Freshness      string
	Completeness   string
	Items          []MCPActionOutcomeItem
	Warnings       []string
	NextRefs       []string
	ObservationRef string
	ProposalRef    string
	AuditRef       string
}

type revMCPNoopRollback struct {
	out *MCPActionOutcome
}

func (e *revMCPNoopRollback) Error() string { return "governance: mcp noop rollback" }

func (s *ReviewService) revWithMCPActionTx(
	ctx context.Context,
	fn func(tx *store.Tx) (*MCPActionOutcome, error),
) (*MCPActionOutcome, error) {
	var res *MCPActionOutcome
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		out, err := fn(tx)
		if err != nil {
			return err
		}
		if out == nil || (out.Status != "ok" && out.Status != "partial") {
			return &revMCPNoopRollback{out: out}
		}
		res = out
		return nil
	})
	var noop *revMCPNoopRollback
	if errors.As(err, &noop) {
		return noop.out, nil
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

func revMCPErrorOutcome(status, scope, reason string) *MCPActionOutcome {
	return &MCPActionOutcome{
		Status:       status,
		Scope:        scope,
		Freshness:    "unknown",
		Completeness: "unknown",
		Warnings:     []string{reason},
	}
}

func revOptIDStr[T ~string](id *T) *string {
	if id == nil {
		return nil
	}
	s := string(*id)
	return &s
}

func IsWorkAnnotation(input string) bool {
	var probe map[string]any
	if err := json.Unmarshal([]byte(input), &probe); err != nil {
		return false
	}
	k, ok := probe["kind"].(string)
	return ok && k == "work_annotation"
}

type revMCPAddAuditPayload struct {
	ObservationID     string `json:"observation_id"`
	ReceiptID         string `json:"receipt_id"`
	ProposalRef       string `json:"proposal_ref"`
	Completeness      string `json:"completeness"`
	SourceRevisionRef string `json:"source_revision_ref,omitempty"`
	ItemScope         string `json:"item_scope,omitempty"`
	ScopeLabel        string `json:"scope_label,omitempty"`
	RequestDigest     string `json:"request_digest,omitempty"`
}

func revBuildMCPAddOutcome(
	scopeLabel, itemScope, obsID, srcRev, proposalRef, auditID, completeness string,
) (*MCPActionOutcome, error) {
	detailsObj := struct {
		AuthorizationStatus string  `json:"authorization_status"`
		ProposalCreated     bool    `json:"proposal_created"`
		ProposalRef         *string `json:"proposal_ref,omitempty"`
	}{
		AuthorizationStatus: "unverified",
		ProposalCreated:     proposalRef != "",
	}
	if proposalRef != "" {
		detailsObj.ProposalRef = &proposalRef
	}
	detailsBytes, err := codec.MarshalCanonical(detailsObj)
	if err != nil {
		return nil, err
	}
	warnings := []string{"no_atom_emitted"}
	var nextRefs []string
	if proposalRef != "" {
		warnings = []string{"pending_human_review"}
		nextRefs = []string{proposalRef}
	}
	return &MCPActionOutcome{
		Status:         "ok",
		Scope:          scopeLabel,
		Freshness:      "current",
		Completeness:   completeness,
		ObservationRef: obsID,
		ProposalRef:    proposalRef,
		AuditRef:       auditID,
		Warnings:       warnings,
		NextRefs:       nextRefs,
		Items: []MCPActionOutcomeItem{
			{
				Kind:              "source_observation",
				ObjectRef:         obsID,
				SourceRevisionRef: srcRev,
				Scope:             itemScope,
				ContentTrust:      model.ContentTrustAgentClaim,
				Completeness:      "complete",
				Text:              string(detailsBytes),
			},
		},
	}, nil
}

func (s *ReviewService) MCPAdd(ctx context.Context, req MCPAddRequest) (*MCPActionOutcome, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if IsWorkAnnotation(req.Input) {
		return s.revHandleWorkAnnotation(ctx, req)
	}

	scopeLabel := req.ScopeLabel
	if scopeLabel == "" {
		scopeLabel = revDefaultMCPScopeLabel(req.TaskID, req.RepositoryID, req.WorktreeID)
	}
	unresolved := func() *MCPActionOutcome {
		return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved")
	}

	refTaskSet := make(map[model.TaskID]struct{})
	for _, ref := range req.Refs {
		if strings.HasPrefix(ref, "task:") {
			tid, err := model.ParseTaskID(ref)
			if err != nil {
				return unresolved(), nil
			}
			refTaskSet[tid] = struct{}{}
		}
	}
	var refTask *model.TaskID
	if len(refTaskSet) == 1 {
		for tid := range refTaskSet {
			v := tid
			refTask = &v
		}
	}

	var resolvedTask *model.TaskID
	switch {
	case req.TaskID != nil && refTask == nil && len(refTaskSet) == 0:
		resolvedTask = req.TaskID
	case req.TaskID != nil && refTask != nil && *req.TaskID == *refTask:
		resolvedTask = req.TaskID
	case req.TaskID == nil && refTask != nil:
		resolvedTask = refTask
	case req.TaskID == nil && refTask == nil && len(refTaskSet) == 0 && req.RepositoryID != nil:
		resolvedTask = nil
	default:
		return unresolved(), nil
	}

	protected := security.Protect([]byte(req.Input), s.deviceKey)
	protectedText := string(protected.Protected)

	reqDigest, err := revAuthoringRequestDigest(struct {
		Action       string                    `json:"action"`
		TaskID       *string                   `json:"task_id"`
		RepositoryID *string                   `json:"repository_id"`
		WorktreeID   *string                   `json:"worktree_id"`
		Text         string                    `json:"text"`
		Refs         codec.NonNilSlice[string] `json:"refs"`
	}{
		Action:       "mcp_add",
		TaskID:       revOptIDStr(resolvedTask),
		RepositoryID: revOptIDStr(req.RepositoryID),
		WorktreeID:   revOptIDStr(req.WorktreeID),
		Text:         protectedText,
		Refs:         revNormalizeStrings(revProtectStrings(req.Refs, s.deviceKey)),
	})
	if err != nil {
		return nil, err
	}

	return s.revWithMCPActionTx(ctx, func(tx *store.Tx) (*MCPActionOutcome, error) {
		if resolvedTask != nil {
			t, err := tx.GetCurrentTask(resolvedTask.String())
			if err != nil || t.Lifecycle != "active" {
				return unresolved(), nil
			}
			ok, err := s.revCanAccessScope(ctx, tx, model.TaskScope(*resolvedTask))
			if err != nil {
				return nil, err
			}
			if !ok {
				return unresolved(), nil
			}
		}
		if req.WorktreeID != nil {
			wtScope := model.Scope{Kind: model.ScopeWorktree, WorktreeID: *req.WorktreeID}
			if req.RepositoryID != nil {
				wtScope.RepositoryID = *req.RepositoryID
			}
			ok, err := s.revCanAccessScope(ctx, tx, wtScope)
			if err != nil {
				return nil, err
			}
			if !ok {
				return unresolved(), nil
			}
		}

		var atomScope model.Scope
		if req.RepositoryID != nil {
			atomScope = model.RepositoryScope(*req.RepositoryID)
		} else if resolvedTask != nil {
			atomScope = model.TaskScope(*resolvedTask)
		} else {
			return unresolved(), nil
		}
		ok, err := s.revCanAccessScope(ctx, tx, atomScope)
		if err != nil {
			return nil, err
		}
		if !ok {
			return unresolved(), nil
		}

		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		} else if ev != nil {
			var saved revMCPAddAuditPayload
			if ev.Action == "mcp_add" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.RequestDigest != "" && saved.RequestDigest == reqDigest {
				replayScope := saved.ScopeLabel
				if replayScope == "" {
					replayScope = scopeLabel
				}
				replaySrcRev := saved.SourceRevisionRef
				if replaySrcRev == "" {
					replaySrcRev = "mcp-v1-" + req.RequestID.String()
				}
				replayed, rErr := revBuildMCPAddOutcome(
					replayScope, saved.ItemScope, saved.ObservationID,
					replaySrcRev, saved.ProposalRef, ev.AuditID, saved.Completeness,
				)
				if rErr != nil {
					return nil, rErr
				}
				return nil, &revMCPNoopRollback{out: replayed}
			}
			return revMCPErrorOutcome("conflict", scopeLabel, "idempotency_conflict"), nil
		}

		nowUS := s.revNowUS()
		obsID, recID, srcRev, err := revCaptureMCPObservationTx(tx, req, resolvedTask, protected, nowUS)
		if err != nil {
			return nil, err
		}

		var repoName string
		if req.RepositoryID != nil {
			if repo, err := tx.GetRepository(req.RepositoryID.String()); err == nil && repo.CurrentPath != "" {
				repoName = filepath.Base(repo.CurrentPath)
			}
		}

		var proposalRef string
		if draft := BuildAgentAddedAtomDraft(protectedText, repoName, atomScope, obsID.String(), nowUS); draft != nil {
			revProtectAtomDraft(draft, s.deviceKey)
			if draft.ValidateUnprivileged() == nil {
				sub, subErr := s.SubmitProposalTx(tx, SubmitProposalRequest{
					TargetKind: model.ProposalTargetAtom,
					Operation:  model.ProposalOpCreate,
					Payload: model.ProposalPayload{
						Kind: model.ProposalTargetAtom,
						Atom: &model.AtomProposalPayload{
							Operation: model.ProposalOpCreate,
							Draft:     draft,
						},
					},
					EvidenceRefs:           []string{obsID.String()},
					SourceCohortRefs:       []string{obsID.String()},
					Eligibility:            model.EligibilityManualRequired,
					CreatedBy:              model.ProposalCreatedByAgent,
					CheckDeletionAdmission: true,
				})
				if subErr == nil && sub.Kind == SubmitOutcomeRevision && sub.Proposal != nil {
					proposalRef = sub.Proposal.ProposalID.String()
				}
			}
		}

		completeness := "l0_only"
		if proposalRef != "" {
			completeness = "proposal_only"
		}

		itemScope := ""
		if resolvedTask != nil {
			itemScope = resolvedTask.String()
		} else if req.RepositoryID != nil {
			itemScope = req.RepositoryID.String()
		}

		targetID := obsID.String()
		if proposalRef != "" {
			targetID = proposalRef
		}
		auditPayload := revMCPAddAuditPayload{
			ObservationID:     obsID.String(),
			ReceiptID:         recID.String(),
			ProposalRef:       proposalRef,
			Completeness:      completeness,
			SourceRevisionRef: srcRev,
			ItemScope:         itemScope,
			ScopeLabel:        scopeLabel,
			RequestDigest:     reqDigest,
		}
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "mcp_client", "mcp_add",
			"source_observation", targetID, nil, nowUS, auditPayload,
		)
		if err != nil {
			return nil, err
		}

		return revBuildMCPAddOutcome(
			scopeLabel, itemScope, obsID.String(),
			srcRev, proposalRef, auditID, completeness,
		)
	})
}

func revCaptureMCPObservationTx(
	tx *store.Tx,
	req MCPAddRequest,
	resolvedTask *model.TaskID,
	protected security.ProtectResult,
	nowUS int64,
) (model.SourceObservationID, model.SourceReceiptID, string, error) {
	recordKey := req.RequestID.String()
	srcInst := "evertrace-mcp-" + recordKey
	srcRev := "mcp-v1-" + recordKey
	obsID, err := model.DeriveSourceObservationID(srcInst, srcRev, recordKey)
	if err != nil {
		return "", "", "", err
	}
	recID, err := model.DeriveSourceReceiptID(srcInst, srcRev, recordKey)
	if err != nil {
		return "", "", "", err
	}
	sessionRef := req.SessionID
	if sessionRef == "" {
		sessionRef = "mcp-unanchored-" + recordKey
	}

	repoPtr := revOptIDStr(req.RepositoryID)
	wtPtr := revOptIDStr(req.WorktreeID)
	taskPtr := revOptIDStr(resolvedTask)

	var secretDigest *[32]byte
	if len(protected.SecretDigest) == 32 {
		var d [32]byte
		copy(d[:], protected.SecretDigest)
		secretDigest = &d
	}
	fp, err := model.DerivePayloadFingerprint(1, protected.Protected, secretDigest)
	if err != nil {
		return "", "", "", err
	}
	casRef := model.CasIDFromDigest(fp).String()

	var surfaceText, spanHashStr, surfaceJSON *string
	var surfaceSeq *int64
	if len(protected.Protected) > 0 && len(protected.Protected) <= model.MaxEvidenceSurfaceBytes && utf8.Valid(protected.Protected) {
		pt := string(protected.Protected)
		sh, err := model.DeriveEvidenceSpanHash(obsID, 1, pt)
		if err != nil {
			return "", "", "", err
		}
		shHex := hex.EncodeToString(sh[:])
		surf := model.EvidenceSurface{
			SourceObservationRef:    obsID,
			CanonicalizationVersion: 1,
			ProjectionGeneration:    1,
			ContentTrust:            model.ContentTrustAgentClaim,
			InstructionAuthority:    model.InstructionAuthorityNone,
			SourceSequence:          uint64(nowUS),
			CaptureCompleteness:     model.CaptureCompletenessComplete,
			EventTimeUS:             nowUS,
			RecordedAtUS:            nowUS,
			SpanHash:                shHex,
			ProtectedText:           pt,
		}
		sBytes, err := codec.MarshalCanonical(surf)
		if err != nil {
			return "", "", "", err
		}
		sStr := string(sBytes)
		seqVal := tx.Seq()
		surfaceText = &pt
		spanHashStr = &shHex
		surfaceJSON = &sStr
		surfaceSeq = &seqVal
	}

	recJSONBytes, _ := codec.MarshalCanonical(map[string]any{
		"source_receipt_id":           recID.String(),
		"source_observation_id":       obsID.String(),
		"source_instance_id":          srcInst,
		"source_revision":             srcRev,
		"source_record_identity":      recordKey,
		"source_session_ref":          sessionRef,
		"source_kind":                 string(model.EvidenceSourceOther),
		"observation_role":            string(model.ObservationRoleResult),
		"capture_completeness":        string(model.CaptureCompletenessComplete),
		"eligible_event_manifest_ref": "evertrace-mcp-add-v1",
		"event_time_us":               nowUS,
		"recorded_at_us":              nowUS,
	})
	obsJSONBytes, _ := codec.MarshalCanonical(map[string]any{
		"source_observation_id": obsID.String(),
		"source_receipt_ref":    recID.String(),
		"source_role":           string(model.SourceRoleAssistant),
		"content_trust":         string(model.ContentTrustAgentClaim),
		"observation_role":      string(model.ObservationRoleResult),
		"payload_fingerprint":   hex.EncodeToString(fp[:]),
	})

	closeWM := nowUS
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      recID.String(),
		SourceInstanceID:     srcInst,
		SourceRevision:       srcRev,
		SourceRecordIdentity: recordKey,
		SourceSessionRef:     sessionRef,
		SourceKind:           string(model.EvidenceSourceOther),
		ObservationRole:      string(model.ObservationRoleResult),
		ArchiveMode:          string(protected.ArchiveMode),
		SourceSequence:       nowUS,
		SourceSequenceOrigin: &closeWM,
		CloseWatermark:       &closeWM,
		CasRef:               casRef,
		ProtectedLength:      int64(len(protected.Protected)),
		OriginalLength:       protected.RawLength,
		EventTimeUS:          nowUS,
		RecordedAtUS:         nowUS,
		RepositoryID:         repoPtr,
		WorktreeID:           wtPtr,
		TaskID:               taskPtr,
		SurfaceText:          surfaceText,
		SurfaceSpanHash:      spanHashStr,
		SurfaceSeq:           surfaceSeq,
		ReceiptJSON:          string(recJSONBytes),
		ObservationJSON:      string(obsJSONBytes),
		SurfaceJSON:          surfaceJSON,
	}); err != nil {
		return "", "", "", err
	}

	if surfaceText != nil && spanHashStr != nil {
		candRef := model.EvidenceCandidateRef{
			ObservationID:           obsID,
			CanonicalizationVersion: 1,
			SpanHash:                *spanHashStr,
		}.String()
		srcKind := string(model.EvidenceSourceOther)
		srcRole := string(model.SourceRoleAssistant)
		trust := string(model.ContentTrustAgentClaim)
		comp := string(model.CaptureCompletenessComplete)
		obsStr := obsID.String()
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 candRef,
			RowVariant:            "evidence_surface",
			CandidateID:           &candRef,
			SourceRef:             &obsStr,
			SourceKind:            &srcKind,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			SourceRole:            &srcRole,
			ContentTrust:          &trust,
			CaptureCompleteness:   &comp,
			TaskID:                taskPtr,
			RepositoryID:          repoPtr,
			WorktreeID:            wtPtr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        nowUS,
			TimeDomain:            "event",
			RetrievalCompleteness: "complete",
			Text:                  *surfaceText,
		}); err != nil {
			return "", "", "", err
		}
	}
	return obsID, recID, srcRev, nil
}
