package governance

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// ProtectedOrganizePatchKeys is the closed set of 9 privileged keys forbidden
// anywhere inside an MCP organize patch JSON tree (actions.rs:682-699).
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

// ContainsProtectedPatchKey recursively scans a decoded JSON value tree and
// returns true if any object contains one of the 9 protected governance keys.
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

// ClassifyAddedMemory routes an MCP `add` note into Constraint / Decision /
// Failure / Fact with exact Rust write.rs:822-875 Chinese & English keywords.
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

// BuildAgentAddedAtomDraft constructs the ManualRequired AtomDraft queued by MCP `add`,
// matching Rust build_agent_added_atom_draft (write.rs:877-944).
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

// --- MCP `add` & `work_annotation` & `organize` Types ---

// MCPAddRequest holds resolved scope and inputs for MCP `add` (memory note OR work_annotation JSON).
type MCPAddRequest struct {
	RequestID    model.RequestID
	TaskID       *model.TaskID
	RepositoryID *model.RepositoryID
	WorktreeID   *model.WorktreeID
	ScopeLabel   string
	SessionID    string
	TurnID       string
	ToolUseID    string
	ExactClaim   bool // required for work_annotation
	Input        string
	Refs         []string
}

// MCPOrganizeRequest holds resolved scope and inputs for MCP `organize`.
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

// MCPActionOutcomeItem represents one evidence/proposal/work item returned to internal/mcpsvc.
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

// MCPActionOutcome is the governance result returned for MCP `add` / `organize`.
type MCPActionOutcome struct {
	Status         string // ok | partial | conflict | invalid_input | scope_unresolved
	Scope          string
	Freshness      string
	Completeness   string // proposal_only | l0_only | no_delta | partial | unknown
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

// IsWorkAnnotation reports whether input is a JSON object with `"kind": "work_annotation"`.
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

// MCPAdd handles MCP `add`:
//   - If input is `work_annotation` JSON, executes the ExactClaim task/workstream annotation flow.
//   - Otherwise captures an L0 `source_records` observation (with secret protection) and
//     immediately queues a `ManualRequired` Atom Create proposal routed by CJK/EN keywords
//     (supporting repo-scoped add without an active task per commit a2f9b523!).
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

	// Validate task: refs.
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

	// Commit a2f9b523: allow (anchorTask=nil, refTask=nil) when RepositoryID != nil!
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

	// Redact secrets before writing L0 observation or L2 proposal!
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

		// Determine target AtomScope: Repository preferred (a2f9b523), else Task.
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

// --- MCP `work_annotation` JSON Handler ---

type revWorkAnnotationChoice string

const (
	revWorkChoiceRoot     revWorkAnnotationChoice = "root"
	revWorkChoiceContinue revWorkAnnotationChoice = "continue"
	revWorkChoiceSwitch   revWorkAnnotationChoice = "switch"
	revWorkChoiceFork     revWorkAnnotationChoice = "fork"
)

type revWorkstreamDecl struct {
	WorkstreamID              model.WorkstreamID   `json:"workstream_id"`
	ExpectedRevision          *model.RevisionID    `json:"expected_revision"`
	ParentWorkstreamID        *model.WorkstreamID  `json:"parent_workstream_id"`
	Goal                      *string              `json:"goal"`
	TargetFamily              *string              `json:"target_family"`
	HypothesisOrFailureFamily *string              `json:"hypothesis_or_failure_family"`
	AcceptanceBoundary        *string              `json:"acceptance_boundary"`
	PhaseContract             *model.PhaseContract `json:"phase_contract"`
}

type revWorkAnnotationDecl struct {
	Kind                 string                  `json:"kind"`
	Choice               revWorkAnnotationChoice `json:"choice"`
	TaskID               model.TaskID            `json:"task_id"`
	ExpectedTaskRevision *model.RevisionID       `json:"expected_task_revision"`
	FromTaskID           *model.TaskID           `json:"from_task_id"`
	Goal                 string                  `json:"goal"`
	Workstream           *revWorkstreamDecl      `json:"workstream"`
}

func (d *revWorkAnnotationDecl) protectFields(key *security.DeviceKey) {
	protectStr := func(s *string) {
		if s == nil {
			return
		}
		res := security.Protect([]byte(*s), key)
		*s = string(res.Protected)
	}
	protectStr(&d.Goal)
	if d.Workstream != nil {
		protectStr(d.Workstream.Goal)
		protectStr(d.Workstream.TargetFamily)
		protectStr(d.Workstream.HypothesisOrFailureFamily)
		protectStr(d.Workstream.AcceptanceBoundary)
		if d.Workstream.PhaseContract != nil {
			pc := d.Workstream.PhaseContract
			protectStr(&pc.LocalGoal)
			protectStr(&pc.PhaseLabel)
			protectStr(&pc.AcceptanceBoundary)
			protectStr(&pc.ExpectedStateTransition)
			for i := range pc.PrimaryTargets {
				protectStr(&pc.PrimaryTargets[i])
			}
			for i := range pc.EntryConditions {
				protectStr(&pc.EntryConditions[i])
			}
		}
	}
}

type revWorkAnnotationAuditPayload struct {
	TaskID               string   `json:"task_id,omitempty"`
	TaskRevisionID       string   `json:"task_revision_id"`
	TaskGoal             string   `json:"task_goal,omitempty"`
	WorkstreamID         string   `json:"workstream_id,omitempty"`
	WorkstreamRevisionID string   `json:"workstream_revision_id,omitempty"`
	WorkstreamPayload    string   `json:"workstream_payload,omitempty"`
	ObservationID        string   `json:"observation_id"`
	Outcome              string   `json:"outcome"`
	MissingStream        []string `json:"missing_stream,omitempty"`
	RequestDigest        string   `json:"request_digest,omitempty"`
}

func revBuildWorkAnnotationOutcome(saved revWorkAnnotationAuditPayload, auditID string) *MCPActionOutcome {
	task := &store.Task{
		TaskID:        saved.TaskID,
		RevisionID:    saved.TaskRevisionID,
		CanonicalGoal: saved.TaskGoal,
	}
	var ws *store.Workstream
	if saved.WorkstreamID != "" {
		ws = &store.Workstream{
			WorkstreamID: saved.WorkstreamID,
			RevisionID:   saved.WorkstreamRevisionID,
			TaskID:       saved.TaskID,
			PayloadJSON:  saved.WorkstreamPayload,
		}
	}
	out := revWorkResultOutcome(task, ws, saved.MissingStream, saved.Outcome)
	out.ObservationRef = saved.ObservationID
	out.AuditRef = auditID
	return out
}

func (s *ReviewService) revHandleWorkAnnotation(ctx context.Context, req MCPAddRequest) (*MCPActionOutcome, error) {
	const workScope = "explicit_work_evidence"
	invalidWA := func(reason string) *MCPActionOutcome {
		return revMCPErrorOutcome("invalid_input", workScope, reason)
	}
	if !req.ExactClaim || req.SessionID == "" {
		return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
	}

	var decl revWorkAnnotationDecl
	if err := codec.UnmarshalStrict([]byte(req.Input), &decl); err != nil {
		return invalidWA("invalid_work_annotation"), nil
	}
	if decl.Kind != "work_annotation" || strings.TrimSpace(decl.Goal) == "" {
		return invalidWA("invalid_work_annotation"), nil
	}
	switch decl.Choice {
	case revWorkChoiceRoot, revWorkChoiceContinue, revWorkChoiceSwitch, revWorkChoiceFork:
	default:
		return invalidWA("invalid_work_annotation"), nil
	}
	if err := decl.TaskID.Validate(); err != nil {
		return invalidWA("invalid_new_task_target"), nil
	}
	decl.protectFields(s.deviceKey)

	if decl.Choice == revWorkChoiceFork && (decl.Workstream == nil || decl.Workstream.ParentWorkstreamID == nil) {
		return invalidWA("fork_requires_parent_workstream"), nil
	}

	missingStream := revMissingStreamFields(decl.Workstream)
	if len(req.Refs) == 0 {
		return invalidWA("source_refs_unavailable"), nil
	}

	protected := security.Protect([]byte(req.Input), s.deviceKey)
	reqDigest, err := revAuthoringRequestDigest(struct {
		Action       string                    `json:"action"`
		SessionID    string                    `json:"session_id"`
		RepositoryID *string                   `json:"repository_id"`
		WorktreeID   *string                   `json:"worktree_id"`
		Refs         codec.NonNilSlice[string] `json:"refs"`
		Decl         revWorkAnnotationDecl     `json:"decl"`
	}{
		Action:       "work_annotation",
		SessionID:    req.SessionID,
		RepositoryID: revOptIDStr(req.RepositoryID),
		WorktreeID:   revOptIDStr(req.WorktreeID),
		Refs:         revNormalizeStrings(revProtectStrings(req.Refs, s.deviceKey)),
		Decl:         decl,
	})
	if err != nil {
		return nil, err
	}

	return s.revWithMCPActionTx(ctx, func(tx *store.Tx) (*MCPActionOutcome, error) {
		// Enforce repository/worktree access gates on caller anchor before any state lookup or replay.
		if ok, err := s.revCanAccessRepoWorktreeTx(
			ctx, tx, revOptIDStr(req.RepositoryID), revOptIDStr(req.WorktreeID),
		); err != nil {
			return nil, err
		} else if !ok {
			return revMCPErrorOutcome("untrusted", workScope, "repository_read_restricted"), nil
		}

		// Validate submitted host-hook refs belong to this verified session and accessible repos/worktrees.
		roots, rootStatus, err := s.revValidateWorkRootRefsTx(ctx, tx, req.SessionID, req.Refs)
		if err != nil {
			return nil, err
		}
		switch rootStatus {
		case revWorkRootDenied:
			return revMCPErrorOutcome("untrusted", workScope, "repository_read_restricted"), nil
		case revWorkRootInvalid:
			return invalidWA("source_refs_unavailable"), nil
		}

		curTask, taskErr := tx.GetCurrentTask(decl.TaskID.String())
		if taskErr != nil && !errors.Is(taskErr, store.ErrNotFound) {
			return nil, taskErr
		}
		if curTask != nil {
			if ok, err := s.revCanAccessWorkTaskTx(ctx, tx, curTask); err != nil {
				return nil, err
			} else if !ok {
				return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
			}
		}

		var curStream *store.Workstream
		if decl.Workstream != nil {
			if err := decl.Workstream.WorkstreamID.Validate(); err != nil {
				return invalidWA("invalid_workstream_target"), nil
			}
			curStream, err = revGetCurrentWorkstream(tx, decl.Workstream.WorkstreamID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			if curStream != nil {
				if ok, err := s.revCanAccessRepoWorktreeTx(ctx, tx, curStream.RepositoryID, curStream.WorktreeID); err != nil {
					return nil, err
				} else if !ok {
					return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
				}
			}
		}
		if decl.FromTaskID != nil {
			if fromTask, fErr := tx.GetCurrentTask(decl.FromTaskID.String()); fErr == nil {
				if ok, err := s.revCanAccessWorkTaskTx(ctx, tx, fromTask); err != nil {
					return nil, err
				} else if !ok {
					return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
				}
			} else if !errors.Is(fErr, store.ErrNotFound) {
				return nil, fErr
			}
		}

		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		} else if ev != nil {
			var saved revWorkAnnotationAuditPayload
			if ev.Action == "work_annotation" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.RequestDigest != "" && saved.RequestDigest == reqDigest {
				replayed := revBuildWorkAnnotationOutcome(saved, ev.AuditID)
				return nil, &revMCPNoopRollback{out: replayed}
			}
			return revMCPErrorOutcome("conflict", workScope, "idempotency_conflict"), nil
		}

		if decl.FromTaskID != nil && decl.Choice != revWorkChoiceContinue {
			return invalidWA("unexpected_continuation_source"), nil
		}
		if curTask != nil {
			if curTask.Lifecycle == "completed" || curTask.Lifecycle == "abandoned" || curTask.Lifecycle == "merged" {
				return revWorkConflictOutcome(curTask, curStream), nil
			}
			goalSame := curTask.CanonicalGoal == decl.Goal
			streamUnchanged := decl.Workstream == nil ||
				(len(missingStream) == 0 && curStream != nil &&
					curStream.TaskID == curTask.TaskID &&
					revWorkstreamMatches(curStream, decl.Workstream))
			if goalSame && streamUnchanged {
				return nil, &revMCPNoopRollback{
					out: revWorkResultOutcome(curTask, curStream, missingStream, "no_delta"),
				}
			}
			if decl.Choice == revWorkChoiceSwitch ||
				(decl.Choice == revWorkChoiceFork && !goalSame) ||
				((!goalSame || len(missingStream) == 0) &&
					(decl.ExpectedTaskRevision == nil || curTask.RevisionID != decl.ExpectedTaskRevision.String())) {
				return revWorkConflictOutcome(curTask, curStream), nil
			}
		} else {
			if decl.ExpectedTaskRevision != nil || decl.Choice == revWorkChoiceSwitch || decl.Choice == revWorkChoiceFork {
				return invalidWA("invalid_new_task_target"), nil
			}
			if decl.Choice == revWorkChoiceContinue {
				if decl.FromTaskID == nil {
					return invalidWA("continuation_source_missing"), nil
				}
				srcTask, sErr := tx.GetCurrentTask(decl.FromTaskID.String())
				if sErr != nil {
					return invalidWA("continuation_source_missing"), nil
				}
				if (srcTask.Lifecycle != "completed" && srcTask.Lifecycle != "abandoned") || srcTask.CanonicalGoal != decl.Goal {
					return invalidWA("continuation_not_established"), nil
				}
			}
		}

		// Validate all workstream preconditions BEFORE mutating source_records/search_docs/tasks.
		targetTaskID := decl.TaskID.String()
		if len(missingStream) == 0 && decl.Workstream != nil {
			wsDecl := decl.Workstream
			if curStream != nil && curStream.TaskID != targetTaskID {
				return invalidWA("invalid_workstream_target"), nil
			}
			if wsDecl.ParentWorkstreamID != nil {
				parentWS, pErr := revGetCurrentWorkstream(tx, *wsDecl.ParentWorkstreamID)
				if pErr != nil || parentWS.TaskID != targetTaskID {
					return invalidWA("invalid_workstream_target"), nil
				}
				if ok, err := s.revCanAccessRepoWorktreeTx(ctx, tx, parentWS.RepositoryID, parentWS.WorktreeID); err != nil {
					return nil, err
				} else if !ok {
					return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
				}
			}
			var prevRevStr string
			if curStream != nil {
				prevRevStr = curStream.RevisionID
			}
			var expRevStr string
			if wsDecl.ExpectedRevision != nil {
				expRevStr = wsDecl.ExpectedRevision.String()
			}
			if prevRevStr != expRevStr {
				if curTask != nil {
					return revWorkConflictOutcome(curTask, curStream), nil
				}
				return invalidWA("invalid_workstream_target"), nil
			}
			if err := wsDecl.PhaseContract.Validate(); err != nil {
				return invalidWA("invalid_workstream"), nil
			}
		}

		nowUS := s.revNowUS()
		obsID, _, _, err := revCaptureMCPObservationTx(tx, req, nil, protected, nowUS)
		if err != nil {
			return nil, err
		}

		var savedTask store.Task
		mutated := false
		if curTask == nil {
			taskRev := model.NewRevisionID()
			var contStr *string
			if decl.FromTaskID != nil {
				s := decl.FromTaskID.String()
				contStr = &s
			}
			payloadBytes, _ := codec.MarshalCanonical(map[string]any{
				"task_id":                 decl.TaskID.String(),
				"revision_id":             taskRev.String(),
				"canonical_goal":          decl.Goal,
				"request_root_refs":       roots,
				"continuation_of_task_id": contStr,
				"identity_confidence":     "provisional",
				"lifecycle":               "active",
				"annotation_ref":          obsID.String(),
			})
			savedTask = store.Task{
				RevisionID:    taskRev.String(),
				TaskID:        decl.TaskID.String(),
				IsCurrent:     true,
				Lifecycle:     "active",
				CanonicalGoal: decl.Goal,
				CreatedAtUS:   nowUS,
				OccurredAtUS:  nowUS,
				IngestedAtUS:  nowUS,
				PayloadJSON:   string(payloadBytes),
			}
			if err := tx.UpsertTask(savedTask); err != nil {
				return nil, err
			}
			mutated = true
		} else if curTask.CanonicalGoal != decl.Goal {
			taskRev := model.NewRevisionID()
			payloadBytes, _ := codec.MarshalCanonical(map[string]any{
				"task_id":                 curTask.TaskID,
				"revision_id":             taskRev.String(),
				"predecessor_revision_id": curTask.RevisionID,
				"canonical_goal":          decl.Goal,
				"request_root_refs":       roots,
				"identity_confidence":     "provisional",
				"lifecycle":               curTask.Lifecycle,
				"annotation_ref":          obsID.String(),
			})
			savedTask = *curTask
			savedTask.RevisionID = taskRev.String()
			savedTask.CanonicalGoal = decl.Goal
			savedTask.OccurredAtUS = nowUS
			savedTask.PayloadJSON = string(payloadBytes)
			if err := tx.UpsertTask(savedTask); err != nil {
				return nil, err
			}
			mutated = true
		} else {
			savedTask = *curTask
		}

		var savedStream *store.Workstream
		if len(missingStream) == 0 && decl.Workstream != nil {
			wsDecl := decl.Workstream
			wsRev := model.NewRevisionID()
			wsPayloadBytes, _ := codec.MarshalCanonical(map[string]any{
				"workstream_id":                wsDecl.WorkstreamID.String(),
				"revision_id":                  wsRev.String(),
				"task_id":                      savedTask.TaskID,
				"parent_workstream_id":         wsDecl.ParentWorkstreamID,
				"goal":                         *wsDecl.Goal,
				"target_family":                *wsDecl.TargetFamily,
				"hypothesis_or_failure_family": *wsDecl.HypothesisOrFailureFamily,
				"acceptance_boundary":          *wsDecl.AcceptanceBoundary,
				"phase_contract":               wsDecl.PhaseContract,
				"annotation_ref":               obsID.String(),
			})
			wsRow := store.Workstream{
				RevisionID:   wsRev.String(),
				WorkstreamID: wsDecl.WorkstreamID.String(),
				IsCurrent:    true,
				TaskID:       savedTask.TaskID,
				RepositoryID: revOptIDStr(req.RepositoryID),
				WorktreeID:   revOptIDStr(req.WorktreeID),
				Status:       "active",
				PayloadJSON:  string(wsPayloadBytes),
			}
			if err := tx.UpsertWorkstream(wsRow); err != nil {
				return nil, err
			}
			savedStream = &wsRow
			mutated = true
		}

		outcomeLabel := "annotation_only"
		if mutated {
			outcomeLabel = "recorded_agent_claim"
		}
		auditPayload := revWorkAnnotationAuditPayload{
			TaskID:         savedTask.TaskID,
			TaskRevisionID: savedTask.RevisionID,
			TaskGoal:       savedTask.CanonicalGoal,
			ObservationID:  obsID.String(),
			Outcome:        outcomeLabel,
			MissingStream:  slices.Clone(missingStream),
			RequestDigest:  reqDigest,
		}
		if savedStream != nil {
			auditPayload.WorkstreamID = savedStream.WorkstreamID
			auditPayload.WorkstreamRevisionID = savedStream.RevisionID
			auditPayload.WorkstreamPayload = savedStream.PayloadJSON
		}
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "mcp_client", "work_annotation",
			"task", savedTask.TaskID, nil, nowUS, auditPayload,
		)
		if err != nil {
			return nil, err
		}
		return revBuildWorkAnnotationOutcome(auditPayload, auditID), nil
	})
}

func revMissingStreamFields(ws *revWorkstreamDecl) []string {
	if ws == nil {
		return []string{"missing_workstream_declaration"}
	}
	var out []string
	if ws.Goal == nil {
		out = append(out, "missing_workstream_goal")
	}
	if ws.TargetFamily == nil {
		out = append(out, "missing_target_family")
	}
	if ws.HypothesisOrFailureFamily == nil {
		out = append(out, "missing_hypothesis_or_failure_family")
	}
	if ws.AcceptanceBoundary == nil {
		out = append(out, "missing_acceptance_boundary")
	}
	if ws.PhaseContract == nil {
		out = append(out, "missing_phase_contract")
	}
	return out
}

func revGetCurrentWorkstream(r store.Reader, wsID model.WorkstreamID) (*store.Workstream, error) {
	ws, err := govQueryRow(r.Conn(), `
		SELECT revision_id, workstream_id, is_current, task_id, repository_id, worktree_id, status, updated_seq, payload_json
		FROM workstreams WHERE workstream_id = ? AND is_current = 1
	`, func(stmt *sqlite3.Stmt) (store.Workstream, error) {
		return store.Workstream{
			RevisionID:   stmt.ColumnText(0),
			WorkstreamID: stmt.ColumnText(1),
			IsCurrent:    stmt.ColumnInt64(2) != 0,
			TaskID:       stmt.ColumnText(3),
			RepositoryID: govNullText(stmt, 4),
			WorktreeID:   govNullText(stmt, 5),
			Status:       stmt.ColumnText(6),
			UpdatedSeq:   stmt.ColumnInt64(7),
			PayloadJSON:  stmt.ColumnText(8),
		}, nil
	}, wsID.String())
	if err != nil {
		return nil, err
	}
	return &ws, nil
}

func revWorkstreamMatches(ws *store.Workstream, decl *revWorkstreamDecl) bool {
	if ws.Status == "completed" || ws.Status == "abandoned" {
		return false
	}
	var saved struct {
		Goal                      string               `json:"goal"`
		TargetFamily              string               `json:"target_family"`
		HypothesisOrFailureFamily string               `json:"hypothesis_or_failure_family"`
		AcceptanceBoundary        string               `json:"acceptance_boundary"`
		PhaseContract             *model.PhaseContract `json:"phase_contract"`
	}
	if err := json.Unmarshal([]byte(ws.PayloadJSON), &saved); err != nil {
		return false
	}
	return decl.Goal != nil && saved.Goal == *decl.Goal &&
		decl.TargetFamily != nil && saved.TargetFamily == *decl.TargetFamily &&
		decl.HypothesisOrFailureFamily != nil && saved.HypothesisOrFailureFamily == *decl.HypothesisOrFailureFamily &&
		decl.AcceptanceBoundary != nil && saved.AcceptanceBoundary == *decl.AcceptanceBoundary &&
		decl.PhaseContract != nil && saved.PhaseContract != nil && saved.PhaseContract.Equal(*decl.PhaseContract)
}

type revWorkRootStatus uint8

const (
	revWorkRootOK revWorkRootStatus = iota
	revWorkRootInvalid
	revWorkRootDenied
)

func (s *ReviewService) revCanAccessRepoWorktreeTx(
	ctx context.Context,
	r store.Reader,
	repoIDStr, wtIDStr *string,
) (bool, error) {
	var resolvedRepo *model.RepositoryID
	if repoIDStr != nil && *repoIDStr != "" {
		rid, err := model.ParseRepositoryID(*repoIDStr)
		if err != nil {
			return false, nil
		}
		ok, err := s.revCanAccessScope(ctx, r, model.RepositoryScope(rid))
		if err != nil || !ok {
			return ok, err
		}
		resolvedRepo = &rid
	}
	if wtIDStr != nil && *wtIDStr != "" {
		wid, err := model.ParseWorktreeID(*wtIDStr)
		if err != nil {
			return false, nil
		}
		if resolvedRepo != nil {
			ok, err := s.revCanAccessScope(ctx, r, model.WorktreeScope(*resolvedRepo, wid))
			if err != nil || !ok {
				return ok, err
			}
		}
		wtRepos, err := opsQueryStrings(
			r.Conn(),
			`SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id = ?`,
			wid.String(),
		)
		if err != nil {
			return false, err
		}
		if resolvedRepo == nil && len(wtRepos) == 0 {
			return false, nil
		}
		for _, rs := range wtRepos {
			rid, err := model.ParseRepositoryID(rs)
			if err != nil {
				return false, nil
			}
			if ok, err := s.revCanAccessScope(ctx, r, model.RepositoryScope(rid)); err != nil || !ok {
				return ok, err
			}
			if ok, err := s.revCanAccessScope(ctx, r, model.WorktreeScope(rid, wid)); err != nil || !ok {
				return ok, err
			}
		}
	}
	return true, nil
}

func (s *ReviewService) revCanAccessWorkTaskTx(
	ctx context.Context,
	r store.Reader,
	task *store.Task,
) (bool, error) {
	if task == nil {
		return true, nil
	}
	tid, err := model.ParseTaskID(task.TaskID)
	if err != nil {
		return false, nil
	}
	if ok, err := s.revCanAccessScope(ctx, r, model.TaskScope(tid)); err != nil || !ok {
		return ok, err
	}

	type repoWtPair struct {
		repoID *string
		wtID   *string
	}
	pairs, err := govQueryAll(r.Conn(), `
		SELECT repository_id, worktree_id FROM workstreams WHERE task_id = ?
		UNION
		SELECT repository_id, worktree_id FROM work_episodes WHERE task_id = ?
		UNION
		SELECT repository_id, worktree_id FROM work_attempts WHERE task_id = ?
		UNION
		SELECT repository_id, worktree_id FROM work_bindings WHERE primary_task_id = ?
	`, func(stmt *sqlite3.Stmt) (repoWtPair, error) {
		return repoWtPair{
			repoID: govNullText(stmt, 0),
			wtID:   govNullText(stmt, 1),
		}, nil
	}, task.TaskID, task.TaskID, task.TaskID, task.TaskID)
	if err != nil {
		return false, err
	}
	for _, p := range pairs {
		if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, p.repoID, p.wtID); err != nil || !ok {
			return ok, err
		}
	}

	taskPayloads, err := opsQueryStrings(r.Conn(), `SELECT payload_json FROM tasks WHERE task_id = ?`, task.TaskID)
	if err != nil {
		return false, err
	}
	for _, raw := range taskPayloads {
		var tp struct {
			ScopeMemberships []struct {
				RepositoryInstanceID *string  `json:"repository_instance_id"`
				RepositoryID         *string  `json:"repository_id"`
				WorktreeInstanceID   *string  `json:"worktree_instance_id"`
				WorktreeID           *string  `json:"worktree_id"`
				WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
			} `json:"scope_memberships"`
			RequestRootRefs []string `json:"request_root_refs"`
		}
		if json.Unmarshal([]byte(raw), &tp) != nil {
			continue
		}
		for _, sm := range tp.ScopeMemberships {
			repoID := sm.RepositoryInstanceID
			if repoID == nil || *repoID == "" {
				repoID = sm.RepositoryID
			}
			if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, repoID, sm.WorktreeInstanceID); err != nil || !ok {
				return ok, err
			}
			if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, repoID, sm.WorktreeID); err != nil || !ok {
				return ok, err
			}
			for _, wt := range sm.WorktreeInstanceIDs {
				wtCopy := wt
				if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, repoID, &wtCopy); err != nil || !ok {
					return ok, err
				}
			}
		}
		for _, ref := range tp.RequestRootRefs {
			row, rErr := govQueryRow(r.Conn(), `
				SELECT repository_id, worktree_id
				FROM source_records
				WHERE (source_observation_id = ? OR source_receipt_id = ?)
				  AND (suppression_ref_hash IS NULL OR NOT EXISTS (
				      SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = suppression_ref_hash
				  ))
				LIMIT 1
			`, func(stmt *sqlite3.Stmt) (repoWtPair, error) {
				return repoWtPair{
					repoID: govNullText(stmt, 0),
					wtID:   govNullText(stmt, 1),
				}, nil
			}, ref, ref)
			if errors.Is(rErr, store.ErrNotFound) {
				return false, nil
			}
			if rErr != nil {
				return false, rErr
			}
			if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, row.repoID, row.wtID); err != nil || !ok {
				return ok, err
			}
		}
	}
	return true, nil
}

func (s *ReviewService) revValidateWorkRootRefsTx(
	ctx context.Context,
	r store.Reader,
	sessionID string,
	refs []string,
) ([]string, revWorkRootStatus, error) {
	type refRow struct {
		obsID, sess string
		srcKind     model.EvidenceSourceKind
		obsRole     model.ObservationRole
		repoID      *string
		wtID        *string
	}
	roots := make([]string, 0, len(refs))
	for _, ref := range refs {
		row, err := govQueryRow(r.Conn(), `
			SELECT source_observation_id, source_session_ref, source_kind,
			       observation_role, repository_id, worktree_id
			FROM source_records
			WHERE (source_observation_id = ? OR source_receipt_id = ?)
			  AND (suppression_ref_hash IS NULL OR NOT EXISTS (
			      SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = suppression_ref_hash
			  ))
			LIMIT 1
		`, func(stmt *sqlite3.Stmt) (refRow, error) {
			return refRow{
				obsID:   stmt.ColumnText(0),
				sess:    stmt.ColumnText(1),
				srcKind: model.EvidenceSourceKind(stmt.ColumnText(2)),
				obsRole: model.ObservationRole(stmt.ColumnText(3)),
				repoID:  govNullText(stmt, 4),
				wtID:    govNullText(stmt, 5),
			}, nil
		}, ref, ref)
		if errors.Is(err, store.ErrNotFound) {
			return nil, revWorkRootInvalid, nil
		}
		if err != nil {
			return nil, revWorkRootInvalid, err
		}
		if row.sess != sessionID || !row.srcKind.IsHostHook() || row.obsRole != model.ObservationRoleMessage {
			return nil, revWorkRootInvalid, nil
		}
		if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, row.repoID, row.wtID); err != nil {
			return nil, revWorkRootInvalid, err
		} else if !ok {
			return nil, revWorkRootDenied, nil
		}
		roots = append(roots, row.obsID)
	}
	return revNormalizeStrings(roots), revWorkRootOK, nil
}

func revWorkResultOutcome(task *store.Task, ws *store.Workstream, warnings []string, outcome string) *MCPActionOutcome {
	w := append(slices.Clone(warnings), "agent_claim_plan_not_execution_or_authorization")
	tText, _ := codec.MarshalCanonical(map[string]any{
		"outcome":             outcome,
		"goal":                task.CanonicalGoal,
		"identity_confidence": "provisional",
	})
	items := []MCPActionOutcomeItem{
		{
			Kind:              "task",
			ObjectRef:         task.TaskID,
			ObjectRevisionRef: task.RevisionID,
			Scope:             task.TaskID,
			Authority:         "none",
			ContentTrust:      model.ContentTrustAgentClaim,
			Completeness:      "partial",
			Text:              string(tText),
		},
	}
	if ws != nil {
		items = append(items, MCPActionOutcomeItem{
			Kind:              "workstream",
			ObjectRef:         ws.WorkstreamID,
			ObjectRevisionRef: ws.RevisionID,
			Scope:             task.TaskID,
			Authority:         "none",
			ContentTrust:      model.ContentTrustAgentClaim,
			Completeness:      "partial",
			Text:              ws.PayloadJSON,
		})
	}
	return &MCPActionOutcome{
		Status:       "partial",
		Scope:        "explicit_work_evidence",
		Freshness:    "current",
		Completeness: "partial",
		Items:        items,
		Warnings:     w,
	}
}

func revWorkConflictOutcome(task *store.Task, ws *store.Workstream) *MCPActionOutcome {
	res := revWorkResultOutcome(task, ws, []string{"current_revision_conflict_retry_with_current_refs"}, "conflict")
	res.Status = "conflict"
	return res
}

// --- MCP `organize` Action ---

// MCPOrganizeInput is the strict canonical v1 JSON contract for MCP `organize`.
type MCPOrganizeInput struct {
	V                uint32  `json:"v"`
	Op               string  `json:"op"`
	Target           string  `json:"target"`
	ExpectedRevision *string `json:"expected_revision"`
	Patch            any     `json:"patch"`
	Reason           string  `json:"reason"`
}

type revMCPOrganizeAuditPayload struct {
	ProposalID         string `json:"proposal_id"`
	ProposalRevisionID string `json:"proposal_revision_id"`
	Operation          string `json:"operation"`
	Target             string `json:"target"`
	ProposalStatus     string `json:"proposal_status,omitempty"`
	Completeness       string `json:"completeness,omitempty"`
	ItemScope          string `json:"item_scope,omitempty"`
	ScopeLabel         string `json:"scope_label,omitempty"`
	RequestDigest      string `json:"request_digest,omitempty"`
}

func revBuildMCPOrganizeOutcome(
	scopeLabel, itemScope, proposalID, proposalRevID, target, operation, propStatus, auditID, completeness string,
) (*MCPActionOutcome, error) {
	if propStatus == "" {
		propStatus = string(model.ProposalStatusPending)
	}
	if completeness == "" {
		completeness = "proposal_only"
	}
	detailsBytes, err := codec.MarshalCanonical(struct {
		Target    string `json:"target"`
		Operation string `json:"operation"`
		Status    string `json:"status"`
	}{
		Target:    target,
		Operation: operation,
		Status:    propStatus,
	})
	if err != nil {
		return nil, err
	}
	return &MCPActionOutcome{
		Status:       "ok",
		Scope:        scopeLabel,
		Freshness:    "current",
		Completeness: completeness,
		ProposalRef:  proposalID,
		AuditRef:     auditID,
		Warnings:     []string{"manual_review_required"},
		Items: []MCPActionOutcomeItem{
			{
				Kind:              "revision_proposal",
				ObjectRef:         proposalID,
				ObjectRevisionRef: proposalRevID,
				Scope:             itemScope,
				Authority:         "agent_inferred",
				ContentTrust:      model.ContentTrustAgentClaim,
				Text:              string(detailsBytes),
			},
		},
	}, nil
}

// MCPOrganize validates canonical v1 JSON input, rejects any of the 9 protected
// governance keys anywhere in the patch tree (status="conflict"), and queues a
// ManualRequired proposal (or enqueues core_automatic_v1 if FullAuto on Global Core).
func (s *ReviewService) MCPOrganize(ctx context.Context, req MCPOrganizeRequest) (*MCPActionOutcome, error) {
	if err := req.RequestID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	scopeLabel := req.ScopeLabel
	if scopeLabel == "" {
		scopeLabel = revDefaultMCPScopeLabel(req.TaskID, req.RepositoryID, req.WorktreeID)
	}
	invalidOrg := func(reason string) *MCPActionOutcome {
		return revMCPErrorOutcome("invalid_input", scopeLabel, reason)
	}

	type rawOrganizeInput struct {
		V                uint32          `json:"v"`
		Op               string          `json:"op"`
		Target           string          `json:"target"`
		ExpectedRevision *string         `json:"expected_revision"`
		Patch            json.RawMessage `json:"patch"`
		Reason           string          `json:"reason"`
	}
	var rawParsed rawOrganizeInput
	if err := codec.UnmarshalStrict([]byte(req.Input), &rawParsed); err != nil {
		return invalidOrg("noncanonical_input"), nil
	}
	if rawParsed.V != 1 || len(rawParsed.Patch) == 0 {
		return invalidOrg("noncanonical_input"), nil
	}
	var patchVal any
	patchDec := json.NewDecoder(bytes.NewReader(rawParsed.Patch))
	patchDec.UseNumber()
	if err := patchDec.Decode(&patchVal); err != nil {
		return invalidOrg("noncanonical_input"), nil
	}
	if err := patchDec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return invalidOrg("noncanonical_input"), nil
	}
	parsed := MCPOrganizeInput{
		V:                rawParsed.V,
		Op:               rawParsed.Op,
		Target:           rawParsed.Target,
		ExpectedRevision: rawParsed.ExpectedRevision,
		Patch:            patchVal,
		Reason:           rawParsed.Reason,
	}
	reencoded, err := codec.MarshalCanonical(parsed)
	if err != nil || string(reencoded) != req.Input {
		return invalidOrg("noncanonical_input"), nil
	}

	// Hard security invariant: reject all 9 protected governance keys anywhere in patch!
	if ContainsProtectedPatchKey(parsed.Patch) {
		return revMCPErrorOutcome("conflict", scopeLabel, "protected_patch_field"), nil
	}

	var op model.ProposalOperation
	switch parsed.Op {
	case "create":
		op = model.ProposalOpCreate
	case "replace":
		op = model.ProposalOpReplace
	case "merge":
		op = model.ProposalOpMerge
	case "split":
		op = model.ProposalOpSplit
	case "deprecate":
		op = model.ProposalOpDeprecate
	case "reclassify":
		op = model.ProposalOpReclassify
	default:
		return invalidOrg("unsupported_operation"), nil
	}

	targetKind, targetID, ok := revParseOrganizeTarget(parsed.Target, op, parsed.Patch)
	if !ok {
		return invalidOrg("invalid_target"), nil
	}

	var baseRev *model.RevisionID
	if parsed.ExpectedRevision != nil {
		rev, err := model.ParseRevisionID(*parsed.ExpectedRevision)
		if err != nil {
			return invalidOrg("invalid_expected_revision"), nil
		}
		baseRev = &rev
	}

	payload, ok := revBuildOrganizePayload(targetKind, op, parsed.Patch, parsed.Reason, s.deviceKey)
	if !ok {
		return invalidOrg("invalid_patch"), nil
	}

	protectedReason := revProtectString(parsed.Reason, s.deviceKey)
	var deprecatePatch string
	if op == model.ProposalOpDeprecate && targetKind != model.ProposalTargetCoreMembership {
		rawPatch, err := codec.MarshalCanonical(parsed.Patch)
		if err != nil {
			return nil, err
		}
		deprecatePatch = string(security.Protect(rawPatch, s.deviceKey).Protected)
	}
	reqDigest, err := revAuthoringRequestDigest(struct {
		Action           string                    `json:"action"`
		TaskID           *string                   `json:"task_id"`
		RepositoryID     *string                   `json:"repository_id"`
		WorktreeID       *string                   `json:"worktree_id"`
		CwdOnly          bool                      `json:"cwd_only"`
		Operation        string                    `json:"operation"`
		Target           string                    `json:"target"`
		TargetKind       string                    `json:"target_kind"`
		TargetID         *model.ProposalTargetID   `json:"target_id"`
		ExpectedRevision *string                   `json:"expected_revision"`
		Reason           string                    `json:"reason"`
		Payload          model.ProposalPayload     `json:"payload"`
		DeprecatePatch   string                    `json:"deprecate_patch,omitempty"`
		Refs             codec.NonNilSlice[string] `json:"refs"`
	}{
		Action:           "mcp_organize",
		TaskID:           revOptIDStr(req.TaskID),
		RepositoryID:     revOptIDStr(req.RepositoryID),
		WorktreeID:       revOptIDStr(req.WorktreeID),
		CwdOnly:          req.CwdOnly,
		Operation:        string(op),
		Target:           parsed.Target,
		TargetKind:       string(targetKind),
		TargetID:         targetID,
		ExpectedRevision: revOptIDStr(baseRev),
		Reason:           protectedReason,
		Payload:          payload,
		DeprecatePatch:   deprecatePatch,
		Refs:             revNormalizeStrings(revProtectStrings(req.Refs, s.deviceKey)),
	})
	if err != nil {
		return nil, err
	}

	return s.revWithMCPActionTx(ctx, func(tx *store.Tx) (*MCPActionOutcome, error) {
		denyOut, scopeErr := s.revValidateOrganizeAccessTx(ctx, tx, req, targetKind, targetID, payload, scopeLabel)
		if scopeErr != nil {
			return nil, scopeErr
		}
		if denyOut != nil {
			return denyOut, nil
		}

		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		} else if ev != nil {
			var saved revMCPOrganizeAuditPayload
			if ev.Action == "mcp_organize" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.RequestDigest != "" && saved.RequestDigest == reqDigest {
				replayScope := saved.ScopeLabel
				if replayScope == "" {
					replayScope = scopeLabel
				}
				replayed, rErr := revBuildMCPOrganizeOutcome(
					replayScope, saved.ItemScope, saved.ProposalID,
					saved.ProposalRevisionID, saved.Target, saved.Operation,
					saved.ProposalStatus, ev.AuditID, saved.Completeness,
				)
				if rErr != nil {
					return nil, rErr
				}
				return nil, &revMCPNoopRollback{out: replayed}
			}
			return revMCPErrorOutcome("conflict", scopeLabel, "idempotency_conflict"), nil
		}

		refs := req.Refs
		isCore := targetKind == model.ProposalTargetCoreMembership && payload.CoreMembership != nil
		if isCore {
			var membershipPair *[2]string
			if targetID != nil && targetID.Kind == model.ProposalTargetCoreMembership && baseRev != nil {
				membershipPair = &[2]string{targetID.CoreMembershipID.String(), baseRev.String()}
			}
			coreSources, reason, cErr := s.revValidateCoreOrganizeTx(ctx, tx, req, *payload.CoreMembership, membershipPair)
			if cErr != nil {
				return nil, cErr
			}
			if reason != "" {
				return invalidOrg(reason), nil
			}
			refs = coreSources
		} else {
			refs = revProtectStrings(refs, s.deviceKey)
		}

		sub, subErr := s.SubmitProposalTx(tx, SubmitProposalRequest{
			TargetKind:             targetKind,
			TargetID:               targetID,
			BaseRevisionID:         baseRev,
			Operation:              op,
			Payload:                payload,
			EvidenceRefs:           refs,
			SourceCohortRefs:       refs,
			Eligibility:            model.EligibilityManualRequired,
			CreatedBy:              model.ProposalCreatedByAgent,
			CheckDeletionAdmission: true,
		})
		if subErr != nil {
			var domErr *model.DomainError
			if errors.As(subErr, &domErr) && domErr.Code == model.ErrorConflict {
				return revMCPErrorOutcome("conflict", scopeLabel, "proposal_conflict"), nil
			}
			return invalidOrg("invalid_proposal"), nil
		}
		if sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
			return nil, &revMCPNoopRollback{
				out: &MCPActionOutcome{
					Status:       "ok",
					Scope:        scopeLabel,
					Freshness:    "current",
					Completeness: "no_delta",
					Warnings:     []string{"proposal_no_delta"},
				},
			}
		}

		nowUS := s.revNowUS()
		// When global_promotion.core_membership == full_auto on Global Core creation, enqueue core_automatic_v1 job.
		if isCore && s.liveGlobalPromotion().CoreMembership == config.PromotionFullAuto &&
			payload.CoreMembership.Action == model.CoreActionCreate &&
			payload.CoreMembership.ScopeIdentity.Kind == model.ScopeGlobal {
			targetRev := sub.Proposal.ProposalRevisionID.String()
			jobID := model.NewJobID()
			budgetBytes, _ := codec.MarshalCanonical(map[string]any{
				"max_items":        1,
				"max_wall_time_ms": 1000,
			})
			if err := tx.UpsertJob(store.Job{
				JobID:             jobID.String(),
				IdempotencyKey:    "core_automatic_v1:" + targetRev,
				Kind:              "core_automatic_v1",
				TargetRevision:    targetRev,
				TargetWatermark:   tx.Seq(),
				TargetGeneration:  1,
				AlgorithmRevision: "core_automatic_v1",
				Priority:          0,
				State:             "queued",
				Attempt:           1,
				ConfigHash:        s.liveConfigHash(),
				BudgetJSON:        string(budgetBytes),
				OccurredAtUS:      nowUS,
			}); err != nil {
				return nil, err
			}
		}

		itemScope := ""
		if req.TaskID != nil {
			itemScope = req.TaskID.String()
		}
		completeness := "proposal_only"
		propID := sub.Proposal.ProposalID.String()
		propRevID := sub.Proposal.ProposalRevisionID.String()
		propStatus := string(sub.Proposal.Status)
		auditPayload := revMCPOrganizeAuditPayload{
			ProposalID:         propID,
			ProposalRevisionID: propRevID,
			Operation:          string(op),
			Target:             parsed.Target,
			ProposalStatus:     propStatus,
			Completeness:       completeness,
			ItemScope:          itemScope,
			ScopeLabel:         scopeLabel,
			RequestDigest:      reqDigest,
		}
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "mcp_client", "mcp_organize",
			string(targetKind), propID, nil, nowUS, auditPayload,
		)
		if err != nil {
			return nil, err
		}

		return revBuildMCPOrganizeOutcome(
			scopeLabel, itemScope, propID, propRevID,
			parsed.Target, string(op), propStatus, auditID, completeness,
		)
	})
}

func (s *ReviewService) revValidateCoreOrganizeTx(
	ctx context.Context,
	tx *store.Tx,
	req MCPOrganizeRequest,
	pl model.CoreMembershipProposalPayload,
	membership *[2]string,
) (sources []string, failReason string, err error) {
	failFor := func() string {
		switch pl.Action {
		case model.CoreActionCreate:
			return "core_nomination_unavailable"
		case model.CoreActionDeprecate:
			return "core_removal_unavailable"
		case model.CoreActionReplace:
			return "core_replacement_unavailable"
		default:
			return "core_conflict_unavailable"
		}
	}
	if req.TaskID == nil || req.CwdOnly {
		return nil, failFor(), nil
	}
	if pl.ScopeIdentity.Kind == model.ScopeRepository {
		if req.RepositoryID == nil || *req.RepositoryID != pl.ScopeIdentity.RepositoryID {
			return nil, failFor(), nil
		}
	}
	if scopeOK, err := s.revCanAccessScope(ctx, tx, pl.ScopeIdentity.AsScope()); err != nil {
		return nil, "", err
	} else if !scopeOK {
		return nil, failFor(), nil
	}

	var first, second *model.Atom
	switch pl.Action {
	case model.CoreActionCreate:
		cand, err := s.revResolveCoreCandidate(ctx, tx, pl.ScopeIdentity, pl.AtomRevisionID)
		if err != nil {
			return nil, "", err
		}
		alreadyActive, err := revAnyActiveCoreMember(tx, pl.AtomRevisionID, nil)
		if err != nil {
			return nil, "", err
		}
		if cand == nil || alreadyActive {
			return nil, failFor(), nil
		}
		first = cand
	case model.CoreActionDeprecate:
		if membership == nil {
			return nil, failFor(), nil
		}
		cmRev, _ := model.ParseRevisionID(membership[1])
		cm, isCur, err := revGetCoreMembershipByRevision(tx, cmRev)
		if err != nil || !isCur || !cm.Active || cm.CoreMembershipID.String() != membership[0] || cm.AtomRevisionID != pl.AtomRevisionID || cm.ScopeIdentity != pl.ScopeIdentity {
			return nil, failFor(), nil
		}
		a, aCur, err := revGetAtomByRevision(tx, pl.AtomRevisionID)
		if err != nil || !aCur || !CoreScopePermitsAtom(pl.ScopeIdentity, *a) {
			return nil, failFor(), nil
		}
		first = a
	case model.CoreActionReplace:
		if membership == nil {
			return nil, failFor(), nil
		}
		cmRev, _ := model.ParseRevisionID(membership[1])
		cm, isCur, err := revGetCoreMembershipByRevision(tx, cmRev)
		if err != nil || !isCur || !cm.Active || cm.CoreMembershipID.String() != membership[0] || cm.AtomRevisionID != pl.CurrentAtomRevisionID || cm.ScopeIdentity != pl.ScopeIdentity {
			return nil, failFor(), nil
		}
		oldA, oCur, err := revGetAtomByRevision(tx, pl.CurrentAtomRevisionID)
		if err != nil || !oCur {
			return nil, failFor(), nil
		}
		newA, err := s.revResolveCoreCandidate(ctx, tx, pl.ScopeIdentity, pl.ReplacementAtomRevisionID)
		if err != nil {
			return nil, "", err
		}
		alreadyActive, err := revAnyActiveCoreMember(tx, pl.ReplacementAtomRevisionID, nil)
		if err != nil {
			return nil, "", err
		}
		if newA == nil || oldA.AtomID == newA.AtomID || alreadyActive || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *oldA, *newA) {
			return nil, failFor(), nil
		}
		first, second = oldA, newA
	case model.CoreActionDeclareConflict, model.CoreActionResolveConflict:
		left, lCur, errL := revGetAtomByRevision(tx, pl.LeftAtomRevisionID)
		right, rCur, errR := revGetAtomByRevision(tx, pl.RightAtomRevisionID)
		if errL != nil || errR != nil || !lCur || !rCur || !CoreMatchesProtectedConflictPair(pl.ScopeIdentity, *left, *right) {
			return nil, failFor(), nil
		}
		known := CoreAdmitsWebConflict(pl.ScopeIdentity, *left, *right)
		if !known {
			props, err := revListCurrentProposals(tx)
			if err != nil {
				return nil, "", err
			}
			for _, p := range props {
				if p.Payload.Kind == model.ProposalTargetCoreMembership && p.Payload.CoreMembership != nil &&
					p.Payload.CoreMembership.Action == model.CoreActionDeclareConflict &&
					p.Payload.CoreMembership.LeftAtomRevisionID == left.RevisionID &&
					p.Payload.CoreMembership.RightAtomRevisionID == right.RevisionID {
					known = true
					break
				}
			}
		}
		declare := pl.Action == model.CoreActionDeclareConflict
		if declare == known {
			return nil, failFor(), nil
		}
		first, second = left, right
	default:
		return nil, failFor(), nil
	}

	sourceSet := make(map[string]struct{})
	for _, atom := range []*model.Atom{first, second} {
		if atom == nil {
			continue
		}
		if atomOK, err := s.revCanAccessScope(ctx, tx, atom.Scope); err != nil {
			return nil, "", err
		} else if !atomOK {
			return nil, failFor(), nil
		}
		if len(atom.SourceObservationRefs) == 0 ||
			atom.UserAuthorizationProvenance == nil ||
			atom.UserAuthorizationProvenance.Mode != model.UserAuthWebAcceptance ||
			atom.UserAuthorizationProvenance.AuthorizedScopeCeiling != atom.Scope {
			return nil, failFor(), nil
		}
		for _, obs := range atom.SourceObservationRefs {
			sourceSet[obs.String()] = struct{}{}
		}
	}
	for _, r := range req.Refs {
		if _, ok := sourceSet[r]; !ok {
			return nil, failFor(), nil
		}
	}
	out := make([]string, 0, len(sourceSet))
	for k := range sourceSet {
		out = append(out, k)
	}
	return revNormalizeStrings(out), "", nil
}

func (s *ReviewService) revValidateOrganizeAccessTx(
	ctx context.Context,
	tx *store.Tx,
	req MCPOrganizeRequest,
	targetKind model.ProposalTargetKind,
	targetID *model.ProposalTargetID,
	payload model.ProposalPayload,
	scopeLabel string,
) (*MCPActionOutcome, error) {
	if req.RepositoryID == nil && req.TaskID == nil {
		return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
	}
	if req.RepositoryID != nil {
		ok, err := s.revCanAccessScope(ctx, tx, model.RepositoryScope(*req.RepositoryID))
		if err != nil {
			return nil, err
		}
		if !ok {
			return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
		}
		if req.WorktreeID != nil {
			wtOK, err := s.revCanAccessScope(ctx, tx, model.WorktreeScope(*req.RepositoryID, *req.WorktreeID))
			if err != nil {
				return nil, err
			}
			if !wtOK {
				return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
			}
		}
	} else if req.WorktreeID != nil {
		wtOK, err := s.revCanAccessScope(ctx, tx, model.Scope{Kind: model.ScopeWorktree, WorktreeID: *req.WorktreeID})
		if err != nil {
			return nil, err
		}
		if !wtOK {
			return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
		}
	}
	if req.TaskID != nil {
		ok, err := s.revCanAccessScope(ctx, tx, model.TaskScope(*req.TaskID))
		if err != nil {
			return nil, err
		}
		if !ok {
			return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
		}
	}

	var scopes []model.Scope
	switch targetKind {
	case model.ProposalTargetAtom:
		if payload.Atom != nil {
			if payload.Atom.Draft != nil {
				scopes = append(scopes, payload.Atom.Draft.Scope)
			}
			for _, d := range payload.Atom.Drafts {
				scopes = append(scopes, d.Scope)
			}
			for _, revID := range payload.Atom.MergedRevisionRefs {
				a, _, err := revGetAtomByRevision(tx, revID)
				if err == nil {
					scopes = append(scopes, a.Scope)
				} else if !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
			}
		}
		if targetID != nil && targetID.Kind == model.ProposalTargetAtom {
			baseAtom, _, err := revGetCurrentAtom(tx, targetID.AtomID)
			if err == nil {
				scopes = append(scopes, baseAtom.Scope)
			} else if !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
		}
	case model.ProposalTargetProcedure:
		if payload.Procedure != nil {
			if payload.Procedure.Draft != nil {
				scopes = append(scopes, payload.Procedure.Draft.Scope)
			}
			for _, revID := range payload.Procedure.MergedRevisionRefs {
				pr, _, _, err := revGetProcedureByRevision(tx, revID)
				if err == nil {
					scopes = append(scopes, pr.Draft.Scope)
				} else if !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
			}
		}
		if targetID != nil && targetID.Kind == model.ProposalTargetProcedure {
			baseProc, err := revGetCurrentProcedure(tx, targetID.ProcedureID)
			if err == nil {
				scopes = append(scopes, baseProc.Revision.Draft.Scope)
			} else if !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
		}
	case model.ProposalTargetCoreMembership:
		return nil, nil
	}

	for _, sc := range scopes {
		if deny, err := s.revCheckOrganizeScopeTx(ctx, tx, req, sc, scopeLabel); err != nil || deny != nil {
			return deny, err
		}
	}
	return nil, nil
}

func (s *ReviewService) revCheckOrganizeScopeTx(
	ctx context.Context,
	tx *store.Tx,
	req MCPOrganizeRequest,
	sc model.Scope,
	scopeLabel string,
) (*MCPActionOutcome, error) {
	switch sc.Kind {
	case model.ScopeRepository:
		if req.RepositoryID == nil || *req.RepositoryID != sc.RepositoryID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
	case model.ScopeWorktree:
		if req.RepositoryID == nil || *req.RepositoryID != sc.RepositoryID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
		if req.WorktreeID != nil && *req.WorktreeID != sc.WorktreeID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
	case model.ScopeTask:
		if req.TaskID == nil || *req.TaskID != sc.TaskID {
			return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
		}
	case model.ScopeGlobal:
		// Allowed when caller holds a valid accessible anchor and global scope is accessible.
	default:
		return revMCPErrorOutcome("scope_unresolved", scopeLabel, "scope_unresolved"), nil
	}
	ok, err := s.revCanAccessScope(ctx, tx, sc)
	if err != nil {
		return nil, err
	}
	if !ok {
		return revMCPErrorOutcome("untrusted", scopeLabel, "repository_read_restricted"), nil
	}
	return nil, nil
}

func revParseOrganizeTarget(target string, op model.ProposalOperation, patch any) (model.ProposalTargetKind, *model.ProposalTargetID, bool) {
	if target == "new" && op == model.ProposalOpCreate {
		if m, ok := patch.(map[string]any); ok {
			if _, hasAction := m["action"]; hasAction {
				return model.ProposalTargetCoreMembership, nil, true
			}
		}
		return model.ProposalTargetAtom, nil, true
	}
	if op == model.ProposalOpCreate {
		return "", nil, false
	}
	if id, err := model.ParseAtomID(target); err == nil {
		return model.ProposalTargetAtom, &model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: id}, true
	}
	if id, err := model.ParseProcedureID(target); err == nil {
		return model.ProposalTargetProcedure, &model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: id}, true
	}
	if id, err := model.ParseCoreMembershipID(target); err == nil {
		return model.ProposalTargetCoreMembership, &model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: id}, true
	}
	return "", nil, false
}

func revProtectString(raw string, key *security.DeviceKey) string {
	if raw == "" {
		return ""
	}
	res := security.Protect([]byte(raw), key)
	if len(res.Spans) == 0 {
		return raw
	}
	return string(res.Protected)
}

func revProtectStringPtr(raw *string, key *security.DeviceKey) *string {
	if raw == nil {
		return nil
	}
	v := revProtectString(*raw, key)
	return &v
}

func revProtectStrings(vals []string, key *security.DeviceKey) []string {
	if vals == nil {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = revProtectString(v, key)
	}
	return out
}

func revProtectStringsInPlace(vals []string, key *security.DeviceKey) bool {
	changed := false
	for i := range vals {
		next := revProtectString(vals[i], key)
		if next != vals[i] {
			vals[i] = next
			changed = true
		}
	}
	return changed
}

func revProtectWebAtomEdit(edit model.WebAtomEdit, key *security.DeviceKey) model.WebAtomEdit {
	return model.WebAtomEdit{
		Text:      revProtectString(edit.Text, key),
		Subject:   revProtectString(edit.Subject, key),
		Predicate: revProtectString(edit.Predicate, key),
		Object:    revProtectStringPtr(edit.Object, key),
	}
}

func revProtectConstraintValue(v *model.ConstraintValue, key *security.DeviceKey) bool {
	if v == nil || v.Kind != model.ConstraintValueText {
		return false
	}
	next := revProtectString(v.Text, key)
	if next == v.Text {
		return false
	}
	v.Text = next
	return true
}

func revConstraintValuesStrictlySorted(vals []model.ConstraintValue) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1].Compare(vals[i]) >= 0 {
			return false
		}
	}
	return true
}

func revProtectConstraintExpr(expr *model.ConstraintExpr, key *security.DeviceKey) {
	if expr == nil {
		return
	}
	switch expr.Op {
	case model.OpAll, model.OpAny:
		for i := range expr.Terms {
			revProtectConstraintExpr(&expr.Terms[i], key)
		}
	case model.OpNot:
		revProtectConstraintExpr(expr.Term, key)
	case model.OpEq:
		revProtectConstraintValue(&expr.Value, key)
	case model.OpIn:
		wasSorted := revConstraintValuesStrictlySorted(expr.Values)
		changed := false
		for i := range expr.Values {
			if revProtectConstraintValue(&expr.Values[i], key) {
				changed = true
			}
		}
		if changed && wasSorted {
			slices.SortFunc(expr.Values, func(a, b model.ConstraintValue) int {
				return a.Compare(b)
			})
			expr.Values = slices.Compact(expr.Values)
		}
	case model.OpTransitioned:
		revProtectConstraintValue(&expr.From, key)
		revProtectConstraintValue(&expr.To, key)
	}
}

func revProtectQualifier(q *model.SemanticQualifier, key *security.DeviceKey) bool {
	origName, origVal := q.Name, q.Value
	q.Name = revProtectString(q.Name, key)
	q.Value = revProtectString(q.Value, key)
	if pairJSON, err := codec.MarshalCanonical(map[string]string{q.Name: q.Value}); err == nil {
		res := security.Protect(pairJSON, key)
		if len(res.Spans) > 0 {
			var m map[string]string
			if err := json.Unmarshal(res.Protected, &m); err == nil {
				if v, ok := m[q.Name]; ok {
					q.Value = v
				}
			}
		}
	}
	return q.Name != origName || q.Value != origVal
}

func revQualifiersStrictlySorted(vals []model.SemanticQualifier) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1].Compare(vals[i]) >= 0 {
			return false
		}
	}
	return true
}

func revProtectAtomValue(v *model.AtomValue, key *security.DeviceKey) {
	if v == nil {
		return
	}
	v.Text = revProtectString(v.Text, key)
	v.Subject = revProtectString(v.Subject, key)
	v.Predicate = revProtectString(v.Predicate, key)
	v.Object = revProtectStringPtr(v.Object, key)
	wasSorted := revQualifiersStrictlySorted(v.Qualifiers)
	changed := false
	for i := range v.Qualifiers {
		if revProtectQualifier(&v.Qualifiers[i], key) {
			changed = true
		}
	}
	if changed && wasSorted {
		slices.SortFunc(v.Qualifiers, func(a, b model.SemanticQualifier) int {
			return a.Compare(b)
		})
		v.Qualifiers = slices.Compact(v.Qualifiers)
	}
}

func revProtectAtomDraft(d *model.AtomDraft, key *security.DeviceKey) {
	if d == nil {
		return
	}
	revProtectAtomValue(&d.Value, key)
	if d.ApplicabilityExpr.Kind == model.ApplicabilityKindConstraint {
		revProtectConstraintExpr(d.ApplicabilityExpr.Constraint, key)
	}
	if d.FutureCueLifecycleExprs != nil {
		revProtectConstraintExpr(&d.FutureCueLifecycleExprs.SuppressExpr, key)
		revProtectConstraintExpr(&d.FutureCueLifecycleExprs.ResolveExpr, key)
	}
	wasSorted := revStrictlySorted(d.EvidenceRefs)
	if revProtectStringsInPlace(d.EvidenceRefs, key) && wasSorted {
		slices.Sort(d.EvidenceRefs)
		d.EvidenceRefs = slices.Compact(d.EvidenceRefs)
	}
}

func revProtectStepAlignment(st *model.ProcedureStepAlignment, key *security.DeviceKey) {
	if st == nil {
		return
	}
	revProtectConstraintExpr(&st.Entry, key)
	revProtectConstraintExpr(&st.Progress, key)
	revProtectConstraintExpr(&st.Completed, key)
}

func revProtectProcedureDraft(d *model.ProcedureDraft, key *security.DeviceKey) {
	if d == nil {
		return
	}
	d.Title = revProtectString(d.Title, key)
	d.Summary = revProtectString(d.Summary, key)
	revProtectStringsInPlace(d.When.Goals, key)
	revProtectStringsInPlace(d.When.Targets, key)
	revProtectStringsInPlace(d.When.Signals, key)
	d.When.Stage = revProtectString(d.When.Stage, key)
	revProtectStringsInPlace(d.When.Requires, key)
	revProtectStringsInPlace(d.When.Excludes, key)
	revProtectConstraintExpr(&d.ApplicabilityExpr, key)
	revProtectConstraintExpr(&d.AvoidExpr, key)
	revProtectConstraintExpr(&d.CompletionExpr, key)
	if d.StageAlignment != nil {
		for i := range d.StageAlignment.Main {
			revProtectStepAlignment(&d.StageAlignment.Main[i], key)
		}
		for i := range d.StageAlignment.Branches {
			for j := range d.StageAlignment.Branches[i].Steps {
				revProtectStepAlignment(&d.StageAlignment.Branches[i].Steps[j], key)
			}
		}
	}
	revProtectStringsInPlace(d.Actions.Stages, key)
	for i := range d.Actions.Branches {
		d.Actions.Branches[i].Label = revProtectString(d.Actions.Branches[i].Label, key)
		revProtectConstraintExpr(&d.Actions.Branches[i].Condition, key)
		revProtectStringsInPlace(d.Actions.Branches[i].Stages, key)
	}
	revProtectStringsInPlace(d.Actions.Avoid, key)
	revProtectStringsInPlace(d.Done.Success, key)
	revProtectStringsInPlace(d.Done.Abort, key)
	revProtectStringsInPlace(d.Done.Verify, key)
	revProtectStringsInPlace(d.Pitfalls, key)
	wasSorted := revStrictlySorted(d.EvidenceRefs)
	if revProtectStringsInPlace(d.EvidenceRefs, key) && wasSorted {
		slices.Sort(d.EvidenceRefs)
		d.EvidenceRefs = slices.Compact(d.EvidenceRefs)
	}
}

func revProtectAtomProposalPayload(pl *model.AtomProposalPayload, key *security.DeviceKey) {
	if pl == nil {
		return
	}
	revProtectAtomDraft(pl.Draft, key)
	for i := range pl.Drafts {
		revProtectAtomDraft(&pl.Drafts[i], key)
	}
	pl.Reason = revProtectString(pl.Reason, key)
}

func revProtectProcedureProposalPayload(pl *model.ProcedureProposalPayload, key *security.DeviceKey) {
	if pl == nil {
		return
	}
	revProtectProcedureDraft(pl.Draft, key)
	pl.Reason = revProtectString(pl.Reason, key)
}

func revDecodeOrganizePatch[T interface{ Validate() error }](
	op model.ProposalOperation,
	patch any,
	protect func(*T),
) (T, bool) {
	var out T
	m, ok := patch.(map[string]any)
	if !ok {
		return out, false
	}
	cp := make(map[string]any, len(m)+1)
	for k, v := range m {
		cp[k] = v
	}
	cp["operation"] = string(op)
	raw, err := codec.MarshalCanonical(cp)
	if err != nil {
		return out, false
	}
	if err := codec.UnmarshalStrict(raw, &out); err != nil {
		return out, false
	}
	if protect != nil {
		protect(&out)
	}
	if err := out.Validate(); err != nil {
		return out, false
	}
	return out, true
}

func revBuildOrganizePayload(
	kind model.ProposalTargetKind,
	op model.ProposalOperation,
	patch any,
	reason string,
	key *security.DeviceKey,
) (model.ProposalPayload, bool) {
	if reason == "" {
		return model.ProposalPayload{}, false
	}
	reason = revProtectString(reason, key)
	if reason == "" || len(reason) > 4096 || govHasControlRune(reason) {
		return model.ProposalPayload{}, false
	}

	switch kind {
	case model.ProposalTargetCoreMembership:
		m, ok := patch.(map[string]any)
		if !ok {
			return model.ProposalPayload{}, false
		}
		cp := make(map[string]any, len(m)+1)
		for k, v := range m {
			cp[k] = v
		}
		if op == model.ProposalOpDeprecate || op == model.ProposalOpReplace {
			if _, exists := cp["reason"]; exists {
				return model.ProposalPayload{}, false
			}
			cp["reason"] = reason
		}
		raw, err := codec.MarshalCanonical(cp)
		if err != nil {
			return model.ProposalPayload{}, false
		}
		var core model.CoreMembershipProposalPayload
		if err := codec.UnmarshalStrict(raw, &core); err != nil || core.Operation() != op {
			return model.ProposalPayload{}, false
		}
		core.Reason = revProtectString(core.Reason, key)
		if core.Action == model.CoreActionDeclareConflict || core.Action == model.CoreActionResolveConflict {
			if core.LeftAtomRevisionID == core.RightAtomRevisionID {
				return model.ProposalPayload{}, false
			}
			if core.LeftAtomRevisionID > core.RightAtomRevisionID {
				core.LeftAtomRevisionID, core.RightAtomRevisionID = core.RightAtomRevisionID, core.LeftAtomRevisionID
			}
		}
		if err := core.Validate(); err != nil {
			return model.ProposalPayload{}, false
		}
		return model.ProposalPayload{Kind: model.ProposalTargetCoreMembership, CoreMembership: &core}, true

	case model.ProposalTargetAtom:
		if op == model.ProposalOpDeprecate {
			pl := model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: reason}
			if err := pl.Validate(); err != nil {
				return model.ProposalPayload{}, false
			}
			return model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &pl}, true
		}
		pl, ok := revDecodeOrganizePatch[model.AtomProposalPayload](op, patch, func(p *model.AtomProposalPayload) {
			revProtectAtomProposalPayload(p, key)
		})
		if !ok {
			return model.ProposalPayload{}, false
		}
		return model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &pl}, true

	case model.ProposalTargetProcedure:
		if op == model.ProposalOpDeprecate {
			pl := model.ProcedureProposalPayload{Operation: model.ProposalOpDeprecate, Reason: reason}
			if err := pl.Validate(); err != nil {
				return model.ProposalPayload{}, false
			}
			return model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &pl}, true
		}
		pl, ok := revDecodeOrganizePatch[model.ProcedureProposalPayload](op, patch, func(p *model.ProcedureProposalPayload) {
			revProtectProcedureProposalPayload(p, key)
		})
		if !ok {
			return model.ProposalPayload{}, false
		}
		return model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &pl}, true

	default:
		return model.ProposalPayload{}, false
	}
}

func revDefaultMCPScopeLabel(taskID *model.TaskID, repoID *model.RepositoryID, wtID *model.WorktreeID) string {
	if taskID != nil {
		return taskID.String()
	}
	if wtID != nil {
		return wtID.String()
	}
	if repoID != nil {
		return repoID.String()
	}
	return "unresolved"
}
