package web

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/governance"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// --- Repository & Object Access Checks (ReadTx-safe, no nested tx) ---

func isModelScopeReadableTx(rx *store.ReadTx, dbRepoID, dbWtID, dbTaskID string, sc model.Scope) (bool, error) {
	ok, err := rx.IsScopeReadable(dbRepoID, dbWtID, dbTaskID)
	if err != nil || !ok {
		return ok, err
	}
	return rx.IsScopeReadable(sc.RepositoryID.String(), sc.WorktreeID.String(), sc.TaskID.String())
}

func isDigestReadableTx(rx *store.ReadTx, row *store.SemanticDigest, d *model.SemanticDigest) (bool, error) {
	ok, err := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID))
	if err != nil || !ok {
		return ok, err
	}
	epRef := ""
	if d != nil && d.EpisodeRevisionID != nil {
		epRef = d.EpisodeRevisionID.String()
	} else if row.EpisodeID != nil && *row.EpisodeID != "" {
		epRef = *row.EpisodeID
	} else if d != nil && d.EpisodeID != nil {
		epRef = d.EpisodeID.String()
	}
	if epRef != "" {
		if epRow, ep, eErr := lookupWorkEpisodeByRef(rx, epRef); eErr == nil && ep != nil {
			taskID := epRow.TaskID
			if taskID == "" {
				taskID = ep.TaskID.String()
			}
			return rx.IsScopeReadable(derefStr(epRow.RepositoryID), derefStr(epRow.WorktreeID), taskID)
		}
	}
	return true, nil
}

func isProposalReadableTx(rx *store.ReadTx, row *store.Proposal, p *model.RevisionProposal) (bool, error) {
	ok, err := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID))
	if err != nil || !ok || p == nil {
		return ok, err
	}
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			sc := p.Payload.Atom.Draft.Scope
			ok, err = rx.IsScopeReadable(sc.RepositoryID.String(), sc.WorktreeID.String(), sc.TaskID.String())
			if err != nil || !ok {
				return ok, err
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			sc := p.Payload.Procedure.Draft.Scope
			ok, err = rx.IsScopeReadable(sc.RepositoryID.String(), sc.WorktreeID.String(), sc.TaskID.String())
			if err != nil || !ok {
				return ok, err
			}
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			ok, err = rx.IsRepositoryReadable(p.Payload.CoreMembership.ScopeIdentity.RepositoryID.String())
			if err != nil || !ok {
				return ok, err
			}
		}
	}
	if p.BaseRevisionID != nil {
		baseRev := p.BaseRevisionID.String()
		switch p.TargetKind {
		case model.ProposalTargetAtom:
			if aRow, a, err := lookupAtomByRef(rx, baseRev); err == nil && a != nil {
				return isModelScopeReadableTx(
					rx, derefStr(aRow.RepositoryID), derefStr(aRow.WorktreeID), derefStr(aRow.TaskID), a.Scope,
				)
			}
		case model.ProposalTargetProcedure:
			if pRow, pr, err := lookupProcedureByRef(rx, baseRev); err == nil && pr != nil {
				return isModelScopeReadableTx(rx, derefStr(pRow.RepositoryID), derefStr(pRow.WorktreeID), "", pr.Draft.Scope)
			}
		case model.ProposalTargetCoreMembership:
			if cmRow, cm, err := lookupCoreMembershipByRef(rx, baseRev); err == nil && cm != nil {
				ok, err := rx.IsRepositoryReadable(derefStr(cmRow.RepositoryID))
				if err != nil || !ok {
					return ok, err
				}
				return rx.IsRepositoryReadable(cm.ScopeIdentity.RepositoryID.String())
			}
		}
	}
	return true, nil
}

func isNegativeEvidenceReadableTx(rx *store.ReadTx, row *store.ProcedureNegativeEvidence) (bool, error) {
	if row == nil {
		return false, nil
	}
	ok, err := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), row.TaskID)
	if err != nil || !ok {
		return ok, err
	}
	if row.ProcedureRevisionID != "" {
		if pRow, pr, pErr := lookupProcedureByRef(rx, row.ProcedureRevisionID); pErr == nil && pr != nil {
			return isModelScopeReadableTx(rx, derefStr(pRow.RepositoryID), derefStr(pRow.WorktreeID), "", pr.Draft.Scope)
		}
	}
	return true, nil
}

// --- Typed Store By-Ref Lookup Helpers ---

func lookupAtomByRef(rx *store.ReadTx, revOrID string) (*store.Atom, *model.Atom, error) {
	row, err := rx.GetAtomByRef(revOrID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var a model.Atom
	if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &a); err != nil {
		return nil, nil, err
	}
	return row, &a, nil
}

func lookupProcedureByRef(rx *store.ReadTx, revOrID string) (*store.Procedure, *model.ProcedureRevision, error) {
	row, err := rx.GetProcedureByRef(revOrID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var pr model.ProcedureRevision
	if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &pr); err != nil {
		return nil, nil, err
	}
	return row, &pr, nil
}

func lookupWorkEpisodeByRef(rx *store.ReadTx, revOrID string) (*store.WorkEpisode, *model.WorkEpisode, error) {
	row, err := rx.GetWorkEpisodeByRef(revOrID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var ep model.WorkEpisode
	if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &ep); err != nil {
		return nil, nil, err
	}
	return row, &ep, nil
}

func lookupDigestByID(rx *store.ReadTx, digestID string) (*store.SemanticDigest, *model.SemanticDigest, error) {
	row, err := rx.GetSemanticDigestByID(digestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var d model.SemanticDigest
	if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &d); err != nil {
		return nil, nil, err
	}
	return row, &d, nil
}

func lookupProposalByRef(rx *store.ReadTx, revOrID string) (*store.Proposal, *model.RevisionProposal, error) {
	row, err := rx.GetProposalByRef(revOrID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var p model.RevisionProposal
	if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &p); err != nil {
		return nil, nil, err
	}
	return row, &p, nil
}

func lookupCoreMembershipByRef(rx *store.ReadTx, revOrID string) (*store.CoreMembership, *governance.ReviewCoreMembership, error) {
	row, err := rx.GetCoreMembershipByRef(revOrID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var cm governance.ReviewCoreMembership
	if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &cm); err != nil {
		return nil, nil, err
	}
	return row, &cm, nil
}

func lookupSourceRecord(rx *store.ReadTx, ref, rev string) (*store.SourceRecord, error) {
	rec, err := rx.GetSourceRecordByRef(ref, rev)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return rec, nil
}

func lookupNegativeEvidenceByRef(rx *store.ReadTx, id string) (*store.ProcedureNegativeEvidence, error) {
	row, err := rx.GetNegativeEvidenceByRef(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return row, nil
}

type checkedRecord struct {
	atom           *model.Atom
	procedure      *model.ProcedureRevision
	workEpisode    *model.WorkEpisode
	digest         *model.SemanticDigest
	proposal       *model.RevisionProposal
	coreMembership *governance.ReviewCoreMembership
}

func (r *checkedRecord) found() bool {
	return r != nil && (r.atom != nil || r.procedure != nil || r.workEpisode != nil ||
		r.digest != nil || r.proposal != nil || r.coreMembership != nil)
}

func (r *checkedRecord) inferLineage() (string, string) {
	if r == nil {
		return "", ""
	}
	switch {
	case r.atom != nil:
		return "atom", r.atom.AtomID.String()
	case r.procedure != nil:
		return "procedure", r.procedure.ProcedureID.String()
	case r.proposal != nil:
		return "proposal", r.proposal.ProposalID.String()
	case r.coreMembership != nil:
		return "core_membership", r.coreMembership.CoreMembershipID.String()
	case r.digest != nil:
		return "semantic_digest", r.digest.SemanticDigestID.String()
	default:
		return "", ""
	}
}

// checkRecordAccessTx resolves target across semantic record tables and checks
// read visibility without allocating indented JSON payloads.
func checkRecordAccessTx(rx *store.ReadTx, target string) (rec *checkedRecord, accessDenied bool, err error) {
	if row, a, qErr := lookupAtomByRef(rx, target); qErr == nil && a != nil {
		ok, aErr := isModelScopeReadableTx(
			rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID), a.Scope,
		)
		if aErr != nil {
			return nil, false, aErr
		}
		if !ok {
			return nil, true, nil
		}
		return &checkedRecord{atom: a}, false, nil
	}
	if row, pr, qErr := lookupProcedureByRef(rx, target); qErr == nil && pr != nil {
		ok, aErr := isModelScopeReadableTx(rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), "", pr.Draft.Scope)
		if aErr != nil {
			return nil, false, aErr
		}
		if !ok {
			return nil, true, nil
		}
		return &checkedRecord{procedure: pr}, false, nil
	}
	if row, ep, qErr := lookupWorkEpisodeByRef(rx, target); qErr == nil && ep != nil {
		taskID := row.TaskID
		if taskID == "" {
			taskID = ep.TaskID.String()
		}
		ok, aErr := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), taskID)
		if aErr != nil {
			return nil, false, aErr
		}
		if !ok {
			return nil, true, nil
		}
		return &checkedRecord{workEpisode: ep}, false, nil
	}
	if row, d, qErr := lookupDigestByID(rx, target); qErr == nil && d != nil {
		ok, aErr := isDigestReadableTx(rx, row, d)
		if aErr != nil {
			return nil, false, aErr
		}
		if !ok {
			return nil, true, nil
		}
		return &checkedRecord{digest: d}, false, nil
	}
	if row, p, qErr := lookupProposalByRef(rx, target); qErr == nil && p != nil {
		ok, aErr := isProposalReadableTx(rx, row, p)
		if aErr != nil {
			return nil, false, aErr
		}
		if !ok {
			return nil, true, nil
		}
		return &checkedRecord{proposal: p}, false, nil
	}
	if row, cm, qErr := lookupCoreMembershipByRef(rx, target); qErr == nil && cm != nil {
		ok, aErr := rx.IsRepositoryReadable(derefStr(row.RepositoryID))
		if aErr != nil {
			return nil, false, aErr
		}
		if ok {
			ok, aErr = rx.IsRepositoryReadable(cm.ScopeIdentity.RepositoryID.String())
			if aErr != nil {
				return nil, false, aErr
			}
		}
		if !ok {
			return nil, true, nil
		}
		return &checkedRecord{coreMembership: cm}, false, nil
	}
	return nil, false, nil
}

// formatRecordPayload renders either the text or semantic_json representation
// of a readable record, invoking json.MarshalIndent only when needed.
func formatRecordPayload(rec *checkedRecord, repr string) []byte {
	if rec == nil {
		return nil
	}
	wantJSON := repr == "semantic_json"
	switch {
	case rec.atom != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.atom, "", "  ")
			return b
		}
		return []byte(rec.atom.Value.Text)
	case rec.procedure != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.procedure, "", "  ")
			return b
		}
		return []byte(rec.procedure.Draft.Summary)
	case rec.workEpisode != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.workEpisode, "", "  ")
			return b
		}
		var sb strings.Builder
		sb.WriteString(rec.workEpisode.PhaseContract.LocalGoal)
		sb.WriteString("\n\n未解决事项\n")
		for i, loop := range rec.workEpisode.OpenLoops {
			sb.WriteString(strconv.Itoa(i + 1))
			sb.WriteString(". ")
			sb.WriteString(loop)
			sb.WriteByte('\n')
		}
		return []byte(sb.String())
	case rec.digest != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.digest, "", "  ")
			return b
		}
		if rec.digest.Application.KeyInsight != nil {
			return []byte(*rec.digest.Application.KeyInsight)
		}
		return nil
	case rec.proposal != nil:
		b, _ := json.MarshalIndent(rec.proposal, "", "  ")
		return b
	case rec.coreMembership != nil:
		b, _ := json.MarshalIndent(rec.coreMembership, "", "  ")
		return b
	default:
		return nil
	}
}

// --- Semantic Content ViewModel Builders ---

func revIDsToStrings(ids []model.RevisionID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

func obsIDsToStrings(ids []model.SourceObservationID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

func atomAsDraft(a model.Atom) model.AtomDraft {
	return model.AtomDraft{
		Kind:                    a.Kind,
		EpistemicStatus:         a.EpistemicStatus,
		Value:                   a.Value,
		Scope:                   a.Scope,
		ApplicabilityExpr:       a.ApplicabilityExpr,
		FutureCueLifecycleExprs: a.FutureCueLifecycleExprs,
		ValidityInterval:        a.ValidityInterval,
		Provenance:              a.Provenance,
		SourceObservationRefs:   a.SourceObservationRefs,
		EvidenceRefs:            a.EvidenceRefs,
		SupersedesRevisionRefs:  a.SupersedesRevisionRefs,
		SupportsRevisionRefs:    a.SupportsRevisionRefs,
		ContradictsRevisionRefs: a.ContradictsRevisionRefs,
	}
}

func buildAtomContentView(a model.Atom, scopeDisplay string) *AtomContentView {
	v := buildAtomDraftContentView(atomAsDraft(a), scopeDisplay)
	v.ConditionIRVersion = int(a.ConditionIRVersion)
	v.HasUserAuthorizationProvenance = a.UserAuthorizationProvenance != nil
	v.UserAuthorizationProvenance = a.UserAuthorizationProvenance
	v.HasPolicyAuthorityProvenance = a.PolicyAuthorityProvenance != nil
	v.PolicyAuthorityProvenance = a.PolicyAuthorityProvenance
	return v
}

func buildAtomDraftContentView(d model.AtomDraft, scopeDisplay string) *AtomContentView {
	if scopeDisplay == "" {
		scopeDisplay = TranslateEnum(string(d.Scope.Kind))
	}
	quals := make([]QualifierView, len(d.Value.Qualifiers))
	for i, q := range d.Value.Qualifiers {
		quals[i] = QualifierView{Name: q.Name, Value: q.Value}
	}
	hasObj := d.Value.Object != nil && *d.Value.Object != ""
	objStr := ""
	if hasObj {
		objStr = *d.Value.Object
	}
	return &AtomContentView{
		Subject:                    d.Value.Subject,
		AtomKind:                   string(d.Kind),
		ScopeDisplay:               scopeDisplay,
		ValidityLabel:              FormatValidityInterval(&d.ValidityInterval),
		ApplicabilityHint:          FormatHumanApplicability(d.ApplicabilityExpr),
		Text:                       d.Value.Text,
		Qualifiers:                 quals,
		EvidenceRefs:               append([]string(nil), d.EvidenceRefs...),
		Predicate:                  d.Value.Predicate,
		HasObject:                  hasObj,
		Object:                     objStr,
		CriticalRevisionRefs:       revIDsToStrings(d.Value.CriticalRevisionRefs),
		Scope:                      d.Scope,
		ConditionIRVersion:         1,
		ApplicabilityExpr:          d.ApplicabilityExpr,
		HasFutureCueLifecycleExprs: d.FutureCueLifecycleExprs != nil,
		FutureCueLifecycleExprs:    d.FutureCueLifecycleExprs,
		SourceObservationRefs:      obsIDsToStrings(d.SourceObservationRefs),
		SupersedesRevisionRefs:     revIDsToStrings(d.SupersedesRevisionRefs),
		SupportsRevisionRefs:       revIDsToStrings(d.SupportsRevisionRefs),
		ContradictsRevisionRefs:    revIDsToStrings(d.ContradictsRevisionRefs),
		Provenance:                 d.Provenance,
	}
}

func buildProcedureDraftContentView(d model.ProcedureDraft, scopeDisplay string) *ProcedureContentView {
	if scopeDisplay == "" {
		scopeDisplay = TranslateEnum(string(d.Scope.Kind))
	}
	branches := make([]ProcedureBranchView, len(d.Actions.Branches))
	for i, b := range d.Actions.Branches {
		branches[i] = ProcedureBranchView{
			Label:     b.Label,
			Stages:    append([]string(nil), b.Stages...),
			Condition: b.Condition,
		}
	}
	return &ProcedureContentView{
		Title:               d.Title,
		ProcedureKind:       string(d.Kind),
		ScopeDisplay:        scopeDisplay,
		Summary:             d.Summary,
		WhenStage:           d.When.Stage,
		WhenGoals:           append([]string(nil), d.When.Goals...),
		WhenSignals:         append([]string(nil), d.When.Signals...),
		WhenTargets:         append([]string(nil), d.When.Targets...),
		WhenRequires:        append([]string(nil), d.When.Requires...),
		WhenExcludes:        append([]string(nil), d.When.Excludes...),
		Stages:              append([]string(nil), d.Actions.Stages...),
		Branches:            branches,
		Avoid:               append([]string(nil), d.Actions.Avoid...),
		DoneSuccess:         append([]string(nil), d.Done.Success...),
		DoneVerify:          append([]string(nil), d.Done.Verify...),
		DoneAbort:           append([]string(nil), d.Done.Abort...),
		Pitfalls:            append([]string(nil), d.Pitfalls...),
		EvidenceRefs:        append([]string(nil), d.EvidenceRefs...),
		ScopeKind:           string(d.Scope.Kind),
		Scope:               d.Scope,
		ConditionIRVersion:  int(d.ConditionIRVersion),
		ApplicabilityExpr:   d.ApplicabilityExpr,
		AvoidExpr:           d.AvoidExpr,
		CompletionExpr:      d.CompletionExpr,
		HasStageAlignment:   d.StageAlignment != nil,
		StageAlignment:      d.StageAlignment,
		SupportRevisionRefs: revIDsToStrings(d.SupportRevisionRefs),
	}
}

// foldEpisodeTurns groups consecutive role=="tool" turns into a single IsToolRun
// collapsible block, matching semantic_content.html tool-run-fold.
func foldEpisodeTurns(turns []EpisodeTurnView) []EpisodeTurnBlockView {
	var blocks []EpisodeTurnBlockView
	var toolBuf []EpisodeTurnView
	flushTools := func() {
		if len(toolBuf) == 0 {
			return
		}
		blocks = append(blocks, EpisodeTurnBlockView{
			IsToolRun: true,
			Turns:     append([]EpisodeTurnView(nil), toolBuf...),
		})
		toolBuf = toolBuf[:0]
	}
	for _, t := range turns {
		if t.Parsed.Role == "tool" {
			toolBuf = append(toolBuf, t)
			continue
		}
		flushTools()
		cp := t
		blocks = append(blocks, EpisodeTurnBlockView{Turn: &cp})
	}
	flushTools()
	return blocks
}

func (s *Server) buildWorkEpisodeContentView(ctx context.Context, rx *store.ReadTx, ep model.WorkEpisode) *WorkEpisodeContentView {
	var digests []EpisodeDigestCardView
	maxDigests := min(len(ep.SemanticDigestRefs), 4)
	for _, dRef := range ep.SemanticDigestRefs[:maxDigests] {
		if dRow, d, err := lookupDigestByID(rx, dRef); err == nil && d != nil {
			if ok, aErr := isDigestReadableTx(rx, dRow, d); aErr != nil || !ok {
				continue
			}
			digests = append(digests, buildEpisodeDigestCardView(*dRow, false))
		}
	}

	var turns []EpisodeTurnView
	maxObs := min(len(ep.SourceObservationRefs), 24)
	for _, obsRef := range ep.SourceObservationRefs[:maxObs] {
		rec, err := lookupSourceRecord(rx, obsRef.String(), obsRef.String())
		if err != nil || rec == nil {
			continue
		}
		if ok, aErr := rx.IsSourceRecordReadable(rec); aErr != nil || !ok {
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
		turns = append(turns, EpisodeTurnView{
			ObsRef:    obsRef.String(),
			Parsed:    parsed,
			Truncated: rec.ProtectedLength > int64(len(txt)),
		})
	}

	return &WorkEpisodeContentView{
		PhaseLabel:            ep.PhaseContract.PhaseLabel,
		PhaseKind:             string(ep.PhaseContract.PhaseKind),
		BoundaryStatus:        string(ep.BoundaryStatus),
		LocalGoal:             ep.PhaseContract.LocalGoal,
		OpenLoops:             append([]string(nil), ep.OpenLoops...),
		PrimaryTargets:        append([]string(nil), ep.PhaseContract.PrimaryTargets...),
		SourceObservationRefs: obsIDsToStrings(ep.SourceObservationRefs),
		SemanticDigestRefs:    append([]string(nil), ep.SemanticDigestRefs...),
		Digests:               digests,
		ShownTurnCount:        len(turns),
		TurnBlocks:            foldEpisodeTurns(turns),
	}
}

type digestDeltaSpec struct {
	shortTitle string
	title      string
	items      []model.SemanticStructuredDelta
}

// digestDeltaSpecs returns the fixed 6-group display order matching
// semantic_content.html and episode digest cards.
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

func buildDigestContentView(d model.SemanticDigest, epPhaseLabel, epLocalGoal string) *DigestContentView {
	app := d.Application
	heading := epPhaseLabel
	if heading == "" {
		if d.EpisodeID != nil {
			heading = "工作摘要"
		} else {
			heading = "会话摘要"
		}
	}
	statusLabel := TranslateEnum(string(d.Status))
	var scorePtr *int
	if app.OutcomeScore != nil {
		v := int(*app.OutcomeScore)
		scorePtr = &v
	}
	created := d.CreatedAtUS
	keyInsight := ""
	if app.KeyInsight != nil {
		keyInsight = *app.KeyInsight
	}
	approach := ""
	if app.Approach != nil {
		approach = *app.Approach
	}
	epID, epRevID := "", ""
	if d.EpisodeID != nil {
		epID = d.EpisodeID.String()
	}
	if d.EpisodeRevisionID != nil {
		epRevID = d.EpisodeRevisionID.String()
	}

	var deltaGroups []DigestDeltaGroupView
	var summaryParts []string
	deltaTotal := 0
	for _, gs := range digestDeltaSpecs(app) {
		if len(gs.items) == 0 {
			continue
		}
		deltaTotal += len(gs.items)
		summaryParts = append(summaryParts, gs.shortTitle+" "+strconv.Itoa(len(gs.items)))
		deltas := make([]DigestDeltaView, len(gs.items))
		for i, item := range gs.items {
			deltas[i] = DigestDeltaView{
				Label:      HumanDeltaLabel(item.Label),
				Value:      item.Value,
				DirectRefs: append([]string(nil), item.DirectRefs...),
			}
		}
		deltaGroups = append(deltaGroups, DigestDeltaGroupView{Title: gs.title, Deltas: deltas})
	}

	omissions := make([]DigestOmissionView, len(app.Omissions))
	for i, om := range app.Omissions {
		omissions[i] = DigestOmissionView{
			CategoryLabel: HumanOmissionCategory(om.Category),
			ReasonLabel:   HumanOmissionReason(om.Reason),
			DirectRefs:    append([]string(nil), om.DirectRefs...),
		}
	}

	cands := make([]any, len(app.Candidates))
	for i := range app.Candidates {
		cands[i] = app.Candidates[i]
	}

	return &DigestContentView{
		Heading:            heading,
		StatusLabel:        statusLabel,
		OutcomeScore:       scorePtr,
		CreatedAtUS:        &created,
		EpisodeLocalGoal:   epLocalGoal,
		EpisodeID:          epID,
		EpisodeRevisionID:  epRevID,
		KeyInsight:         keyInsight,
		Approach:           approach,
		HasNarrative:       approach != "" || keyInsight != "",
		DeltaTotal:         deltaTotal,
		DeltaSummaryParts:  summaryParts,
		DeltaGroups:        deltaGroups,
		Omissions:          omissions,
		Candidates:         cands,
		ModelID:            d.ModelID,
		Completeness:       string(app.Completeness),
		FromWatermark:      d.FromWatermark,
		ToWatermark:        d.ToWatermark,
		Trigger:            string(d.Trigger),
		SelectedDirectRefs: append([]string(nil), d.SelectedDirectRefs...),
	}
}

func buildCoreMembershipContentView(cm governance.ReviewCoreMembership) *CoreMembershipContentView {
	sup := ""
	if cm.SupersedesMembershipRevisionID != nil {
		sup = cm.SupersedesMembershipRevisionID.String()
	}
	return &CoreMembershipContentView{
		Active:                         cm.Active,
		AtomRevisionID:                 cm.AtomRevisionID.String(),
		ScopeIdentity:                  cm.ScopeIdentity,
		SupportContractRef:             cm.SupportContractRef.String(),
		AuthorizationRevisionRefs:      revIDsToStrings(cm.AuthorizationRevisionRefs),
		CreatedByAcceptanceRef:         cm.CreatedByAcceptanceRef.String(),
		SupersedesMembershipRevisionID: sup,
	}
}

func buildProposalHistoryData(p model.RevisionProposal, scopeDisplay string, sourceDigests []SourceDigestPillView) *ProposalHistoryData {
	parentRev := ""
	if p.ParentProposalRevisionID != nil {
		parentRev = p.ParentProposalRevisionID.String()
	}
	baseRev := ""
	if p.BaseRevisionID != nil {
		baseRev = p.BaseRevisionID.String()
	}
	targetBaseKind := "atom_revision"
	switch p.TargetKind {
	case model.ProposalTargetProcedure:
		targetBaseKind = "procedure_revision"
	case model.ProposalTargetCoreMembership:
		targetBaseKind = "core_membership"
	}

	var draftContent *SemanticContentView
	var deprecateReason string
	var mergedRefs []string
	var payloadVal any

	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		payloadVal = p.Payload.Atom
		if p.Payload.Atom != nil {
			deprecateReason = p.Payload.Atom.Reason
			mergedRefs = revIDsToStrings(p.Payload.Atom.MergedRevisionRefs)
			if p.Payload.Atom.Draft != nil {
				draftContent = &SemanticContentView{
					Kind:          "atom_draft",
					SourceDigests: sourceDigests,
					Atom:          buildAtomDraftContentView(*p.Payload.Atom.Draft, scopeDisplay),
				}
			}
		}
	case model.ProposalTargetProcedure:
		payloadVal = p.Payload.Procedure
		if p.Payload.Procedure != nil {
			deprecateReason = p.Payload.Procedure.Reason
			mergedRefs = revIDsToStrings(p.Payload.Procedure.MergedRevisionRefs)
			if p.Payload.Procedure.Draft != nil {
				draftContent = &SemanticContentView{
					Kind:          "procedure_draft",
					SourceDigests: sourceDigests,
					Procedure:     buildProcedureDraftContentView(*p.Payload.Procedure.Draft, scopeDisplay),
				}
			}
		}
	case model.ProposalTargetCoreMembership:
		payloadVal = p.Payload.CoreMembership
	}

	waiting := make([]string, len(p.WaitingOn))
	for i, w := range p.WaitingOn {
		waiting[i] = string(w)
	}
	reviewReasonLabel := ""
	if p.ReviewReason != nil {
		reviewReasonLabel = FormatReviewReason(*p.ReviewReason)
	}

	var accView *ProposalAcceptanceAuditView
	if p.Acceptance != nil {
		acc := p.Acceptance
		av := &ProposalAcceptanceAuditView{
			BasisKind:                    string(acc.AuthorityBasis.Kind),
			AcceptedAtUS:                 acc.AcceptedAtUS,
			ReviewedProposalRevisionID:   acc.ReviewedProposalRevisionID.String(),
			Ceiling:                      string(acc.AuthorityBasis.Ceiling),
			ValidatorRevision:            strconv.FormatUint(uint64(acc.AuthorityBasis.ValidatorRevision), 10),
			ValidatorJobID:               acc.AuthorityBasis.ValidatorJobID.String(),
			AtomAcceptanceRevisionID:     acc.AuthorityBasis.AtomAcceptanceRevisionID.String(),
			SupportValidationRevisionID:  acc.AuthorityBasis.SupportValidationRevID.String(),
			AcceptedCoreMembershipID:     acc.AcceptedTarget.CoreMembershipID.String(),
			AcceptedMembershipRevisionID: acc.AcceptedTarget.MembershipRevisionID.String(),
			DeepDreamJobID:               acc.AuthorityBasis.JobID.String(),
			AcceptedTargetKind:           string(acc.AcceptedTarget.Kind),
			AcceptedAtomID:               acc.AcceptedTarget.AtomID.String(),
			AcceptedAtomRevisionID:       acc.AcceptedTarget.AtomRevisionID.String(),
			CorroboratingRefs:            append([]string(nil), acc.AuthorityBasis.CorroboratingRefs...),
			RawAudit:                     acc,
		}
		if g := acc.AuthorityBasis.GateResults; g != nil {
			av.GateResults = &CoreGateResultsView{
				ValidationFrontier: g.ValidationFrontier,
				Rows: []CoreGateRowView{
					{Label: "目标 Atom 仍为当前活跃修订", Passed: g.CurrentActiveAtom},
					{Label: "具备精确全局授权", Passed: g.ExactGlobalAuthorization},
					{Label: "适用条件校验通过", Passed: g.ApplicabilityValid},
					{Label: "有效期当前有效", Passed: g.ValidityCurrent},
					{Label: "无活跃冲突", Passed: g.ConflictFree},
					{Label: "无等价 Core 成员", Passed: g.NoEquivalentMember},
					{Label: "当前支持合同有效", Passed: g.CurrentSupportValid},
				},
				ProtectedObservationsVerified: int(g.ProtectedObservationsVerified),
			}
		}
		accView = av
	}

	return &ProposalHistoryData{
		Layer:                    MemoryLayer("revision_proposal_revision", string(p.TargetKind)),
		ProposalID:               p.ProposalID.String(),
		ProposalRevisionID:       p.ProposalRevisionID.String(),
		ParentProposalRevisionID: parentRev,
		BaseRevisionID:           baseRev,
		TargetBaseKind:           targetBaseKind,
		Status:                   string(p.Status),
		Operation:                string(p.Operation),
		TargetKind:               string(p.TargetKind),
		PayloadKind:              string(p.Payload.Kind),
		PayloadValue:             payloadVal,
		DraftContent:             draftContent,
		DeprecateReason:          deprecateReason,
		MergedRevisionRefs:       mergedRefs,
		ReviewReasonLabel:        reviewReasonLabel,
		SourceRefTotal:           len(p.SourceCohortRefs) + len(p.EvidenceRefs),
		SourceCohortRefs:         append([]string(nil), p.SourceCohortRefs...),
		EvidenceRefs:             append([]string(nil), p.EvidenceRefs...),
		WaitingOn:                waiting,
		Acceptance:               accView,
	}
}

// enrichSourceDigestsTx resolves up to 4 source digest pills using an already-open
// ReadTx without opening a nested WithReadTx.
func enrichSourceDigestsTx(rx *store.ReadTx, evidenceRefs []string) []SourceDigestPillView {
	var digestRefs []string
	for _, r := range evidenceRefs {
		if strings.HasPrefix(r, "sdig:") {
			digestRefs = append(digestRefs, r)
			if len(digestRefs) >= 4 {
				break
			}
		}
	}
	if len(digestRefs) == 0 || rx == nil {
		return nil
	}
	var out []SourceDigestPillView
	for _, ref := range digestRefs {
		dRow, d, err := lookupDigestByID(rx, ref)
		if err != nil || d == nil {
			continue
		}
		if ok, aErr := isDigestReadableTx(rx, dRow, d); aErr != nil || !ok {
			continue
		}
		epLabel := ""
		if d.EpisodeRevisionID != nil {
			if _, ep, err := lookupWorkEpisodeByRef(rx, d.EpisodeRevisionID.String()); err == nil && ep != nil {
				epLabel = ep.PhaseContract.PhaseLabel
			}
		}
		ts := d.CreatedAtUS
		out = append(out, SourceDigestPillView{
			DigestID:     ref,
			EpisodeLabel: epLabel,
			CreatedAtUS:  &ts,
		})
	}
	return out
}

// enrichSourceDigests resolves up to 4 source digest pills in a standalone ReadTx.
// Callers already holding a *store.ReadTx MUST call enrichSourceDigestsTx(rx, evidenceRefs)
// instead to avoid nested WithReadTx deadlocks.
func (s *Server) enrichSourceDigests(ctx context.Context, evidenceRefs []string) []SourceDigestPillView {
	hasDigest := false
	for _, r := range evidenceRefs {
		if strings.HasPrefix(r, "sdig:") {
			hasDigest = true
			break
		}
	}
	if !hasDigest {
		return nil
	}
	var out []SourceDigestPillView
	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		out = enrichSourceDigestsTx(rx, evidenceRefs)
		return nil
	})
	return out
}

// --- Procedure Usage Ledger & Negative Evidence Helpers ---

var usageStageOrder = map[string]int{
	"eligible":      0,
	"routed":        1,
	"returned":      2,
	"claimed":       3,
	"adopted":       4,
	"stage_aligned": 5,
	"action":        6,
	"completion":    7,
	"outcome":       8,
}

func buildProcedureUsageLedger(rx *store.ReadTx, procRevID, after string) *ProcedureUsageLedgerView {
	usages, hasMore, err := rx.ListProcedureUsageRefs(procRevID, after, 8)
	if err != nil {
		return nil
	}
	recs := make([]ProcedureUsageRecordView, 0, len(usages))
	for _, u := range usages {
		var modelU model.ProcedureUsageRevision
		_ = codec.UnmarshalStrict([]byte(u.PayloadJSON), &modelU)
		stage := string(modelU.Stage)
		routedLbl, exposedLbl := "未知", "未知"
		if pos, ok := usageStageOrder[stage]; ok {
			if pos >= 1 {
				routedLbl = "是"
			} else {
				routedLbl = "否"
			}
			if pos >= 2 {
				exposedLbl = "是"
			} else {
				exposedLbl = "否"
			}
		}
		recs = append(recs, ProcedureUsageRecordView{
			Stage:            stage,
			RevisionID:       u.UsageRevisionID,
			UsageID:          u.ProcedureUsageID,
			Eligible:         modelU.Eligible == model.ProcTruthTrue,
			RoutedLabel:      routedLbl,
			ExposedLabel:     exposedLbl,
			ActionAligned:    string(modelU.ActionAligned),
			VerifierAligned:  string(modelU.VerifierAligned),
			OutcomeSupported: string(modelU.OutcomeSupported),
		})
	}
	nextCur := ""
	if hasMore && len(usages) > 0 {
		nextCur = usages[len(usages)-1].UsageRevisionID
	}
	return &ProcedureUsageLedgerView{
		ContentState: "ready",
		Partial:      false,
		NextCursor:   nextCur,
		Records:      recs,
	}
}

type parsedNegativeReviewPayload struct {
	ReviewEventID    string   `json:"review_event_id"`
	Status           string   `json:"status"`
	Reason           string   `json:"reason"`
	CreatedAtUS      *int64   `json:"created_at_us"`
	ReviewGeneration uint32   `json:"review_generation"`
	EvidenceRefs     []string `json:"evidence_refs"`
	// Legacy pre-unification keys for migrated/older Go v2 DB rows:
	Decision     string `json:"decision"`
	ReviewStatus string `json:"review_status"`
	ReviewedAtUS *int64 `json:"reviewed_at_us"`
}

func parseNegativeReviewJSON(raw *string) (revID, status, reason string, createdAt *int64) {
	s := derefStr(raw)
	if s == "" {
		return "", "", "", nil
	}
	var p parsedNegativeReviewPayload
	if json.Unmarshal([]byte(s), &p) != nil {
		return "", "", "", nil
	}
	revID = p.ReviewEventID
	status = p.Status
	if status == "" {
		status = p.ReviewStatus
	}
	reason = p.Reason
	if reason == "" {
		reason = p.Decision
	}
	createdAt = p.CreatedAtUS
	if createdAt == nil {
		createdAt = p.ReviewedAtUS
	}
	return revID, status, reason, createdAt
}

func buildNegativeCardView(row store.ProcedureNegativeEvidence, frontier uint64) NegativeCardView {
	var ev model.ProcedureNegativeEvidence
	_ = codec.UnmarshalStrict([]byte(row.PayloadJSON), &ev)

	levelLabel := row.Level
	switch row.Level {
	case "ineffective":
		levelLabel = "未见效果"
	case "suspected_harm":
		levelLabel = "疑似有害"
	case "confirmed_harm":
		levelLabel = "确认有害"
	}

	phase, sig := "", ""
	if ev.LocalContext != nil {
		phase = string(ev.LocalContext.Phase)
		if ev.LocalContext.FailureSignature != nil {
			sig = *ev.LocalContext.FailureSignature
		}
	}
	parsedRevID, parsedStatus, _, _ := parseNegativeReviewJSON(row.LatestReviewJSON)
	revRevID := row.NegativeEvidenceID
	if row.LatestReviewID != nil && *row.LatestReviewID != "" {
		revRevID = *row.LatestReviewID
	} else if parsedRevID != "" {
		revRevID = parsedRevID
	} else {
		revRevID = newUUIDv7String()
	}
	nativeStatus := row.ReviewStatus
	if nativeStatus == "" {
		nativeStatus = parsedStatus
	}

	var choices []NegativeChoiceView
	if row.ReviewStatus == "pending" {
		choices = []NegativeChoiceView{
			{Decision: "resolve_as_ineffective", Label: "归类为未见效果", RequestID: newUUIDv7String()},
			{Decision: "dismiss_attribution", Label: "排除归因", RequestID: newUUIDv7String()},
			{Decision: "confirm_harm", Label: "确认有害并停用", RequestID: newUUIDv7String()},
		}
	}

	return NegativeCardView{
		EvidenceID:            row.NegativeEvidenceID,
		LevelLabel:            levelLabel,
		ReviewStatus:          row.ReviewStatus,
		HasReview:             true,
		NativeReviewStatus:    nativeStatus,
		ReviewRevisionID:      revRevID,
		ObservedEffect:        ev.ObservedEffect,
		ExpectedEffect:        ev.ExpectedEffect,
		AttributionBasis:      string(ev.AttributionBasis),
		Confounders:           append([]string(nil), ev.Confounders...),
		LocalPhase:            phase,
		LocalFailureSignature: sig,
		Frontier:              strconv.FormatUint(frontier, 10),
		Choices:               choices,
	}
}

// --- Detail Endpoint (/api/read kind="detail") ---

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

	// Route 1: Pending proposal review in Inbox surface
	if surface == "inbox" && objKind == "revision_proposal_revision" {
		return s.handleReadProposalReviewDetail(ctx, ref, rev, *reqFrontier, usageAfter)
	}

	// Route 2: Source record detail (source_receipt / source_observation)
	if objKind == "source_receipt" || objKind == "source_observation" {
		return s.handleReadSourceDetail(ctx, ref, rev, objKind, surface, *reqFrontier)
	}

	// Route 3: Semantic & native object detail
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
			// Resolve review payload from procedure_negative_evidence.latest_review_json
			// supporting both canonical ProcedureNegativeReviewEvent and legacy keys.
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
