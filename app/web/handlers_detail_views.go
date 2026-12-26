package web

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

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
	return p.ReviewEventID, p.Status, p.Reason, p.CreatedAtUS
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
