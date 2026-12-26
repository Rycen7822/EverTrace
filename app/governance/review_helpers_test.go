package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type govDBSnap struct {
	frontier    uint64
	atoms       int64
	procs       int64
	procEvs     int64
	proposals   int64
	jobs        int64
	tasks       int64
	workstreams int64
	sources     int64
	searchDocs  int64
	audits      int64
}

func (e *revTestEnv) dbSnap() govDBSnap {
	e.t.Helper()
	var s govDBSnap
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		if s.frontier, err = revGetFrontier(rx); err != nil {
			return err
		}
		tables := []struct {
			query string
			dst   *int64
		}{
			{`SELECT COUNT(*) FROM atoms`, &s.atoms},
			{`SELECT COUNT(*) FROM procedures`, &s.procs},
			{`SELECT COUNT(*) FROM procedures WHERE state_events_json <> '[]'`, &s.procEvs},
			{`SELECT COUNT(*) FROM proposals`, &s.proposals},
			{`SELECT COUNT(*) FROM jobs`, &s.jobs},
			{`SELECT COUNT(*) FROM tasks`, &s.tasks},
			{`SELECT COUNT(*) FROM work_episodes WHERE boundary_status = 'workstream'`, &s.workstreams},
			{`SELECT COUNT(*) FROM source_records`, &s.sources},
			{`SELECT COUNT(*) FROM search_docs`, &s.searchDocs},
			{`SELECT COUNT(*) FROM governance_audit_events`, &s.audits},
		}
		for _, tb := range tables {
			if *tb.dst, err = opsQuerySingleInt64(rx.Conn(), tb.query); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		e.t.Fatalf("dbSnap: %v", err)
	}
	return s
}

func (e *revTestEnv) frontier() uint64 {
	e.t.Helper()
	var f uint64
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		f, err = revGetFrontier(rx)
		return err
	}); err != nil {
		e.t.Fatalf("read frontier: %v", err)
	}
	return f
}

func (e *revTestEnv) assertSnapUnchanged(label string, before govDBSnap) {
	e.t.Helper()
	if after := e.dbSnap(); after != before {
		e.t.Fatalf("%s mutated DB or frontier:\n before=%+v\n  after=%+v", label, before, after)
	}
}

func (e *revTestEnv) execSQL(query string, args ...any) {
	e.t.Helper()
	if err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return opsExecSQL(tx.Conn(), query, args...)
	}); err != nil {
		e.t.Fatalf("execSQL: %v", err)
	}
}

func (e *revTestEnv) queryInt64(query string, args ...any) int64 {
	e.t.Helper()
	var v int64
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		v, err = opsQuerySingleInt64(rx.Conn(), query, args...)
		return err
	}); err != nil {
		e.t.Fatalf("queryInt64: %v", err)
	}
	return v
}

func (e *revTestEnv) readAtom(id model.AtomID) model.Atom {
	e.t.Helper()
	var out model.Atom
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		a, _, err := revGetCurrentAtom(rx, id)
		if err != nil {
			return err
		}
		out = *a
		return nil
	}); err != nil {
		e.t.Fatalf("readAtom(%s): %v", id, err)
	}
	return out
}

func (e *revTestEnv) readProc(id model.ProcedureID) revProcedureWithState {
	e.t.Helper()
	var out revProcedureWithState
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		p, err := revGetCurrentProcedure(rx, id)
		if err != nil {
			return err
		}
		out = *p
		return nil
	}); err != nil {
		e.t.Fatalf("readProc(%s): %v", id, err)
	}
	return out
}

func (e *revTestEnv) readProposal(id model.RevisionProposalID) model.RevisionProposal {
	e.t.Helper()
	var out model.RevisionProposal
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		p, _, err := revGetCurrentProposal(rx, id)
		if err != nil {
			return err
		}
		out = *p
		return nil
	}); err != nil {
		e.t.Fatalf("readProposal(%s): %v", id, err)
	}
	return out
}

func (e *revTestEnv) readCoreMemberships() []ReviewCoreMembership {
	e.t.Helper()
	var out []ReviewCoreMembership
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		out, err = revListCurrentCoreMemberships(rx)
		return err
	}); err != nil {
		e.t.Fatalf("readCoreMemberships: %v", err)
	}
	return out
}

func (e *revTestEnv) findSupportContractID(successorRef string) model.RevisionID {
	e.t.Helper()
	var id model.RevisionID
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		contracts, err := revListSupportContracts(rx)
		if err != nil {
			return err
		}
		for _, c := range contracts {
			if c.Contract.SuccessorRevisionOrMembershipRef == successorRef {
				id = c.Contract.SupportContractRevisionID
				return nil
			}
		}
		return nil
	}); err != nil {
		e.t.Fatalf("findSupportContractID(%s): %v", successorRef, err)
	}
	return id
}

func (e *revTestEnv) submitProposal(req SubmitProposalRequest) *model.RevisionProposal {
	e.t.Helper()
	if req.Eligibility == "" {
		req.Eligibility = model.EligibilityManualRequired
	}
	if req.CreatedBy == "" {
		req.CreatedBy = model.ProposalCreatedByAgent
	}
	sub, err := e.svc.SubmitProposal(context.Background(), req)
	if err != nil || sub.Proposal == nil {
		e.t.Fatalf("SubmitProposal failed: out=%+v err=%v", sub, err)
	}
	return sub.Proposal
}

func (e *revTestEnv) submitAtomCreate(draft model.AtomDraft, createdBy ...model.ProposalCreatedBy) *model.RevisionProposal {
	e.t.Helper()
	cb := model.ProposalCreatedByAgent
	if len(createdBy) > 0 {
		cb = createdBy[0]
	}
	return e.submitProposal(SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		},
		EvidenceRefs:     draft.EvidenceRefs,
		SourceCohortRefs: draft.EvidenceRefs,
		CreatedBy:        cb,
	})
}

func (e *revTestEnv) submitAtomOp(
	atom model.Atom,
	op model.ProposalOperation,
	payload *model.AtomProposalPayload,
	obs model.SourceObservationID,
) *model.RevisionProposal {
	e.t.Helper()
	target := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID}
	base := atom.RevisionID
	return e.submitProposal(SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		TargetID:         &target,
		BaseRevisionID:   &base,
		Operation:        op,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: payload},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
	})
}

func (e *revTestEnv) submitProcCreate(draft model.ProcedureDraft) *model.RevisionProposal {
	e.t.Helper()
	return e.submitProposal(SubmitProposalRequest{
		TargetKind: model.ProposalTargetProcedure,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		},
		EvidenceRefs:     draft.EvidenceRefs,
		SourceCohortRefs: draft.EvidenceRefs,
	})
}

func (e *revTestEnv) submitProcOp(
	proc revProcedureWithState,
	op model.ProposalOperation,
	payload *model.ProcedureProposalPayload,
	obs model.SourceObservationID,
) *model.RevisionProposal {
	e.t.Helper()
	target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: proc.Revision.ProcedureID}
	base := proc.Revision.RevisionID
	return e.submitProposal(SubmitProposalRequest{
		TargetKind:       model.ProposalTargetProcedure,
		TargetID:         &target,
		BaseRevisionID:   &base,
		Operation:        op,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: payload},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
	})
}

func (e *revTestEnv) submitCore(
	target *model.ProposalTargetID,
	base *model.RevisionID,
	op model.ProposalOperation,
	payload *model.CoreMembershipProposalPayload,
	obs model.SourceObservationID,
) *model.RevisionProposal {
	e.t.Helper()
	return e.submitProposal(SubmitProposalRequest{
		TargetKind:       model.ProposalTargetCoreMembership,
		TargetID:         target,
		BaseRevisionID:   base,
		Operation:        op,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetCoreMembership, CoreMembership: payload},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
	})
}

func (e *revTestEnv) reviewProposal(prop *model.RevisionProposal, expectedFrontier ...uint64) *ProposalReviewView {
	e.t.Helper()
	q := ProposalReviewQuery{
		ProposalID:         prop.ProposalID,
		ExpectedRevisionID: prop.ProposalRevisionID,
	}
	if len(expectedFrontier) > 0 {
		q.ExpectedFrontier = expectedFrontier[0]
	}
	view, err := e.svc.ReadProposalReview(context.Background(), q)
	if err != nil {
		e.t.Fatalf("ReadProposalReview(%s): %v", prop.ProposalID, err)
	}
	return view
}

func (e *revTestEnv) acceptView(view *ProposalReviewView, modify ...func(*AcceptProposalReq)) *ReviewActionResult {
	e.t.Helper()
	req := AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         view.Proposal.ProposalID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	}
	for _, fn := range modify {
		fn(&req)
	}
	res, err := e.svc.AcceptProposal(context.Background(), req)
	if err != nil {
		e.t.Fatalf("AcceptProposal(%s): %v", req.ProposalID, err)
	}
	return res
}

func (e *revTestEnv) mustAcceptView(view *ProposalReviewView, modify ...func(*AcceptProposalReq)) *ReviewActionResult {
	e.t.Helper()
	res := e.acceptView(view, modify...)
	if res.Status != ReviewStatusApplied {
		e.t.Fatalf("AcceptProposal(%s) status=%s, want applied: %+v", view.Proposal.ProposalID, res.Status, res)
	}
	return res
}

func (e *revTestEnv) disposeView(
	view *ProposalReviewView,
	waitingOn *model.ProposalWaitingOn,
	modify ...func(*DisposeProposalReq),
) *ReviewActionResult {
	e.t.Helper()
	req := DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         view.Proposal.ProposalID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
		WaitingOn:          waitingOn,
	}
	for _, fn := range modify {
		fn(&req)
	}
	res, err := e.svc.DisposeProposal(context.Background(), req)
	if err != nil {
		e.t.Fatalf("DisposeProposal(%s): %v", req.ProposalID, err)
	}
	return res
}

func (e *revTestEnv) mustDisposeView(
	view *ProposalReviewView,
	waitingOn *model.ProposalWaitingOn,
	modify ...func(*DisposeProposalReq),
) *ReviewActionResult {
	e.t.Helper()
	res := e.disposeView(view, waitingOn, modify...)
	if res.Status != ReviewStatusApplied {
		e.t.Fatalf("DisposeProposal(%s) status=%s, want applied: %+v", view.Proposal.ProposalID, res.Status, res)
	}
	return res
}

func loadPendingProposalView(t *testing.T, env *revTestEnv, propRef string) *ProposalReviewView {
	t.Helper()
	propID, err := model.ParseRevisionProposalID(propRef)
	if err != nil {
		t.Fatalf("ParseRevisionProposalID(%q): %v", propRef, err)
	}
	p := env.readProposal(propID)
	return env.reviewProposal(&p)
}

func acceptPendingProposal(t *testing.T, env *revTestEnv, propRef string) {
	t.Helper()
	view := loadPendingProposalView(t, env, propRef)
	if !view.WebAcceptAvailable {
		t.Fatalf("ReadProposalReview(%s): accept unavailable: %+v", propRef, view)
	}
	env.mustAcceptView(view)
}

func rejectPendingProposal(t *testing.T, env *revTestEnv, propRef string) {
	t.Helper()
	view := loadPendingProposalView(t, env, propRef)
	if !view.WebDispositionAvailable {
		t.Fatalf("ReadProposalReview(%s): disposition unavailable: %+v", propRef, view)
	}
	env.mustDisposeView(view, nil)
}

type blockedRepoFixtures struct {
	other    model.RepositoryID
	disabled model.RepositoryID
	revoked  model.RepositoryID
	purged   model.RepositoryID
	wtDis    model.WorktreeID
	wtRev    model.WorktreeID
	wtPurge  model.WorktreeID
}

func (e *revTestEnv) seedBlockedRepos(prefix string, baseIno int64, withWorktrees bool) blockedRepoFixtures {
	e.t.Helper()
	f := blockedRepoFixtures{
		other:    model.NewRepositoryID(),
		disabled: model.NewRepositoryID(),
		revoked:  model.NewRepositoryID(),
		purged:   model.NewRepositoryID(),
		wtDis:    model.NewWorktreeID(),
		wtRev:    model.NewWorktreeID(),
		wtPurge:  model.NewWorktreeID(),
	}
	if err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		nowUS := e.clock.Add(100)
		specs := []struct {
			id       model.RepositoryID
			wt       model.WorktreeID
			disabled bool
			revoked  bool
			suffix   string
			addWT    bool
		}{
			{f.other, "", false, false, "other", false},
			{f.disabled, f.wtDis, true, false, "disabled", withWorktrees},
			{f.revoked, f.wtRev, false, true, "revoked", withWorktrees},
			{f.purged, f.wtPurge, false, false, "purged", false},
		}
		for i, r := range specs {
			p := fmt.Sprintf("/tmp/%s-%s", prefix, r.suffix)
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       r.id.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       baseIno + int64(i),
				CurrentPath:        p,
				UserDisabled:       r.disabled,
				TrustRevoked:       r.revoked,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			if r.addWT {
				if err := tx.UpsertWorktree(store.Worktree{
					WorktreeID:       r.wt.String(),
					WorktreeRevision: 1,
					IsCurrent:        true,
					RepositoryID:     r.id.String(),
					Kind:             "main",
					Lifecycle:        "active",
					CurrentPath:      &p,
					RecordedAtUS:     nowUS,
					PayloadJSON:      `{}`,
				}); err != nil {
					return err
				}
			}
		}
		return opsExecSQL(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', ?, 1, 0, ?, NULL, ?, ?, '{}')
		`, f.purged.String(), tx.Seq(), model.NewJobID().String(), nowUS, tx.Seq())
	}); err != nil {
		e.t.Fatalf("seedBlockedRepos: %v", err)
	}
	return f
}

func (e *revTestEnv) seedHostObs(
	id model.SourceObservationID,
	session, tag string,
	seq int64,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
) {
	e.t.Helper()
	if err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		nowUS := e.clock.Add(100)
		txt := "user prompt " + tag
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  id.String(),
			SourceReceiptID:      "sr:" + model.NewRevisionID().String(),
			SourceInstanceID:     "src:" + tag,
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "rec:" + tag,
			SourceSessionRef:     session,
			SourceKind:           string(model.EvidenceSourceCodexHook),
			ObservationRole:      string(model.ObservationRoleMessage),
			ArchiveMode:          "exact",
			SourceSequence:       seq,
			CasRef:               "inline:" + tag,
			ProtectedLength:      int64(len(txt)),
			OriginalLength:       int64(len(txt)),
			EventTimeUS:          nowUS,
			RecordedAtUS:         nowUS,
			RepositoryID:         revOptIDStr(repoID),
			WorktreeID:           revOptIDStr(wtID),
			SurfaceText:          &txt,
			ReceiptJSON:          `{}`,
			ObservationJSON:      `{"text":"user prompt"}`,
		})
	}); err != nil {
		e.t.Fatalf("seedHostObs(%s): %v", tag, err)
	}
}

func (e *revTestEnv) seedTask(id model.TaskID, lifecycle, goal, payloadJSON string) {
	e.t.Helper()
	if payloadJSON == "" {
		payloadJSON = `{}`
	}
	if err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		nowUS := e.clock.Add(100)
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        id.String(),
			IsCurrent:     true,
			Lifecycle:     lifecycle,
			CanonicalGoal: goal,
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   payloadJSON,
		})
	}); err != nil {
		e.t.Fatalf("seedTask(%s): %v", id, err)
	}
}

func mustMarshalCanonical(t *testing.T, v any) string {
	t.Helper()
	raw, err := codec.MarshalCanonical(v)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	return string(raw)
}

func decodeJSONMapWithNumbers(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := codec.MarshalCanonical(v)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return out
}

func assertNoSecretLeaksInStore(t *testing.T, ctx context.Context, st *store.Store, canaries []string) {
	t.Helper()
	queries := []struct {
		table string
		sql   string
	}{
		{"proposals", `SELECT proposal_revision_id, payload_json FROM proposals`},
		{"atoms", `SELECT revision_id, payload_json FROM atoms`},
		{"procedures", `SELECT revision_id, payload_json FROM procedures`},
		{"search_docs", `SELECT doc_id, text FROM search_docs`},
		{"governance_audit_events", `SELECT audit_id, payload_json FROM governance_audit_events`},
		{
			"source_records",
			`SELECT source_observation_id,
			        COALESCE(surface_text, '') || ' ' || observation_json || ' ' || receipt_json || ' ' || COALESCE(surface_json, '')
			 FROM source_records`,
		},
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, q := range queries {
			stmt, _, err := rx.Conn().Prepare(q.sql)
			if err != nil {
				return err
			}
			for stmt.Step() {
				id := stmt.ColumnText(0)
				body := stmt.ColumnText(1)
				for _, canary := range canaries {
					if strings.Contains(body, canary) {
						stmt.Close()
						t.Fatalf("raw secret canary %q leaked into %s row %s: %s", canary, q.table, id, body)
					}
				}
			}
			err = stmt.Err()
			stmt.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("scan store for secret leaks: %v", err)
	}
}

func assertSameMCPOutcome(t *testing.T, label string, got, want *MCPActionOutcome) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("%s: nil outcome got=%v want=%v", label, got, want)
	}
	if got.Status != want.Status ||
		got.Scope != want.Scope ||
		got.Freshness != want.Freshness ||
		got.Completeness != want.Completeness ||
		got.ObservationRef != want.ObservationRef ||
		got.ProposalRef != want.ProposalRef ||
		got.AuditRef != want.AuditRef ||
		!slices.Equal(got.Warnings, want.Warnings) ||
		!slices.Equal(got.NextRefs, want.NextRefs) ||
		!slices.Equal(got.Items, want.Items) {
		t.Fatalf("%s outcome mismatch:\n got=%+v\nwant=%+v", label, got, want)
	}
}

func (e *revTestEnv) orgInput(op, target string, expRev *string, patch any, reason string) string {
	e.t.Helper()
	return mustMarshalCanonical(e.t, MCPOrganizeInput{
		V: 1, Op: op, Target: target, ExpectedRevision: expRev, Patch: patch, Reason: reason,
	})
}

func (e *revTestEnv) orgDraftPatch(draft any) map[string]any {
	e.t.Helper()
	return map[string]any{"draft": decodeJSONMapWithNumbers(e.t, draft)}
}

func (e *revTestEnv) runMCPOrganize(req MCPOrganizeRequest) *MCPActionOutcome {
	e.t.Helper()
	if req.RequestID == "" {
		req.RequestID = model.NewRequestID()
	}
	out, err := e.svc.MCPOrganize(context.Background(), req)
	if err != nil {
		e.t.Fatalf("MCPOrganize unexpected error: %v", err)
	}
	return out
}

func (e *revTestEnv) trustedOrg(obs model.SourceObservationID, input string) *MCPActionOutcome {
	e.t.Helper()
	return e.runMCPOrganize(MCPOrganizeRequest{
		TaskID:       &e.taskID,
		RepositoryID: &e.repoID,
		Refs:         []string{obs.String()},
		Input:        input,
	})
}

func (e *revTestEnv) mustTrustedOrgOK(obs model.SourceObservationID, input string) *MCPActionOutcome {
	e.t.Helper()
	out := e.trustedOrg(obs, input)
	if out.Status != "ok" || out.ProposalRef == "" {
		e.t.Fatalf("expected MCPOrganize ok with ProposalRef, got %+v", out)
	}
	return out
}

func (e *revTestEnv) runMCPAdd(req MCPAddRequest) *MCPActionOutcome {
	e.t.Helper()
	if req.RequestID == "" {
		req.RequestID = model.NewRequestID()
	}
	out, err := e.svc.MCPAdd(context.Background(), req)
	if err != nil {
		e.t.Fatalf("MCPAdd unexpected error: %v", err)
	}
	return out
}

func assertMCPStatus(t *testing.T, label string, out *MCPActionOutcome, wantStatuses ...string) {
	t.Helper()
	if !slices.Contains(wantStatuses, out.Status) {
		t.Fatalf("%s: status=%q, want one of %v (out=%+v)", label, out.Status, wantStatuses, out)
	}
}

func assertMCPWarning(t *testing.T, label string, out *MCPActionOutcome, wantStatus, wantWarn string) {
	t.Helper()
	if out.Status != wantStatus || len(out.Warnings) == 0 || out.Warnings[0] != wantWarn {
		t.Fatalf("%s: expected %s(%s), got %+v", label, wantStatus, wantWarn, out)
	}
}

func waPhaseContract(kind, localGoal, label string) map[string]any {
	return map[string]any{
		"phase_kind":                kind,
		"local_goal":                localGoal,
		"phase_label":               label,
		"primary_targets":           []string{"internal/governance"},
		"entry_conditions":          []string{"clean state"},
		"acceptance_boundary":       "verified",
		"expected_state_transition": "done",
	}
}

func waWorkstream(wsID model.WorkstreamID, goal, family string, extra map[string]any) map[string]any {
	m := map[string]any{
		"workstream_id":                wsID.String(),
		"goal":                         goal,
		"target_family":                "internal/governance",
		"hypothesis_or_failure_family": family,
		"acceptance_boundary":          "verified",
		"phase_contract":               waPhaseContract("verify", "Verify "+family, "verify"),
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func waPayloadJSON(t *testing.T, choice string, taskID model.TaskID, goal string, extra map[string]any) string {
	t.Helper()
	m := map[string]any{
		"kind":    "work_annotation",
		"choice":  choice,
		"task_id": taskID.String(),
		"goal":    goal,
	}
	for k, v := range extra {
		m[k] = v
	}
	return mustMarshalCanonical(t, m)
}
