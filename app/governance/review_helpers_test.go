package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"github.com/ncruces/go-sqlite3"
)

func opsExecSQL(conn *sqlite3.Conn, query string, args ...any) error {
	return sqlite.Exec(conn, query, args...)
}

func opsQuerySingleInt64(conn *sqlite3.Conn, query string, args ...any) (int64, error) {
	v, err := sqlite.QuerySingleInt64(conn, query, args...)
	if errors.Is(err, sqlite.ErrNotFound) {
		return 0, nil
	}
	return v, err
}

type revTestEnv struct {
	t      *testing.T
	store  *store.Store
	svc    *ReviewService
	clock  atomic.Int64
	repoID model.RepositoryID
	wtID   model.WorktreeID
	taskID model.TaskID
}

func newRevTestEnv(t *testing.T, opts ...ReviewOption) *revTestEnv {
	t.Helper()
	st := memtest.OpenStore(t, filepath.Join(t.TempDir(), "data"))

	env := &revTestEnv{
		t:      t,
		store:  st,
		repoID: model.NewRepositoryID(),
		wtID:   model.NewWorktreeID(),
		taskID: model.NewTaskID(),
	}
	env.clock.Store(1_700_000_000_000_000)

	devKey, err := security.DeviceKeyFromBytes(1, revTestHash(0xde))
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}
	allOpts := append([]ReviewOption{
		WithReviewClock(func() time.Time { return time.UnixMicro(env.clock.Add(1000)) }),
		WithReviewDeviceKey(devKey),
		WithReviewConfigHash(revTestHash(0xcf)),
	}, opts...)
	env.svc = NewReviewService(st, allOpts...)

	nowUS := env.clock.Load()
	memtest.SeedRepository(t, st, env.repoID, "/tmp/evertrace-demo", 1, nowUS)
	memtest.SeedWorktree(t, st, env.wtID, env.repoID, "/tmp/evertrace-demo", nowUS)
	env.seedTask(env.taskID, "active", "Verify governance review service", `{}`)
	return env
}

func (e *revTestEnv) repoScope() model.Scope { return model.RepositoryScope(e.repoID) }
func (e *revTestEnv) wtScope() model.Scope   { return model.WorktreeScope(e.repoID, e.wtID) }
func (e *revTestEnv) taskScope() model.Scope { return model.TaskScope(e.taskID) }

func (e *revTestEnv) atomDraft(kind model.AtomKind, scope model.Scope, subj, pred, text string, obs model.SourceObservationID) model.AtomDraft {
	ep := model.EpistemicUnverified
	if kind.IsNormative() {
		ep = model.EpistemicNotApplicable
	}
	return model.AtomDraft{
		Kind:            kind,
		EpistemicStatus: ep,
		Value: model.AtomValue{
			Text: text, Subject: subj, Predicate: pred,
			Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   scope,
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 1_000_000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
		EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func (e *revTestEnv) procDraft(scope model.Scope, title, summary string, supportRefs []model.RevisionID, evRef string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Scope: scope, Title: title, Summary: summary, Kind: model.ProcedureKindWorkflow,
		When: model.ProcedureWhen{
			Goals: codec.NonNilSlice[string]{title}, Targets: codec.NonNilSlice[string]{},
			Signals: codec.NonNilSlice[string]{}, Stage: "implement",
			Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Step 1: inspect", "Step 2: test"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"All tests pass"},
			Abort:   codec.NonNilSlice[string]{"Precondition failed"},
			Verify:  codec.NonNilSlice[string]{"go test -race ./..."},
		},
		Pitfalls:            codec.NonNilSlice[string]{},
		EvidenceRefs:        codec.NonNilSlice[string]{evRef},
		SupportRevisionRefs: revNormalizeRevisions(supportRefs),
	}
}

func (e *revTestEnv) submitAndAcceptAtom(draft model.AtomDraft) (model.Atom, model.RevisionProposal) {
	e.t.Helper()
	prop := e.submitAtomCreate(draft)
	view := e.reviewProposal(prop)
	if !view.WebAcceptAvailable {
		e.t.Fatalf("submitAndAcceptAtom review unavailable: %+v", view)
	}
	e.mustAcceptView(view)
	accepted := e.readProposal(prop.ProposalID)
	return e.readAtom(accepted.Acceptance.AcceptedTarget.AtomID), accepted
}

func (e *revTestEnv) submitAndAcceptProcedure(draft model.ProcedureDraft) (revProcedureWithState, model.RevisionProposal) {
	e.t.Helper()
	prop := e.submitProcCreate(draft)
	view := e.reviewProposal(prop)
	if !view.WebAcceptAvailable {
		e.t.Fatalf("submitAndAcceptProcedure review unavailable: %+v", view)
	}
	e.mustAcceptView(view)
	accepted := e.readProposal(prop.ProposalID)
	return e.readProc(accepted.Acceptance.AcceptedTarget.ProcedureID), accepted
}

func (e *revTestEnv) bumpBackgroundTick() uint64 {
	e.t.Helper()
	var seq uint64
	if err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seq = uint64(tx.Seq())
		return tx.UpsertJob(store.Job{
			JobID: model.NewJobID().String(), IdempotencyKey: "bg-tick:" + model.NewRevisionID().String(),
			Kind: "background_tick_v1", TargetRevision: model.NewRevisionID().String(),
			TargetWatermark: tx.Seq(), TargetGeneration: 1, AlgorithmRevision: "bg_v1",
			State: "succeeded", Attempt: 1, ConfigHash: revTestHash(0xbb), BudgetJSON: `{}`, OccurredAtUS: e.clock.Add(100),
		})
	}); err != nil {
		e.t.Fatalf("bumpBackgroundTick: %v", err)
	}
	return seq
}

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
		if s.frontier, err = store.GetFrontier(rx); err != nil {
			return err
		}
		for _, tb := range []struct {
			q   string
			dst *int64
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
		} {
			if *tb.dst, err = opsQuerySingleInt64(rx.Conn(), tb.q); err != nil {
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
		f, err = store.GetFrontier(rx)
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
		if err == nil {
			out = *a
		}
		return err
	}); err != nil {
		e.t.Fatalf("readAtom(%s): %v", id, err)
	}
	return out
}

func (e *revTestEnv) readAtomByRev(revID model.RevisionID) model.Atom {
	e.t.Helper()
	var out model.Atom
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		a, _, err := revGetAtomByRevision(rx, revID)
		if err == nil {
			out = *a
		}
		return err
	}); err != nil {
		e.t.Fatalf("readAtomByRev(%s): %v", revID, err)
	}
	return out
}

func (e *revTestEnv) readProc(id model.ProcedureID) revProcedureWithState {
	e.t.Helper()
	var out revProcedureWithState
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		p, err := revGetCurrentProcedure(rx, id)
		if err == nil {
			out = *p
		}
		return err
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
		if err == nil {
			out = *p
		}
		return err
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
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		},
		EvidenceRefs:     draft.EvidenceRefs,
		SourceCohortRefs: draft.EvidenceRefs,
		CreatedBy:        cb,
	})
}

func (e *revTestEnv) submitAtomOp(
	atom model.Atom, op model.ProposalOperation, payload *model.AtomProposalPayload, obs model.SourceObservationID,
) *model.RevisionProposal {
	e.t.Helper()
	target := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID}
	base := atom.RevisionID
	return e.submitProposal(SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, TargetID: &target, BaseRevisionID: &base, Operation: op,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: payload},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
	})
}

func (e *revTestEnv) submitProcCreate(draft model.ProcedureDraft) *model.RevisionProposal {
	e.t.Helper()
	return e.submitProposal(SubmitProposalRequest{
		TargetKind: model.ProposalTargetProcedure, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		},
		EvidenceRefs:     draft.EvidenceRefs,
		SourceCohortRefs: draft.EvidenceRefs,
	})
}

func (e *revTestEnv) submitProcOp(
	proc revProcedureWithState, op model.ProposalOperation, payload *model.ProcedureProposalPayload, obs model.SourceObservationID,
) *model.RevisionProposal {
	e.t.Helper()
	target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: proc.Revision.ProcedureID}
	base := proc.Revision.RevisionID
	return e.submitProposal(SubmitProposalRequest{
		TargetKind: model.ProposalTargetProcedure, TargetID: &target, BaseRevisionID: &base, Operation: op,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: payload},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
	})
}

func (e *revTestEnv) submitCore(
	target *model.ProposalTargetID, base *model.RevisionID, op model.ProposalOperation,
	payload *model.CoreMembershipProposalPayload, obs model.SourceObservationID,
) *model.RevisionProposal {
	e.t.Helper()
	return e.submitProposal(SubmitProposalRequest{
		TargetKind: model.ProposalTargetCoreMembership, TargetID: target, BaseRevisionID: base, Operation: op,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetCoreMembership, CoreMembership: payload},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
	})
}

func (e *revTestEnv) reviewProposal(prop *model.RevisionProposal) *ProposalReviewView {
	e.t.Helper()
	view, err := e.svc.ReadProposalReview(context.Background(), ProposalReviewQuery{
		ProposalID: prop.ProposalID, ExpectedRevisionID: prop.ProposalRevisionID,
	})
	if err != nil {
		e.t.Fatalf("ReadProposalReview(%s): %v", prop.ProposalID, err)
	}
	return view
}

func (e *revTestEnv) acceptView(view *ProposalReviewView, modify ...func(*AcceptProposalReq)) *ReviewActionResult {
	e.t.Helper()
	req := AcceptProposalReq{
		RequestID: model.NewRequestID(), ProposalID: view.Proposal.ProposalID, ExpectedRevisionID: view.Proposal.ProposalRevisionID,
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
	view *ProposalReviewView, waitingOn *model.ProposalWaitingOn, modify ...func(*DisposeProposalReq),
) *ReviewActionResult {
	e.t.Helper()
	req := DisposeProposalReq{
		RequestID: model.NewRequestID(), ProposalID: view.Proposal.ProposalID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID, WaitingOn: waitingOn,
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
	view *ProposalReviewView, waitingOn *model.ProposalWaitingOn, modify ...func(*DisposeProposalReq),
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
	other, disabled, revoked, purged model.RepositoryID
	wtDis, wtRev, wtPurge            model.WorktreeID
}

func (e *revTestEnv) seedBlockedRepos(prefix string, baseIno int64, withWorktrees bool) blockedRepoFixtures {
	e.t.Helper()
	f := blockedRepoFixtures{
		other: model.NewRepositoryID(), disabled: model.NewRepositoryID(), revoked: model.NewRepositoryID(), purged: model.NewRepositoryID(),
		wtDis: model.NewWorktreeID(), wtRev: model.NewWorktreeID(), wtPurge: model.NewWorktreeID(),
	}
	if err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		nowUS := e.clock.Add(100)
		for i, r := range []struct {
			id                model.RepositoryID
			wt                model.WorktreeID
			disabled, revoked bool
			suffix            string
			addWT             bool
		}{
			{f.other, "", false, false, "other", false},
			{f.disabled, f.wtDis, true, false, "disabled", withWorktrees},
			{f.revoked, f.wtRev, false, true, "revoked", withWorktrees},
			{f.purged, f.wtPurge, false, false, "purged", false},
		} {
			p := fmt.Sprintf("/tmp/%s-%s", prefix, r.suffix)
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: r.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: baseIno + int64(i), CurrentPath: p,
				UserDisabled: r.disabled, TrustRevoked: r.revoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if r.addWT {
				if err := tx.UpsertWorktree(store.Worktree{
					WorktreeID: r.wt.String(), WorktreeRevision: 1, IsCurrent: true, RepositoryID: r.id.String(),
					Kind: "main", Lifecycle: "active", CurrentPath: &p, RecordedAtUS: nowUS, PayloadJSON: `{}`,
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

func (e *revTestEnv) seedHostObs(id model.SourceObservationID, session, tag string, seq int64, repoID *model.RepositoryID, wtID *model.WorktreeID) {
	e.t.Helper()
	if err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		nowUS := e.clock.Add(100)
		txt := "user prompt " + tag
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: id.String(), SourceReceiptID: "sr:" + model.NewRevisionID().String(),
			SourceInstanceID: "src:" + tag, SourceRevision: "rev:1", SourceRecordIdentity: "rec:" + tag,
			SourceSessionRef: session, SourceKind: string(model.EvidenceSourceCodexHook),
			ObservationRole: string(model.ObservationRoleMessage), ArchiveMode: "exact", SourceSequence: seq,
			CasRef: "inline:" + tag, ProtectedLength: int64(len(txt)), OriginalLength: int64(len(txt)),
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: revOptIDStr(repoID), WorktreeID: revOptIDStr(wtID),
			SurfaceText: &txt, ReceiptJSON: `{}`, ObservationJSON: `{"text":"user prompt"}`,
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
			RevisionID: model.NewRevisionID().String(), TaskID: id.String(), IsCurrent: true,
			Lifecycle: lifecycle, CanonicalGoal: goal, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payloadJSON,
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
	queries := []struct{ table, sql string }{
		{"proposals", `SELECT proposal_revision_id, payload_json FROM proposals`},
		{"atoms", `SELECT revision_id, payload_json FROM atoms`},
		{"procedures", `SELECT revision_id, payload_json FROM procedures`},
		{"search_docs", `SELECT doc_id, text FROM search_docs`},
		{"governance_audit_events", `SELECT audit_id, payload_json FROM governance_audit_events`},
		{"source_records", `SELECT source_observation_id,
			COALESCE(surface_text, '') || ' ' || observation_json || ' ' || receipt_json || ' ' || COALESCE(surface_json, '')
			FROM source_records`},
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, q := range queries {
			if err := sqlite.ForEach(rx.Conn(), q.sql, func(stmt *sqlite3.Stmt) error {
				id, body := stmt.ColumnText(0), stmt.ColumnText(1)
				for _, canary := range canaries {
					if strings.Contains(body, canary) {
						t.Fatalf("raw secret canary %q leaked into %s row %s: %s", canary, q.table, id, body)
					}
				}
				return nil
			}); err != nil {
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
	if got.Status != want.Status || got.Scope != want.Scope || got.Freshness != want.Freshness ||
		got.Completeness != want.Completeness || got.ObservationRef != want.ObservationRef ||
		got.ProposalRef != want.ProposalRef || got.AuditRef != want.AuditRef ||
		!slices.Equal(got.Warnings, want.Warnings) || !slices.Equal(got.NextRefs, want.NextRefs) || !slices.Equal(got.Items, want.Items) {
		t.Fatalf("%s outcome mismatch:\n got=%+v\nwant=%+v", label, got, want)
	}
}

func (e *revTestEnv) orgInput(op, target string, expRev *string, patch any, reason string) string {
	e.t.Helper()
	return mustMarshalCanonical(e.t, MCPOrganizeInput{V: 1, Op: op, Target: target, ExpectedRevision: expRev, Patch: patch, Reason: reason})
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
	return e.runMCPOrganize(MCPOrganizeRequest{TaskID: &e.taskID, RepositoryID: &e.repoID, Refs: []string{obs.String()}, Input: input})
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
		"phase_kind": kind, "local_goal": localGoal, "phase_label": label,
		"primary_targets": []string{"internal/governance"}, "entry_conditions": []string{"clean state"},
		"acceptance_boundary": "verified", "expected_state_transition": "done",
	}
}

func waWorkstream(wsID model.WorkstreamID, goal, family string, extra map[string]any) map[string]any {
	m := map[string]any{
		"workstream_id": wsID.String(), "goal": goal, "target_family": "internal/governance",
		"hypothesis_or_failure_family": family, "acceptance_boundary": "verified",
		"phase_contract": waPhaseContract("verify", "Verify "+family, "verify"),
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func waPayloadJSON(t *testing.T, choice string, taskID model.TaskID, goal string, extra map[string]any) string {
	t.Helper()
	m := map[string]any{"kind": "work_annotation", "choice": choice, "task_id": taskID.String(), "goal": goal}
	for k, v := range extra {
		m[k] = v
	}
	return mustMarshalCanonical(t, m)
}
