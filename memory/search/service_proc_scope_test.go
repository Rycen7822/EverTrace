package search_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/procedure"
	"evertrace/memory/search"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

type spyRealProcedureRouter struct {
	procSvc          *procedure.Service
	mu               sync.Mutex
	lastAuthRevs     map[string]struct{}
	lastUntrackedReq *search.UntrackedMatchRequest
}

func (r *spyRealProcedureRouter) BridgeFromDigests(
	_ context.Context, rx *store.ReadTx, authRevs map[string]struct{}, digestRefs map[string]struct{}, limit int,
) ([]string, error) {
	r.mu.Lock()
	r.lastAuthRevs = make(map[string]struct{}, len(authRevs))
	for id := range authRevs {
		r.lastAuthRevs[id] = struct{}{}
	}
	r.mu.Unlock()
	return r.procSvc.BridgeFromDigestsTx(rx, authRevs, digestRefs, limit)
}

func (r *spyRealProcedureRouter) MatchUntracked(
	ctx context.Context, req search.UntrackedMatchRequest,
) ([]model.ProcedureRevision, error) {
	r.mu.Lock()
	cp := req
	cp.CandidateRevisions = slices.Clone(req.CandidateRevisions)
	r.lastUntrackedReq = &cp
	r.mu.Unlock()
	return r.procSvc.MatchUntracked(ctx, procedure.UntrackedMatchRequest{
		Context: procedure.RouteContext{
			Intent:       procedure.IntentStageAssistance,
			RepositoryID: req.RepositoryID,
			WorktreeID:   req.WorktreeID,
		},
		CandidateRevisions: req.CandidateRevisions,
	})
}

func makeScopeTestProcedure(
	scope model.Scope, title string, evidenceRefs []string,
) (model.ProcedureID, model.RevisionID, model.ProcedureRevision, string) {
	pid, rid := model.NewProcedureID(), model.NewRevisionID()
	var supportRefs codec.NonNilSlice[model.RevisionID]
	if scope.Kind == model.ScopeGlobal {
		supportRefs = codec.NonNilSlice[model.RevisionID]{model.NewRevisionID()}
	}
	rev := model.ProcedureRevision{
		ProcedureID: pid, RevisionID: rid, RevisionGeneration: 1, SourceWatermark: 1, CreatedAtUS: 10_000,
		Draft: model.ProcedureDraft{
			Scope: scope, Title: title, Summary: "Runbook " + title, Kind: model.ProcedureKindWorkflow,
			When: model.ProcedureWhen{Stage: "implement"}, ConditionIRVersion: 1,
			ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:         model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:    model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions:           model.ProcedureActions{Stages: codec.NonNilSlice[string]{"step 1"}},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"verify"},
			},
			EvidenceRefs: codec.NonNilSlice[string](evidenceRefs), SupportRevisionRefs: supportRefs,
		},
	}
	raw, _ := json.Marshal(rev)
	return pid, rid, rev, string(raw)
}

func seedScopeTestProcedure(t *testing.T, tx *store.Tx, rev model.ProcedureRevision, rawJSON, searchText string, ts int64) {
	t.Helper()
	var repoPtr, wtPtr, supPtr *string
	switch rev.Draft.Scope.Kind {
	case model.ScopeGlobal:
		supPtr = memtest.StrPtr("valid")
	case model.ScopeRepository:
		repoPtr = memtest.StrPtr(rev.Draft.Scope.RepositoryID.String())
	case model.ScopeWorktree:
		repoPtr = memtest.StrPtr(rev.Draft.Scope.RepositoryID.String())
		wtPtr = memtest.StrPtr(rev.Draft.Scope.WorktreeID.String())
	}
	if err := tx.UpsertProcedure(store.Procedure{
		RevisionID: rev.RevisionID.String(), ProcedureID: rev.ProcedureID.String(), IsCurrent: true,
		ScopeKind: string(rev.Draft.Scope.Kind), RepositoryID: repoPtr, WorktreeID: wtPtr,
		PublicationState: string(model.ProcedureActiveStable), SupportState: supPtr,
		Title: rev.Draft.Title, Summary: rev.Draft.Summary,
		CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: rawJSON,
	}); err != nil {
		t.Fatalf("UpsertProcedure(%s): %v", rev.Draft.Title, err)
	}
	if searchText == "" {
		return
	}
	revStr, pidStr := rev.RevisionID.String(), rev.ProcedureID.String()
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID: revStr, RowVariant: "object", CandidateID: &revStr, ObjectKind: memtest.StrPtr("procedure_revision"),
		Currentness: memtest.StrPtr("current"), SourceRef: &pidStr, RepositoryID: repoPtr, WorktreeID: wtPtr,
		ContentTrust: memtest.StrPtr(string(model.ContentTrustUntrustedSourceContent)),
		CaptureCompleteness: memtest.StrPtr("complete"), Authority: memtest.StrPtr("none"), Lifecycle: memtest.StrPtr("active"),
		InstructionAuthority: string(model.InstructionAuthorityNone), Text: searchText, EventTimeUS: ts, RecordedAtUS: ts,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", rev.Draft.Title, err)
	}
}

func seedScopeTestDigest(
	t *testing.T, tx *store.Tx, sdigID string, repoID *model.RepositoryID, wtID *model.WorktreeID, taskID *model.TaskID, text string, ts int64,
) {
	t.Helper()
	var rPtr, wPtr, tPtr *string
	if repoID != nil {
		rPtr = memtest.StrPtr(repoID.String())
	}
	if wtID != nil {
		wPtr = memtest.StrPtr(wtID.String())
	}
	if taskID != nil {
		tPtr = memtest.StrPtr(taskID.String())
	}
	raw, _ := json.Marshal(model.SemanticDigest{
		SemanticDigestID: model.SemanticDigestID(sdigID), RepositoryID: repoID, CreatedAtUS: ts,
		Status: model.DigestStatusDeterministicOnly, SelectedDirectRefs: codec.NonNilSlice[string]{},
	})
	if err := tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: sdigID, Status: "current", TriggerKind: "episode_closed", FromWatermark: 1, ToWatermark: 2,
		RepositoryID: rPtr, WorktreeID: wPtr, TaskID: tPtr, CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: string(raw),
	}); err != nil {
		t.Fatalf("UpsertSemanticDigest(%s): %v", sdigID, err)
	}
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID: sdigID, RowVariant: "object", CandidateID: &sdigID, ObjectKind: memtest.StrPtr("semantic_digest"),
		Currentness: memtest.StrPtr("current"), SourceRef: &sdigID, RepositoryID: rPtr, WorktreeID: wPtr, TaskID: tPtr,
		ContentTrust: memtest.StrPtr(string(model.ContentTrustObserved)), CaptureCompleteness: memtest.StrPtr("complete"),
		Lifecycle: memtest.StrPtr("active"), InstructionAuthority: string(model.InstructionAuthorityNone),
		Text: text, EventTimeUS: ts, RecordedAtUS: ts,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", sdigID, err)
	}
}

func TestSearchPhase6ProcedureScopeEnforcementAndEffectiveScope(t *testing.T) {
	ctx := context.Background()
	st := memtest.OpenStore(t, filepath.Join(t.TempDir(), "evertrace.sqlite"))

	repo0, repo1 := model.NewRepositoryID(), model.NewRepositoryID()
	wt0, wt1, wt2 := model.NewWorktreeID(), model.NewWorktreeID(), model.NewWorktreeID()
	task0, wsID := model.NewTaskID(), model.NewWorkstreamID()

	sdigWt0 := "sdig:" + model.NewRevisionID().String()[4:]
	sdigGlobal := "sdig:" + model.NewRevisionID().String()[4:]
	sdigTask0 := "sdig:" + model.NewRevisionID().String()[4:]

	procGlobalID, procGlobalRevID, procGlobalRev, procGlobalJSON := makeScopeTestProcedure(
		model.GlobalScope(), "GLOBAL_PROC", []string{sdigGlobal})
	procRepo0ID, procRepo0RevID, procRepo0Rev, procRepo0JSON := makeScopeTestProcedure(
		model.RepositoryScope(repo0), "REPO0_PROC", []string{sdigGlobal})
	procRepo1ID, procRepo1RevID, procRepo1Rev, procRepo1JSON := makeScopeTestProcedure(
		model.RepositoryScope(repo1), "REPO1_PROC", []string{sdigGlobal, sdigWt0, sdigTask0})
	procWt0ID, procWt0RevID, procWt0Rev, procWt0JSON := makeScopeTestProcedure(
		model.WorktreeScope(repo0, wt0), "WT0_PROC", []string{sdigWt0, sdigTask0})
	procWt1ID, procWt1RevID, procWt1Rev, procWt1JSON := makeScopeTestProcedure(
		model.WorktreeScope(repo0, wt1), "WT1_PROC", []string{sdigWt0, sdigGlobal, sdigTask0})

	memtest.SeedRepository(t, st, repo0, "/tmp/"+repo0.String(), 1, 1_000)
	memtest.SeedRepository(t, st, repo1, "/tmp/"+repo1.String(), 2, 1_000)
	memtest.SeedWorktree(t, st, wt0, repo0, "/tmp/wt0", 1_000)
	memtest.SeedWorktree(t, st, wt1, repo0, "/tmp/wt1", 1_000)
	memtest.SeedWorktree(t, st, wt2, repo1, "/tmp/wt2", 1_000)

	r0, w0, t0 := repo0.String(), wt0.String(), task0.String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkstream(store.Workstream{
			WorkstreamID: wsID.String(), RevisionID: model.NewRevisionID().String(), IsCurrent: true,
			TaskID: t0, RepositoryID: &r0, WorktreeID: &w0, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		seedScopeTestProcedure(t, tx, procGlobalRev, procGlobalJSON, "r4_proc_global_direct_canary", 10_000)
		seedScopeTestProcedure(t, tx, procRepo0Rev, procRepo0JSON, "r4_proc_repo0_direct_canary", 10_001)
		seedScopeTestProcedure(t, tx, procRepo1Rev, procRepo1JSON, "r4_proc_repo0_direct_canary", 10_002)
		seedScopeTestProcedure(t, tx, procWt0Rev, procWt0JSON, "r4_proc_wt0_direct_canary", 10_003)
		seedScopeTestProcedure(t, tx, procWt1Rev, procWt1JSON, "r4_proc_wt1_only_canary", 10_004)
		seedScopeTestDigest(t, tx, sdigWt0, &repo0, &wt0, &task0, "r4_sdig_wt0_bridge_canary", 10_005)
		seedScopeTestDigest(t, tx, sdigGlobal, nil, nil, nil, "r4_sdig_global_bridge_canary", 10_006)
		seedScopeTestDigest(t, tx, sdigTask0, &repo0, &wt0, &task0, "r4_sdig_task0_bridge_canary", 10_007)
		return nil
	}); err != nil {
		t.Fatalf("seed scope procedure fixture: %v", err)
	}

	router := &spyRealProcedureRouter{procSvc: procedure.NewService(st, procedure.WithIncludeProbationary(true))}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &search.Service{Store: st, Config: &cfg, ProcedureRouter: router}

	hasProc := func(items []search.ServiceItem, wantID model.ProcedureID) bool {
		for _, it := range items {
			if it.Kind == "procedure_revision" && it.ObjectRef == wantID.String() {
				return true
			}
		}
		return false
	}

	cases := []struct {
		name              string
		ws                string
		anchor            search.QueryAnchor
		input             string
		wantProc          model.ProcedureID
		forbidProcs       []model.ProcedureID
		wantAuthRevs      []model.RevisionID
		forbidAuthRevs    []model.RevisionID
		checkUntracked    bool
		wantUntrackedRepo *model.RepositoryID
		wantUntrackedWt   *model.WorktreeID
	}{
		{
			name: "unbound_active_filter_scope_repo0", ws: "@active",
			input: "r4_proc_repo0_direct_canary; filter scope=" + repo0.String(),
			wantProc: procRepo0ID, forbidProcs: []model.ProcedureID{procRepo1ID},
			checkUntracked: true, wantUntrackedRepo: &repo0,
		},
		{
			name: "workspace_repo0_filter_scope_wt0", ws: repo0.String(),
			input: "r4_proc_wt0_direct_canary; filter scope=" + wt0.String(),
			wantProc: procWt0ID, forbidProcs: []model.ProcedureID{procWt1ID},
			checkUntracked: true, wantUntrackedRepo: &repo0, wantUntrackedWt: &wt0,
		},
		{
			name: "anchor_wt1_task0_filter_scope_wt0_no_wt1_leak", ws: "@active",
			anchor: search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &repo0, WorktreeID: &wt1, TaskID: &task0},
			input:  "r4_sdig_wt0_bridge_canary; filter scope=" + wt0.String(),
			wantProc: procWt0ID, forbidProcs: []model.ProcedureID{procWt1ID, procRepo1ID},
			wantAuthRevs: []model.RevisionID{procWt0RevID}, forbidAuthRevs: []model.RevisionID{procWt1RevID},
			checkUntracked: true, wantUntrackedRepo: &repo0, wantUntrackedWt: &wt0,
		},
		{
			name: "unbound_active_global_only_excludes_local_procedures", ws: "@active",
			input: "r4_sdig_global_bridge_canary",
			wantProc: procGlobalID, forbidProcs: []model.ProcedureID{procRepo0ID, procRepo1ID, procWt0ID, procWt1ID},
			wantAuthRevs:   []model.RevisionID{procGlobalRevID},
			forbidAuthRevs: []model.RevisionID{procRepo0RevID, procRepo1RevID, procWt0RevID, procWt1RevID},
		},
		{
			name: "filter_scope_task0_enforces_task_repo_and_wt_consistency", ws: "@active",
			input: "r4_sdig_task0_bridge_canary; filter scope=" + task0.String(),
			wantProc: procWt0ID, forbidProcs: []model.ProcedureID{procWt1ID, procRepo1ID},
			forbidAuthRevs: []model.RevisionID{procWt1RevID, procRepo1RevID},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: tc.ws, Anchor: tc.anchor, Input: tc.input,
			})
			if err != nil || res.Status != search.StatusOk || !hasProc(res.Items, tc.wantProc) {
				t.Fatalf("expected proc %s, got status=%s items=%+v err=%v", tc.wantProc, res.Status, res.Items, err)
			}
			for _, fp := range tc.forbidProcs {
				if hasProc(res.Items, fp) {
					t.Fatalf("forbidden proc %s leaked into %+v", fp, res.Items)
				}
			}
			router.mu.Lock()
			authRevs, uReq := router.lastAuthRevs, router.lastUntrackedReq
			router.mu.Unlock()
			for _, wr := range tc.wantAuthRevs {
				if _, ok := authRevs[wr.String()]; !ok {
					t.Fatalf("expected rev %s in authRevs %v", wr, authRevs)
				}
			}
			for _, fr := range tc.forbidAuthRevs {
				if _, leaked := authRevs[fr.String()]; leaked {
					t.Fatalf("forbidden rev %s authorized in %v", fr, authRevs)
				}
			}
			if tc.checkUntracked {
				repoOK := (tc.wantUntrackedRepo == nil && uReq.RepositoryID == nil) ||
					(tc.wantUntrackedRepo != nil && uReq.RepositoryID != nil && *tc.wantUntrackedRepo == *uReq.RepositoryID)
				wtOK := (tc.wantUntrackedWt == nil && uReq.WorktreeID == nil) ||
					(tc.wantUntrackedWt != nil && uReq.WorktreeID != nil && *tc.wantUntrackedWt == *uReq.WorktreeID)
				if uReq == nil || !repoOK || !wtOK {
					t.Fatalf("MatchUntracked received wrong scope: %+v", uReq)
				}
			}
		})
	}
}
