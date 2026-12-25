package search_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

type spyRealProcedureRouter struct {
	procSvc *procedure.Service

	mu                sync.Mutex
	lastAuthRevs      map[string]struct{}
	lastUntrackedReq  *search.UntrackedMatchRequest
	lastTrackedReq    *search.TrackedRouteRequest
	rogueTrackedItems []search.RoutedProcedureItem
}

func (r *spyRealProcedureRouter) BridgeFromDigests(
	ctx context.Context,
	_ *store.ReadTx,
	authRevs map[string]struct{},
	digestRefs map[string]struct{},
	limit int,
) ([]string, error) {
	r.mu.Lock()
	r.lastAuthRevs = make(map[string]struct{}, len(authRevs))
	for id := range authRevs {
		r.lastAuthRevs[id] = struct{}{}
	}
	r.mu.Unlock()
	return r.procSvc.BridgeFromDigests(ctx, authRevs, digestRefs, limit), nil
}

func (r *spyRealProcedureRouter) RouteTracked(
	_ context.Context,
	req search.TrackedRouteRequest,
) ([]search.RoutedProcedureItem, error) {
	r.mu.Lock()
	cp := req
	cp.CandidateRevisions = slices.Clone(req.CandidateRevisions)
	r.lastTrackedReq = &cp
	out := slices.Clone(r.rogueTrackedItems)
	r.mu.Unlock()
	return out, nil
}

func (r *spyRealProcedureRouter) MatchUntracked(
	ctx context.Context,
	req search.UntrackedMatchRequest,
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
	scope model.Scope,
	title string,
	evidenceRefs []string,
) (model.ProcedureID, model.RevisionID, model.ProcedureRevision, string) {
	pid := model.NewProcedureID()
	rid := model.NewRevisionID()
	var supportRefs codec.NonNilSlice[model.RevisionID]
	if scope.Kind == model.ScopeGlobal {
		supportRefs = codec.NonNilSlice[model.RevisionID]{model.NewRevisionID()}
	}
	draft := model.ProcedureDraft{
		Scope:              scope,
		Title:              title,
		Summary:            "Runbook " + title,
		Kind:               model.ProcedureKindWorkflow,
		When:               model.ProcedureWhen{Stage: "implement"},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions:            model.ProcedureActions{Stages: codec.NonNilSlice[string]{"step 1"}},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"ok"},
			Abort:   codec.NonNilSlice[string]{"abort"},
			Verify:  codec.NonNilSlice[string]{"verify"},
		},
		EvidenceRefs:        codec.NonNilSlice[string](evidenceRefs),
		SupportRevisionRefs: supportRefs,
	}
	rev := model.ProcedureRevision{
		ProcedureID:        pid,
		RevisionID:         rid,
		RevisionGeneration: 1,
		Draft:              draft,
		SourceWatermark:    1,
		CreatedAtUS:        10_000,
	}
	raw, _ := json.Marshal(rev)
	return pid, rid, rev, string(raw)
}

func seedScopeTestProcedure(
	t *testing.T,
	tx *store.Tx,
	rev model.ProcedureRevision,
	rawJSON string,
	searchText string,
	ts int64,
) {
	t.Helper()
	var repoPtr, wtPtr, supPtr *string
	switch rev.Draft.Scope.Kind {
	case model.ScopeGlobal:
		valid := "valid"
		supPtr = &valid
	case model.ScopeRepository:
		r := rev.Draft.Scope.RepositoryID.String()
		repoPtr = &r
	case model.ScopeWorktree:
		r := rev.Draft.Scope.RepositoryID.String()
		w := rev.Draft.Scope.WorktreeID.String()
		repoPtr = &r
		wtPtr = &w
	}
	if err := tx.UpsertProcedure(store.Procedure{
		RevisionID:       rev.RevisionID.String(),
		ProcedureID:      rev.ProcedureID.String(),
		IsCurrent:        true,
		ScopeKind:        string(rev.Draft.Scope.Kind),
		RepositoryID:     repoPtr,
		WorktreeID:       wtPtr,
		PublicationState: string(model.ProcedureActiveStable),
		SupportState:     supPtr,
		Title:            rev.Draft.Title,
		Summary:          rev.Draft.Summary,
		CreatedAtUS:      ts,
		OccurredAtUS:     ts,
		IngestedAtUS:     ts,
		PayloadJSON:      rawJSON,
	}); err != nil {
		t.Fatalf("UpsertProcedure(%s): %v", rev.Draft.Title, err)
	}
	if searchText == "" {
		return
	}
	revStr := rev.RevisionID.String()
	pidStr := rev.ProcedureID.String()
	kind := "procedure_revision"
	cur := "current"
	life := "active"
	trust := string(model.ContentTrustUntrustedSourceContent)
	comp := "complete"
	auth := "none"
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                revStr,
		RowVariant:           "object",
		CandidateID:          &revStr,
		ObjectKind:           &kind,
		Currentness:          &cur,
		SourceRef:            &pidStr,
		RepositoryID:         repoPtr,
		WorktreeID:           wtPtr,
		ContentTrust:         &trust,
		CaptureCompleteness:  &comp,
		Authority:            &auth,
		Lifecycle:            &life,
		InstructionAuthority: string(model.InstructionAuthorityNone),
		Text:                 searchText,
		EventTimeUS:          ts,
		RecordedAtUS:         ts,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", rev.Draft.Title, err)
	}
}

func seedScopeTestDigest(
	t *testing.T,
	tx *store.Tx,
	sdigID string,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	taskID *model.TaskID,
	text string,
	ts int64,
) {
	t.Helper()
	var rPtr, wPtr, tPtr *string
	if repoID != nil {
		s := repoID.String()
		rPtr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wPtr = &s
	}
	if taskID != nil {
		s := taskID.String()
		tPtr = &s
	}
	digObj := model.SemanticDigest{
		SemanticDigestID:   model.SemanticDigestID(sdigID),
		RepositoryID:       repoID,
		CreatedAtUS:        ts,
		Status:             model.DigestStatusDeterministicOnly,
		SelectedDirectRefs: codec.NonNilSlice[string]{},
	}
	raw, _ := json.Marshal(digObj)
	if err := tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: sdigID,
		Status:           "current",
		TriggerKind:      "episode_closed",
		FromWatermark:    1,
		ToWatermark:      2,
		RepositoryID:     rPtr,
		WorktreeID:       wPtr,
		TaskID:           tPtr,
		CreatedAtUS:      ts,
		OccurredAtUS:     ts,
		IngestedAtUS:     ts,
		PayloadJSON:      string(raw),
	}); err != nil {
		t.Fatalf("UpsertSemanticDigest(%s): %v", sdigID, err)
	}
	kind := "semantic_digest"
	cur := "current"
	life := "active"
	trust := string(model.ContentTrustObserved)
	comp := "complete"
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                sdigID,
		RowVariant:           "object",
		CandidateID:          &sdigID,
		ObjectKind:           &kind,
		Currentness:          &cur,
		SourceRef:            &sdigID,
		RepositoryID:         rPtr,
		WorktreeID:           wPtr,
		TaskID:               tPtr,
		ContentTrust:         &trust,
		CaptureCompleteness:  &comp,
		Lifecycle:            &life,
		InstructionAuthority: string(model.InstructionAuthorityNone),
		Text:                 text,
		EventTimeUS:          ts,
		RecordedAtUS:         ts,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", sdigID, err)
	}
}

// TestSearchPhase6ProcedureScopeEnforcementAndEffectiveScope verifies R4-BUG-008 (#1119):
//   - Unbound @active + `; filter scope=repo:<repo0>` passes effRepo=&repo0 and returns proc_repo0;
//   - Workspace repo0 + `; filter scope=wt:<wt0>` passes effWt=&wt0 and returns proc_wt0;
//   - Anchor{Repo: repo0, Worktree: wt1, Task: task0} + `; filter scope=wt:<wt0>` passes
//     effWt=&wt0, NEVER authorizes/bridges/returns proc_wt1 (untracked OR tracked);
//   - Unbound @active (no scope filter) ONLY authorizes/returns global procedures;
//   - `; filter scope=task:<task0>` enforces task repo/worktree scope consistency.
func TestSearchPhase6ProcedureScopeEnforcementAndEffectiveScope(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repo0 := model.NewRepositoryID()
	repo1 := model.NewRepositoryID()
	wt0 := model.NewWorktreeID()
	wt1 := model.NewWorktreeID()
	wt2 := model.NewWorktreeID()
	task0 := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epRevID := model.NewRevisionID()

	sdigWt0 := "sdig:" + model.NewRevisionID().String()[4:]
	sdigGlobal := "sdig:" + model.NewRevisionID().String()[4:]
	sdigTask0 := "sdig:" + model.NewRevisionID().String()[4:]

	procGlobalID, procGlobalRevID, procGlobalRev, procGlobalJSON := makeScopeTestProcedure(
		model.GlobalScope(), "GLOBAL_PROC", []string{sdigGlobal},
	)
	procRepo0ID, procRepo0RevID, procRepo0Rev, procRepo0JSON := makeScopeTestProcedure(
		model.RepositoryScope(repo0), "REPO0_PROC", []string{sdigGlobal},
	)
	procRepo1ID, procRepo1RevID, procRepo1Rev, procRepo1JSON := makeScopeTestProcedure(
		model.RepositoryScope(repo1), "REPO1_PROC", []string{sdigGlobal, sdigWt0, sdigTask0},
	)
	procWt0ID, procWt0RevID, procWt0Rev, procWt0JSON := makeScopeTestProcedure(
		model.WorktreeScope(repo0, wt0), "WT0_PROC", []string{sdigWt0, sdigTask0},
	)
	procWt1ID, procWt1RevID, procWt1Rev, procWt1JSON := makeScopeTestProcedure(
		model.WorktreeScope(repo0, wt1), "WT1_PROC", []string{sdigWt0, sdigGlobal, sdigTask0},
	)

	r0, r1 := repo0.String(), repo1.String()
	w0, w1, w2 := wt0.String(), wt1.String(), wt2.String()
	t0 := task0.String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, r := range []string{r0, r1} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       r,
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CurrentPath:        "/tmp/" + r,
				RecordedAtUS:       1_000,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
		}
		for _, pair := range [][2]string{{w0, r0}, {w1, r0}, {w2, r1}} {
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID:       pair[0],
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     pair[1],
				Kind:             "main",
				Lifecycle:        "active",
				RecordedAtUS:     1_000,
				PayloadJSON:      `{}`,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			WorkstreamID: wsID.String(),
			RevisionID:   model.NewRevisionID().String(),
			IsCurrent:    true,
			TaskID:       t0,
			RepositoryID: &r0,
			WorktreeID:   &w0,
			Status:       "active",
			PayloadJSON:  `{}`,
		}); err != nil {
			return err
		}

		seedScopeTestProcedure(t, tx, procGlobalRev, procGlobalJSON, "r4_proc_global_direct_canary", 10_000)
		seedScopeTestProcedure(t, tx, procRepo0Rev, procRepo0JSON, "r4_proc_repo0_direct_canary", 10_001)
		seedScopeTestProcedure(t, tx, procRepo1Rev, procRepo1JSON, "r4_proc_repo0_direct_canary", 10_002)
		seedScopeTestProcedure(t, tx, procWt0Rev, procWt0JSON, "r4_proc_wt0_direct_canary", 10_003)
		// Deliberately keep procWt1 out of direct FTS for wt0 canary so bridging is exercised too.
		seedScopeTestProcedure(t, tx, procWt1Rev, procWt1JSON, "r4_proc_wt1_only_canary", 10_004)

		seedScopeTestDigest(t, tx, sdigWt0, &repo0, &wt0, &task0, "r4_sdig_wt0_bridge_canary", 10_005)
		seedScopeTestDigest(t, tx, sdigGlobal, nil, nil, nil, "r4_sdig_global_bridge_canary", 10_006)
		seedScopeTestDigest(t, tx, sdigTask0, &repo0, &wt0, &task0, "r4_sdig_task0_bridge_canary", 10_007)
		return nil
	}); err != nil {
		t.Fatalf("seed scope procedure fixture: %v", err)
	}

	procSvc := procedure.NewService(st, procedure.WithIncludeProbationary(true))
	router := &spyRealProcedureRouter{procSvc: procSvc}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &search.Service{
		Store:           st,
		Config:          &cfg,
		ProcedureRouter: router,
	}

	hasProc := func(items []search.ServiceItem, wantID model.ProcedureID) bool {
		for _, it := range items {
			if it.Kind == "procedure_revision" && it.ObjectRef == wantID.String() {
				return true
			}
		}
		return false
	}

	// Case 1 (#1119 Vector 0): Unbound @active + `; filter scope=repo:<repo0>`
	// passes effRepo=&repo0 and returns procRepo0 (never procRepo1).
	t.Run("unbound_active_filter_scope_repo0", func(t *testing.T) {
		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Input:     "r4_proc_repo0_direct_canary; filter scope=" + repo0.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != search.StatusOk || !hasProc(res.Items, procRepo0ID) {
			t.Fatalf("expected procRepo0 (%s) in results, got status=%s items=%+v",
				procRepo0ID, res.Status, res.Items)
		}
		if hasProc(res.Items, procRepo1ID) {
			t.Fatalf("procRepo1 leaked into scope=repo0: %+v", res.Items)
		}
		router.mu.Lock()
		uReq := router.lastUntrackedReq
		router.mu.Unlock()
		if uReq == nil || uReq.RepositoryID == nil || *uReq.RepositoryID != repo0 || uReq.WorktreeID != nil {
			t.Fatalf("MatchUntracked received wrong scope: %+v", uReq)
		}
	})

	// Case 2 (#1119 Vector 1 Sub-case A): Workspace repo0 (anchor.WorktreeID == nil) +
	// `; filter scope=wt:<wt0>` passes effWt=&wt0 and returns procWt0.
	t.Run("workspace_repo0_filter_scope_wt0", func(t *testing.T) {
		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repo0.String(),
			Input:     "r4_proc_wt0_direct_canary; filter scope=" + wt0.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != search.StatusOk || !hasProc(res.Items, procWt0ID) {
			t.Fatalf("expected procWt0 (%s) in results, got status=%s items=%+v",
				procWt0ID, res.Status, res.Items)
		}
		if hasProc(res.Items, procWt1ID) {
			t.Fatalf("procWt1 leaked into scope=wt0: %+v", res.Items)
		}
		router.mu.Lock()
		uReq := router.lastUntrackedReq
		router.mu.Unlock()
		if uReq == nil || uReq.RepositoryID == nil || *uReq.RepositoryID != repo0 ||
			uReq.WorktreeID == nil || *uReq.WorktreeID != wt0 {
			t.Fatalf("MatchUntracked received wrong scope: %+v", uReq)
		}
	})

	// Case 3 (#1119 Vector 1 Sub-case B): Anchor{Repo: repo0, Worktree: wt1, Task: task0} +
	// `; filter scope=wt:<wt0>` bridges sdig_wt0 -> authorizes procWt0 ONLY, NEVER procWt1!
	t.Run("anchor_wt1_task0_filter_scope_wt0_no_wt1_leak", func(t *testing.T) {
		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Anchor: search.QueryAnchor{
				Strength:     search.BindingExactClaim,
				RepositoryID: &repo0,
				WorktreeID:   &wt1,
				TaskID:       &task0,
			},
			Input: "r4_sdig_wt0_bridge_canary; filter scope=" + wt0.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != search.StatusOk || !hasProc(res.Items, procWt0ID) {
			t.Fatalf("expected bridged procWt0 (%s) in results, got status=%s items=%+v",
				procWt0ID, res.Status, res.Items)
		}
		if hasProc(res.Items, procWt1ID) {
			t.Fatalf("cross-worktree procWt1 leaked into scope=wt0: %+v", res.Items)
		}
		if hasProc(res.Items, procRepo1ID) {
			t.Fatalf("cross-repo procRepo1 leaked into scope=wt0: %+v", res.Items)
		}
		router.mu.Lock()
		authRevs := router.lastAuthRevs
		uReq := router.lastUntrackedReq
		router.mu.Unlock()
		if _, leaked := authRevs[procWt1RevID.String()]; leaked {
			t.Fatalf("loadAuthorizedBridgeProcedureRevs authorized procWt1 under scope=wt0: %v", authRevs)
		}
		if _, ok := authRevs[procWt0RevID.String()]; !ok {
			t.Fatalf("loadAuthorizedBridgeProcedureRevs omitted procWt0 under scope=wt0: %v", authRevs)
		}
		if uReq == nil || uReq.RepositoryID == nil || *uReq.RepositoryID != repo0 ||
			uReq.WorktreeID == nil || *uReq.WorktreeID != wt0 {
			t.Fatalf("MatchUntracked received wrong effective scope: %+v", uReq)
		}
	})

	// Case 3b (Tracked routing defense-in-depth): even when WorkstreamID & EpisodeRevisionID
	// are anchored on wt1 with TaskID=task0, `; filter scope=wt:<wt0>` passes Anchor.WorktreeID=wt0
	// to RouteTracked, excludes procWt1 from CandidateRevisions, AND post-filters any rogue procWt1.
	t.Run("tracked_route_anchor_wt1_task0_filter_scope_wt0_blocks_rogue_wt1", func(t *testing.T) {
		router.mu.Lock()
		router.rogueTrackedItems = []search.RoutedProcedureItem{
			{
				ProcedureID: procWt1ID, RevisionID: procWt1RevID, Decision: "APPLY",
				Reason: "applicable", UsageTracked: true, Draft: &procWt1Rev.Draft,
				UpdatedAtUS: 10_004, Actions: &procWt1Rev.Draft.Actions, Done: &procWt1Rev.Draft.Done,
			},
			{
				ProcedureID: procWt0ID, RevisionID: procWt0RevID, Decision: "APPLY",
				Reason: "applicable", UsageTracked: true, Draft: &procWt0Rev.Draft,
				UpdatedAtUS: 10_003, Actions: &procWt0Rev.Draft.Actions, Done: &procWt0Rev.Draft.Done,
			},
		}
		router.mu.Unlock()
		t.Cleanup(func() {
			router.mu.Lock()
			router.rogueTrackedItems = nil
			router.mu.Unlock()
		})

		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Anchor: search.QueryAnchor{
				Strength:          search.BindingExactClaim,
				RepositoryID:      &repo0,
				WorktreeID:        &wt1,
				TaskID:            &task0,
				WorkstreamID:      &wsID,
				EpisodeRevisionID: &epRevID,
			},
			Input: "r4_sdig_wt0_bridge_canary; filter scope=" + wt0.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if hasProc(res.Items, procWt1ID) {
			t.Fatalf("rogue procWt1 leaked through RouteTracked under scope=wt0: %+v", res.Items)
		}
		if !hasProc(res.Items, procWt0ID) {
			t.Fatalf("expected procWt0 from RouteTracked under scope=wt0, got %+v", res.Items)
		}
		router.mu.Lock()
		tReq := router.lastTrackedReq
		router.mu.Unlock()
		if tReq == nil || tReq.Anchor.WorktreeID == nil || *tReq.Anchor.WorktreeID != wt0 ||
			tReq.Anchor.RepositoryID == nil || *tReq.Anchor.RepositoryID != repo0 {
			t.Fatalf("RouteTracked received wrong effective anchor: %+v", tReq)
		}
		if slices.Contains(tReq.CandidateRevisions, procWt1RevID.String()) {
			t.Fatalf("RouteTracked CandidateRevisions contained out-of-scope procWt1: %v",
				tReq.CandidateRevisions)
		}
	})

	// Case 4 (Global-only unbound @active): no workspace/anchor/scope filter bridges ONLY global
	// procedures (never repo0, repo1, wt0, or wt1 procedures).
	t.Run("unbound_active_global_only_excludes_local_procedures", func(t *testing.T) {
		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Input:     "r4_sdig_global_bridge_canary",
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != search.StatusOk || !hasProc(res.Items, procGlobalID) {
			t.Fatalf("expected global procedure (%s), got status=%s items=%+v",
				procGlobalID, res.Status, res.Items)
		}
		for _, localID := range []model.ProcedureID{procRepo0ID, procRepo1ID, procWt0ID, procWt1ID} {
			if hasProc(res.Items, localID) {
				t.Fatalf("local procedure %s leaked into unbound global search: %+v", localID, res.Items)
			}
		}
		router.mu.Lock()
		authRevs := router.lastAuthRevs
		router.mu.Unlock()
		if _, ok := authRevs[procGlobalRevID.String()]; !ok {
			t.Fatalf("expected global rev in authRevs, got %v", authRevs)
		}
		for _, localRev := range []model.RevisionID{procRepo0RevID, procRepo1RevID, procWt0RevID, procWt1RevID} {
			if _, leaked := authRevs[localRev.String()]; leaked {
				t.Fatalf("local rev %s authorized for unbound global bridge: %v", localRev, authRevs)
			}
		}
	})

	// Case 5 (`; filter scope=task:<task0>`): task0 owns (repo0, wt0) -> authorizes procWt0/procRepo0/procGlobal,
	// NEVER procRepo1 or procWt1.
	t.Run("filter_scope_task0_enforces_task_repo_and_wt_consistency", func(t *testing.T) {
		res, err := svc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Input:     "r4_sdig_task0_bridge_canary; filter scope=" + task0.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != search.StatusOk || !hasProc(res.Items, procWt0ID) {
			t.Fatalf("expected procWt0 under scope=task0, got status=%s items=%+v", res.Status, res.Items)
		}
		if hasProc(res.Items, procWt1ID) || hasProc(res.Items, procRepo1ID) {
			t.Fatalf("out-of-task procedure leaked under scope=task0: %+v", res.Items)
		}
		router.mu.Lock()
		authRevs := router.lastAuthRevs
		router.mu.Unlock()
		if _, leaked := authRevs[procWt1RevID.String()]; leaked {
			t.Fatalf("non-task worktree procWt1 authorized under scope=task0: %v", authRevs)
		}
		if _, leaked := authRevs[procRepo1RevID.String()]; leaked {
			t.Fatalf("other-repo procRepo1 authorized under scope=task0: %v", authRevs)
		}
	})
}
