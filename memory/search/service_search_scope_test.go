package search

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

func TestServiceSearchFilterScopeContainmentAndBlockedRepoGate(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	w := newScopeWorld(t, st)
	task0, task1 := model.NewTaskID(), model.NewTaskID()
	r0, r1, rDis := w.repo0.String(), w.repo1.String(), w.repoDisabled.String()
	w0a, w0b, w1, wDis := w.wt0a.String(), w.wt0b.String(), w.wt1.String(), w.wtDisabled.String()
	t0, t1 := task0.String(), task1.String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, ws := range []store.Workstream{
			{
				WorkstreamID: model.NewWorkstreamID().String(), RevisionID: model.NewRevisionID().String(),
				IsCurrent: true, TaskID: t0, RepositoryID: &r0, WorktreeID: &w0a, Status: "active", PayloadJSON: `{}`,
			},
			{
				WorkstreamID: model.NewWorkstreamID().String(), RevisionID: model.NewRevisionID().String(),
				IsCurrent: true, TaskID: t1, RepositoryID: &r1, WorktreeID: &w1, Status: "active", PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return err
			}
		}
		for _, d := range []struct {
			text           string
			repo, wt, task *string
		}{
			{"scope_canary REPO0_WT0A_ATOM", &r0, &w0a, &t0},
			{"scope_canary REPO0_WT0B_ATOM", &r0, &w0b, nil},
			{"scope_canary REPO1_CONFIDENTIAL_ATOM", &r1, &w1, &t1},
			{"scope_canary DISABLED_REPO_ATOM", &rDis, &wDis, nil},
		} {
			sd := makeSearchDoc(model.NewRevisionID().String(), "atom_revision", d.text, d.repo, d.task)
			sd.WorktreeID = d.wt
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed scope escape fixture: %v", err)
	}

	svc := &Service{Store: st}
	assertRejected := func(t *testing.T, ws string, anchor QueryAnchor, input string, status ServiceStatus, warn string) {
		t.Helper()
		res, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: ws, Anchor: anchor, Input: input})
		if err != nil || res.Status != status || len(res.Items) != 0 || !slices.Contains(res.Warnings, warn) {
			t.Fatalf("expected %s/%s with 0 items, got res=%+v err=%v", status, warn, res, err)
		}
	}

	for _, tc := range []struct {
		name, ws, input string
		anchor          QueryAnchor
	}{
		{"repo0_escape_to_repo1", r0, "scope_canary; filter scope=" + r1, QueryAnchor{}},
		{"repo0_escape_to_wt1", r0, "scope_canary; filter scope=" + w1, QueryAnchor{}},
		{"repo0_escape_to_task1", r0, "scope_canary; filter scope=" + t1, QueryAnchor{}},
		{"repo0_escape_to_missing_wt", r0, "scope_canary; filter scope=" + w.wtMissing.String(), QueryAnchor{}},
		{"repo0_escape_to_removed_wt", r0, "scope_canary; filter scope=" + w.wtRemoved.String(), QueryAnchor{}},
		{"wt0a_widen_to_repo0", w0a, "scope_canary; filter scope=" + r0, QueryAnchor{}},
		{"wt0a_escape_to_sibling_wt0b", w0a, "scope_canary; filter scope=" + w0b, QueryAnchor{}},
		{"wt0a_escape_to_repo1", w0a, "scope_canary; filter scope=" + r1, QueryAnchor{}},
		{"active_bound_repo0_escape_to_repo1", "@active", "scope_canary; filter scope=" + r1,
			QueryAnchor{Strength: BindingExactClaim, RepositoryID: &w.repo0}},
		{"active_bound_repo0_escape_to_wt1", "@active", "scope_canary; filter scope=" + w1,
			QueryAnchor{Strength: BindingExactClaim, RepositoryID: &w.repo0}},
	} {
		t.Run("reject_escape/"+tc.name, func(t *testing.T) {
			assertRejected(t, tc.ws, tc.anchor, tc.input, StatusInvalidInput, "invalid_search_filter")
		})
	}

	for _, tc := range []struct{ name, ws, input string }{
		{"disabled_repo_filter_trusted_repo", rDis, "scope_canary; filter scope=" + r0},
		{"disabled_repo_filter_trusted_wt", rDis, "scope_canary; filter scope=" + w0a},
		{"revoked_repo_filter_trusted_repo", w.repoRevoked.String(), "scope_canary; filter scope=" + r0},
		{"purged_repo_filter_trusted_repo", w.repoPurged.String(), "scope_canary; filter scope=" + r0},
		{"disabled_wt_filter_trusted_repo", wDis, "scope_canary; filter scope=" + r0},
		{"revoked_wt_filter_trusted_wt", w.wtRevoked.String(), "scope_canary; filter scope=" + w0a},
		{"purged_wt_filter_trusted_repo", w.wtPurged.String(), "scope_canary; filter scope=" + r0},
		{"unbound_active_filter_disabled_wt", "@active", "scope_canary; filter scope=" + wDis},
		{"unbound_active_filter_disabled_repo", "@active", "scope_canary; filter scope=" + rDis},
	} {
		t.Run("blocked_gate/"+tc.name, func(t *testing.T) {
			assertRejected(t, tc.ws, QueryAnchor{}, tc.input, StatusUntrusted, "repository_read_restricted")
		})
	}

	for _, tc := range []struct {
		name, ws, input string
		wantCount       int
		wantSub         string
	}{
		{"repo0_to_wt0a", r0, "scope_canary; filter scope=" + w0a, 1, "REPO0_WT0A_ATOM"},
		{"repo0_same_repo", r0, "scope_canary; filter scope=" + r0, 2, "REPO0_"},
		{"repo0_to_task0", r0, "scope_canary; filter scope=" + t0, 1, "REPO0_WT0A_ATOM"},
		{"wt0a_same_wt", w0a, "scope_canary; filter scope=" + w0a, 1, "REPO0_WT0A_ATOM"},
	} {
		t.Run("valid_narrowing/"+tc.name, func(t *testing.T) {
			res, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: tc.ws, Input: tc.input})
			if err != nil || res.Status != StatusOk || len(res.Items) != tc.wantCount {
				t.Fatalf("valid narrowing %s failed: res=%+v err=%v", tc.name, res, err)
			}
			for _, it := range res.Items {
				if strings.Contains(it.Text, "REPO1_") || !strings.Contains(it.Text, tc.wantSub) {
					t.Fatalf("unexpected item in %s: %+v", tc.name, it)
				}
			}
		})
	}

	for _, ws := range []string{w.wtMissing.String(), w.wtRemoved.String()} {
		assertRejected(t, ws, QueryAnchor{}, "scope_canary", StatusScopeUnresolved, "scope_unresolved")
	}
}

func TestServiceSearchDigestBridgeSkipsDormantAndSkipsWeakHits(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)

	rStr := repoID.String()
	sdigID := "sdig:" + model.NewRevisionID().String()[4:]
	procDormant, revDormant := model.NewProcedureID(), model.NewRevisionID()
	draft := makeTestProcDraft(repoID, "Dormant Bridged Proc", "Should never leak or get weak hits", []string{"step 1"}, []string{sdigID})
	revObj := model.ProcedureRevision{
		ProcedureID: procDormant, RevisionID: revDormant, RevisionGeneration: 1,
		Draft: draft, SourceWatermark: 1, CreatedAtUS: 1_000,
	}
	procJSON, _ := json.Marshal(revObj)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		sdDoc := makeSearchDoc(sdigID, "semantic_digest", "dormant_bridge_canary digest", &rStr, nil)
		sdDoc.SourceRef = memtest.StrPtr(sdigID)
		for _, err := range []error{
			tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: sdigID, Status: "current", TriggerKind: "episode_closed",
				FromWatermark: 1, ToWatermark: 2, RepositoryID: &rStr,
				CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: `{}`,
			}),
			func() error { _, err := tx.UpsertSearchDoc(sdDoc); return err }(),
			tx.UpsertProcedure(store.Procedure{
				RevisionID: revDormant.String(), ProcedureID: procDormant.String(), IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &rStr, PublicationState: "active_stable",
				Title: draft.Title, Summary: draft.Summary,
				CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: string(procJSON),
			}),
			tx.UpsertMemoryVitality(store.MemoryVitality{
				ObjectKind: "procedure", ObjectID: procDormant.String(), State: "dormant",
				FadeMultiplierBPS: 10_000, UpdatedAtUS: 1_000,
			}),
		} {
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed dormant bridge fixture: %v", err)
	}

	vit := &staticVitality{}
	svc := &Service{
		Store: st, VitalityRecorder: vit,
		ProcedureRouter: &stubProcedureRouter{bridged: []string{revDormant.String()}, untracked: []model.ProcedureRevision{revObj}},
	}
	res, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: rStr, Input: "dormant_bridge_canary"})
	if err != nil {
		t.Fatalf("Search err: %v", err)
	}
	for _, it := range res.Items {
		if it.Kind == "procedure_revision" || it.ObjectRef == procDormant.String() {
			t.Fatalf("dormant bridged procedure leaked into search items: %+v", res.Items)
		}
	}
	if len(vit.weakHits) != 0 {
		t.Fatalf("RecordWeakHits must NOT be called for filtered dormant procedure: %v", vit.weakHits)
	}
}

type fixedPastClock struct{ t time.Time }

func (c fixedPastClock) Now() time.Time { return c.t }
func (c fixedPastClock) NowUS() int64   { return c.t.UnixMicro() }

func TestServiceSearchPastInjectedClockDoesNotFalseTimeout(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)
	rStr := repoID.String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(makeSearchDoc(model.NewRevisionID().String(), "atom_revision", "past_clock_canary retrieval check", &rStr, nil))
		return err
	}); err != nil {
		t.Fatalf("seed past clock doc: %v", err)
	}

	svc := &Service{Store: st, Clock: fixedPastClock{t: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}}
	res, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: rStr, Input: "past_clock_canary"})
	if err != nil || res.Status != StatusOk || len(res.Items) != 1 {
		t.Fatalf("expected StatusOk with 1 item despite past injected clock, got res=%+v err=%v", res, err)
	}
}

func TestServiceSearchNullRepoTaskAndWorktreeClosure(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	w := newScopeWorld(t, st)
	rTr, rOth, rDis, rRev := w.repo0.String(), w.repo1.String(), w.repoDisabled.String(), w.repoRevoked.String()
	wTr, wOth, wDis, wRev, wPrg := w.wt0a.String(), w.wt1.String(), w.wtDisabled.String(), w.wtRevoked.String(), w.wtPurged.String()

	taskPayloadRepo, taskPayloadWt, taskWorkstream := model.NewTaskID(), model.NewTaskID(), model.NewTaskID()
	taskEpisode, taskBinding, taskMixed, taskOther := model.NewTaskID(), model.NewTaskID(), model.NewTaskID(), model.NewTaskID()
	tPayRepo, tPayWt, tWs := taskPayloadRepo.String(), taskPayloadWt.String(), taskWorkstream.String()
	tEp, tBind, tMix, tOth := taskEpisode.String(), taskBinding.String(), taskMixed.String(), taskOther.String()

	atomPayRepo, revPayRepo := model.NewAtomID(), model.NewRevisionID()
	atomWtDis, revWtDis := model.NewAtomID(), model.NewRevisionID()
	atomWtOth, revWtOth := model.NewAtomID(), model.NewRevisionID()
	atomTaskOth, revTaskOth := model.NewAtomID(), model.NewRevisionID()
	atomGlobal, revGlobal := model.NewAtomID(), model.NewRevisionID()

	type docEntry struct {
		candID, srcRef string
		wtID, taskID   *string
		text           string
	}
	docs := []docEntry{
		{revPayRepo.String(), atomPayRepo.String(), nil, &tPayRepo, "nullrepo_closure_canary SECRET_TASK_PAYLOAD_REPO"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tPayWt, "nullrepo_closure_canary SECRET_TASK_PAYLOAD_WT"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tWs, "nullrepo_closure_canary SECRET_TASK_WORKSTREAM"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tEp, "nullrepo_closure_canary SECRET_TASK_EPISODE"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tBind, "nullrepo_closure_canary SECRET_TASK_BINDING"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tMix, "nullrepo_closure_canary SECRET_TASK_MIXED"},
		{revWtDis.String(), atomWtDis.String(), &wDis, nil, "nullrepo_closure_canary SECRET_WT_DISABLED"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), &wRev, nil, "nullrepo_closure_canary SECRET_WT_REVOKED"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), &wPrg, nil, "nullrepo_closure_canary SECRET_WT_PURGED"},
		{revTaskOth.String(), atomTaskOth.String(), nil, &tOth, "nullrepo_closure_canary OTHER_REPO_TASK"},
		{revWtOth.String(), atomWtOth.String(), &wOth, nil, "nullrepo_closure_canary OTHER_REPO_WT"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), &wTr, nil, "nullrepo_closure_canary TRUSTED_WT_ONLY"},
		{revGlobal.String(), atomGlobal.String(), nil, nil, "nullrepo_closure_canary GLOBAL_SHARED"},
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, tp := range []struct{ id, payload string }{
			{tPayRepo, `{"scope_memberships":[{"repository_instance_id":"` + rDis + `"}]}`},
			{tPayWt, `{"scope_memberships":[{"worktree_instance_ids":["` + wDis + `"]}]}`},
			{tMix, `{"scope_memberships":[{"repository_instance_id":"` + rTr + `"},{"repository_instance_id":"` + rDis + `"}]}`},
			{tOth, `{"scope_memberships":[{"repository_instance_id":"` + rOth + `"}]}`},
		} {
			if err := tx.UpsertTask(store.Task{
				TaskID: tp.id, RevisionID: model.NewRevisionID().String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal", OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: tp.payload,
			}); err != nil {
				return err
			}
		}
		for _, err := range []error{
			tx.UpsertWorkstream(store.Workstream{
				WorkstreamID: model.NewWorkstreamID().String(), RevisionID: model.NewRevisionID().String(),
				IsCurrent: true, TaskID: tWs, RepositoryID: &rDis, Status: "active", PayloadJSON: `{}`,
			}),
			tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
				IsCurrent: true, TaskID: tEp, WorkstreamID: model.NewWorkstreamID().String(),
				RepositoryID: &rRev, LifecycleStatus: "open", BoundaryStatus: "stable",
				SourceWatermark: 1, Actionable: true, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			}),
			tx.UpsertWorkBinding(store.WorkBinding{
				RecordID: "wb:" + model.NewRevisionID().String()[4:], RecordKind: "work_binding",
				ObjectID: "wb:" + model.NewRevisionID().String()[4:], RevisionID: model.NewRevisionID().String(),
				Generation: 1, IsCurrent: true, PrimaryTaskID: &tBind, WorktreeID: &wDis,
				ResolutionState: "resolved", RecordedAtUS: 100, PayloadJSON: `{}`,
			}),
			seedAtomRow(tx, atomPayRepo.String(), revPayRepo.String(), "task", nil, nil, &tPayRepo, "s", "SECRET_TASK_PAYLOAD_REPO"),
			seedAtomRow(tx, atomWtDis.String(), revWtDis.String(), "worktree", nil, &wDis, nil, "s", "SECRET_WT_DISABLED"),
			seedAtomRow(tx, atomWtOth.String(), revWtOth.String(), "worktree", nil, &wOth, nil, "s", "OTHER_REPO_WT"),
			seedAtomRow(tx, atomTaskOth.String(), revTaskOth.String(), "task", nil, nil, &tOth, "s", "OTHER_REPO_TASK"),
			seedAtomRow(tx, atomGlobal.String(), revGlobal.String(), "global", nil, nil, nil, "s", "GLOBAL_SHARED"),
		} {
			if err != nil {
				return err
			}
		}
		for _, d := range docs {
			sd := makeSearchDoc(d.candID, "atom_revision", d.text, nil, d.taskID)
			sd.SourceRef, sd.WorktreeID = memtest.StrPtr(d.srcRef), d.wtID
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed null-repo closure fixture: %v", err)
	}

	svc := &Service{Store: st}
	for _, tc := range []struct {
		name string
		tid  model.TaskID
	}{
		{"payload_repo", taskPayloadRepo}, {"payload_wt", taskPayloadWt}, {"workstream", taskWorkstream},
		{"episode", taskEpisode}, {"binding_wt", taskBinding}, {"mixed_trusted_and_disabled", taskMixed},
	} {
		t.Run("anchor_task_blocked/"+tc.name, func(t *testing.T) {
			tid := tc.tid
			res, err := svc.Search(ctx, SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: "@active",
				Anchor: QueryAnchor{Strength: BindingExactClaim, TaskID: &tid}, Input: "nullrepo_closure_canary",
			})
			if err != nil || res.Status != StatusUntrusted || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "repository_read_restricted") {
				t.Fatalf("expected StatusUntrusted/repository_read_restricted with 0 items, got res=%+v err=%v", res, err)
			}
		})
	}

	t.Run("unbound_active_filters_blocked_nullrepo_docs", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{RequestID: model.NewRequestID().String(), Workspace: "@active", Input: "nullrepo_closure_canary"})
		if err != nil || !slices.Contains(res.Warnings, "source_read_restricted") || len(res.Items) == 0 {
			t.Fatalf("expected surviving items + source_read_restricted, got res=%+v err=%v", res, err)
		}
		for _, it := range res.Items {
			if strings.Contains(it.Text, "SECRET_") {
				t.Fatalf("blocked null-repo doc leaked into unbound search: %+v", it)
			}
		}
	})

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		auth := &DefaultReadAuthorizer{}
		strippedCands := make([]SearchCandidate, len(docs))
		for i, d := range docs {
			strippedCands[i] = SearchCandidate{
				CandidateID: d.candID, DocID: d.candID, SourceRef: d.srcRef,
				RowVariant: CandidateObject, ObjectKind: "atom_revision", Text: d.text,
			}
		}
		allowUnbound, blkUnbound, err := auth.AuthorizeCandidates(ctx, rx, nil, strippedCands)
		if err != nil || len(blkUnbound) != 9 {
			t.Fatalf("AuthorizeCandidates(nil) expected 9 blocked, got blk=%d err=%v", len(blkUnbound), err)
		}
		for _, c := range allowUnbound {
			if strings.Contains(c.Text, "SECRET_") {
				t.Fatalf("AuthorizeCandidates(nil) leaked blocked doc: %+v", c)
			}
		}
		allowRepoTr, blkRepoTr, err := auth.AuthorizeCandidates(ctx, rx, &w.repo0, strippedCands)
		if err != nil || len(allowRepoTr) != 2 || len(blkRepoTr) != 11 {
			t.Fatalf("AuthorizeCandidates(repoTrusted) expected 2/11, got allow=%d blk=%d err=%v", len(allowRepoTr), len(blkRepoTr), err)
		}
		gotTexts := make(map[string]bool, len(allowRepoTr))
		for _, c := range allowRepoTr {
			gotTexts[c.Text] = true
			if strings.Contains(c.Text, "SECRET_") || strings.Contains(c.Text, "OTHER_REPO_") {
				t.Fatalf("AuthorizeCandidates(repoTrusted) leaked doc: %+v", c)
			}
		}
		if !gotTexts["nullrepo_closure_canary TRUSTED_WT_ONLY"] || !gotTexts["nullrepo_closure_canary GLOBAL_SHARED"] {
			t.Fatalf("missing expected trusted/global docs: %v", gotTexts)
		}
		for _, tc := range []struct {
			name             string
			repoCtx          *model.RepositoryID
			kind, obj, revID string
		}{
			{"task_payload_atom_unbound", nil, "atom_revision", atomPayRepo.String(), revPayRepo.String()},
			{"wt_disabled_atom_unbound", nil, "atom_revision", atomWtDis.String(), revWtDis.String()},
			{"task_other_atom_cross_repo", &w.repo0, "atom_revision", atomTaskOth.String(), revTaskOth.String()},
			{"wt_other_atom_cross_repo", &w.repo0, "atom_revision", atomWtOth.String(), revWtOth.String()},
			{"task_binding_obj_unbound", nil, "task", tBind, ""},
		} {
			if ok, aErr := auth.AuthorizeObject(ctx, rx, tc.repoCtx, tc.kind, tc.obj, tc.revID, nil); aErr != nil || ok {
				t.Fatalf("AuthorizeObject(%s) must deny: ok=%v err=%v", tc.name, ok, aErr)
			}
		}
		if ok, aErr := auth.AuthorizeObject(ctx, rx, &w.repo0, "atom_revision", atomGlobal.String(), revGlobal.String(), nil); aErr != nil || !ok {
			t.Fatalf("AuthorizeObject(global on repoTrusted) must allow: ok=%v err=%v", ok, aErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx closure assertions: %v", err)
	}
}

type interruptOnDeadlineAuth struct {
	inner            DefaultReadAuthorizer
	interruptPhase1  bool
	interruptPhase3  bool
	waitParentCancel bool
}

func (a *interruptOnDeadlineAuth) BlockedRepositories(
	ctx context.Context, rx *store.ReadTx, repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	if a.interruptPhase1 || a.waitParentCancel {
		<-ctx.Done()
		if err := rx.Conn().Exec(`SELECT 1`); err != nil {
			return nil, err
		}
		return nil, ctx.Err()
	}
	return a.inner.BlockedRepositories(ctx, rx, repoIDs)
}

func (a *interruptOnDeadlineAuth) AuthorizeCandidates(
	ctx context.Context, rx *store.ReadTx, repoCtx *model.RepositoryID, candidates []SearchCandidate,
) ([]SearchCandidate, map[string]struct{}, error) {
	if a.interruptPhase3 {
		<-ctx.Done()
		if err := rx.Conn().Exec(`SELECT 1`); err != nil {
			return nil, nil, err
		}
		return nil, nil, ctx.Err()
	}
	return a.inner.AuthorizeCandidates(ctx, rx, repoCtx, candidates)
}

func (a *interruptOnDeadlineAuth) AuthorizeObject(
	ctx context.Context, rx *store.ReadTx, repoCtx *model.RepositoryID,
	objectKind, objectID, revisionID string, docRepoID *string,
) (bool, error) {
	return a.inner.AuthorizeObject(ctx, rx, repoCtx, objectKind, objectID, revisionID, docRepoID)
}

func TestServiceSearchExpiredInternalDeadlineReturnsPartial(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)
	rStr := repoID.String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(makeSearchDoc(model.NewRevisionID().String(), "atom_revision", "deadline_interrupt_canary payload", &rStr, nil))
		return err
	}); err != nil {
		t.Fatalf("seed deadline doc: %v", err)
	}

	for _, tc := range []struct {
		name string
		auth ReadAuthorizer
	}{
		{"phase1_readCtx_sqlite_interrupt", &interruptOnDeadlineAuth{interruptPhase1: true}},
		{"phase3_r1Ctx_sqlite_interrupt", &interruptOnDeadlineAuth{interruptPhase3: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := (&Service{Store: st, Authorizer: tc.auth}).Search(ctx, SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: rStr, Input: "deadline_interrupt_canary",
				DeadlineOverride: 15 * time.Millisecond,
			})
			if err != nil || res.Status != StatusPartial || res.Completeness != CompletenessPartial ||
				!slices.Contains(res.Warnings, "search_deadline_exhausted") {
				t.Fatalf("expected StatusPartial/search_deadline_exhausted, got res=%+v err=%v", res, err)
			}
		})
	}

	t.Run("parent_ctx_cancel_still_returns_error", func(t *testing.T) {
		pCtx, cancel := context.WithCancel(ctx)
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		svc := &Service{Store: st, Authorizer: &interruptOnDeadlineAuth{waitParentCancel: true}}
		if res, err := svc.Search(pCtx, SearchRequest{
			RequestID: model.NewRequestID().String(), Workspace: rStr, Input: "deadline_interrupt_canary",
			DeadlineOverride: 5 * time.Second,
		}); err == nil {
			t.Fatalf("expected error on explicit parent ctx cancel, got res=%+v", res)
		}
	})
}

func TestLoadAuthorizedBridgeProcedureRevsUnknownScopeFailsClosed(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)
	rStr := repoID.String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, p := range []store.Procedure{
			{
				RevisionID: model.NewRevisionID().String(), ProcedureID: model.NewProcedureID().String(), IsCurrent: true,
				ScopeKind: "global", PublicationState: "active_stable", Title: "g", Summary: "g",
				CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: `{}`,
			},
			{
				RevisionID: model.NewRevisionID().String(), ProcedureID: model.NewProcedureID().String(), IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &rStr, PublicationState: "active_stable", Title: "r", Summary: "r",
				CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertProcedure(p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed procedures: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		unknown := ScopeBoundary{Kind: ScopeBoundaryKind("bogus")}
		allowed, err := loadAuthorizedBridgeProcedureRevs(
			ctx, rx, QueryAnchor{}, &repoID, &unknown, true,
			VitalityOverlaySnapshot{}, SuppressionSnapshot{}, &DefaultReadAuthorizer{},
		)
		if err != nil || len(allowed) != 0 {
			t.Fatalf("unknown ScopeBoundaryKind must fail closed, got allowed=%v err=%v", allowed, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func TestDefaultReadAuthorizerLiveTrustHooks(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	rTrusted, rUntrusted, rUnknown, rDisabled, rMissing :=
		model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID()
	seedRepo(t, st, rTrusted, false, false)
	seedRepo(t, st, rUntrusted, false, false)
	seedRepo(t, st, rUnknown, false, false)
	seedRepo(t, st, rDisabled, true, false)

	var evalCalls []string
	var untrustedCalls []model.RepositoryID
	auth := &DefaultReadAuthorizer{
		LiveTrustEval: func(_ context.Context, locator string) model.TrustState {
			evalCalls = append(evalCalls, locator)
			switch locator {
			case "/tmp/" + rTrusted.String():
				return model.TrustTrusted
			case "/tmp/" + rUntrusted.String():
				return model.TrustUntrusted
			default:
				return model.TrustUnknown
			}
		},
		OnUntrusted: func(rid model.RepositoryID) { untrustedCalls = append(untrustedCalls, rid) },
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		blk, err := auth.BlockedRepositories(ctx, rx, []model.RepositoryID{rTrusted, rUntrusted, rUnknown, rDisabled, rMissing})
		if err != nil {
			return err
		}
		if _, ok := blk[rTrusted]; ok {
			t.Fatalf("trusted repo should not be blocked")
		}
		for _, id := range []model.RepositoryID{rUntrusted, rUnknown, rDisabled, rMissing} {
			if _, ok := blk[id]; !ok {
				t.Fatalf("repo %s should be blocked", id)
			}
		}
		if !slices.Equal(untrustedCalls, []model.RepositoryID{rUntrusted}) || slices.Contains(evalCalls, "/tmp/"+rDisabled.String()) {
			t.Fatalf("live trust hook mismatch: untrusted=%v evalCalls=%v", untrustedCalls, evalCalls)
		}
		noLive, err := (&DefaultReadAuthorizer{}).BlockedRepositories(ctx, rx, []model.RepositoryID{rMissing, rDisabled})
		if err != nil {
			return err
		}
		if _, ok := noLive[rMissing]; ok {
			t.Fatalf("unregistered repo should be allowed when LiveTrustEval is nil")
		}
		if _, ok := noLive[rDisabled]; !ok {
			t.Fatalf("disabled repo must still be blocked when LiveTrustEval is nil")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}
