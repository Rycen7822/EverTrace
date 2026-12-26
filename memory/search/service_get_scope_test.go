package search

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"evertrace/core/model"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

func TestServiceGetEnforcesWorktreeRepoScopeAndFailClosedGates(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	w := newScopeWorld(t, st)

	obs0 := seedEditSurfaceRow(t, st, w.repo0, w.wt0a, 1, "edit_file internal/app.go: repo0 private change")
	_ = seedEditSurfaceRow(t, st, w.repoDisabled, w.wtDisabled, 2, "edit_file internal/app.go: disabled repo change")
	_ = seedEditSurfaceRow(t, st, w.repoRevoked, w.wtRevoked, 3, "edit_file internal/app.go: revoked repo change")
	_ = seedEditSurfaceRow(t, st, w.repoPurged, w.wtPurged, 4, "edit_file internal/app.go: purged repo change")

	globalAtomID := model.NewAtomID()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return seedAtomRow(tx, globalAtomID.String(), model.NewRevisionID().String(), "global", nil, nil, nil, "policy", "global policy atom")
	}); err != nil {
		t.Fatalf("UpsertAtom global: %v", err)
	}

	svc := &Service{Store: st, DeviceKey: mustTestDeviceKey(t, 7)}

	for _, tc := range []struct {
		name   string
		anchor QueryAnchor
	}{
		{"empty_anchor", QueryAnchor{}},
		{"stale_repo0_anchor", QueryAnchor{RepositoryID: &w.repo0, WorktreeID: &w.wt0a}},
	} {
		t.Run("wt1_no_cross_repo_leak/"+tc.name, func(t *testing.T) {
			res, err := svc.Get(ctx, GetRequest{
				RequestID: model.NewRequestID().String(), Workspace: w.wt1.String(),
				Input: "history:internal/app.go", Anchor: tc.anchor,
			})
			if err != nil || res.Status != StatusNoMatch || len(res.Items) != 0 {
				t.Fatalf("expected StatusNoMatch with 0 items on wt1, got res=%+v err=%v", res, err)
			}
		})
	}

	resWt0, err := svc.Get(ctx, GetRequest{
		RequestID: model.NewRequestID().String(), Workspace: w.wt0a.String(), Input: "history:internal/app.go",
	})
	if err != nil || resWt0.Status != StatusOk || len(resWt0.Items) != 1 {
		t.Fatalf("expected StatusOk with 1 code_evolution_chain item on wt0, got res=%+v err=%v", resWt0, err)
	}
	var chain struct {
		StepCount int                 `json:"step_count"`
		Steps     []CodeEvolutionStep `json:"steps"`
	}
	if err := json.Unmarshal([]byte(resWt0.Items[0].Text), &chain); err != nil {
		t.Fatalf("unmarshal chain: %v", err)
	}
	if chain.StepCount != 1 || len(chain.Steps) != 1 || chain.Steps[0].ObsRef != obs0.String() {
		t.Fatalf("expected only repo0 step %s, got %+v", obs0, chain)
	}

	assertDenied := func(t *testing.T, ws, input string, wantStatus ServiceStatus, wantWarn string) {
		t.Helper()
		res, err := svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: ws, Input: input})
		if err != nil || res.Status != wantStatus || len(res.Items) != 0 || !slices.Contains(res.Warnings, wantWarn) {
			t.Fatalf("Get(%s, %s) = %+v (err=%v), want status=%s warn=%s", ws, input, res, err, wantStatus, wantWarn)
		}
	}

	for _, tc := range []struct{ name, ws, input string }{
		{"path_history", "/unresolved/nonexistent/repo", "history:internal/app.go"},
		{"path_atom", "/unresolved/nonexistent/repo", globalAtomID.String()},
		{"missing_wt_history", w.wtMissing.String(), "history:internal/app.go"},
		{"missing_wt_atom", w.wtMissing.String(), globalAtomID.String()},
		{"removed_wt_history", w.wtRemoved.String(), "history:internal/app.go"},
		{"removed_wt_atom", w.wtRemoved.String(), globalAtomID.String()},
	} {
		t.Run("unresolved/"+tc.name, func(t *testing.T) {
			assertDenied(t, tc.ws, tc.input, StatusScopeUnresolved, "scope_unresolved")
		})
	}

	for _, tc := range []struct{ name, ws, input string }{
		{"disabled_repo_history", w.repoDisabled.String(), "history:internal/app.go"},
		{"disabled_wt_history", w.wtDisabled.String(), "history:internal/app.go"},
		{"disabled_wt_global_atom", w.wtDisabled.String(), globalAtomID.String()},
		{"revoked_repo_history", w.repoRevoked.String(), "history:internal/app.go"},
		{"revoked_wt_history", w.wtRevoked.String(), "history:internal/app.go"},
		{"revoked_wt_global_atom", w.wtRevoked.String(), globalAtomID.String()},
		{"purged_repo_history", w.repoPurged.String(), "history:internal/app.go"},
		{"purged_wt_history", w.wtPurged.String(), "history:internal/app.go"},
		{"purged_wt_global_atom", w.wtPurged.String(), globalAtomID.String()},
	} {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			assertDenied(t, tc.ws, tc.input, StatusNotFound, "source_read_restricted")
		})
	}
}

func TestServiceGetEnforcesCrossRepoIsolationWhileAllowingGlobal(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	repo0, wt0 := model.NewRepositoryID(), model.NewWorktreeID()
	repo1, wt1 := model.NewRepositoryID(), model.NewWorktreeID()
	seedRepo(t, st, repo0, false, false)
	seedWorktreeRow(t, st, wt0, repo0, "active")
	seedRepo(t, st, repo1, false, false)
	seedWorktreeRow(t, st, wt1, repo1, "active")
	r0, w0, r1, w1 := repo0.String(), wt0.String(), repo1.String(), wt1.String()

	atomR0, atomR1, atomR1Rev := model.NewAtomID(), model.NewAtomID(), model.NewRevisionID()
	atomWt1Only, atomGlobal := model.NewAtomID(), model.NewAtomID()
	procR1, procR1Rev := model.NewProcedureID(), model.NewRevisionID()
	sdigR1 := "sdig:" + model.NewRevisionID().String()[4:]
	taskR1, wsR1, epR1 := model.NewTaskID(), model.NewWorkstreamID(), model.NewWorkEpisodeID()
	obsR1 := seedEditSurfaceRow(t, st, repo1, wt1, 11, "edit_file app.go: REPO1_PRIVATE_OBS")
	var srcDigest [32]byte
	srcDigest[0], srcDigest[31] = 0x71, 11
	srcR1 := model.SourceReceiptIDFromDigest(srcDigest)
	propR1, corememR1 := model.NewRevisionProposalID(), model.NewCoreMembershipID()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		t1Str, ep1Str, a1Str := taskR1.String(), epR1.String(), atomR1.String()
		scRev := model.NewRevisionID().String()
		for _, err := range []error{
			seedAtomRow(tx, atomR0.String(), model.NewRevisionID().String(), "repository", &r0, &w0, nil, "r0", "REPO0_OWNED_ATOM"),
			seedAtomRow(tx, a1Str, atomR1Rev.String(), "repository", &r1, &w1, nil, "r1", "REPO1_PRIVATE_ATOM"),
			seedAtomRow(tx, atomWt1Only.String(), model.NewRevisionID().String(), "worktree", nil, &w1, nil, "wt1", "REPO1_WT_ONLY_ATOM"),
			seedAtomRow(tx, atomGlobal.String(), model.NewRevisionID().String(), "global", nil, nil, nil, "glob", "GLOBAL_SHARED_ATOM"),
			tx.UpsertProcedure(store.Procedure{
				RevisionID: procR1Rev.String(), ProcedureID: procR1.String(), IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &r1, WorktreeID: &w1,
				PublicationState: "active_stable", Title: "REPO1_PROC", Summary: "private",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_PROC"}`,
			}),
			tx.UpsertTask(store.Task{
				TaskID: t1Str, RevisionID: model.NewRevisionID().String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "REPO1_TASK",
				OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_TASK"}`,
			}),
			tx.UpsertWorkstream(store.Workstream{
				WorkstreamID: wsR1.String(), RevisionID: model.NewRevisionID().String(), IsCurrent: true,
				TaskID: t1Str, RepositoryID: &r1, WorktreeID: &w1, Status: "active", PayloadJSON: `{"secret":"REPO1_WS"}`,
			}),
			tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: model.NewRevisionID().String(), EpisodeID: ep1Str, IsCurrent: true,
				TaskID: t1Str, WorkstreamID: wsR1.String(), RepositoryID: &r1, WorktreeID: &w1,
				LifecycleStatus: "open", BoundaryStatus: "stable", SourceWatermark: 1, Actionable: true,
				OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_EP"}`,
			}),
			tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: sdigR1, EpisodeID: &ep1Str, Status: "current", TriggerKind: "episode_closed",
				FromWatermark: 1, ToWatermark: 2, RepositoryID: &r1, WorktreeID: &w1, TaskID: &t1Str,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_SDIG"}`,
			}),
			tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: model.NewRevisionID().String(), ProposalID: propR1.String(), IsCurrent: true,
				TargetKind: "atom", TargetID: &a1Str, Operation: "create", Status: "pending", CreatedBy: "agent",
				ScopeKind: memtest.StrPtr("repository"), RepositoryID: &r1, WorktreeID: &w1, TaskID: &t1Str,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_PROP"}`,
			}),
			tx.UpsertSupportContract(store.SupportContract{
				SupportContractRevisionID: scRev, SuccessorRef: atomR1Rev.String(),
				ValidationState: memtest.StrPtr("valid"), ContractJSON: `{}`,
			}),
			tx.UpsertCoreMembership(store.CoreMembership{
				MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: corememR1.String(),
				IsCurrent: true, ScopeKind: "repository", RepositoryID: &r1, AtomRevisionID: atomR1Rev.String(),
				SupportContractRef: scRev, Active: true, OccurredAtUS: 100, IngestedAtUS: 100,
				PayloadJSON: `{"secret":"REPO1_COREMEM"}`,
			}),
		} {
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed cross-repo get fixture: %v", err)
	}

	svc := &Service{Store: st}
	repo1Refs := []struct{ name, ref string }{
		{"atom_id", atomR1.String()}, {"atom_rev", atomR1Rev.String()}, {"atom_wt_only", atomWt1Only.String()},
		{"proc", procR1.String()}, {"sdig", sdigR1}, {"ep", epR1.String()}, {"obs", obsR1.String()},
		{"src", srcR1.String()}, {"proposal", propR1.String()}, {"coremem", corememR1.String()},
		{"ws", wsR1.String()}, {"task", taskR1.String()},
	}

	for _, ws := range []struct{ label, val string }{{"repo0", r0}, {"wt0", w0}} {
		for _, tc := range repo1Refs {
			t.Run(ws.label+"/deny_repo1/"+tc.name, func(t *testing.T) {
				res, err := svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: ws.val, Input: tc.ref})
				if err != nil || res.Status != StatusNotFound || len(res.Items) != 0 ||
					!slices.Contains(res.Warnings, "source_read_restricted") {
					t.Fatalf("cross-repo Get leaked %s from %s: got %+v err=%v", tc.name, ws.label, res, err)
				}
			})
		}
		for _, allowedRef := range []string{atomR0.String(), atomGlobal.String()} {
			t.Run(ws.label+"/allow/"+allowedRef[:8], func(t *testing.T) {
				res, err := svc.Get(ctx, GetRequest{RequestID: model.NewRequestID().String(), Workspace: ws.val, Input: allowedRef})
				if err != nil || res.Status != StatusOk || len(res.Items) == 0 {
					t.Fatalf("expected StatusOk for %s from %s, got %+v err=%v", allowedRef, ws.label, res, err)
				}
			})
		}
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		auth := &DefaultReadAuthorizer{}
		if ok, err := auth.AuthorizeObject(ctx, rx, &repo0, "atom_revision", atomR1.String(), atomR1Rev.String(), &r1); err != nil || ok {
			t.Fatalf("DefaultReadAuthorizer.AuthorizeObject must deny cross-repo: ok=%v err=%v", ok, err)
		}
		if ok, err := auth.AuthorizeObject(ctx, rx, &repo0, "atom_revision", atomGlobal.String(), "", nil); err != nil || !ok {
			t.Fatalf("DefaultReadAuthorizer.AuthorizeObject must allow global on trusted repo: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}
