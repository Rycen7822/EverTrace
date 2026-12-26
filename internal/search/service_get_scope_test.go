package search

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

func seedWorktreeRow(t *testing.T, st *store.Store, wtID model.WorktreeID, repoID model.RepositoryID, lifecycle string) {
	t.Helper()
	err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID.String(),
			Kind:             "main",
			Lifecycle:        lifecycle,
			RecordedAtUS:     1_000,
			PayloadJSON:      `{}`,
		})
	})
	if err != nil {
		t.Fatalf("seedWorktreeRow: %v", err)
	}
}

func seedEditSurfaceRow(
	t *testing.T,
	st *store.Store,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	seq int64,
	surface string,
) model.SourceObservationID {
	t.Helper()
	var d [32]byte
	d[0] = 0x71
	d[31] = byte(seq)
	obsID := model.SourceObservationIDFromDigest(d)
	srcID := model.SourceReceiptIDFromDigest(d)
	repoStr := repoID.String()
	wtStr := wtID.String()
	err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      srcID.String(),
			SourceInstanceID:     "srcinst:get-scope",
			SourceRevision:       "rev-1",
			SourceRecordIdentity: obsID.String(),
			SourceSessionRef:     "sess-get-scope",
			SourceKind:           "codex",
			ObservationRole:      "tool",
			ArchiveMode:          "full",
			SourceSequence:       seq,
			CasRef:               model.CasIDFromDigest(d).String(),
			ProtectedLength:      int64(len(surface)),
			OriginalLength:       int64(len(surface)),
			EventTimeUS:          seq * 1_000,
			RecordedAtUS:         seq * 1_000,
			RepositoryID:         &repoStr,
			WorktreeID:           &wtStr,
			SurfaceText:          &surface,
			ReceiptJSON:          `{}`,
			ObservationJSON:      `{}`,
		})
	})
	if err != nil {
		t.Fatalf("seedEditSurfaceRow: %v", err)
	}
	return obsID
}

// TestServiceGetEnforcesWorktreeRepoScopeAndFailClosedGates verifies BUG-063:
//   - Get(history:<file>) on wt:<wt1> (owned by repo1) NEVER leaks repo0 edits;
//   - Get(history:<file>) on wt:<wt0> resolves wt0 -> repo0 and returns repo0 edits;
//   - Unresolved path workspace or unknown/inactive worktree fails closed with StatusScopeUnresolved;
//   - Disabled, trust-revoked, and purged repositories block both history:<file> and global Get
//     whether addressed by repo:<id> or wt:<id>.
func TestServiceGetEnforcesWorktreeRepoScopeAndFailClosedGates(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 7
	key, err := security.DeviceKeyFromBytes(1, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	repo0 := model.NewRepositoryID()
	wt0 := model.NewWorktreeID()
	repo1 := model.NewRepositoryID()
	wt1 := model.NewWorktreeID()
	repoDisabled := model.NewRepositoryID()
	wtDisabled := model.NewWorktreeID()
	repoRevoked := model.NewRepositoryID()
	wtRevoked := model.NewWorktreeID()
	repoPurged := model.NewRepositoryID()
	wtPurged := model.NewWorktreeID()
	wtRemoved := model.NewWorktreeID()
	wtMissing := model.NewWorktreeID()

	seedRepo(t, st, repo0, false, false)
	seedWorktreeRow(t, st, wt0, repo0, "active")
	seedRepo(t, st, repo1, false, false)
	seedWorktreeRow(t, st, wt1, repo1, "active")
	seedRepo(t, st, repoDisabled, true, false)
	seedWorktreeRow(t, st, wtDisabled, repoDisabled, "active")
	seedRepo(t, st, repoRevoked, false, true)
	seedWorktreeRow(t, st, wtRevoked, repoRevoked, "active")
	seedRepo(t, st, repoPurged, false, false)
	seedWorktreeRow(t, st, wtPurged, repoPurged, "active")
	seedWorktreeRow(t, st, wtRemoved, repo0, "removed")

	// Mark repoPurged in scope_purges (simulating a pending/completed purge tombstone while wtPurged exists).
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:test-purge', 2000, 1, '{}')
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, repoPurged.String())
		return stmt.Exec()
	}); err != nil {
		t.Fatalf("insert scope_purges: %v", err)
	}

	// Seed an edit to internal/app.go in repo0 (and in disabled/revoked/purged repos), ZERO edits in repo1.
	obs0 := seedEditSurfaceRow(t, st, repo0, wt0, 1, "edit_file internal/app.go: repo0 private change")
	_ = seedEditSurfaceRow(t, st, repoDisabled, wtDisabled, 2, "edit_file internal/app.go: disabled repo change")
	_ = seedEditSurfaceRow(t, st, repoRevoked, wtRevoked, 3, "edit_file internal/app.go: revoked repo change")
	_ = seedEditSurfaceRow(t, st, repoPurged, wtPurged, 4, "edit_file internal/app.go: purged repo change")

	// Seed a global atom (RepositoryID == nil) to verify wt:<blocked> still enforces repo gates on Get(ref).
	globalAtomID := model.NewAtomID()
	globalRevID := model.NewRevisionID()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertAtom(store.Atom{
			RevisionID:      globalRevID.String(),
			AtomID:          globalAtomID.String(),
			IsCurrent:       true,
			Kind:            "fact",
			ScopeKind:       "global",
			LifecycleStatus: "active",
			EpistemicStatus: "supported",
			Authority:       "user_explicit",
			Subject:         "policy",
			Predicate:       "requires",
			Text:            "global policy atom",
			CreatedAtUS:     100,
			OccurredAtUS:    100,
			IngestedAtUS:    100,
			PayloadJSON:     `{"text":"global policy atom"}`,
		})
	}); err != nil {
		t.Fatalf("UpsertAtom global: %v", err)
	}

	svc := &Service{Store: st, DeviceKey: key}

	// 1. Get(history:internal/app.go) on wt:<wt1> (repo1) MUST NOT leak repo0 edits (empty anchor or repo0 anchor).
	for _, tc := range []struct {
		name   string
		anchor QueryAnchor
	}{
		{name: "empty_anchor", anchor: QueryAnchor{}},
		{name: "stale_repo0_anchor", anchor: QueryAnchor{RepositoryID: &repo0, WorktreeID: &wt0}},
	} {
		t.Run("wt1_no_cross_repo_leak/"+tc.name, func(t *testing.T) {
			res, err := svc.Get(ctx, GetRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: wt1.String(),
				Input:     "history:internal/app.go",
				Anchor:    tc.anchor,
			})
			if err != nil {
				t.Fatalf("Get(wt1): %v", err)
			}
			if res.Status != StatusNoMatch || len(res.Items) != 0 {
				t.Fatalf("expected StatusNoMatch with 0 items on wt1, got %+v", res)
			}
		})
	}

	// 2. Get(history:internal/app.go) on wt:<wt0> resolves wt0 -> repo0 and returns ONLY repo0's edit.
	resWt0, err := svc.Get(ctx, GetRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: wt0.String(),
		Input:     "history:internal/app.go",
	})
	if err != nil {
		t.Fatalf("Get(wt0): %v", err)
	}
	if resWt0.Status != StatusOk || len(resWt0.Items) != 1 {
		t.Fatalf("expected StatusOk with 1 code_evolution_chain item on wt0, got %+v", resWt0)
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

	// 3. Unresolved path workspace, unknown worktree, and non-active worktree fail closed with StatusScopeUnresolved.
	unresolvedCases := []struct {
		name      string
		workspace string
		input     string
	}{
		{name: "path_history", workspace: "/unresolved/nonexistent/repo", input: "history:internal/app.go"},
		{name: "path_atom", workspace: "/unresolved/nonexistent/repo", input: globalAtomID.String()},
		{name: "missing_wt_history", workspace: wtMissing.String(), input: "history:internal/app.go"},
		{name: "missing_wt_atom", workspace: wtMissing.String(), input: globalAtomID.String()},
		{name: "removed_wt_history", workspace: wtRemoved.String(), input: "history:internal/app.go"},
		{name: "removed_wt_atom", workspace: wtRemoved.String(), input: globalAtomID.String()},
	}
	for _, tc := range unresolvedCases {
		t.Run("unresolved/"+tc.name, func(t *testing.T) {
			res, err := svc.Get(ctx, GetRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: tc.workspace,
				Input:     tc.input,
			})
			if err != nil {
				t.Fatalf("Get(%s): %v", tc.workspace, err)
			}
			if res.Status != StatusScopeUnresolved || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "scope_unresolved") {
				t.Fatalf("expected StatusScopeUnresolved/scope_unresolved, got %+v", res)
			}
		})
	}

	// 4. Disabled, trust-revoked, and purged repos block both history:<file> and global atom Get via repo:<id> and wt:<id>.
	blockedCases := []struct {
		name      string
		workspace string
		input     string
	}{
		{name: "disabled_repo_history", workspace: repoDisabled.String(), input: "history:internal/app.go"},
		{name: "disabled_wt_history", workspace: wtDisabled.String(), input: "history:internal/app.go"},
		{name: "disabled_wt_global_atom", workspace: wtDisabled.String(), input: globalAtomID.String()},
		{name: "revoked_repo_history", workspace: repoRevoked.String(), input: "history:internal/app.go"},
		{name: "revoked_wt_history", workspace: wtRevoked.String(), input: "history:internal/app.go"},
		{name: "revoked_wt_global_atom", workspace: wtRevoked.String(), input: globalAtomID.String()},
		{name: "purged_repo_history", workspace: repoPurged.String(), input: "history:internal/app.go"},
		{name: "purged_wt_history", workspace: wtPurged.String(), input: "history:internal/app.go"},
		{name: "purged_wt_global_atom", workspace: wtPurged.String(), input: globalAtomID.String()},
	}
	for _, tc := range blockedCases {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			res, err := svc.Get(ctx, GetRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: tc.workspace,
				Input:     tc.input,
			})
			if err != nil {
				t.Fatalf("Get(%s): %v", tc.workspace, err)
			}
			if res.Status != StatusNotFound || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "source_read_restricted") {
				t.Fatalf("expected StatusNotFound/source_read_restricted, got %+v", res)
			}
		})
	}
}

// TestServiceGetEnforcesCrossRepoIsolationWhileAllowingGlobal verifies R2-BUG-041 (#924):
//   - A caller bound to repo0 or wt0 MUST NOT retrieve repo1 objects across ALL non-history ref kinds
//     (atom, proc, sdig, ep, obs, src, proposal, coremem, puse, pneg, ws, task, wt-only atom);
//   - Global objects (RepositoryID == nil) remain readable when repo0/wt0 is trusted;
//   - DefaultReadAuthorizer.AuthorizeObject rejects cross-repo docRepoID != repoCtx directly.
func TestServiceGetEnforcesCrossRepoIsolationWhileAllowingGlobal(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	repo0 := model.NewRepositoryID()
	wt0 := model.NewWorktreeID()
	repo1 := model.NewRepositoryID()
	wt1 := model.NewWorktreeID()
	seedRepo(t, st, repo0, false, false)
	seedWorktreeRow(t, st, wt0, repo0, "active")
	seedRepo(t, st, repo1, false, false)
	seedWorktreeRow(t, st, wt1, repo1, "active")

	r0, w0 := repo0.String(), wt0.String()
	r1, w1 := repo1.String(), wt1.String()

	atomR0 := model.NewAtomID()
	atomR1 := model.NewAtomID()
	atomR1Rev := model.NewRevisionID()
	atomWt1Only := model.NewAtomID()
	atomGlobal := model.NewAtomID()
	procR1 := model.NewProcedureID()
	procR1Rev := model.NewRevisionID()
	sdigR1 := "sdig:" + model.NewRevisionID().String()[4:]
	taskR1 := model.NewTaskID()
	wsR1 := model.NewWorkstreamID()
	epR1 := model.NewWorkEpisodeID()
	obsR1 := seedEditSurfaceRow(t, st, repo1, wt1, 11, "edit_file app.go: REPO1_PRIVATE_OBS")
	var srcDigest [32]byte
	srcDigest[0] = 0x71
	srcDigest[31] = 11
	srcR1 := model.SourceReceiptIDFromDigest(srcDigest)
	propR1 := model.NewRevisionProposalID()
	corememR1 := model.NewCoreMembershipID()
	puseR1 := model.NewProcedureUsageID()
	pnegR1 := model.NewProcedureNegativeEvidenceID()

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: model.NewRevisionID().String(), AtomID: atomR0.String(), IsCurrent: true,
			Kind: "fact", ScopeKind: "repository", RepositoryID: &r0, WorktreeID: &w0,
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "r0", Predicate: "val", Text: "REPO0_OWNED_ATOM",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"REPO0_OWNED_ATOM"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomR1Rev.String(), AtomID: atomR1.String(), IsCurrent: true,
			Kind: "fact", ScopeKind: "repository", RepositoryID: &r1, WorktreeID: &w1,
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "r1", Predicate: "val", Text: "REPO1_PRIVATE_ATOM",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"REPO1_PRIVATE_ATOM"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: model.NewRevisionID().String(), AtomID: atomWt1Only.String(), IsCurrent: true,
			Kind: "fact", ScopeKind: "worktree", WorktreeID: &w1,
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "wt1", Predicate: "val", Text: "REPO1_WT_ONLY_ATOM",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"REPO1_WT_ONLY_ATOM"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: model.NewRevisionID().String(), AtomID: atomGlobal.String(), IsCurrent: true,
			Kind: "fact", ScopeKind: "global",
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "glob", Predicate: "val", Text: "GLOBAL_SHARED_ATOM",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"GLOBAL_SHARED_ATOM"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procR1Rev.String(), ProcedureID: procR1.String(), IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &r1, WorktreeID: &w1,
			PublicationState: "active_stable", Title: "REPO1_PROC", Summary: "private",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_PROC"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			TaskID: taskR1.String(), RevisionID: model.NewRevisionID().String(), IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "REPO1_TASK",
			OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_TASK"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			WorkstreamID: wsR1.String(), RevisionID: model.NewRevisionID().String(), IsCurrent: true,
			TaskID: taskR1.String(), RepositoryID: &r1, WorktreeID: &w1, Status: "active",
			PayloadJSON: `{"secret":"REPO1_WS"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: model.NewRevisionID().String(), EpisodeID: epR1.String(), IsCurrent: true,
			TaskID: taskR1.String(), WorkstreamID: wsR1.String(), RepositoryID: &r1, WorktreeID: &w1,
			LifecycleStatus: "open", BoundaryStatus: "stable", SourceWatermark: 1, Actionable: true,
			OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_EP"}`,
		}); err != nil {
			return err
		}
		t1Str := taskR1.String()
		ep1Str := epR1.String()
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigR1, EpisodeID: &ep1Str, Status: "current", TriggerKind: "episode_closed",
			FromWatermark: 1, ToWatermark: 2, RepositoryID: &r1, WorktreeID: &w1, TaskID: &t1Str,
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_SDIG"}`,
		}); err != nil {
			return err
		}
		skRepo := "repository"
		a1Str := atomR1.String()
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: model.NewRevisionID().String(), ProposalID: propR1.String(), IsCurrent: true,
			TargetKind: "atom", TargetID: &a1Str, Operation: "create", Status: "pending", CreatedBy: "agent",
			ScopeKind: &skRepo, RepositoryID: &r1, WorktreeID: &w1, TaskID: &t1Str,
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"secret":"REPO1_PROP"}`,
		}); err != nil {
			return err
		}
		scRev := model.NewRevisionID().String()
		validState := "valid"
		if err := tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: scRev, SuccessorRef: atomR1Rev.String(),
			ValidationState: &validState, ContractJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: corememR1.String(),
			IsCurrent: true, ScopeKind: "repository", RepositoryID: &r1, AtomRevisionID: atomR1Rev.String(),
			SupportContractRef: scRev, Active: true, OccurredAtUS: 100, IngestedAtUS: 100,
			PayloadJSON: `{"secret":"REPO1_COREMEM"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID: model.NewRevisionID().String(), ProcedureUsageID: puseR1.String(),
			ProcedureRevisionID: procR1Rev.String(), IsCurrent: true, TaskID: taskR1.String(),
			WorkstreamID: wsR1.String(), RepositoryID: &r1, WorktreeID: &w1, OutcomeSupported: "unknown",
			PayloadJSON: `{"secret":"REPO1_PUSE"}`,
		}); err != nil {
			return err
		}
		return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID: pnegR1.String(), ProcedureRevisionID: procR1Rev.String(),
			TaskID: taskR1.String(), RepositoryID: &r1, WorktreeID: &w1, Level: "suspected_harm",
			ReviewStatus: "pending", PayloadJSON: `{"secret":"REPO1_PNEG"}`,
		})
	})
	if err != nil {
		t.Fatalf("seed cross-repo get fixture: %v", err)
	}

	svc := &Service{Store: st}
	repo1Refs := []struct {
		name string
		ref  string
	}{
		{"atom_id", atomR1.String()},
		{"atom_rev", atomR1Rev.String()},
		{"atom_wt_only", atomWt1Only.String()},
		{"proc", procR1.String()},
		{"sdig", sdigR1},
		{"ep", epR1.String()},
		{"obs", obsR1.String()},
		{"src", srcR1.String()},
		{"proposal", propR1.String()},
		{"coremem", corememR1.String()},
		{"puse", puseR1.String()},
		{"pneg", pnegR1.String()},
		{"ws", wsR1.String()},
		{"task", taskR1.String()},
	}

	for _, ws := range []struct {
		label string
		val   string
	}{
		{"repo0", repo0.String()},
		{"wt0", wt0.String()},
	} {
		for _, tc := range repo1Refs {
			t.Run(ws.label+"/deny_repo1/"+tc.name, func(t *testing.T) {
				res, err := svc.Get(ctx, GetRequest{
					RequestID: model.NewRequestID().String(),
					Workspace: ws.val,
					Input:     tc.ref,
				})
				if err != nil {
					t.Fatalf("Get(%s, %s): %v", ws.label, tc.ref, err)
				}
				if res.Status != StatusNotFound || len(res.Items) != 0 ||
					!slices.Contains(res.Warnings, "source_read_restricted") {
					t.Fatalf("cross-repo Get leaked %s from %s: got %+v", tc.name, ws.label, res)
				}
			})
		}

		// Same-repo and global objects MUST stay readable.
		for _, allowedRef := range []string{atomR0.String(), atomGlobal.String()} {
			t.Run(ws.label+"/allow/"+allowedRef[:8], func(t *testing.T) {
				res, err := svc.Get(ctx, GetRequest{
					RequestID: model.NewRequestID().String(),
					Workspace: ws.val,
					Input:     allowedRef,
				})
				if err != nil {
					t.Fatalf("Get(%s, %s): %v", ws.label, allowedRef, err)
				}
				if res.Status != StatusOk || len(res.Items) == 0 {
					t.Fatalf("expected StatusOk for %s from %s, got %+v", allowedRef, ws.label, res)
				}
			})
		}
	}

	// Direct DefaultReadAuthorizer.AuthorizeObject check.
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		auth := &DefaultReadAuthorizer{}
		okCross, err := auth.AuthorizeObject(ctx, rx, &repo0, "atom_revision", atomR1.String(), atomR1Rev.String(), &r1)
		if err != nil || okCross {
			t.Fatalf("DefaultReadAuthorizer.AuthorizeObject must deny cross-repo: ok=%v err=%v", okCross, err)
		}
		okGlobal, err := auth.AuthorizeObject(ctx, rx, &repo0, "atom_revision", atomGlobal.String(), "", nil)
		if err != nil || !okGlobal {
			t.Fatalf("DefaultReadAuthorizer.AuthorizeObject must allow global on trusted repo: ok=%v err=%v", okGlobal, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}
