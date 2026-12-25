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
