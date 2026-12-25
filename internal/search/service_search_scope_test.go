package search

import (
	"context"
	"slices"
	"strings"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/store"
)

// TestServiceSearchFilterScopeContainmentAndBlockedRepoGate verifies R2-BUG-035 (#913):
//   - `; filter scope=repo:<other>` or `wt:<other>` NEVER escapes or widens past a bound workspace;
//   - `; filter scope=wt:<sameRepoWt>` validly narrows inside a bound repository;
//   - a disabled, trust-revoked, or purged workspace NEVER bypasses StatusUntrusted via
//     `; filter scope=repo:<trusted>` or `wt:<trusted>`;
//   - `; filter scope=wt:<blockedWt>` resolves its owning repository for BlockedRepositories;
//   - `; filter scope=task:<otherRepoTask>` cannot escape a bound repository workspace.
func TestServiceSearchFilterScopeContainmentAndBlockedRepoGate(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	repo0 := model.NewRepositoryID()
	wt0a := model.NewWorktreeID()
	wt0b := model.NewWorktreeID()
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
	task0 := model.NewTaskID()
	task1 := model.NewTaskID()

	seedRepo(t, st, repo0, false, false)
	seedWorktreeRow(t, st, wt0a, repo0, "active")
	seedWorktreeRow(t, st, wt0b, repo0, "active")
	seedWorktreeRow(t, st, wtRemoved, repo0, "removed")
	seedRepo(t, st, repo1, false, false)
	seedWorktreeRow(t, st, wt1, repo1, "active")
	seedRepo(t, st, repoDisabled, true, false)
	seedWorktreeRow(t, st, wtDisabled, repoDisabled, "active")
	seedRepo(t, st, repoRevoked, false, true)
	seedWorktreeRow(t, st, wtRevoked, repoRevoked, "active")
	seedRepo(t, st, repoPurged, false, false)
	seedWorktreeRow(t, st, wtPurged, repoPurged, "active")

	r0, r1 := repo0.String(), repo1.String()
	w0a, w0b, w1 := wt0a.String(), wt0b.String(), wt1.String()
	t0, t1 := task0.String(), task1.String()
	rDis, wDis := repoDisabled.String(), wtDisabled.String()

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, pErr := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:test-scope-purge', 2000, 1, '{}')
		`)
		if pErr != nil {
			return pErr
		}
		defer stmt.Close()
		stmt.BindText(1, repoPurged.String())
		if eErr := stmt.Exec(); eErr != nil {
			return eErr
		}

		// Seed workstreams linking task0 -> repo0/wt0a and task1 -> repo1/wt1.
		for _, ws := range []store.Workstream{
			{
				WorkstreamID: model.NewWorkstreamID().String(),
				RevisionID:   model.NewRevisionID().String(),
				IsCurrent:    true,
				TaskID:       t0,
				RepositoryID: &r0,
				WorktreeID:   &w0a,
				Status:       "active",
				PayloadJSON:  `{}`,
			},
			{
				WorkstreamID: model.NewWorkstreamID().String(),
				RevisionID:   model.NewRevisionID().String(),
				IsCurrent:    true,
				TaskID:       t1,
				RepositoryID: &r1,
				WorktreeID:   &w1,
				Status:       "active",
				PayloadJSON:  `{}`,
			},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return err
			}
		}

		doc0a := makeSearchDoc(model.NewRevisionID().String(), "atom_revision",
			"scope_canary REPO0_WT0A_ATOM", &r0, &t0)
		doc0a.WorktreeID = &w0a
		doc0b := makeSearchDoc(model.NewRevisionID().String(), "atom_revision",
			"scope_canary REPO0_WT0B_ATOM", &r0, nil)
		doc0b.WorktreeID = &w0b
		doc1 := makeSearchDoc(model.NewRevisionID().String(), "atom_revision",
			"scope_canary REPO1_CONFIDENTIAL_ATOM", &r1, &t1)
		doc1.WorktreeID = &w1
		docDis := makeSearchDoc(model.NewRevisionID().String(), "atom_revision",
			"scope_canary DISABLED_REPO_ATOM", &rDis, nil)
		docDis.WorktreeID = &wDis

		for _, d := range []store.SearchDoc{doc0a, doc0b, doc1, docDis} {
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed scope escape fixture: %v", err)
	}

	svc := &Service{Store: st}

	// 1. Cross-repo and cross-worktree escapes/widenings MUST fail closed with StatusInvalidInput.
	escapeCases := []struct {
		name      string
		workspace string
		anchor    QueryAnchor
		input     string
	}{
		{
			name:      "repo0_escape_to_repo1",
			workspace: repo0.String(),
			input:     "scope_canary; filter scope=" + repo1.String(),
		},
		{
			name:      "repo0_escape_to_wt1",
			workspace: repo0.String(),
			input:     "scope_canary; filter scope=" + wt1.String(),
		},
		{
			name:      "repo0_escape_to_task1",
			workspace: repo0.String(),
			input:     "scope_canary; filter scope=" + task1.String(),
		},
		{
			name:      "repo0_escape_to_missing_wt",
			workspace: repo0.String(),
			input:     "scope_canary; filter scope=" + wtMissing.String(),
		},
		{
			name:      "repo0_escape_to_removed_wt",
			workspace: repo0.String(),
			input:     "scope_canary; filter scope=" + wtRemoved.String(),
		},
		{
			name:      "wt0a_widen_to_repo0",
			workspace: wt0a.String(),
			input:     "scope_canary; filter scope=" + repo0.String(),
		},
		{
			name:      "wt0a_escape_to_sibling_wt0b",
			workspace: wt0a.String(),
			input:     "scope_canary; filter scope=" + wt0b.String(),
		},
		{
			name:      "wt0a_escape_to_repo1",
			workspace: wt0a.String(),
			input:     "scope_canary; filter scope=" + repo1.String(),
		},
		{
			name:      "active_bound_repo0_escape_to_repo1",
			workspace: "@active",
			anchor:    QueryAnchor{Strength: BindingExactClaim, RepositoryID: &repo0},
			input:     "scope_canary; filter scope=" + repo1.String(),
		},
		{
			name:      "active_bound_repo0_escape_to_wt1",
			workspace: "@active",
			anchor:    QueryAnchor{Strength: BindingExactClaim, RepositoryID: &repo0},
			input:     "scope_canary; filter scope=" + wt1.String(),
		},
	}
	for _, tc := range escapeCases {
		t.Run("reject_escape/"+tc.name, func(t *testing.T) {
			res, err := svc.Search(ctx, SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: tc.workspace,
				Anchor:    tc.anchor,
				Input:     tc.input,
			})
			if err != nil {
				t.Fatalf("Search err: %v", err)
			}
			if res.Status != StatusInvalidInput || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "invalid_search_filter") {
				t.Fatalf("expected StatusInvalidInput/invalid_search_filter with 0 items, got %+v", res)
			}
		})
	}

	// 2. Blocked workspaces MUST return StatusUntrusted even when `; filter scope=` names a trusted repo/wt.
	blockedCases := []struct {
		name      string
		workspace string
		input     string
	}{
		{
			name:      "disabled_repo_filter_trusted_repo",
			workspace: repoDisabled.String(),
			input:     "scope_canary; filter scope=" + repo0.String(),
		},
		{
			name:      "disabled_repo_filter_trusted_wt",
			workspace: repoDisabled.String(),
			input:     "scope_canary; filter scope=" + wt0a.String(),
		},
		{
			name:      "revoked_repo_filter_trusted_repo",
			workspace: repoRevoked.String(),
			input:     "scope_canary; filter scope=" + repo0.String(),
		},
		{
			name:      "purged_repo_filter_trusted_repo",
			workspace: repoPurged.String(),
			input:     "scope_canary; filter scope=" + repo0.String(),
		},
		{
			name:      "disabled_wt_filter_trusted_repo",
			workspace: wtDisabled.String(),
			input:     "scope_canary; filter scope=" + repo0.String(),
		},
		{
			name:      "revoked_wt_filter_trusted_wt",
			workspace: wtRevoked.String(),
			input:     "scope_canary; filter scope=" + wt0a.String(),
		},
		{
			name:      "purged_wt_filter_trusted_repo",
			workspace: wtPurged.String(),
			input:     "scope_canary; filter scope=" + repo0.String(),
		},
		{
			name:      "unbound_active_filter_disabled_wt",
			workspace: "@active",
			input:     "scope_canary; filter scope=" + wtDisabled.String(),
		},
		{
			name:      "unbound_active_filter_disabled_repo",
			workspace: "@active",
			input:     "scope_canary; filter scope=" + repoDisabled.String(),
		},
	}
	for _, tc := range blockedCases {
		t.Run("blocked_gate/"+tc.name, func(t *testing.T) {
			res, err := svc.Search(ctx, SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: tc.workspace,
				Input:     tc.input,
			})
			if err != nil {
				t.Fatalf("Search err: %v", err)
			}
			if res.Status != StatusUntrusted || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "repository_read_restricted") {
				t.Fatalf("expected StatusUntrusted/repository_read_restricted with 0 items, got %+v", res)
			}
		})
	}

	// 3. Valid in-workspace narrowing MUST continue to work and return ONLY in-scope items.
	t.Run("valid_narrowing/repo0_to_wt0a", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repo0.String(),
			Input:     "scope_canary; filter scope=" + wt0a.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != StatusOk || len(res.Items) != 1 ||
			!strings.Contains(res.Items[0].Text, "REPO0_WT0A_ATOM") {
			t.Fatalf("expected only REPO0_WT0A_ATOM, got %+v", res)
		}
	})
	t.Run("valid_narrowing/repo0_same_repo", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repo0.String(),
			Input:     "scope_canary; filter scope=" + repo0.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != StatusOk || len(res.Items) != 2 {
			t.Fatalf("expected 2 repo0 items, got %+v", res)
		}
		for _, it := range res.Items {
			if strings.Contains(it.Text, "REPO1_") {
				t.Fatalf("repo1 leaked into repo0 search: %+v", it)
			}
		}
	})
	t.Run("valid_narrowing/repo0_to_task0", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repo0.String(),
			Input:     "scope_canary; filter scope=" + task0.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != StatusOk || len(res.Items) != 1 ||
			!strings.Contains(res.Items[0].Text, "REPO0_WT0A_ATOM") {
			t.Fatalf("expected only task0/repo0 item, got %+v", res)
		}
	})
	t.Run("valid_narrowing/wt0a_same_wt", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: wt0a.String(),
			Input:     "scope_canary; filter scope=" + wt0a.String(),
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if res.Status != StatusOk || len(res.Items) != 1 ||
			!strings.Contains(res.Items[0].Text, "REPO0_WT0A_ATOM") {
			t.Fatalf("expected only wt0a item, got %+v", res)
		}
	})

	// 4. Unknown or removed worktree workspace fails closed with StatusScopeUnresolved.
	for _, ws := range []string{wtMissing.String(), wtRemoved.String()} {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: ws,
			Input:     "scope_canary",
		})
		if err != nil {
			t.Fatalf("Search(%s) err: %v", ws, err)
		}
		if res.Status != StatusScopeUnresolved || len(res.Items) != 0 ||
			!slices.Contains(res.Warnings, "scope_unresolved") {
			t.Fatalf("expected StatusScopeUnresolved for %s, got %+v", ws, res)
		}
	}
}
