package search

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"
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

// TestServiceSearchDigestBridgeSkipsDormantAndSkipsWeakHits verifies that even when
// a custom ProcedureRouter ignores authRevs, Service.Search filters dormant procedures
// out of digest bridging and NEVER calls RecordWeakHits on them (R2-BUG-049 / #960).
func TestServiceSearchDigestBridgeSkipsDormantAndSkipsWeakHits(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)

	rStr := repoID.String()
	sdigID := "sdig:" + model.NewRevisionID().String()[4:]
	procDormant := model.NewProcedureID()
	revDormant := model.NewRevisionID()

	draft := model.ProcedureDraft{
		Scope:              model.RepositoryScope(repoID),
		Title:              "Dormant Bridged Proc",
		Summary:            "Should never leak or get weak hits",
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
		EvidenceRefs: codec.NonNilSlice[string]{sdigID},
	}
	revObj := model.ProcedureRevision{
		ProcedureID: procDormant, RevisionID: revDormant, RevisionGeneration: 1,
		Draft: draft, SourceWatermark: 1, CreatedAtUS: 1_000,
	}
	procJSON, _ := json.Marshal(revObj)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID, Status: "current", TriggerKind: "episode_closed",
			FromWatermark: 1, ToWatermark: 2, RepositoryID: &rStr,
			CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		sdDoc := makeSearchDoc(sdigID, "semantic_digest", "dormant_bridge_canary digest", &rStr, nil)
		sdDoc.SourceRef = strPtr(sdigID)
		if _, err := tx.UpsertSearchDoc(sdDoc); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: revDormant.String(), ProcedureID: procDormant.String(), IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &rStr, PublicationState: "active_stable",
			Title: draft.Title, Summary: draft.Summary,
			CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: string(procJSON),
		})
	}); err != nil {
		t.Fatalf("seed dormant bridge fixture: %v", err)
	}

	vit := &staticVitality{
		snap: VitalityOverlaySnapshot{
			DormantIDs: map[string]struct{}{procDormant.String(): {}},
		},
	}
	// Stub router aggressively returns revDormant ignoring authRevs!
	router := &stubProcedureRouter{
		bridged:   []string{revDormant.String()},
		untracked: []model.ProcedureRevision{revObj},
	}
	svc := &Service{
		Store:            st,
		Vitality:         vit,
		VitalityRecorder: vit,
		ProcedureRouter:  router,
	}

	res, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "dormant_bridge_canary",
	})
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

// TestServiceSearchPastInjectedClockDoesNotFalseTimeout verifies #980:
// an injected Clock lagging wall time (e.g. FakeClock under -race) MUST NOT
// cause context.WithTimeout to expire immediately with search_deadline_exhausted.
func TestServiceSearchPastInjectedClockDoesNotFalseTimeout(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)

	rStr := repoID.String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		doc := makeSearchDoc(model.NewRevisionID().String(), "atom_revision",
			"past_clock_canary retrieval check", &rStr, nil)
		_, err := tx.UpsertSearchDoc(doc)
		return err
	}); err != nil {
		t.Fatalf("seed past clock doc: %v", err)
	}

	svc := &Service{
		Store: st,
		Clock: fixedPastClock{t: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	res, err := svc.Search(ctx, SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoID.String(),
		Input:     "past_clock_canary",
	})
	if err != nil {
		t.Fatalf("Search err: %v", err)
	}
	if res.Status != StatusOk || len(res.Items) != 1 {
		t.Fatalf("expected StatusOk with 1 item despite past injected clock, got %+v", res)
	}
}

// TestServiceSearchNullRepoTaskAndWorktreeClosure verifies R2-BUG-054 (#993):
//   - search_docs rows with repository_id IS NULL and task_id or worktree_id are
//     gated by controlling repository closure across worktrees, workstreams,
//     work_episodes, work_attempts, work_bindings, and tasks.payload_json.scope_memberships;
//   - anchor {TaskID: &taskDisabled} is rejected with StatusUntrusted even when
//     anchor.RepositoryID == nil;
//   - cross-repo worktree-only and task-only rows are isolated from another bound repo.
func TestServiceSearchNullRepoTaskAndWorktreeClosure(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	repoTrusted := model.NewRepositoryID()
	wtTrusted := model.NewWorktreeID()
	repoOther := model.NewRepositoryID()
	wtOther := model.NewWorktreeID()
	repoDisabled := model.NewRepositoryID()
	wtDisabled := model.NewWorktreeID()
	repoRevoked := model.NewRepositoryID()
	wtRevoked := model.NewWorktreeID()
	repoPurged := model.NewRepositoryID()
	wtPurged := model.NewWorktreeID()

	seedRepo(t, st, repoTrusted, false, false)
	seedWorktreeRow(t, st, wtTrusted, repoTrusted, "active")
	seedRepo(t, st, repoOther, false, false)
	seedWorktreeRow(t, st, wtOther, repoOther, "active")
	seedRepo(t, st, repoDisabled, true, false)
	seedWorktreeRow(t, st, wtDisabled, repoDisabled, "active")
	seedRepo(t, st, repoRevoked, false, true)
	seedWorktreeRow(t, st, wtRevoked, repoRevoked, "active")
	seedRepo(t, st, repoPurged, false, false)
	seedWorktreeRow(t, st, wtPurged, repoPurged, "active")

	taskPayloadRepo := model.NewTaskID()
	taskPayloadWt := model.NewTaskID()
	taskWorkstream := model.NewTaskID()
	taskEpisode := model.NewTaskID()
	taskAttempt := model.NewTaskID()
	taskBinding := model.NewTaskID()
	taskMixed := model.NewTaskID()
	taskOther := model.NewTaskID()

	rDis, rRev, rPrg := repoDisabled.String(), repoRevoked.String(), repoPurged.String()
	rTr, rOth := repoTrusted.String(), repoOther.String()
	wDis, wRev, wPrg := wtDisabled.String(), wtRevoked.String(), wtPurged.String()
	wTr, wOth := wtTrusted.String(), wtOther.String()

	atomPayloadRepo := model.NewAtomID()
	revPayloadRepo := model.NewRevisionID()
	atomAttempt := model.NewAtomID()
	revAttempt := model.NewRevisionID()
	atomWtDis := model.NewAtomID()
	revWtDis := model.NewRevisionID()
	atomWtOth := model.NewAtomID()
	revWtOth := model.NewRevisionID()
	atomTaskOth := model.NewAtomID()
	revTaskOth := model.NewRevisionID()
	atomGlobal := model.NewAtomID()
	revGlobal := model.NewRevisionID()

	type docEntry struct {
		label  string
		candID string
		srcRef string
		wtID   *string
		taskID *string
		text   string
	}
	tPayloadRepo := taskPayloadRepo.String()
	tPayloadWt := taskPayloadWt.String()
	tWorkstream := taskWorkstream.String()
	tEpisode := taskEpisode.String()
	tAttempt := taskAttempt.String()
	tBinding := taskBinding.String()
	tMixed := taskMixed.String()
	tOther := taskOther.String()

	docs := []docEntry{
		{"task_payload_repo", revPayloadRepo.String(), atomPayloadRepo.String(), nil, &tPayloadRepo,
			"nullrepo_closure_canary SECRET_TASK_PAYLOAD_REPO"},
		{"task_payload_wt", model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tPayloadWt,
			"nullrepo_closure_canary SECRET_TASK_PAYLOAD_WT"},
		{"task_workstream", model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tWorkstream,
			"nullrepo_closure_canary SECRET_TASK_WORKSTREAM"},
		{"task_episode", model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tEpisode,
			"nullrepo_closure_canary SECRET_TASK_EPISODE"},
		{"task_attempt", revAttempt.String(), atomAttempt.String(), nil, &tAttempt,
			"nullrepo_closure_canary SECRET_TASK_ATTEMPT"},
		{"task_binding", model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tBinding,
			"nullrepo_closure_canary SECRET_TASK_BINDING"},
		{"task_mixed", model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tMixed,
			"nullrepo_closure_canary SECRET_TASK_MIXED"},
		{"wt_disabled", revWtDis.String(), atomWtDis.String(), &wDis, nil,
			"nullrepo_closure_canary SECRET_WT_DISABLED"},
		{"wt_revoked", model.NewRevisionID().String(), model.NewAtomID().String(), &wRev, nil,
			"nullrepo_closure_canary SECRET_WT_REVOKED"},
		{"wt_purged", model.NewRevisionID().String(), model.NewAtomID().String(), &wPrg, nil,
			"nullrepo_closure_canary SECRET_WT_PURGED"},
		{"task_other", revTaskOth.String(), atomTaskOth.String(), nil, &tOther,
			"nullrepo_closure_canary OTHER_REPO_TASK"},
		{"wt_other", revWtOth.String(), atomWtOth.String(), &wOth, nil,
			"nullrepo_closure_canary OTHER_REPO_WT"},
		{"wt_trusted", model.NewRevisionID().String(), model.NewAtomID().String(), &wTr, nil,
			"nullrepo_closure_canary TRUSTED_WT_ONLY"},
		{"global_doc", revGlobal.String(), atomGlobal.String(), nil, nil,
			"nullrepo_closure_canary GLOBAL_SHARED"},
	}

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, pErr := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:test-nullrepo-purge', 2000, 1, '{}')
		`)
		if pErr != nil {
			return pErr
		}
		stmt.BindText(1, rPrg)
		if eErr := stmt.Exec(); eErr != nil {
			stmt.Close()
			return eErr
		}
		stmt.Close()

		// 1. tasks.payload_json.scope_memberships (repo & worktree-only & mixed & other)
		taskPayloads := []struct {
			id      string
			payload string
		}{
			{tPayloadRepo, `{"scope_memberships":[{"repository_instance_id":"` + rDis + `"}]}`},
			{tPayloadWt, `{"scope_memberships":[{"worktree_instance_ids":["` + wDis + `"]}]}`},
			{tMixed, `{"scope_memberships":[{"repository_instance_id":"` + rTr + `"},{"repository_instance_id":"` + rDis + `"}]}`},
			{tOther, `{"scope_memberships":[{"repository_instance_id":"` + rOth + `"}]}`},
		}
		for _, tp := range taskPayloads {
			if err := tx.UpsertTask(store.Task{
				TaskID: tp.id, RevisionID: model.NewRevisionID().String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal",
				OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: tp.payload,
			}); err != nil {
				return err
			}
		}

		// 2. workstreams -> repoDisabled
		if err := tx.UpsertWorkstream(store.Workstream{
			WorkstreamID: model.NewWorkstreamID().String(), RevisionID: model.NewRevisionID().String(),
			IsCurrent: true, TaskID: tWorkstream, RepositoryID: &rDis, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// 3. work_episodes -> repoRevoked
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
			IsCurrent: true, TaskID: tEpisode, WorkstreamID: model.NewWorkstreamID().String(),
			RepositoryID: &rRev, LifecycleStatus: "open", BoundaryStatus: "stable",
			SourceWatermark: 1, Actionable: true, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// 4. work_attempts -> repoPurged
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID: model.NewRevisionID().String(), AttemptID: model.NewAttemptID().String(),
			IsCurrent: true, TaskID: tAttempt, WorkstreamID: model.NewWorkstreamID().String(),
			RepositoryID: &rPrg, LifecycleStatus: "active", Actionable: true, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// 5. work_bindings (primary_task_id, repository_id IS NULL, worktree_id = wtDisabled)
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: "wb:" + model.NewRevisionID().String()[4:], RecordKind: "work_binding",
			ObjectID: "wb:" + model.NewRevisionID().String()[4:], RevisionID: model.NewRevisionID().String(),
			Generation: 1, IsCurrent: true, PrimaryTaskID: &tBinding, WorktreeID: &wDis,
			ResolutionState: "resolved", RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Seed atoms with repository_id = NULL for AuthorizeObject / Get checks.
		for _, a := range []store.Atom{
			{
				RevisionID: revPayloadRepo.String(), AtomID: atomPayloadRepo.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "task", TaskID: &tPayloadRepo,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "SECRET_TASK_PAYLOAD_REPO",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"SECRET_TASK_PAYLOAD_REPO"}`,
			},
			{
				RevisionID: revAttempt.String(), AtomID: atomAttempt.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "task", TaskID: &tAttempt,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "SECRET_TASK_ATTEMPT",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"SECRET_TASK_ATTEMPT"}`,
			},
			{
				RevisionID: revWtDis.String(), AtomID: atomWtDis.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "worktree", WorktreeID: &wDis,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "SECRET_WT_DISABLED",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"SECRET_WT_DISABLED"}`,
			},
			{
				RevisionID: revWtOth.String(), AtomID: atomWtOth.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "worktree", WorktreeID: &wOth,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "OTHER_REPO_WT",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"OTHER_REPO_WT"}`,
			},
			{
				RevisionID: revTaskOth.String(), AtomID: atomTaskOth.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "task", TaskID: &tOther,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "OTHER_REPO_TASK",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"OTHER_REPO_TASK"}`,
			},
			{
				RevisionID: revGlobal.String(), AtomID: atomGlobal.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "global",
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "GLOBAL_SHARED",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"GLOBAL_SHARED"}`,
			},
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}

		// Seed search_docs with repository_id IS NULL.
		for _, d := range docs {
			sd := makeSearchDoc(d.candID, "atom_revision", d.text, nil, d.taskID)
			sd.SourceRef = strPtr(d.srcRef)
			sd.WorktreeID = d.wtID
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed null-repo closure fixture: %v", err)
	}

	svc := &Service{Store: st}

	// 1. Anchor {TaskID: &blockedTask} (with RepositoryID == nil) MUST be rejected with StatusUntrusted.
	blockedTaskAnchors := []struct {
		name string
		tid  model.TaskID
	}{
		{"payload_repo", taskPayloadRepo},
		{"payload_wt", taskPayloadWt},
		{"workstream", taskWorkstream},
		{"episode", taskEpisode},
		{"attempt", taskAttempt},
		{"binding_wt", taskBinding},
		{"mixed_trusted_and_disabled", taskMixed},
	}
	for _, tc := range blockedTaskAnchors {
		t.Run("anchor_task_blocked/"+tc.name, func(t *testing.T) {
			tid := tc.tid
			res, err := svc.Search(ctx, SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: "@active",
				Anchor:    QueryAnchor{Strength: BindingExactClaim, TaskID: &tid},
				Input:     "nullrepo_closure_canary",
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

	// 2. Unbound @active search MUST block every disabled/revoked/purged task and worktree doc.
	t.Run("unbound_active_filters_blocked_nullrepo_docs", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Input:     "nullrepo_closure_canary",
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		if !slices.Contains(res.Warnings, "source_read_restricted") {
			t.Fatalf("expected source_read_restricted warning, got %+v", res.Warnings)
		}
		for _, it := range res.Items {
			if strings.Contains(it.Text, "SECRET_") {
				t.Fatalf("blocked null-repo doc leaked into unbound search: %+v", it)
			}
		}
		if len(res.Items) == 0 {
			t.Fatalf("expected trusted/global items to survive unbound search, got 0")
		}
	})

	// 3. Direct DefaultReadAuthorizer.AuthorizeCandidates:
	//    - repoCtx == nil blocks all SECRET_* even when SearchCandidate omits TaskID/WorktreeID;
	//    - repoCtx == &repoTrusted ALSO blocks OTHER_REPO_TASK and OTHER_REPO_WT while allowing TRUSTED_WT_ONLY & GLOBAL.
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		auth := &DefaultReadAuthorizer{}
		strippedCands := make([]SearchCandidate, 0, len(docs))
		for _, d := range docs {
			strippedCands = append(strippedCands, SearchCandidate{
				CandidateID: d.candID,
				DocID:       d.candID,
				SourceRef:   d.srcRef,
				RowVariant:  CandidateObject,
				ObjectKind:  "atom_revision",
				Text:        d.text,
			})
		}

		allowUnbound, blkUnbound, err := auth.AuthorizeCandidates(ctx, rx, nil, strippedCands)
		if err != nil {
			return err
		}
		for _, c := range allowUnbound {
			if strings.Contains(c.Text, "SECRET_") {
				t.Fatalf("AuthorizeCandidates(nil) leaked blocked doc: %+v", c)
			}
		}
		if len(blkUnbound) != 10 {
			t.Fatalf("expected 10 blocked candidates under repoCtx=nil, got %d (%v)", len(blkUnbound), blkUnbound)
		}

		allowRepoTr, blkRepoTr, err := auth.AuthorizeCandidates(ctx, rx, &repoTrusted, strippedCands)
		if err != nil {
			return err
		}
		gotTexts := make(map[string]bool, len(allowRepoTr))
		for _, c := range allowRepoTr {
			gotTexts[c.Text] = true
			if strings.Contains(c.Text, "SECRET_") || strings.Contains(c.Text, "OTHER_REPO_") {
				t.Fatalf("AuthorizeCandidates(repoTrusted) leaked blocked/cross-repo doc: %+v", c)
			}
		}
		if len(allowRepoTr) != 2 || len(blkRepoTr) != 12 {
			t.Fatalf("expected 2 allowed (wt_trusted + global) and 12 blocked, got allow=%d blk=%d",
				len(allowRepoTr), len(blkRepoTr))
		}
		if !gotTexts["nullrepo_closure_canary TRUSTED_WT_ONLY"] || !gotTexts["nullrepo_closure_canary GLOBAL_SHARED"] {
			t.Fatalf("missing expected trusted/global docs: %v", gotTexts)
		}

		// 4. Direct DefaultReadAuthorizer.AuthorizeObject checks across all 6 closure tables.
		denyObjCases := []struct {
			name    string
			repoCtx *model.RepositoryID
			kind    string
			objID   string
			revID   string
		}{
			{"task_payload_atom_unbound", nil, "atom_revision", atomPayloadRepo.String(), revPayloadRepo.String()},
			{"task_attempt_atom_unbound", nil, "atom_revision", atomAttempt.String(), revAttempt.String()},
			{"wt_disabled_atom_unbound", nil, "atom_revision", atomWtDis.String(), revWtDis.String()},
			{"task_other_atom_cross_repo", &repoTrusted, "atom_revision", atomTaskOth.String(), revTaskOth.String()},
			{"wt_other_atom_cross_repo", &repoTrusted, "atom_revision", atomWtOth.String(), revWtOth.String()},
			{"task_binding_obj_unbound", nil, "task", tBinding, ""},
		}
		for _, tc := range denyObjCases {
			ok, aErr := auth.AuthorizeObject(ctx, rx, tc.repoCtx, tc.kind, tc.objID, tc.revID, nil)
			if aErr != nil || ok {
				t.Fatalf("AuthorizeObject(%s) must deny: ok=%v err=%v", tc.name, ok, aErr)
			}
		}
		okGlob, aErr := auth.AuthorizeObject(ctx, rx, &repoTrusted, "atom_revision", atomGlobal.String(), revGlobal.String(), nil)
		if aErr != nil || !okGlob {
			t.Fatalf("AuthorizeObject(global on repoTrusted) must allow: ok=%v err=%v", okGlob, aErr)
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
	ctx context.Context,
	rx *store.ReadTx,
	repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	if a.interruptPhase1 || a.waitParentCancel {
		<-ctx.Done()
		// Execute a SQLite statement on the interrupted connection so ncruces
		// returns raw sqlite3.INTERRUPT (exercising search-side defense-in-depth).
		if err := rx.Conn().Exec(`SELECT 1`); err != nil {
			return nil, err
		}
		return nil, ctx.Err()
	}
	return a.inner.BlockedRepositories(ctx, rx, repoIDs)
}

func (a *interruptOnDeadlineAuth) AuthorizeCandidates(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	candidates []SearchCandidate,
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
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	objectKind, objectID, revisionID string,
	docRepoID *string,
) (bool, error) {
	return a.inner.AuthorizeObject(ctx, rx, repoCtx, objectKind, objectID, revisionID, docRepoID)
}

// TestServiceSearchExpiredInternalDeadlineReturnsPartial verifies R2-BUG-053 (#989):
// when the internal readCtx (Phase 1) or r1Ctx (Phase 3) DeadlineOverride expires
// mid-query (even when SQLite surfaces raw sqlite3.INTERRUPT), Service.Search
// returns (StatusPartial / "search_deadline_exhausted", nil) instead of an error,
// while explicit parent ctx cancellation still returns an error.
func TestServiceSearchExpiredInternalDeadlineReturnsPartial(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)

	rStr := repoID.String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		doc := makeSearchDoc(model.NewRevisionID().String(), "atom_revision",
			"deadline_interrupt_canary payload", &rStr, nil)
		_, err := tx.UpsertSearchDoc(doc)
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
			svc := &Service{Store: st, Authorizer: tc.auth}
			res, err := svc.Search(ctx, SearchRequest{
				RequestID:        model.NewRequestID().String(),
				Workspace:        repoID.String(),
				Input:            "deadline_interrupt_canary",
				DeadlineOverride: 15 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("expected graceful StatusPartial, got error: %v", err)
			}
			if res.Status != StatusPartial || res.Completeness != CompletenessPartial ||
				!slices.Contains(res.Warnings, "search_deadline_exhausted") {
				t.Fatalf("expected StatusPartial/search_deadline_exhausted, got %+v", res)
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
		res, err := svc.Search(pCtx, SearchRequest{
			RequestID:        model.NewRequestID().String(),
			Workspace:        repoID.String(),
			Input:            "deadline_interrupt_canary",
			DeadlineOverride: 5 * time.Second,
		})
		if err == nil {
			t.Fatalf("expected error on explicit parent ctx cancel, got res=%+v", res)
		}
	})
}

// TestLoadAuthorizedBridgeProcedureRevsUnknownScopeFailsClosed verifies that
// loadAuthorizedBridgeProcedureRevs fails closed for unknown ScopeBoundaryKind values.
func TestLoadAuthorizedBridgeProcedureRevsUnknownScopeFailsClosed(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	seedRepo(t, st, repoID, false, false)

	rStr := repoID.String()
	globRev := model.NewRevisionID().String()
	repoRev := model.NewRevisionID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: globRev, ProcedureID: model.NewProcedureID().String(), IsCurrent: true,
			ScopeKind: "global", PublicationState: "active_stable", Title: "g", Summary: "g",
			CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: repoRev, ProcedureID: model.NewProcedureID().String(), IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &rStr, PublicationState: "active_stable",
			Title: "r", Summary: "r",
			CreatedAtUS: 1_000, OccurredAtUS: 1_000, IngestedAtUS: 1_000, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed procedures: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		unknown := ScopeBoundary{Kind: ScopeBoundaryKind("bogus")}
		allowed, err := loadAuthorizedBridgeProcedureRevs(
			ctx, rx, QueryAnchor{}, &repoID, &unknown, true,
			VitalityOverlaySnapshot{}, SuppressionSnapshot{}, &DefaultReadAuthorizer{},
		)
		if err != nil {
			return err
		}
		if len(allowed) != 0 {
			t.Fatalf("unknown ScopeBoundaryKind must fail closed, got %v", allowed)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func TestDefaultReadAuthorizerLiveTrustHooks(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	rTrusted := model.NewRepositoryID()
	rUntrusted := model.NewRepositoryID()
	rUnknown := model.NewRepositoryID()
	rDisabled := model.NewRepositoryID()
	rMissing := model.NewRepositoryID()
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
		OnUntrusted: func(rid model.RepositoryID) {
			untrustedCalls = append(untrustedCalls, rid)
		},
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ids := []model.RepositoryID{rTrusted, rUntrusted, rUnknown, rDisabled, rMissing}
		blk, err := auth.BlockedRepositories(ctx, rx, ids)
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
		if !slices.Equal(untrustedCalls, []model.RepositoryID{rUntrusted}) {
			t.Fatalf("OnUntrusted = %v, want [%s]", untrustedCalls, rUntrusted)
		}
		if slices.Contains(evalCalls, "/tmp/"+rDisabled.String()) {
			t.Fatalf("disabled repo must short-circuit before LiveTrustEval: %v", evalCalls)
		}
		// Without LiveTrustEval, missing unregistered repo remains allowed.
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
