package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

func TestTaskControllingRepoClosureAndReadAccess(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const (
		repoActive   = "repo:01980000-0000-7000-8000-000000000001"
		repoDisabled = "repo:01980000-0000-7000-8000-000000000002"
		repoRevoked  = "repo:01980000-0000-7000-8000-000000000003"
		repoPurged   = "repo:01980000-0000-7000-8000-000000000004"

		wtActive   = "wt:01980000-0000-7000-8000-000000000001"
		wtDisabled = "wt:01980000-0000-7000-8000-000000000002"
		wtRevoked  = "wt:01980000-0000-7000-8000-000000000003"
		wtPurged   = "wt:01980000-0000-7000-8000-000000000004"
	)

	type taskCase struct {
		name     string
		taskID   string
		wantRepo string
		blocked  bool
		purged   bool
	}
	cases := []taskCase{
		{"active_ws", "task:01980000-0000-7000-8000-000000000101", repoActive, false, false},
		{"ws_revoked_repo", "task:01980000-0000-7000-8000-000000000102", repoRevoked, true, false},
		{"ws_disabled_wt", "task:01980000-0000-7000-8000-000000000103", repoDisabled, true, false},
		{"ep_disabled_repo", "task:01980000-0000-7000-8000-000000000104", repoDisabled, true, false},
		{"ep_revoked_wt", "task:01980000-0000-7000-8000-000000000105", repoRevoked, true, false},
		{"att_revoked_repo", "task:01980000-0000-7000-8000-000000000106", repoRevoked, true, false},
		{"att_purged_wt", "task:01980000-0000-7000-8000-000000000107", repoPurged, true, true},
		{"bind_disabled_repo", "task:01980000-0000-7000-8000-000000000108", repoDisabled, true, false},
		{"bind_revoked_wt", "task:01980000-0000-7000-8000-000000000109", repoRevoked, true, false},
		{"payload_repo_inst", "task:01980000-0000-7000-8000-000000000110", repoDisabled, true, false},
		{"payload_repo_id", "task:01980000-0000-7000-8000-000000000111", repoRevoked, true, false},
		{"payload_wt_ids", "task:01980000-0000-7000-8000-000000000112", repoPurged, true, true},
		{"payload_wt_single", "task:01980000-0000-7000-8000-000000000113", repoDisabled, true, false},
		{"mixed_active_and_disabled", "task:01980000-0000-7000-8000-000000000114", repoDisabled, true, false},
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		repos := []struct {
			id, wt   string
			disabled bool
			revoked  bool
			ino      int64
		}{
			{repoActive, wtActive, false, false, 1},
			{repoDisabled, wtDisabled, true, false, 2},
			{repoRevoked, wtRevoked, false, true, 3},
			{repoPurged, wtPurged, false, false, 4},
		}
		for i, r := range repos {
			if err := tx.UpsertRepository(Repository{
				RepositoryID: r.id, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: r.ino, CurrentPath: fmt.Sprintf("/repos/tc-%d", i+1),
				UserDisabled: r.disabled, TrustRevoked: r.revoked, RecordedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			p := fmt.Sprintf("/repos/tc-%d", i+1)
			if err := tx.UpsertWorktree(Worktree{
				WorktreeID: r.wt, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: r.id, Kind: "main", Lifecycle: "active",
				CurrentPath: &p, RecordedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		if err := execSQL(tx.conn, `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:purge-tc-1', 1000, 10, '{}')
		`, repoPurged); err != nil {
			return err
		}

		// Wire each task via its specific closure source.
		seedTaskRow := func(idx int, tid, payload string) error {
			return tx.UpsertTask(Task{
				RevisionID: fmt.Sprintf("trev-%d", idx), TaskID: tid, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal", CreatedAtUS: 1000,
				OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: payload,
			})
		}
		for i, tc := range cases {
			payload := `{}`
			switch tc.name {
			case "payload_repo_inst":
				payload = fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q}]}`, repoDisabled)
			case "payload_repo_id":
				payload = fmt.Sprintf(`{"scope_memberships":[{"repository_id":%q}]}`, repoRevoked)
			case "payload_wt_ids":
				payload = fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wtPurged)
			case "payload_wt_single":
				payload = fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_id":%q}]}`, wtDisabled)
			case "mixed_active_and_disabled":
				payload = fmt.Sprintf(
					`{"scope_memberships":[{"repository_instance_id":%q},{"repository_instance_id":%q}]}`,
					repoActive, repoDisabled,
				)
			}
			if err := seedTaskRow(i+1, tc.taskID, payload); err != nil {
				return err
			}
		}

		// 1. workstreams (direct repo + worktree-only)
		if err := tx.UpsertWorkstream(Workstream{
			RevisionID: "wsrev-1", WorkstreamID: "ws:1", IsCurrent: true,
			TaskID: cases[0].taskID, RepositoryID: strPtr(repoActive), Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(Workstream{
			RevisionID: "wsrev-2", WorkstreamID: "ws:2", IsCurrent: true,
			TaskID: cases[1].taskID, RepositoryID: strPtr(repoRevoked), Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(Workstream{
			RevisionID: "wsrev-3", WorkstreamID: "ws:3", IsCurrent: true,
			TaskID: cases[2].taskID, WorktreeID: strPtr(wtDisabled), Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// 2. work_episodes (direct repo + worktree-only; also active task gets an episode for overview work test)
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "eprev-act", EpisodeID: "ep:act", IsCurrent: true,
			TaskID: cases[0].taskID, WorkstreamID: "ws:1",
			LifecycleStatus: "open", BoundaryStatus: "open",
			SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 2,
			Actionable: true, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		}, "sess-act"); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "eprev-4", EpisodeID: "ep:4", IsCurrent: true,
			TaskID: cases[3].taskID, WorkstreamID: "ws:4", RepositoryID: strPtr(repoDisabled),
			LifecycleStatus: "open", BoundaryStatus: "open",
			SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 3,
			Actionable: true, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		}, "sess-4"); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "eprev-5", EpisodeID: "ep:5", IsCurrent: true,
			TaskID: cases[4].taskID, WorkstreamID: "ws:5", WorktreeID: strPtr(wtRevoked),
			LifecycleStatus: "open", BoundaryStatus: "open",
			SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 4,
			Actionable: true, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		}, "sess-5"); err != nil {
			return err
		}
		// Task-only episode (repo=NULL, wt=NULL) belonging to ws_revoked_repo task:
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "eprev-wsrev", EpisodeID: "ep:wsrev", IsCurrent: true,
			TaskID: cases[1].taskID, WorkstreamID: "ws:2",
			LifecycleStatus: "open", BoundaryStatus: "open",
			SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 5,
			Actionable: true, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		}, "sess-wsrev"); err != nil {
			return err
		}

		// 3. work_attempts (direct repo + worktree-only)
		if err := tx.UpsertWorkAttempt(WorkAttempt{
			RevisionID: "attrev-6", AttemptID: "att:6", IsCurrent: true,
			TaskID: cases[5].taskID, WorkstreamID: "ws:6", RepositoryID: strPtr(repoRevoked),
			LifecycleStatus: "failed", Actionable: true, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkAttempt(WorkAttempt{
			RevisionID: "attrev-7", AttemptID: "att:7", IsCurrent: true,
			TaskID: cases[6].taskID, WorkstreamID: "ws:7", WorktreeID: strPtr(wtPurged),
			LifecycleStatus: "failed", Actionable: true, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// 4. work_bindings (direct repo + worktree-only)
		if err := tx.UpsertWorkBinding(WorkBinding{
			RecordID: "wb:8", RecordKind: "work_binding", ObjectID: "wbobj:8", RevisionID: "wbrev-8",
			Generation: 1, IsCurrent: true, PrimaryTaskID: strPtr(cases[7].taskID),
			RepositoryID: strPtr(repoDisabled), ResolutionState: "resolved",
			RecordedAtUS: 1000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkBinding(WorkBinding{
			RecordID: "wb:9", RecordKind: "work_binding", ObjectID: "wbobj:9", RevisionID: "wbrev-9",
			Generation: 1, IsCurrent: true, PrimaryTaskID: strPtr(cases[8].taskID),
			WorktreeID: strPtr(wtRevoked), ResolutionState: "resolved",
			RecordedAtUS: 1000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Seed task-scoped (repository_id=NULL, worktree_id=NULL, task_id=T) atoms,
		// digests, pending proposals, and automatic acceptance proposals for every case.
		for i, tc := range cases {
			idx := i + 1
			tid := tc.taskID
			if err := tx.UpsertAtom(Atom{
				RevisionID: fmt.Sprintf("arev-tc-%02d", idx), AtomID: fmt.Sprintf("atom:tc-%02d", idx),
				IsCurrent: true, Kind: "fact", ScopeKind: "task", TaskID: &tid,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: tc.name, Predicate: "is", Text: "text-" + tc.name,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertSemanticDigest(SemanticDigest{
				SemanticDigestID: fmt.Sprintf("sdig:tc-%02d", idx), Status: "llm_enriched",
				TriggerKind: "episode_finalization", FromWatermark: 1, ToWatermark: 5,
				TaskID: &tid, CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000,
				PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertProposal(Proposal{
				ProposalRevisionID: fmt.Sprintf("proprev-pend-%02d", idx),
				ProposalID:         fmt.Sprintf("proposal:pend-%02d", idx),
				IsCurrent:          true, TargetKind: "atom", Operation: "create", Status: "pending",
				CreatedBy: "agent", ScopeKind: strPtr("task"), TaskID: &tid,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			auth := "deep_dream_descriptive"
			if err := tx.UpsertProposal(Proposal{
				ProposalRevisionID: fmt.Sprintf("proprev-auto-%02d", idx),
				ProposalID:         fmt.Sprintf("proposal:auto-%02d", idx),
				IsCurrent:          true, TargetKind: "atom", Operation: "create", Status: "accepted",
				CreatedBy: "deep_dream", AcceptanceAuthority: &auth,
				ScopeKind: strPtr("task"), TaskID: &tid,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed task closure fixtures: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		// 1. Verify ResolveTaskControllingRepos + IsTaskReadable + IsTaskPurged for every case.
		for _, tc := range cases {
			repos, err := rx.ResolveTaskControllingRepos(tc.taskID)
			if err != nil {
				return fmt.Errorf("%s ResolveTaskControllingRepos: %w", tc.name, err)
			}
			if !slices.Contains(repos, tc.wantRepo) {
				t.Fatalf("%s controlling repos %v missing %s", tc.name, repos, tc.wantRepo)
			}
			readable, err := rx.IsTaskReadable(tc.taskID)
			if err != nil {
				return fmt.Errorf("%s IsTaskReadable: %w", tc.name, err)
			}
			if readable == tc.blocked {
				t.Fatalf("%s IsTaskReadable=%v want %v", tc.name, readable, !tc.blocked)
			}
			purged, err := rx.IsTaskPurged(tc.taskID)
			if err != nil {
				return fmt.Errorf("%s IsTaskPurged: %w", tc.name, err)
			}
			if purged != tc.purged {
				t.Fatalf("%s IsTaskPurged=%v want %v", tc.name, purged, tc.purged)
			}
		}

		// 2. ListMemories (All, Summaries, References) must return ONLY active_ws!
		allMem, _, err := rx.ListMemories(MemoryBrowseQuery{Filter: MemoryFilterAll, Limit: 100})
		if err != nil {
			return err
		}
		if len(allMem) != 1 || allMem[0].ObjectID != "atom:tc-01" {
			t.Fatalf("ListMemories(all) expected only atom:tc-01, got %+v", allMem)
		}
		digs, _, err := rx.ListMemories(MemoryBrowseQuery{Filter: MemoryFilterSummaries, Limit: 100})
		if err != nil {
			return err
		}
		if len(digs) != 1 || digs[0].ObjectID != "sdig:tc-01" {
			t.Fatalf("ListMemories(summaries) expected only sdig:tc-01, got %+v", digs)
		}
		refs, _, err := rx.ListMemories(MemoryBrowseQuery{Filter: MemoryFilterReferences, Limit: 100})
		if err != nil {
			return err
		}
		if len(refs) != 2 {
			t.Fatalf("ListMemories(references) expected only active pend+auto (2), got %d: %+v", len(refs), refs)
		}
		for _, it := range refs {
			if it.TaskID == nil || *it.TaskID != cases[0].taskID {
				t.Fatalf("ListMemories(references) leaked blocked task item: %+v", it)
			}
		}

		// 3. ListAutomaticAcceptanceRefs must skip all blocked tasks and return only active_ws.
		autos, hasMore, err := rx.ListAutomaticAcceptanceRefs("", 1)
		if err != nil {
			return err
		}
		if len(autos) != 1 || autos[0].ProposalID != "proposal:auto-01" || hasMore {
			t.Fatalf("ListAutomaticAcceptanceRefs expected only proposal:auto-01 (hasMore=false), got %+v more=%v",
				autos, hasMore)
		}

		// 4. CountReadableRevisions & ListRevisions must exclude every blocked task lineage.
		for i, tc := range cases {
			idx := i + 1
			wantCnt := int64(0)
			if !tc.blocked {
				wantCnt = 1
			}
			for _, pair := range [][2]string{
				{"atom", fmt.Sprintf("atom:tc-%02d", idx)},
				{"semantic_digest", fmt.Sprintf("sdig:tc-%02d", idx)},
				{"proposal", fmt.Sprintf("proposal:pend-%02d", idx)},
			} {
				cnt, err := rx.CountReadableRevisions(pair[0], pair[1])
				if err != nil {
					return err
				}
				revs, _, err := rx.ListRevisions(pair[0], pair[1], nil, 10)
				if err != nil {
					return err
				}
				if cnt != wantCnt || int64(len(revs)) != wantCnt {
					t.Fatalf("%s %s/%s expected count=%d, got count=%d len=%d",
						tc.name, pair[0], pair[1], wantCnt, cnt, len(revs))
				}
			}
		}

		// 5. ListOverviewWorkQuery & ListOverviewReviewPage must return ONLY active_ws.
		ow, err := rx.ListOverviewWorkQuery(OverviewWorkQuery{SelectionKind: "all", Limit: 50})
		if err != nil {
			return err
		}
		if ow.WorkCount != 1 || ow.OpenWorkCount != 1 || ow.LoopCount != 2 ||
			len(ow.Items) != 1 || ow.Items[0].Episode.EpisodeID != "ep:act" {
			t.Fatalf("ListOverviewWorkQuery leaked blocked task episodes: %+v", ow)
		}
		ovRev, err := rx.ListOverviewReviewPage(OverviewReviewQuery{SelectionKind: "all", Limit: 50})
		if err != nil {
			return err
		}
		if ovRev.TotalCount != 2 { // active proposal + active work_episode
			t.Fatalf("ListOverviewReviewPage expected 2 active items, got %d: %+v", ovRev.TotalCount, ovRev.Items)
		}
		for _, it := range ovRev.Items {
			if it.TaskID == nil || *it.TaskID != cases[0].taskID {
				t.Fatalf("ListOverviewReviewPage leaked blocked task item: %+v", it)
			}
		}

		// 6. Store-level ListInbox MUST stay purge-only (#829/#861): retains disabled/revoked
		// task items while excluding purged task items!
		inbox, _, err := rx.ListInbox("", 100)
		if err != nil {
			return err
		}
		seen := make(map[string]bool, len(inbox))
		for _, it := range inbox {
			seen[it.ObjectID] = true
		}
		if !seen["proposal:pend-01"] || !seen["proposal:pend-02"] || !seen["proposal:pend-03"] {
			t.Fatalf("ListInbox purge-only contract broken: missing active/revoked/disabled proposals: %v", seen)
		}
		if seen["proposal:pend-07"] || seen["proposal:pend-12"] || seen["att:7"] {
			t.Fatalf("ListInbox leaked scope-purged task items: %v", seen)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}
