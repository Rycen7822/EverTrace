package store

import (
	"context"
	"fmt"
	"testing"
)

func TestListMemoriesAndOverviewExcludeDisabledRevokedPurgedRepos(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const (
		repoActive   = "repo:01960000-0000-7000-8000-000000000001"
		repoDisabled = "repo:01960000-0000-7000-8000-000000000002"
		repoRevoked  = "repo:01960000-0000-7000-8000-000000000003"
		repoPurged   = "repo:01960000-0000-7000-8000-000000000004"
	)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		repos := []Repository{
			{
				RepositoryID: repoActive, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/repos/active",
				RecordedAtUS: 1000, PayloadJSON: `{}`,
			},
			{
				RepositoryID: repoDisabled, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 2, CurrentPath: "/repos/disabled",
				UserDisabled: true, RecordedAtUS: 1000, PayloadJSON: `{}`,
			},
			{
				RepositoryID: repoRevoked, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 3, CurrentPath: "/repos/revoked",
				TrustRevoked: true, RecordedAtUS: 1000, PayloadJSON: `{}`,
			},
			{
				RepositoryID: repoPurged, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 4, CurrentPath: "/repos/purged",
				RecordedAtUS: 1000, PayloadJSON: `{}`,
			},
		}
		for _, r := range repos {
			if err := tx.UpsertRepository(r); err != nil {
				return err
			}
		}
		if err := execSQL(tx.conn, `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:purge-1', 1000, 10, '{}')
		`, repoPurged); err != nil {
			return err
		}

		for i, rid := range []string{repoActive, repoDisabled, repoRevoked, repoPurged} {
			rCopy := rid
			idx := i + 1
			if err := tx.UpsertAtom(Atom{
				RevisionID: fmt.Sprintf("arev-%d", idx), AtomID: fmt.Sprintf("atom:%d", idx),
				IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &rCopy,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: fmt.Sprintf("sub-%d", idx), Predicate: "is", Text: fmt.Sprintf("text-%d", idx),
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertProcedure(Procedure{
				RevisionID: fmt.Sprintf("prev-%d", idx), ProcedureID: fmt.Sprintf("proc:%d", idx),
				IsCurrent: true, ScopeKind: "repository", RepositoryID: &rCopy,
				PublicationState: "active_stable", Title: fmt.Sprintf("P-%d", idx), Summary: "sum",
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertCoreMembership(CoreMembership{
				MembershipRevisionID: fmt.Sprintf("cmrev-%d", idx), CoreMembershipID: fmt.Sprintf("cm:%d", idx),
				IsCurrent: true, ScopeKind: "repository", RepositoryID: &rCopy,
				AtomRevisionID: fmt.Sprintf("arev-%d", idx), SupportContractRef: "sc:1", Active: true,
				OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertSemanticDigest(SemanticDigest{
				SemanticDigestID: fmt.Sprintf("sdig:%d", idx), Status: "llm_enriched",
				TriggerKind: "episode_finalization", FromWatermark: 1, ToWatermark: 5,
				RepositoryID: &rCopy, CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000,
				PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertProposal(Proposal{
				ProposalRevisionID: fmt.Sprintf("proprev-%d", idx), ProposalID: fmt.Sprintf("proposal:%d", idx),
				IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending",
				CreatedBy: "agent", RepositoryID: &rCopy,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkEpisode(WorkEpisode{
				RevisionID: fmt.Sprintf("eprev-%d", idx), EpisodeID: fmt.Sprintf("ep:%d", idx),
				IsCurrent: true, TaskID: fmt.Sprintf("task:%d", idx), WorkstreamID: fmt.Sprintf("ws:%d", idx),
				RepositoryID: &rCopy, LifecycleStatus: "open", BoundaryStatus: "open",
				SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 2,
				Actionable: true, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}, fmt.Sprintf("sess-%d", idx)); err != nil {
				return err
			}
		}

		// Also seed one global atom & one global pending proposal.
		if err := tx.UpsertAtom(Atom{
			RevisionID: "arev-global", AtomID: "atom:global", IsCurrent: true,
			Kind: "fact", ScopeKind: "global", LifecycleStatus: "active",
			EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "global", Predicate: "is", Text: "global-visible",
			CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertProposal(Proposal{
			ProposalRevisionID: "proprev-global", ProposalID: "proposal:global", IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
			ScopeKind: strPtr("global"), CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000,
			PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		// ListMemories (All): only active repo (atom+proc+core) + global atom = 4 items.
		allMem, _, err := rx.ListMemories(MemoryBrowseQuery{Filter: MemoryFilterAll, Limit: 50})
		if err != nil {
			return err
		}
		if len(allMem) != 4 {
			t.Fatalf("ListMemories(all) expected 4 items (active repo + global), got %d: %+v", len(allMem), allMem)
		}
		for _, it := range allMem {
			if it.RepositoryID != nil && *it.RepositoryID != repoActive {
				t.Fatalf("ListMemories(all) leaked blocked repo %s: %+v", *it.RepositoryID, it)
			}
		}

		// ListMemories (Summaries): only active repo digest = 1 item.
		digs, _, err := rx.ListMemories(MemoryBrowseQuery{Filter: MemoryFilterSummaries, Limit: 50})
		if err != nil {
			return err
		}
		if len(digs) != 1 || digs[0].ObjectID != "sdig:1" {
			t.Fatalf("ListMemories(summaries) leaked blocked repos: %+v", digs)
		}

		// ListMemories (References): active repo proposal + global proposal = 2 items.
		refs, _, err := rx.ListMemories(MemoryBrowseQuery{Filter: MemoryFilterReferences, Limit: 50})
		if err != nil {
			return err
		}
		if len(refs) != 2 {
			t.Fatalf("ListMemories(references) expected 2 items, got %d: %+v", len(refs), refs)
		}

		// ListOverviewWorkQuery (all): only active repo episode.
		ow, err := rx.ListOverviewWorkQuery(OverviewWorkQuery{SelectionKind: "all", Limit: 50})
		if err != nil {
			return err
		}
		if ow.WorkCount != 1 || ow.OpenWorkCount != 1 || ow.LoopCount != 2 ||
			len(ow.Items) != 1 || ow.Items[0].Episode.EpisodeID != "ep:1" {
			t.Fatalf("ListOverviewWorkQuery(all) leaked blocked repos: %+v", ow)
		}

		// ListOverviewReviewPage (all): active repo proposal + active repo episode + global proposal = 3 items.
		rev, err := rx.ListOverviewReviewPage(OverviewReviewQuery{SelectionKind: "all", Limit: 50})
		if err != nil {
			return err
		}
		if rev.TotalCount != 3 || len(rev.Items) != 3 {
			t.Fatalf("ListOverviewReviewPage(all) expected 3 items, got total=%d items=%+v", rev.TotalCount, rev.Items)
		}
		for _, it := range rev.Items {
			if it.RepositoryID != nil && *it.RepositoryID != repoActive {
				t.Fatalf("ListOverviewReviewPage(all) leaked blocked repo %s: %+v", *it.RepositoryID, it)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}

func TestOverviewWorkAndReviewScopeTimeRangeAndExactTotalCount(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const (
		repo1 = "repo:01960000-0000-7000-8000-000000000101"
		repo2 = "repo:01960000-0000-7000-8000-000000000102"
		wt1   = "wt:01960000-0000-7000-8000-000000000101"
		wt2   = "wt:01960000-0000-7000-8000-000000000102"
		task1 = "task:01960000-0000-7000-8000-000000000101"
		task2 = "task:01960000-0000-7000-8000-000000000102"
	)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		for i, pair := range [][2]string{{repo1, wt1}, {repo2, wt2}} {
			if err := tx.UpsertRepository(Repository{
				RepositoryID: pair[0], RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: int64(i + 1), CurrentPath: fmt.Sprintf("/r/%d", i+1),
				RecordedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorktree(Worktree{
				WorktreeID: pair[1], WorktreeRevision: 1, IsCurrent: true, RepositoryID: pair[0],
				Kind: "main", Lifecycle: "active", RecordedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}

		// Two episodes in repo1 (distinct event vs recorded timestamps), one in repo2.
		r1, r2 := repo1, repo2
		w1, w2 := wt1, wt2
		eps := []WorkEpisode{
			{
				RevisionID: "eprev-1a", EpisodeID: "ep:1a", IsCurrent: true,
				TaskID: task1, WorkstreamID: "ws:1", RepositoryID: &r1, WorktreeID: &w1,
				LifecycleStatus: "open", BoundaryStatus: "open",
				SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 2,
				Actionable: false, OccurredAtUS: 1000, IngestedAtUS: 5000, PayloadJSON: `{}`,
			},
			{
				RevisionID: "eprev-1b", EpisodeID: "ep:1b", IsCurrent: true,
				TaskID: task1, WorkstreamID: "ws:1", RepositoryID: &r1, WorktreeID: &w1,
				LifecycleStatus: "open", BoundaryStatus: "open",
				SourceWatermark: 10, SemanticWatermark: 10, HasOpenLoops: true, OpenLoopCount: 3,
				Actionable: false, OccurredAtUS: 6000, IngestedAtUS: 2000, PayloadJSON: `{}`,
			},
			{
				RevisionID: "eprev-2", EpisodeID: "ep:2", IsCurrent: true,
				TaskID: task2, WorkstreamID: "ws:2", RepositoryID: &r2, WorktreeID: &w2,
				LifecycleStatus: "open", BoundaryStatus: "open",
				SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 7,
				Actionable: true, OccurredAtUS: 6000, IngestedAtUS: 6000, PayloadJSON: `{}`,
			},
		}
		for i, ep := range eps {
			if err := tx.UpsertWorkEpisode(ep, fmt.Sprintf("sess-%d", i)); err != nil {
				return err
			}
		}

		// 5 pending proposals in repo1 (no ScopeKind set on some to verify fallback!),
		// 2 in repo2, 1 global.
		for i := range 5 {
			var scKind *string
			if i%2 == 0 {
				scKind = strPtr("repository")
			}
			if err := tx.UpsertProposal(Proposal{
				ProposalRevisionID: fmt.Sprintf("pr-r1-%d", i), ProposalID: fmt.Sprintf("proposal:r1-%d", i),
				IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending",
				CreatedBy: "agent", ScopeKind: scKind, RepositoryID: &r1, WorktreeID: &w1, TaskID: strPtr(task1),
				CreatedAtUS: int64(2000 + i*100), OccurredAtUS: int64(1000 + i*100),
				IngestedAtUS: int64(5000 + i*100), PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		for i := range 2 {
			if err := tx.UpsertProposal(Proposal{
				ProposalRevisionID: fmt.Sprintf("pr-r2-%d", i), ProposalID: fmt.Sprintf("proposal:r2-%d", i),
				IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending",
				CreatedBy: "agent", ScopeKind: strPtr("repository"), RepositoryID: &r2,
				CreatedAtUS: 5000, OccurredAtUS: 5000, IngestedAtUS: 5000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		return tx.UpsertProposal(Proposal{
			ProposalRevisionID: "pr-global", ProposalID: "proposal:global",
			IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending",
			CreatedBy: "agent", ScopeKind: strPtr("global"),
			CreatedAtUS: 5000, OccurredAtUS: 5000, IngestedAtUS: 5000, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		// Work scoped to repo1: only ep:1a and ep:1b (LoopCount=5), NEVER ep:2.
		owR1, err := rx.ListOverviewWorkQuery(OverviewWorkQuery{
			SelectionKind: "repository", RepositoryID: repo1, Limit: 1,
		})
		if err != nil {
			return err
		}
		if owR1.WorkCount != 2 || owR1.OpenWorkCount != 2 || owR1.LoopCount != 5 || len(owR1.Items) != 1 {
			t.Fatalf("repo1 overview work mismatch: %+v", owR1)
		}
		if owR1.Items[0].Episode.RepositoryID == nil || *owR1.Items[0].Episode.RepositoryID != repo1 {
			t.Fatalf("repo1 overview work leaked non-repo1 episode: %+v", owR1.Items[0])
		}

		// Work scoped to global: always 0 episodes.
		owGlob, err := rx.ListOverviewWorkQuery(OverviewWorkQuery{SelectionKind: "global", Limit: 10})
		if err != nil {
			return err
		}
		if owGlob.WorkCount != 0 || owGlob.LoopCount != 0 || len(owGlob.Items) != 0 {
			t.Fatalf("global overview work must be empty: %+v", owGlob)
		}

		// Work time_range basis="recorded" [4000, 6000] selects ep:1a (ingested=5000), NOT ep:1b (ingested=2000).
		fromRec, untilRec := int64(4000), int64(6000)
		owRec, err := rx.ListOverviewWorkQuery(OverviewWorkQuery{
			SelectionKind: "repository", RepositoryID: repo1,
			TimeBasis: "recorded", FromTimeUS: &fromRec, UntilTimeUS: &untilRec, Limit: 10,
		})
		if err != nil {
			return err
		}
		if len(owRec.Items) != 1 || owRec.Items[0].Episode.EpisodeID != "ep:1a" || owRec.LoopCount != 2 {
			t.Fatalf("recorded time_range overview work mismatch: %+v", owRec)
		}

		// Review scoped to repo1 with Limit=2, IncludeGlobal=false -> len=2, exact TotalCount=5!
		revR1, err := rx.ListOverviewReviewPage(OverviewReviewQuery{
			SelectionKind: "repository", RepositoryID: repo1, IncludeGlobal: false, Limit: 2,
		})
		if err != nil {
			return err
		}
		if len(revR1.Items) != 2 || revR1.TotalCount != 5 {
			t.Fatalf("repo1 review expected len=2 TotalCount=5, got len=%d total=%d", len(revR1.Items), revR1.TotalCount)
		}
		for _, it := range revR1.Items {
			if it.RepositoryID == nil || *it.RepositoryID != repo1 {
				t.Fatalf("repo1 review leaked item: %+v", it)
			}
		}

		// Review scoped to repo1 with Limit=2, IncludeGlobal=true -> TotalCount=6 (5 repo1 + 1 global), NO repo2!
		revR1Glob, err := rx.ListOverviewReviewPage(OverviewReviewQuery{
			SelectionKind: "repository", RepositoryID: repo1, IncludeGlobal: true, Limit: 2,
		})
		if err != nil {
			return err
		}
		if len(revR1Glob.Items) != 2 || revR1Glob.TotalCount != 6 {
			t.Fatalf("repo1+global review expected len=2 TotalCount=6, got len=%d total=%d",
				len(revR1Glob.Items), revR1Glob.TotalCount)
		}

		// Review scoped to global -> only pr-global (TotalCount=1).
		revGlob, err := rx.ListOverviewReviewPage(OverviewReviewQuery{
			SelectionKind: "global", Limit: 10,
		})
		if err != nil {
			return err
		}
		if revGlob.TotalCount != 1 || len(revGlob.Items) != 1 || revGlob.Items[0].ObjectID != "proposal:global" {
			t.Fatalf("global review mismatch: %+v", revGlob)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}
