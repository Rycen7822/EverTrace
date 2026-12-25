package repo

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/model"
)

func applyResolutionToView(view *RepositoryCurrentView, res RepositoryResolution) {
	for _, r := range res.Repositories {
		view.Repositories[r.RepositoryID] = r
	}
	for _, w := range res.Worktrees {
		view.Worktrees[w.WorktreeInstanceID] = w
	}
	for _, s := range res.Snapshots {
		view.Snapshots[s.WorktreeSnapshotID] = s
	}
	view.Frontier++
}

func TestLinkedWorktreeNeverTriggersRepositoryMoved(t *testing.T) {
	base := makePrivateTempDir(t)
	mainDir := filepath.Join(base, "main-repo")
	linkedDir := filepath.Join(base, "linked-wt")
	if err := os.Mkdir(mainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(mainDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "add", ".")
	runGit(t, mainDir, "commit", "-q", "-m", "initial")
	runGit(t, mainDir, "worktree", "add", "-q", "-b", "feat", linkedDir)

	ctx := context.Background()
	lim := DefaultProbeLimits()
	view := NewRepositoryCurrentView()

	evMain, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:main"}, 100, lim, nil, nil)
	if err != nil || evMain.UnavailableReason != nil {
		t.Fatalf("probe main failed: %+v, %v", evMain, err)
	}
	resMain, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evMain})
	if err != nil || resMain.Kind != ResolutionCreate || len(resMain.Repositories) != 1 {
		t.Fatalf("resolve main failed: kind=%s repos=%d err=%v", resMain.Kind, len(resMain.Repositories), err)
	}
	applyResolutionToView(view, resMain)
	origRepoID := resMain.Repositories[0].RepositoryID
	origMainPath := resMain.Repositories[0].CurrentPath

	// Probe linked worktree: MUST match same repository and MUST NOT emit RepositoryMoved!
	evLinked, err := ProbeRepository(ctx, linkedDir, HostTrustTrusted, []string{"probe:linked"}, 200, lim, view.KnownAdminPaths(), view.KnownHeadOids())
	if err != nil || evLinked.UnavailableReason != nil {
		t.Fatalf("probe linked failed: %+v, %v", evLinked, err)
	}
	resLinked, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evLinked})
	if err != nil {
		t.Fatalf("resolve linked failed: %v", err)
	}
	if len(resLinked.Repositories) != 0 {
		t.Fatalf("probing linked worktree must not create/move repository: %+v", resLinked.Repositories)
	}
	for _, tr := range resLinked.Transitions {
		if tr.Kind == TransitionRepositoryMoved {
			t.Fatalf("probing linked worktree falsely triggered RepositoryMoved")
		}
	}
	applyResolutionToView(view, resLinked)
	if view.Repositories[origRepoID].CurrentPath != origMainPath {
		t.Fatalf("main repository path changed unexpectedly")
	}
}

func TestLinkedWorktreeProbedFirstResolvesMainRootWithoutSpuriousMove(t *testing.T) {
	ctx := context.Background()
	lim := DefaultProbeLimits()

	t.Run("normal_main_checkout", func(t *testing.T) {
		base := makePrivateTempDir(t)
		mainDir := filepath.Join(base, "repo-main")
		linkedDir := filepath.Join(base, "repo-wt-1")
		if err := os.Mkdir(mainDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit(t, mainDir, "init", "-q", "--initial-branch=main")
		if err := os.WriteFile(filepath.Join(mainDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, mainDir, "add", ".")
		runGit(t, mainDir, "commit", "-q", "-m", "initial")
		runGit(t, mainDir, "worktree", "add", "-q", "-b", "feat", linkedDir)

		canonMain, err := filepath.EvalSymlinks(mainDir)
		if err != nil {
			t.Fatal(err)
		}
		canonLinked, err := filepath.EvalSymlinks(linkedDir)
		if err != nil {
			t.Fatal(err)
		}

		view := NewRepositoryCurrentView()

		// Probe linked worktree BEFORE main checkout is ever probed.
		evFirst, err := ProbeRepository(ctx, linkedDir, HostTrustTrusted, []string{"probe:linked-1"}, 100, lim, nil, nil)
		if err != nil || evFirst.UnavailableReason != nil {
			t.Fatalf("probe linked first failed: %+v, %v", evFirst, err)
		}
		resFirst, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evFirst})
		if err != nil || resFirst.Kind != ResolutionCreate || len(resFirst.Repositories) != 1 {
			t.Fatalf("resolve linked first failed: kind=%s repos=%d err=%v", resFirst.Kind, len(resFirst.Repositories), err)
		}
		repo := resFirst.Repositories[0]
		if repo.CurrentPath != canonMain {
			t.Fatalf("expected CurrentPath=%q (main checkout), got %q", canonMain, repo.CurrentPath)
		}
		if len(repo.PathHistory) != 1 || repo.PathHistory[0].Path != canonMain {
			t.Fatalf("expected PathHistory=[%q], got %+v", canonMain, repo.PathHistory)
		}
		var sawMainWT, sawLinkedWT bool
		for _, wt := range resFirst.Worktrees {
			if wt.Kind == WorktreeMain && wt.CurrentPath != nil && *wt.CurrentPath == canonMain {
				sawMainWT = true
			}
			if wt.Kind == WorktreeLinked && wt.CurrentPath != nil && *wt.CurrentPath == canonLinked && wt.CurrentSnapshotID != nil {
				sawLinkedWT = true
			}
		}
		if !sawMainWT || !sawLinkedWT {
			t.Fatalf("expected both main and linked worktrees on first probe, got %+v", resFirst.Worktrees)
		}
		applyResolutionToView(view, resFirst)

		// Second probe of the same linked worktree MUST be NoDelta and emit NO TransitionRepositoryMoved.
		evSecond, err := ProbeRepository(
			ctx, linkedDir, HostTrustTrusted, []string{"probe:linked-2"},
			200, lim, view.KnownAdminPaths(), view.KnownHeadOids(),
		)
		if err != nil || evSecond.UnavailableReason != nil {
			t.Fatalf("probe linked second failed: %+v, %v", evSecond, err)
		}
		resSecond, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evSecond})
		if err != nil {
			t.Fatalf("resolve linked second failed: %v", err)
		}
		if resSecond.Kind != ResolutionNoDelta || len(resSecond.Repositories) != 0 || len(resSecond.Transitions) != 0 {
			t.Fatalf("expected NoDelta with no repo updates/transitions on second probe, got kind=%s repos=%d transitions=%+v",
				resSecond.Kind, len(resSecond.Repositories), resSecond.Transitions)
		}
		applyResolutionToView(view, resSecond)

		// Subsequent probe of the main checkout MUST bind to the same repository and emit NO TransitionRepositoryMoved.
		evMain, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:main"}, 300, lim, view.KnownAdminPaths(), view.KnownHeadOids())
		if err != nil || evMain.UnavailableReason != nil {
			t.Fatalf("probe main failed: %+v, %v", evMain, err)
		}
		resMain, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evMain})
		if err != nil {
			t.Fatalf("resolve main failed: %v", err)
		}
		if len(resMain.Repositories) != 0 {
			t.Fatalf("probing main after linked must not update/create repository: %+v", resMain.Repositories)
		}
		for _, tr := range resMain.Transitions {
			if tr.Kind == TransitionRepositoryMoved {
				t.Fatalf("probing main after linked falsely emitted TransitionRepositoryMoved")
			}
		}
		applyResolutionToView(view, resMain)
		if got := view.Repositories[repo.RepositoryID].CurrentPath; got != canonMain {
			t.Fatalf("repository CurrentPath drifted to %q, want %q", got, canonMain)
		}
	})

	t.Run("detached_main_head", func(t *testing.T) {
		base := makePrivateTempDir(t)
		mainDir := filepath.Join(base, "repo-main")
		linkedDir := filepath.Join(base, "repo-wt-1")
		if err := os.Mkdir(mainDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit(t, mainDir, "init", "-q", "--initial-branch=main")
		if err := os.WriteFile(filepath.Join(mainDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, mainDir, "add", ".")
		runGit(t, mainDir, "commit", "-q", "-m", "initial")
		runGit(t, mainDir, "worktree", "add", "-q", "-b", "feat", linkedDir)
		runGit(t, mainDir, "checkout", "-q", "--detach")

		canonMain, err := filepath.EvalSymlinks(mainDir)
		if err != nil {
			t.Fatal(err)
		}
		view := NewRepositoryCurrentView()

		ev1, err := ProbeRepository(ctx, linkedDir, HostTrustTrusted, []string{"probe:1"}, 100, lim, nil, nil)
		if err != nil || ev1.UnavailableReason != nil {
			t.Fatalf("probe 1 failed: %+v, %v", ev1, err)
		}
		res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
		if err != nil || res1.Kind != ResolutionCreate || len(res1.Repositories) != 1 {
			t.Fatalf("resolve 1 failed: kind=%s repos=%d err=%v", res1.Kind, len(res1.Repositories), err)
		}
		if res1.Repositories[0].CurrentPath != canonMain {
			t.Fatalf("detached main checkout: expected CurrentPath=%q, got %q", canonMain, res1.Repositories[0].CurrentPath)
		}
		applyResolutionToView(view, res1)

		ev2, err := ProbeRepository(ctx, linkedDir, HostTrustTrusted, []string{"probe:2"}, 200, lim, view.KnownAdminPaths(), view.KnownHeadOids())
		if err != nil || ev2.UnavailableReason != nil {
			t.Fatalf("probe 2 failed: %+v, %v", ev2, err)
		}
		res2, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev2})
		if err != nil || res2.Kind != ResolutionNoDelta || len(res2.Transitions) != 0 {
			t.Fatalf("expected NoDelta on second probe, got kind=%s transitions=%+v err=%v", res2.Kind, res2.Transitions, err)
		}
	})

	t.Run("bare_repo_linked_worktree_fallback", func(t *testing.T) {
		base := makePrivateTempDir(t)
		bareDir := filepath.Join(base, "origin.git")
		linked1 := filepath.Join(base, "wt-1")
		linked2 := filepath.Join(base, "wt-2")
		runGit(t, base, "init", "-q", "--bare", "--initial-branch=main", bareDir)
		runGit(t, bareDir, "worktree", "add", "-q", "--orphan", "-b", "main", linked1)
		if err := os.WriteFile(filepath.Join(linked1, "a.txt"), []byte("bare\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, linked1, "add", ".")
		runGit(t, linked1, "commit", "-q", "-m", "initial")
		runGit(t, bareDir, "worktree", "add", "-q", "-b", "feat", linked2, "main")

		canonLinked1, err := filepath.EvalSymlinks(linked1)
		if err != nil {
			t.Fatal(err)
		}
		view := NewRepositoryCurrentView()

		ev1, err := ProbeRepository(ctx, linked1, HostTrustTrusted, []string{"probe:bare-1"}, 100, lim, nil, nil)
		if err != nil || ev1.UnavailableReason != nil {
			t.Fatalf("probe bare linked 1 failed: %+v, %v", ev1, err)
		}
		res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
		if err != nil || res1.Kind != ResolutionCreate || len(res1.Repositories) != 1 {
			t.Fatalf("resolve bare linked 1 failed: kind=%s repos=%d err=%v", res1.Kind, len(res1.Repositories), err)
		}
		// Bare repo has no main checkout, so CurrentPath falls back cleanly to WorktreeRoot (never filepath.Dir(bareDir)).
		if res1.Repositories[0].CurrentPath != canonLinked1 {
			t.Fatalf("bare repo linked worktree: expected fallback CurrentPath=%q, got %q", canonLinked1, res1.Repositories[0].CurrentPath)
		}
		applyResolutionToView(view, res1)

		// Re-probing linked1 and probing sibling linked2 MUST NOT emit TransitionRepositoryMoved.
		for _, tc := range []struct {
			path string
			ref  string
			at   int64
		}{
			{linked1, "probe:bare-1-again", 200},
			{linked2, "probe:bare-2", 300},
		} {
			ev, err := ProbeRepository(ctx, tc.path, HostTrustTrusted, []string{tc.ref}, tc.at, lim, view.KnownAdminPaths(), view.KnownHeadOids())
			if err != nil || ev.UnavailableReason != nil {
				t.Fatalf("probe %s failed: %+v, %v", tc.ref, ev, err)
			}
			res, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev})
			if err != nil {
				t.Fatalf("resolve %s failed: %v", tc.ref, err)
			}
			for _, tr := range res.Transitions {
				if tr.Kind == TransitionRepositoryMoved {
					t.Fatalf("%s falsely emitted TransitionRepositoryMoved", tc.ref)
				}
			}
			if len(res.Repositories) != 0 {
				t.Fatalf("%s unexpectedly mutated repository: %+v", tc.ref, res.Repositories)
			}
			applyResolutionToView(view, res)
		}
	})

	t.Run("missing_main_entry_fallback", func(t *testing.T) {
		base := makePrivateTempDir(t)
		mainDir := filepath.Join(base, "repo-main")
		linkedDir := filepath.Join(base, "repo-wt-1")
		if err := os.Mkdir(mainDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit(t, mainDir, "init", "-q", "--initial-branch=main")
		if err := os.WriteFile(filepath.Join(mainDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, mainDir, "add", ".")
		runGit(t, mainDir, "commit", "-q", "-m", "initial")
		runGit(t, mainDir, "worktree", "add", "-q", "-b", "feat", linkedDir)

		canonLinked, err := filepath.EvalSymlinks(linkedDir)
		if err != nil {
			t.Fatal(err)
		}
		ev1, err := ProbeRepository(ctx, linkedDir, HostTrustTrusted, []string{"probe:missing-main-1"}, 100, lim, nil, nil)
		if err != nil || ev1.UnavailableReason != nil {
			t.Fatalf("probe failed: %+v, %v", ev1, err)
		}
		// Strip the main entry (simulating unavailable/missing main checkout metadata).
		var onlyLinked []WorktreeAdminEntry
		for _, entry := range ev1.WorktreeEntries {
			if entry.Path == canonLinked {
				onlyLinked = append(onlyLinked, entry)
			}
		}
		ev1.WorktreeEntries = onlyLinked

		view := NewRepositoryCurrentView()
		res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
		if err != nil || res1.Kind != ResolutionCreate || len(res1.Repositories) != 1 {
			t.Fatalf("resolve 1 failed: kind=%s repos=%d err=%v", res1.Kind, len(res1.Repositories), err)
		}
		if res1.Repositories[0].CurrentPath != canonLinked {
			t.Fatalf("expected fallback CurrentPath=%q, got %q", canonLinked, res1.Repositories[0].CurrentPath)
		}
		applyResolutionToView(view, res1)

		ev2 := ev1
		ev2.OccurredAtUs = 200
		ev2.EvidenceRefs = []string{"probe:missing-main-2"}
		res2, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev2})
		if err != nil || res2.Kind != ResolutionNoDelta || len(res2.Transitions) != 0 {
			t.Fatalf("expected NoDelta on second probe without main entry, got kind=%s transitions=%+v err=%v", res2.Kind, res2.Transitions, err)
		}
	})
}

func TestReinitSameInodeCreatesNewRepositoryWithDerivedFrom(t *testing.T) {
	base := makePrivateTempDir(t)
	repoDir := filepath.Join(base, "repo")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-q", "-m", "old-history")

	ctx := context.Background()
	lim := DefaultProbeLimits()
	view := NewRepositoryCurrentView()

	ev1, err := ProbeRepository(ctx, repoDir, HostTrustTrusted, []string{"probe:1"}, 100, lim, nil, nil)
	if err != nil || ev1.UnavailableReason != nil {
		t.Fatalf("probe 1 failed: %+v, %v", ev1, err)
	}
	res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
	if err != nil || res1.Kind != ResolutionCreate {
		t.Fatalf("resolve 1 failed: %+v, %v", res1, err)
	}
	applyResolutionToView(view, res1)
	oldRepoID := res1.Repositories[0].RepositoryID
	oldFS := *ev1.CommonDirFilesystem

	// Re-initialize repo with completely unrelated history, forcing SAME common_dir (dev, ino)
	// to test inode-reuse protection deterministically.
	if err := os.RemoveAll(filepath.Join(repoDir, ".git")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(repoDir, "b.txt"), []byte("brand-new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-q", "-m", "new-unrelated-history")

	ev2, err := ProbeRepository(ctx, repoDir, HostTrustTrusted, []string{"probe:2"}, 200, lim, view.KnownAdminPaths(), view.KnownHeadOids())
	if err != nil || ev2.UnavailableReason != nil {
		t.Fatalf("probe 2 failed: %+v, %v", ev2, err)
	}
	// Simulate kernel inode reuse of common_dir.
	ev2.CommonDirFilesystem = &oldFS

	res2, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev2})
	if err != nil {
		t.Fatalf("resolve 2 failed: %v", err)
	}
	if res2.Kind != ResolutionCreate || len(res2.Repositories) != 1 {
		t.Fatalf("same inode with negative continuity MUST create a new repository, got kind=%s repos=%d", res2.Kind, len(res2.Repositories))
	}
	newRepo := res2.Repositories[0]
	if newRepo.RepositoryID == oldRepoID {
		t.Fatalf("re-initialized repo merged with old repo ID %s", oldRepoID)
	}
	if newRepo.DerivedFrom == nil || *newRepo.DerivedFrom != oldRepoID {
		t.Fatalf("expected DerivedFrom=%s, got %v", oldRepoID, newRepo.DerivedFrom)
	}
}

func TestUnbornRepositoryFirstCommitAdvancesSameRepositoryWithoutSplit(t *testing.T) {
	base := makePrivateTempDir(t)
	repoDir := filepath.Join(base, "unborn-repo")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "init", "-q", "--initial-branch=main")

	ctx := context.Background()
	lim := DefaultProbeLimits()
	view := NewRepositoryCurrentView()

	// Step 1: Probe unborn repo (0 commits) -> creates repo_1 with HeadOid == nil.
	evUnborn, err := ProbeRepository(ctx, repoDir, HostTrustTrusted, []string{"probe:unborn"}, 100, lim, nil, nil)
	if err != nil || evUnborn.UnavailableReason != nil || evUnborn.HeadOid != nil {
		t.Fatalf("probe unborn failed: %+v, err=%v", evUnborn, err)
	}
	resUnborn, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evUnborn})
	if err != nil || resUnborn.Kind != ResolutionCreate || len(resUnborn.Repositories) != 1 {
		t.Fatalf("resolve unborn failed: kind=%s repos=%d err=%v", resUnborn.Kind, len(resUnborn.Repositories), err)
	}
	applyResolutionToView(view, resUnborn)
	repoID := resUnborn.Repositories[0].RepositoryID
	wtID := resUnborn.Worktrees[0].WorktreeInstanceID

	// Step 2: Make the repository's very first commit.
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-q", "-m", "initial")
	c1 := runGit(t, repoDir, "rev-parse", "HEAD")

	evFirst, err := ProbeRepository(
		ctx, repoDir, HostTrustTrusted, []string{"probe:first-commit"},
		200, lim, view.KnownAdminPaths(), view.KnownHeadOids(),
	)
	if err != nil || evFirst.UnavailableReason != nil || evFirst.HeadOid == nil {
		t.Fatalf("probe first commit failed: %+v, err=%v", evFirst, err)
	}

	// Incomplete history on an apparently unborn repo must still fail closed as Ambiguous.
	resIncomplete, err := ResolveRepositoryWithIncompleteHistory(
		RepositoryResolveInput{View: view, Evidence: &evFirst},
		map[model.RepositoryID]struct{}{repoID: {}},
	)
	if err != nil || resIncomplete.Kind != ResolutionAmbiguous {
		t.Fatalf("expected Ambiguous when unborn repo history is incomplete, got kind=%s err=%v", resIncomplete.Kind, err)
	}

	// Normal resolution MUST advance repo_1 via TransitionHeadAdvanced, NEVER minting a duplicate repo!
	resFirst, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evFirst})
	if err != nil {
		t.Fatalf("resolve first commit failed: %v", err)
	}
	if resFirst.Kind != ResolutionSuccessor {
		t.Fatalf("expected ResolutionSuccessor on first commit, got %s (repos=%+v)", resFirst.Kind, resFirst.Repositories)
	}
	if len(resFirst.Repositories) != 0 {
		t.Fatalf("first commit on unborn repo must not create/split repository: %+v", resFirst.Repositories)
	}
	if len(resFirst.Worktrees) != 1 || resFirst.Worktrees[0].WorktreeInstanceID != wtID ||
		resFirst.Worktrees[0].RepositoryInstanceID != repoID || resFirst.Worktrees[0].WorktreeRevision != 2 {
		t.Fatalf("expected existing worktree to advance to rev 2 on %s, got %+v", repoID, resFirst.Worktrees)
	}
	if len(resFirst.Snapshots) != 1 || resFirst.Snapshots[0].HeadOid == nil || *resFirst.Snapshots[0].HeadOid != c1 {
		t.Fatalf("expected snapshot with HeadOid=%s, got %+v", c1, resFirst.Snapshots)
	}
	var sawHeadAdvanced bool
	for _, tr := range resFirst.Transitions {
		if tr.Kind == TransitionHeadAdvanced && tr.FromWorktreeInstanceID == wtID && tr.ToWorktreeInstanceID == wtID {
			sawHeadAdvanced = true
		}
	}
	if !sawHeadAdvanced {
		t.Fatalf("expected TransitionHeadAdvanced on first commit, got %+v", resFirst.Transitions)
	}
	applyResolutionToView(view, resFirst)
	if len(view.Repositories) != 1 {
		t.Fatalf("expected exactly 1 repository in view after first commit, got %d", len(view.Repositories))
	}

	// Step 3: Subsequent second commit continues advancing the same repository cleanly.
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-q", "-m", "second")
	evSecond, err := ProbeRepository(
		ctx, repoDir, HostTrustTrusted, []string{"probe:second-commit"},
		300, lim, view.KnownAdminPaths(), view.KnownHeadOids(),
	)
	if err != nil || evSecond.UnavailableReason != nil {
		t.Fatalf("probe second commit failed: %+v, err=%v", evSecond, err)
	}
	resSecond, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evSecond})
	if err != nil || resSecond.Kind != ResolutionSuccessor || len(resSecond.Repositories) != 0 {
		t.Fatalf("resolve second commit failed: kind=%s repos=%d err=%v",
			resSecond.Kind, len(resSecond.Repositories), err)
	}
}

func TestWorktreeMissingRepairAndPositiveEvidenceRemoval(t *testing.T) {
	base := makePrivateTempDir(t)
	mainDir := filepath.Join(base, "main")
	linkedDir := filepath.Join(base, "linked")
	if err := os.Mkdir(mainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(mainDir, "a.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "add", ".")
	runGit(t, mainDir, "commit", "-q", "-m", "init")
	runGit(t, mainDir, "worktree", "add", "-q", "-b", "wt1", linkedDir)
	runGit(t, mainDir, "worktree", "lock", linkedDir)

	ctx := context.Background()
	lim := DefaultProbeLimits()
	view := NewRepositoryCurrentView()

	ev1, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:1"}, 100, lim, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
	if err != nil {
		t.Fatal(err)
	}
	applyResolutionToView(view, res1)

	var linkedWT WorktreeInstance
	for _, wt := range view.Worktrees {
		if wt.Kind == WorktreeLinked {
			linkedWT = wt
		}
	}
	if linkedWT.WorktreeInstanceID == "" || linkedWT.GitRegistrationState != RegistrationLocked {
		t.Fatalf("expected locked linked worktree, got %+v", linkedWT)
	}

	// PathMissing transitions active worktree to Missing and preserves Locked registration!
	missingReason := ReasonPathMissing
	missingEv := GitProbeEvidence{
		ProbeSchemaVersion: GitProbeSchemaVersion,
		CandidatePath:      *linkedWT.CurrentPath,
		OccurredAtUs:       150,
		EvidenceRefs:       []string{"probe:missing"},
		UnavailableReason:  &missingReason,
	}
	resMissing, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &missingEv})
	if err != nil || len(resMissing.Worktrees) != 1 {
		t.Fatalf("resolve missing failed: %+v, %v", resMissing, err)
	}
	if resMissing.Worktrees[0].Lifecycle != LifecycleMissing || resMissing.Worktrees[0].GitRegistrationState != RegistrationLocked {
		t.Fatalf("expected Missing+Locked, got %+v", resMissing.Worktrees[0])
	}
	applyResolutionToView(view, resMissing)

	// Incomplete worktree list MUST NOT mark linked worktree removed.
	evIncomplete := ev1
	evIncomplete.OccurredAtUs = 200
	evIncomplete.EvidenceRefs = []string{"probe:incomplete"}
	evIncomplete.WorktreeListComplete = false
	evIncomplete.WorktreeEntries = ev1.WorktreeEntries[:1] // only main
	evIncomplete.AdminPathProbes = []AdminPathProbe{{
		Path:    linkedWT.GitAdminPathHistory[len(linkedWT.GitAdminPathHistory)-1].Path,
		Present: false,
	}}
	resInc, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evIncomplete})
	if err != nil {
		t.Fatal(err)
	}
	for _, wt := range resInc.Worktrees {
		if wt.WorktreeInstanceID == linkedWT.WorktreeInstanceID && wt.Lifecycle.IsTerminal() {
			t.Fatalf("incomplete worktree list must not terminate worktree")
		}
	}

	// Actually unlock & remove linked worktree so admin dir disappears and worktree list is complete.
	runGit(t, mainDir, "worktree", "unlock", linkedDir)
	runGit(t, mainDir, "worktree", "remove", linkedDir)
	evAfterRemove, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:removed"}, 300, lim, view.KnownAdminPaths(), view.KnownHeadOids())
	if err != nil {
		t.Fatal(err)
	}
	resRemoved, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evAfterRemove})
	if err != nil {
		t.Fatal(err)
	}
	foundRemoved := false
	for _, wt := range resRemoved.Worktrees {
		if wt.WorktreeInstanceID == linkedWT.WorktreeInstanceID && wt.Lifecycle == LifecycleRemoved {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Fatalf("expected positive-evidence Removed transition for linked worktree, got %+v", resRemoved.Worktrees)
	}
}

func TestMainRepoMoveUpdatesPathAndRebasesLinkedAdminPaths(t *testing.T) {
	base := makePrivateTempDir(t)
	mainDir := filepath.Join(base, "main-v1")
	movedDir := filepath.Join(base, "main-v2")
	linkedDir := filepath.Join(base, "linked-wt")
	if err := os.Mkdir(mainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(mainDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "add", ".")
	runGit(t, mainDir, "commit", "-q", "-m", "init")
	runGit(t, mainDir, "worktree", "add", "-q", "-b", "feat", linkedDir)

	ctx := context.Background()
	lim := DefaultProbeLimits()
	view := NewRepositoryCurrentView()

	ev1, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:1"}, 100, lim, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
	if err != nil || res1.Kind != ResolutionCreate {
		t.Fatalf("resolve 1 failed: %+v, %v", res1, err)
	}
	applyResolutionToView(view, res1)
	repoID := res1.Repositories[0].RepositoryID

	// Physically move the main repository directory and repair linked worktree gitdir pointers.
	if err := os.Rename(mainDir, movedDir); err != nil {
		t.Fatal(err)
	}
	runGit(t, movedDir, "worktree", "repair", linkedDir)

	evMoved, err := ProbeRepository(ctx, movedDir, HostTrustTrusted, []string{"probe:moved"}, 200, lim, view.KnownAdminPaths(), view.KnownHeadOids())
	if err != nil || evMoved.UnavailableReason != nil {
		t.Fatalf("probe moved failed: %+v, %v", evMoved, err)
	}
	resMoved, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evMoved})
	if err != nil {
		t.Fatalf("resolve moved failed: %v", err)
	}
	if len(resMoved.Repositories) != 1 || resMoved.Repositories[0].RepositoryID != repoID || resMoved.Repositories[0].CurrentPath != movedDir {
		t.Fatalf("expected same repo moved to %s, got %+v", movedDir, resMoved.Repositories)
	}
	sawMovedTransition := false
	for _, tr := range resMoved.Transitions {
		if tr.Kind == TransitionRepositoryMoved {
			sawMovedTransition = true
		}
	}
	if !sawMovedTransition {
		t.Fatalf("expected TransitionRepositoryMoved, got %+v", resMoved.Transitions)
	}
}

func TestResolveIntegrationAncestryAndPatchEquivalence(t *testing.T) {
	view := NewRepositoryCurrentView()
	repoID := model.NewRepositoryID()
	wtA := model.NewWorktreeID()
	wtB := model.NewWorktreeID()
	snapA := model.NewWorktreeSnapshotID()
	snapB := model.NewWorktreeSnapshotID()
	headA := mustOid(t, "a").String()
	headB := mustOid(t, "b").String()
	branch := "refs/heads/main"
	pathA, pathB := "/repo/a", "/repo/b"

	view.Worktrees[wtA] = WorktreeInstance{
		WorktreeInstanceID:   wtA,
		WorktreeRevision:     1,
		RepositoryInstanceID: repoID,
		Kind:                 WorktreeMain,
		Lifecycle:            LifecycleActive,
		CurrentPath:          &pathA,
		CurrentSnapshotID:    &snapA,
		CreatedEventRef:      "ref:1",
	}
	view.Worktrees[wtB] = WorktreeInstance{
		WorktreeInstanceID:   wtB,
		WorktreeRevision:     1,
		RepositoryInstanceID: repoID,
		Kind:                 WorktreeLinked,
		Lifecycle:            LifecycleActive,
		CurrentPath:          &pathB,
		CurrentSnapshotID:    &snapB,
		CreatedEventRef:      "ref:1",
	}
	view.Snapshots[snapA] = WorktreeSnapshot{
		WorktreeSnapshotID: snapA, WorktreeInstanceID: wtA, HeadOid: &headA, BranchRef: &branch,
		GitOperation: GitOpNone, CapturedAtUs: 10, EvidenceRefs: []string{"ref:a"}, CaptureStatus: SnapshotComplete,
	}
	view.Snapshots[snapB] = WorktreeSnapshot{
		WorktreeSnapshotID: snapB, WorktreeInstanceID: wtB, HeadOid: &headB, BranchRef: &branch,
		GitOperation: GitOpNone, CapturedAtUs: 20, EvidenceRefs: []string{"ref:b"}, CaptureStatus: SnapshotComplete,
	}

	isAnc := true
	notAnc := false
	resProven, err := ResolveIntegration(view, IntegrationEvidence{
		SourceWorktreeInstanceID:      wtA,
		DestinationWorktreeInstanceID: wtB,
		SourceSnapshotID:              snapA,
		DestinationSnapshotID:         snapB,
		Kind:                          IntegrationMergeCommit,
		Ancestry:                      &isAnc,
		HostEventRef:                  "host:merge",
		EvidenceRefs:                  []string{"ev:1"},
		OccurredAtUs:                  30,
	})
	if err != nil || resProven.Integrations[0].Assessment != LineageProven {
		t.Fatalf("expected Proven merge integration, got (%+v, %v)", resProven, err)
	}

	resContra, err := ResolveIntegration(view, IntegrationEvidence{
		SourceWorktreeInstanceID:      wtA,
		DestinationWorktreeInstanceID: wtB,
		SourceSnapshotID:              snapA,
		DestinationSnapshotID:         snapB,
		Kind:                          IntegrationMergeCommit,
		Ancestry:                      &notAnc,
		EvidenceRefs:                  []string{"ev:2"},
		OccurredAtUs:                  31,
	})
	if err != nil || resContra.Integrations[0].Assessment != LineageContradicted {
		t.Fatalf("expected Contradicted when ancestry=false, got (%+v, %v)", resContra, err)
	}

	// Non-ancestry integration without patch equivalence refs fails closed.
	if _, err := ResolveIntegration(view, IntegrationEvidence{
		SourceWorktreeInstanceID:      wtA,
		DestinationWorktreeInstanceID: wtB,
		SourceSnapshotID:              snapA,
		DestinationSnapshotID:         snapB,
		Kind:                          IntegrationCherryPick,
		EvidenceRefs:                  []string{"ev:3"},
		OccurredAtUs:                  32,
	}); err == nil {
		t.Fatalf("expected InsufficientEvidence for cherry-pick without patch_equivalence_refs")
	}
}
