package repo

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func applyResolutionToView(view *RepositoryCurrentView, res RepositoryResolution) {
	for _, r := range res.Repositories {
		view.Repositories[r.RepositoryID] = r
	}
	for _, w := range res.Worktrees {
		view.Worktrees[w.WorktreeInstanceID] = w
	}
	view.Frontier++
}

func initCommittedRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "initial")
}

func TestLinkedWorktreeProbedFirstAndMainNeverTriggersSpuriousMove(t *testing.T) {
	ctx := context.Background()
	lim := DefaultProbeLimits()

	t.Run("normal_and_detached_main", func(t *testing.T) {
		base := makePrivateTempDir(t)
		mainDir := filepath.Join(base, "repo-main")
		linkedDir := filepath.Join(base, "repo-wt-1")
		initCommittedRepo(t, mainDir)
		runGit(t, mainDir, "worktree", "add", "-q", "-b", "feat", linkedDir)
		runGit(t, mainDir, "checkout", "-q", "--detach")

		canonMain, _ := filepath.EvalSymlinks(mainDir)
		view := NewRepositoryCurrentView()

		evFirst, err := ProbeRepository(ctx, linkedDir, HostTrustTrusted, []string{"probe:linked-1"}, 100, lim)
		if err != nil || evFirst.UnavailableReason != nil {
			t.Fatalf("probe linked first failed: %+v, %v", evFirst, err)
		}
		resFirst, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evFirst})
		if err != nil || resFirst.Kind != ResolutionCreate || len(resFirst.Repositories) != 1 {
			t.Fatalf("resolve linked first failed: kind=%s repos=%d err=%v", resFirst.Kind, len(resFirst.Repositories), err)
		}
		if resFirst.Repositories[0].CurrentPath != canonMain {
			t.Fatalf("expected CurrentPath=%q, got %q", canonMain, resFirst.Repositories[0].CurrentPath)
		}
		applyResolutionToView(view, resFirst)

		evSecond, err := ProbeRepository(ctx, linkedDir, HostTrustTrusted, []string{"probe:linked-2"}, 200, lim)
		if err != nil || evSecond.UnavailableReason != nil {
			t.Fatalf("probe linked second failed: %+v, %v", evSecond, err)
		}
		resSecond, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evSecond})
		if err != nil || resSecond.Kind != ResolutionNoDelta {
			t.Fatalf("expected NoDelta on second probe, got kind=%s err=%v", resSecond.Kind, err)
		}

		evMain, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:main"}, 300, lim)
		if err != nil || evMain.UnavailableReason != nil {
			t.Fatalf("probe main failed: %+v, %v", evMain, err)
		}
		resMain, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evMain})
		if err != nil || len(resMain.Repositories) != 0 {
			t.Fatalf("probing main after linked must not mutate repo: %+v, err=%v", resMain.Repositories, err)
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

		canonLinked1, _ := filepath.EvalSymlinks(linked1)
		view := NewRepositoryCurrentView()

		ev1, err := ProbeRepository(ctx, linked1, HostTrustTrusted, []string{"probe:bare-1"}, 100, lim)
		if err != nil || ev1.UnavailableReason != nil {
			t.Fatalf("probe bare linked 1 failed: %+v, %v", ev1, err)
		}
		res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
		if err != nil || res1.Kind != ResolutionCreate || res1.Repositories[0].CurrentPath != canonLinked1 {
			t.Fatalf("resolve bare linked 1 failed: %+v, err=%v", res1, err)
		}
		applyResolutionToView(view, res1)

		ev2, err := ProbeRepository(ctx, linked2, HostTrustTrusted, []string{"probe:bare-2"}, 200, lim)
		if err != nil || ev2.UnavailableReason != nil {
			t.Fatalf("probe bare linked 2 failed: %+v, %v", ev2, err)
		}
		res2, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev2})
		if err != nil || len(res2.Repositories) != 0 {
			t.Fatalf("linked2 unexpectedly mutated repository: %+v, err=%v", res2.Repositories, err)
		}
	})
}

func TestUnbornRepositoryFirstCommitAndWorktreeRemoval(t *testing.T) {
	base := makePrivateTempDir(t)
	mainDir := filepath.Join(base, "repo")
	linkedDir := filepath.Join(base, "linked")
	if err := os.Mkdir(mainDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "init", "-q", "--initial-branch=main")

	ctx := context.Background()
	lim := DefaultProbeLimits()
	view := NewRepositoryCurrentView()

	evUnborn, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:unborn"}, 100, lim)
	if err != nil || evUnborn.UnavailableReason != nil || evUnborn.HeadOid != nil {
		t.Fatalf("probe unborn failed: %+v, err=%v", evUnborn, err)
	}
	resUnborn, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evUnborn})
	if err != nil || resUnborn.Kind != ResolutionCreate || len(resUnborn.Repositories) != 1 {
		t.Fatalf("resolve unborn failed: %+v, err=%v", resUnborn, err)
	}
	applyResolutionToView(view, resUnborn)
	wtID := resUnborn.Worktrees[0].WorktreeInstanceID

	if err := os.WriteFile(filepath.Join(mainDir, "a.txt"), []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "add", ".")
	runGit(t, mainDir, "commit", "-q", "-m", "initial")

	evFirst, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:first"}, 200, lim)
	if err != nil || evFirst.HeadOid == nil {
		t.Fatalf("probe first commit failed: %+v, err=%v", evFirst, err)
	}
	resFirst, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evFirst})
	if err != nil || resFirst.Kind != ResolutionSuccessor || len(resFirst.Repositories) != 0 {
		t.Fatalf("first commit must advance same repo: %+v, err=%v", resFirst, err)
	}
	if len(resFirst.Worktrees) != 1 || resFirst.Worktrees[0].WorktreeInstanceID != wtID || resFirst.Worktrees[0].WorktreeRevision != 2 {
		t.Fatalf("expected existing worktree rev 2, got %+v", resFirst.Worktrees)
	}
	applyResolutionToView(view, resFirst)

	runGit(t, mainDir, "worktree", "add", "-q", "-b", "wt1", linkedDir)
	evAdd, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:add"}, 300, lim)
	if err != nil {
		t.Fatal(err)
	}
	resAdd, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evAdd})
	if err != nil {
		t.Fatal(err)
	}
	applyResolutionToView(view, resAdd)

	var linkedWT WorktreeInstance
	for _, wt := range view.Worktrees {
		if wt.Kind == WorktreeLinked {
			linkedWT = wt
		}
	}
	if linkedWT.WorktreeInstanceID == "" {
		t.Fatalf("expected linked worktree in view")
	}

	runGit(t, mainDir, "worktree", "remove", linkedDir)
	evRem, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:rem"}, 400, lim)
	if err != nil {
		t.Fatal(err)
	}
	resRem, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evRem})
	if err != nil {
		t.Fatal(err)
	}
	foundRemoved := false
	for _, wt := range resRem.Worktrees {
		if wt.WorktreeInstanceID == linkedWT.WorktreeInstanceID && wt.Lifecycle == LifecycleRemoved {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Fatalf("expected LifecycleRemoved for removed linked worktree, got %+v", resRem.Worktrees)
	}
}

func TestMainRepoMoveUpdatesPathAndRebasesLinkedWorktree(t *testing.T) {
	base := makePrivateTempDir(t)
	mainDir := filepath.Join(base, "main-v1")
	movedDir := filepath.Join(base, "main-v2")
	linkedDir := filepath.Join(base, "linked-wt")
	initCommittedRepo(t, mainDir)
	runGit(t, mainDir, "worktree", "add", "-q", "-b", "feat", linkedDir)

	ctx := context.Background()
	lim := DefaultProbeLimits()
	view := NewRepositoryCurrentView()

	ev1, err := ProbeRepository(ctx, mainDir, HostTrustTrusted, []string{"probe:1"}, 100, lim)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev1})
	if err != nil || res1.Kind != ResolutionCreate {
		t.Fatalf("resolve 1 failed: %+v, %v", res1, err)
	}
	applyResolutionToView(view, res1)
	repoID := res1.Repositories[0].RepositoryID

	if err := os.Rename(mainDir, movedDir); err != nil {
		t.Fatal(err)
	}
	runGit(t, movedDir, "worktree", "repair", linkedDir)

	evMoved, err := ProbeRepository(ctx, movedDir, HostTrustTrusted, []string{"probe:moved"}, 200, lim)
	if err != nil || evMoved.UnavailableReason != nil {
		t.Fatalf("probe moved failed: %+v, %v", evMoved, err)
	}
	resMoved, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evMoved})
	if err != nil {
		t.Fatalf("resolve moved failed: %v", err)
	}
	if len(resMoved.Repositories) != 1 || resMoved.Repositories[0].RepositoryID != repoID ||
		resMoved.Repositories[0].CurrentPath != movedDir || resMoved.Detail != "repository_moved" {
		t.Fatalf("expected same repo moved to %s, got %+v", movedDir, resMoved)
	}
}
