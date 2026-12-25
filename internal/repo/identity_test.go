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
