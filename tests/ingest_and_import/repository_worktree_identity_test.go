//go:build linux

package ingest_and_import_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/repo"
	"evertrace/internal/testkit"
)

func applyResToView(view *repo.RepositoryCurrentView, res repo.RepositoryResolution) {
	for _, r := range res.Repositories {
		view.Repositories[r.RepositoryID] = r
	}
	for _, wt := range res.Worktrees {
		view.Worktrees[wt.WorktreeInstanceID] = wt
	}
	for _, snap := range res.Snapshots {
		view.Snapshots[snap.WorktreeSnapshotID] = snap
	}
	view.Frontier++
}

func TestRepositoryIdentityLinkedWorktreeNotMovedAndSameInodeReinitNewRepo(t *testing.T) {
	t.Parallel()
	root := testkit.TempDir(t)
	mainDir := filepath.Join(root, "main-repo")
	linkedDir := filepath.Join(root, "linked-wt")

	mainRepo := testkit.InitGitRepo(t, mainDir)
	mainRepo.CommitFile(t, "a.txt", []byte("initial\n"), "init")
	_ = mainRepo.AddWorktree(t, linkedDir, "feat-branch")

	ctx := context.Background()
	lim := repo.DefaultProbeLimits()
	view := repo.NewRepositoryCurrentView()

	// 1. Initial probe + ResolveRepositorySourceStart on main worktree.
	evMain, err := repo.ProbeRepository(ctx, mainDir, repo.HostTrustTrusted, []string{"src:main-1"}, 100, lim, nil, nil)
	if err != nil || evMain.UnavailableReason != nil {
		t.Fatalf("ProbeRepository main: %+v err=%v", evMain, err)
	}
	resMain, err := repo.ResolveRepositorySourceStart(repo.RepositoryResolveInput{View: view, Evidence: &evMain}, "src:main-1")
	if err != nil || resMain.Kind != repo.ResolutionCreate || len(resMain.Repositories) != 1 {
		t.Fatalf("ResolveRepositorySourceStart main: kind=%s repos=%d err=%v", resMain.Kind, len(resMain.Repositories), err)
	}
	applyResToView(view, resMain)
	origRepoID := resMain.Repositories[0].RepositoryID
	origMainPath := resMain.Repositories[0].CurrentPath
	origFS := *evMain.CommonDirFilesystem

	// 2. Probing linked worktree MUST reuse origRepoID and MUST NEVER trigger TransitionRepositoryMoved!
	evLinked, err := repo.ProbeRepository(ctx, linkedDir, repo.HostTrustTrusted, []string{"src:linked-1"}, 200, lim, view.KnownAdminPaths(), view.KnownHeadOids())
	if err != nil || evLinked.UnavailableReason != nil {
		t.Fatalf("ProbeRepository linked: %+v err=%v", evLinked, err)
	}
	resLinked, err := repo.ResolveRepository(repo.RepositoryResolveInput{View: view, Evidence: &evLinked})
	if err != nil {
		t.Fatalf("ResolveRepository linked: %v", err)
	}
	if len(resLinked.Repositories) != 0 {
		t.Fatalf("linked worktree must not create or rewrite repository row: %+v", resLinked.Repositories)
	}
	for _, tr := range resLinked.Transitions {
		if tr.Kind == repo.TransitionRepositoryMoved {
			t.Fatalf("linked worktree falsely emitted TransitionRepositoryMoved!")
		}
	}
	applyResToView(view, resLinked)
	if view.Repositories[origRepoID].CurrentPath != origMainPath {
		t.Fatalf("main repository CurrentPath changed on linked worktree probe: %q != %q",
			view.Repositories[origRepoID].CurrentPath, origMainPath)
	}

	// 3. Re-initializing a fresh repository at the SAME path with unrelated history AND SAME common_dir (dev, ino)
	//    MUST allocate a NEW RepositoryID with DerivedFrom == origRepoID (T-22)!
	reinitDir := filepath.Join(root, "reinit-repo")
	r1 := testkit.InitGitRepo(t, reinitDir)
	r1.CommitFile(t, "old.txt", []byte("old-history\n"), "old commit")

	view2 := repo.NewRepositoryCurrentView()
	evOld, err := repo.ProbeRepository(ctx, reinitDir, repo.HostTrustTrusted, []string{"probe:old"}, 100, lim, nil, nil)
	if err != nil || evOld.UnavailableReason != nil {
		t.Fatalf("probe old: %+v err=%v", evOld, err)
	}
	resOld, err := repo.ResolveRepository(repo.RepositoryResolveInput{View: view2, Evidence: &evOld})
	if err != nil || resOld.Kind != repo.ResolutionCreate {
		t.Fatalf("resolve old: %+v err=%v", resOld, err)
	}
	applyResToView(view2, resOld)
	oldID := resOld.Repositories[0].RepositoryID
	reusedFS := *evOld.CommonDirFilesystem

	if err := os.RemoveAll(filepath.Join(reinitDir, ".git")); err != nil {
		t.Fatalf("rm .git: %v", err)
	}
	r2 := testkit.InitGitRepo(t, reinitDir)
	r2.CommitFile(t, "brand_new.txt", []byte("brand-new-history\n"), "new unrelated commit")

	evNew, err := repo.ProbeRepository(ctx, reinitDir, repo.HostTrustTrusted, []string{"probe:new"}, 200, lim, view2.KnownAdminPaths(), view2.KnownHeadOids())
	if err != nil || evNew.UnavailableReason != nil {
		t.Fatalf("probe new: %+v err=%v", evNew, err)
	}
	// Force exact common_dir (dev, ino) reuse to test inode-reuse anti-merge invariant!
	evNew.CommonDirFilesystem = &reusedFS

	resNew, err := repo.ResolveRepository(repo.RepositoryResolveInput{View: view2, Evidence: &evNew})
	if err != nil {
		t.Fatalf("resolve reinit: %v", err)
	}
	if resNew.Kind != repo.ResolutionCreate || len(resNew.Repositories) != 1 {
		t.Fatalf("same-inode re-init must allocate NEW repo, got kind=%s repos=%d", resNew.Kind, len(resNew.Repositories))
	}
	newRepo := resNew.Repositories[0]
	if newRepo.RepositoryID == oldID {
		t.Fatalf("re-initialized repo illegally merged with old repository ID %s", oldID)
	}
	if newRepo.DerivedFrom == nil || *newRepo.DerivedFrom != oldID {
		t.Fatalf("re-initialized repo DerivedFrom=%v want %s", newRepo.DerivedFrom, oldID)
	}
	_ = origFS
}

func TestCorruptGitObjectsAmbiguousAndRemoteURLCredentialOmissionAndPortNormalization(t *testing.T) {
	t.Parallel()
	root := testkit.TempDir(t)
	ctx := context.Background()
	lim := repo.DefaultProbeLimits()

	// 1. Damaged `.git/objects` MUST NEVER map merge-base exit 128 to NotAncestor or fabricate a new repo (T-22)!
	corruptDir := filepath.Join(root, "corrupt-repo")
	g := testkit.InitGitRepo(t, corruptDir)
	sha1 := g.CommitFile(t, "f.txt", []byte("v1\n"), "c1")
	g.CommitFile(t, "f.txt", []byte("v2\n"), "c2")

	view := repo.NewRepositoryCurrentView()
	ev1, err := repo.ProbeRepository(ctx, corruptDir, repo.HostTrustTrusted, []string{"p:1"}, 100, lim, nil, nil)
	if err != nil || ev1.UnavailableReason != nil {
		t.Fatalf("probe before corrupt: %+v err=%v", ev1, err)
	}
	res1, err := repo.ResolveRepository(repo.RepositoryResolveInput{View: view, Evidence: &ev1})
	if err != nil || res1.Kind != repo.ResolutionCreate {
		t.Fatalf("resolve before corrupt: %+v err=%v", res1, err)
	}
	applyResToView(view, res1)

	g.CorruptObjects(t)

	// Probing damaged repo must either report Unavailable/Omissions or resolve Ambiguous,
	// NEVER creating a brand-new repository instance!
	evDamaged, probeErr := repo.ProbeRepository(ctx, corruptDir, repo.HostTrustTrusted, []string{"p:2"}, 200, lim, view.KnownAdminPaths(), view.KnownHeadOids())
	if probeErr == nil {
		if evDamaged.UnavailableReason == nil && len(evDamaged.Omissions) == 0 {
			t.Fatalf("damaged .git/objects probe must report UnavailableReason or Omissions, got %+v", evDamaged)
		}
		resDamaged, _ := repo.ResolveRepository(repo.RepositoryResolveInput{View: view, Evidence: &evDamaged})
		if resDamaged.Kind == repo.ResolutionCreate {
			t.Fatalf("damaged .git/objects illegally created a new repository: %+v", resDamaged)
		}
	}
	_ = sha1

	// 2. Remote URL normalization: omit credentials (zero password leak!), strip :443, preserve :8443 and :22 (T-22).
	canaryPass := "CANARY_REMOTE_SECRET_PASS_776655"
	scanner := testkit.NewCanaryScanner(canaryPass)

	if norm, ok := repo.NormalizeRemoteLocator("https://user:" + canaryPass + "@github.com/org/repo.git"); ok || norm != "" {
		t.Fatalf("credentialed remote URL must be omitted, got (%q, %v)", norm, ok)
	}
	if _, err := repo.RemoteFingerprint("https://user:" + canaryPass + "@github.com/org/repo.git"); err == nil {
		t.Fatalf("RemoteFingerprint must reject credentialed URL")
	}

	fp443, err := repo.RemoteFingerprint("https://GitHub.com:443/org/repo.git")
	if err != nil {
		t.Fatalf("RemoteFingerprint :443: %v", err)
	}
	fpNoPort, err := repo.RemoteFingerprint("https://github.com/org/repo.git")
	if err != nil {
		t.Fatalf("RemoteFingerprint plain: %v", err)
	}
	if fp443 != fpNoPort {
		t.Fatalf("default :443 port was not stripped during normalization: %q != %q", fp443, fpNoPort)
	}

	fp8443, err := repo.RemoteFingerprint("https://github.com:8443/org/repo.git")
	if err != nil {
		t.Fatalf("RemoteFingerprint :8443: %v", err)
	}
	if fp8443 == fpNoPort {
		t.Fatalf("non-default :8443 port was wrongly stripped: %q == %q", fp8443, fpNoPort)
	}

	fpSSH22, err := repo.RemoteFingerprint("ssh://git@github.com:22/org/repo.git")
	if err != nil {
		t.Fatalf("RemoteFingerprint ssh:22: %v", err)
	}
	fpSSHNoPort, err := repo.RemoteFingerprint("ssh://git@github.com/org/repo.git")
	if err != nil {
		t.Fatalf("RemoteFingerprint ssh plain: %v", err)
	}
	if fpSSH22 == fpSSHNoPort {
		t.Fatalf("ssh :22 port must be preserved (WHATWG parity): %q == %q", fpSSH22, fpSSHNoPort)
	}

	// Verify credentialed remote on a real git repo is omitted from probed evidence (zero canary leak!).
	credDir := filepath.Join(root, "cred-repo")
	credRepo := testkit.InitGitRepo(t, credDir)
	credRepo.CommitFile(t, "x.txt", []byte("x\n"), "init")
	credRepo.SetRemote(t, "origin", "https://alice:"+canaryPass+"@example.com/org/priv.git")

	evCred, err := repo.ProbeRepository(ctx, credDir, repo.HostTrustTrusted, []string{"p:cred"}, 300, lim, nil, nil)
	if err != nil {
		t.Fatalf("ProbeRepository cred-repo: %v", err)
	}
	for _, rf := range evCred.RemoteFingerprints {
		scanner.AssertNoLeaksInStrings(t, map[string]string{"remote_fp": rf})
	}
	if len(evCred.RemoteFingerprints) != 0 {
		t.Fatalf("credentialed remote URL must be omitted from RemoteFingerprints, got %+v", evCred.RemoteFingerprints)
	}

	// 3. Terminal worktree lifecycles (`removed`/`pruned`) NEVER revive (repository_worktree.rs:588,812).
	if repo.LifecycleSuccessorAllowed(repo.LifecycleRemoved, repo.LifecycleActive) {
		t.Fatalf("removed worktree must never revive to active")
	}
	if repo.LifecycleSuccessorAllowed(repo.LifecyclePruned, repo.LifecycleActive) {
		t.Fatalf("pruned worktree must never revive to active")
	}
	if !repo.LifecycleSuccessorAllowed(repo.LifecycleMissing, repo.LifecycleActive) {
		t.Fatalf("missing worktree (transient unmount/absence) must be allowed to return to active")
	}
}
