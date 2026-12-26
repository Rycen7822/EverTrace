package repo

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Probe",
		"GIT_AUTHOR_EMAIL=probe@example.invalid",
		"GIT_COMMITTER_NAME=Probe",
		"GIT_COMMITTER_EMAIL=probe@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func makePrivateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	return dir
}

func TestArgvAuditAndHermeticGitEnv(t *testing.T) {
	allowed := []string{"rev-parse", "worktree", "config"}
	ops := []GitProbeOp{
		{Kind: OpRevParseIdentity},
		{Kind: OpWorktreeListPorcelain},
		{Kind: OpConfigCoreWorktree},
	}
	for _, op := range ops {
		argv, err := op.Argv()
		if err != nil {
			t.Fatalf("op %d Argv() failed: %v", op.Kind, err)
		}
		if len(argv) < 2 || argv[0] != "--no-pager" || !slices.Contains(allowed, argv[1]) {
			t.Fatalf("unexpected argv for op %d: %v", op.Kind, argv)
		}
	}
	if _, err := (GitProbeOp{Kind: 99}).Argv(); err == nil {
		t.Fatalf("expected error for unknown op kind")
	}

	env := HermeticGitEnv()
	for _, want := range []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"HOME=/nonexistent",
		"LC_ALL=C",
	} {
		if !slices.Contains(env, want) {
			t.Fatalf("missing required hermetic env var %q in %v", want, env)
		}
	}
}

func TestGitOidRejectsInvalidInputs(t *testing.T) {
	if _, err := ParseGitOid(strings.Repeat("a", 40)); err != nil {
		t.Fatalf("valid sha1 rejected: %v", err)
	}
	if _, err := ParseGitOid(strings.Repeat("0123456789abcdef", 4)); err != nil {
		t.Fatalf("valid sha256 rejected: %v", err)
	}
	for _, bad := range []string{"--upload-pack=evil", strings.Repeat("A", 40), strings.Repeat("g", 40), strings.Repeat("a", 39), ""} {
		if _, err := ParseGitOid(bad); err == nil {
			t.Fatalf("expected GitOid rejection for %q", bad)
		}
	}
}

func TestWorkspaceLocationAndProbeIdentitySeparatePlainUnbornBareCorrupt(t *testing.T) {
	var _ GitProbe = DefaultGitProbe{}
	temp := makePrivateTempDir(t)
	plain := filepath.Join(temp, "plain")
	nested := filepath.Join(plain, "nested")
	if err := os.MkdirAll(filepath.Join(nested, "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "HEAD"), []byte("ordinary application data\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	lim := DefaultProbeLimits()
	refs := []string{"session_import_preflight:test"}

	if hasSigns, err := WorkspaceHasGitSigns(ctx, nested); err != nil || hasSigns {
		t.Fatalf("plain dir with fake HEAD+objects must not have git signs: (%v, %v)", hasSigns, err)
	}
	plainEv, err := ProbeRepository(ctx, nested, HostTrustTrusted, refs, 1, lim)
	if err != nil || plainEv.UnavailableReason == nil || *plainEv.UnavailableReason != ReasonNonGit {
		t.Fatalf("expected NonGit for plain dir, got (%+v, %v)", plainEv.UnavailableReason, err)
	}

	runGit(t, plain, "init", "-q", "--initial-branch=main")
	if hasSigns, err := WorkspaceHasGitSigns(ctx, nested); err != nil || !hasSigns {
		t.Fatalf("unborn repo should have git signs: (%v, %v)", hasSigns, err)
	}
	unbornEv, err := ProbeRepository(ctx, nested, HostTrustTrusted, refs, 1, lim)
	if err != nil || unbornEv.UnavailableReason != nil || unbornEv.HeadOid != nil || unbornEv.CommonDirFilesystem == nil {
		t.Fatalf("unborn probe failed: %+v, err=%v", unbornEv, err)
	}
	if _, err := os.Stat(filepath.Join(plain, ".git", "index.lock")); !os.IsNotExist(err) {
		t.Fatalf("read-only git probe must never create .git/index.lock")
	}

	broken := filepath.Join(temp, "broken")
	if err := os.Mkdir(broken, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, ".git"), []byte("not a git admin pointer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WorkspaceHasGitSigns(ctx, broken); err == nil {
		t.Fatalf("expected error for corrupt .git pointer")
	}
	brokenEv, err := ProbeRepository(ctx, broken, HostTrustTrusted, refs, 1, lim)
	if err != nil || brokenEv.UnavailableReason == nil || *brokenEv.UnavailableReason == ReasonNonGit {
		t.Fatalf("corrupt .git pointer must not be NonGit: %+v", brokenEv.UnavailableReason)
	}

	expiredCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if _, err := WorkspaceHasGitSigns(expiredCtx, nested); !errors.Is(err, ErrProbeUnavailable) {
		t.Fatalf("expected timeout error on expired ctx, got %v", err)
	}
	timeoutEv, err := ProbeRepository(expiredCtx, nested, HostTrustTrusted, refs, 1, lim)
	if err != nil || timeoutEv.UnavailableReason == nil || *timeoutEv.UnavailableReason != ReasonTimeout {
		t.Fatalf("expected ReasonTimeout, got (%+v, %v)", timeoutEv.UnavailableReason, err)
	}

	bare := filepath.Join(temp, "bare")
	if err := os.Mkdir(bare, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, bare, "init", "-q", "--bare")
	if hasSigns, err := WorkspaceHasGitSigns(ctx, bare); err != nil || !hasSigns {
		t.Fatalf("bare repo must have git signs: (%v, %v)", hasSigns, err)
	}
	bareEv, err := ProbeRepository(ctx, bare, HostTrustTrusted, refs, 1, lim)
	if err != nil || bareEv.UnavailableReason == nil || *bareEv.UnavailableReason == ReasonNonGit {
		t.Fatalf("bare repo probe must not classify as NonGit: %+v", bareEv.UnavailableReason)
	}
}

func TestProbeWorktreeResolvesSubmoduleAndSeparateGitDir(t *testing.T) {
	ctx := context.Background()
	lim := DefaultProbeLimits()

	t.Run("submodule_linked_worktree", func(t *testing.T) {
		base := makePrivateTempDir(t)
		srcSub := filepath.Join(base, "src-sub")
		superDir := filepath.Join(base, "super")
		subWT := filepath.Join(base, "sub-wt")
		for _, d := range []string{srcSub, superDir} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		runGit(t, srcSub, "init", "-q", "--initial-branch=main")
		if err := os.WriteFile(filepath.Join(srcSub, "s.txt"), []byte("sub\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, srcSub, "add", ".")
		runGit(t, srcSub, "commit", "-q", "-m", "sub-init")

		runGit(t, superDir, "init", "-q", "--initial-branch=main")
		runGit(t, superDir, "-c", "protocol.file.allow=always", "submodule", "add", "-q", srcSub, "sub")
		runGit(t, superDir, "commit", "-q", "-m", "add-sub")

		subMain := filepath.Join(superDir, "sub")
		runGit(t, subMain, "worktree", "add", "-q", "-b", "sub-feat", subWT)

		canonSubMain, _ := filepath.EvalSymlinks(subMain)
		ev, err := ProbeRepository(ctx, subWT, HostTrustTrusted, []string{"probe:sub-wt"}, 100, lim)
		if err != nil || ev.UnavailableReason != nil {
			t.Fatalf("ProbeRepository(subWT) failed: %+v, err=%v", ev, err)
		}
		view := NewRepositoryCurrentView()
		res, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev})
		if err != nil || res.Kind != ResolutionCreate || len(res.Repositories) != 1 {
			t.Fatalf("ResolveRepository(subWT) failed: kind=%s repos=%d err=%v", res.Kind, len(res.Repositories), err)
		}
		if res.Repositories[0].CurrentPath != canonSubMain {
			t.Fatalf("expected CurrentPath=%q, got %q", canonSubMain, res.Repositories[0].CurrentPath)
		}
	})

	t.Run("separate_git_dir", func(t *testing.T) {
		base := makePrivateTempDir(t)
		extGitDir := filepath.Join(base, "ext-gitdir")
		workMain := filepath.Join(base, "work-main")
		sepWT := filepath.Join(base, "sep-wt")

		runGit(t, base, "init", "-q", "--initial-branch=main", "--separate-git-dir="+extGitDir, workMain)
		runGit(t, workMain, "config", "core.worktree", "../work-main")
		if err := os.WriteFile(filepath.Join(workMain, "a.txt"), []byte("sep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, workMain, "add", ".")
		runGit(t, workMain, "commit", "-q", "-m", "sep-init")
		runGit(t, workMain, "worktree", "add", "-q", "-b", "sep-feat", sepWT)

		canonWorkMain, _ := filepath.EvalSymlinks(workMain)
		ev, err := ProbeRepository(ctx, sepWT, HostTrustTrusted, []string{"probe:sep-wt"}, 100, lim)
		if err != nil || ev.UnavailableReason != nil {
			t.Fatalf("ProbeRepository(sepWT) failed: %+v, err=%v", ev, err)
		}
		view := NewRepositoryCurrentView()
		res, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &ev})
		if err != nil || res.Kind != ResolutionCreate || len(res.Repositories) != 1 {
			t.Fatalf("ResolveRepository(sepWT) failed: kind=%s repos=%d err=%v", res.Kind, len(res.Repositories), err)
		}
		if res.Repositories[0].CurrentPath != canonWorkMain {
			t.Fatalf("expected CurrentPath=%q, got %q", canonWorkMain, res.Repositories[0].CurrentPath)
		}
	})
}
