//go:build linux

package testkit

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	DefaultGitAuthorName        = "EverTrace Test"
	DefaultGitAuthorEmail       = "test@evertrace.local"
	baseGitEpoch          int64 = 1760000000
)

type GitRepo struct {
	Dir string

	mu        sync.Mutex
	commitSeq int64
}

func InitGitRepo(t testing.TB, dir string) *GitRepo {
	t.Helper()
	Mkdir700(t, dir)
	absDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("testkit.InitGitRepo: Abs(%s): %v", dir, err)
	}
	repo := &GitRepo{Dir: absDir}
	if _, _, err := repo.RunRaw("init", "-b", "main"); err != nil {
		// Fallback for older git versions without `init -b`.
		repo.Run(t, "init")
		repo.Run(t, "symbolic-ref", "HEAD", "refs/heads/main")
	}
	repo.Run(t, "config", "user.name", DefaultGitAuthorName)
	repo.Run(t, "config", "user.email", DefaultGitAuthorEmail)
	repo.Run(t, "config", "commit.gpgsign", "false")
	repo.Run(t, "config", "core.autocrlf", "false")
	return repo
}

func HermeticGitEnv(authorEpoch int64) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	ts := strconv.FormatInt(authorEpoch, 10) + " +0000"
	return []string{
		"PATH=" + pathVal,
		"HOME=/nonexistent",
		"LC_ALL=C",
		"TZ=UTC",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_AUTHOR_NAME=" + DefaultGitAuthorName,
		"GIT_AUTHOR_EMAIL=" + DefaultGitAuthorEmail,
		"GIT_COMMITTER_NAME=" + DefaultGitAuthorName,
		"GIT_COMMITTER_EMAIL=" + DefaultGitAuthorEmail,
		"GIT_AUTHOR_DATE=" + ts,
		"GIT_COMMITTER_DATE=" + ts,
	}
}

func (r *GitRepo) nextTimestamp() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	ts := baseGitEpoch + r.commitSeq*60
	r.commitSeq++
	return ts
}

func (r *GitRepo) RunRaw(args ...string) (string, string, error) {
	return r.runRawAt(r.nextTimestamp(), args...)
}

func (r *GitRepo) runRawAt(epoch int64, args ...string) (string, string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = r.Dir
	cmd.Env = HermeticGitEnv(epoch)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), err
}

func (r *GitRepo) Run(t testing.TB, args ...string) string {
	t.Helper()
	stdout, stderr, err := r.RunRaw(args...)
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\nstdout: %s\nstderr: %s", args, r.Dir, err, stdout, stderr)
	}
	return stdout
}

func (r *GitRepo) WriteFile(t testing.TB, relPath string, content []byte) string {
	t.Helper()
	full := filepath.Join(r.Dir, relPath)
	Mkdir700(t, filepath.Dir(full))
	if err := os.WriteFile(full, content, 0o600); err != nil {
		t.Fatalf("GitRepo.WriteFile write %s: %v", full, err)
	}
	return full
}

func (r *GitRepo) CommitFile(t testing.TB, relPath string, content []byte, message string) string {
	t.Helper()
	r.WriteFile(t, relPath, content)
	r.Run(t, "add", "--", relPath)
	r.Run(t, "commit", "-m", message)
	return r.HeadSHA(t)
}

func (r *GitRepo) HeadSHA(t testing.TB) string {
	t.Helper()
	return r.Run(t, "rev-parse", "HEAD")
}

func (r *GitRepo) AddWorktree(t testing.TB, dir, branch string) *GitRepo {
	t.Helper()
	absDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("GitRepo.AddWorktree Abs(%s): %v", dir, err)
	}
	Mkdir700(t, filepath.Dir(absDir))
	if branch == "" {
		r.Run(t, "worktree", "add", "--detach", absDir)
	} else {
		if _, _, err := r.RunRaw("show-ref", "--verify", "--quiet", "refs/heads/"+branch); err == nil {
			r.Run(t, "worktree", "add", absDir, branch)
		} else {
			r.Run(t, "worktree", "add", "-b", branch, absDir)
		}
	}
	_ = os.Chmod(absDir, 0o700)
	return &GitRepo{Dir: absDir, commitSeq: r.commitSeq + 100}
}

func (r *GitRepo) SetRemote(t testing.TB, name, rawURL string) {
	t.Helper()
	if _, _, err := r.RunRaw("remote", "get-url", name); err == nil {
		r.Run(t, "remote", "set-url", name, rawURL)
	} else {
		r.Run(t, "remote", "add", name, rawURL)
	}
}

func (r *GitRepo) CorruptObjects(t testing.TB) int {
	t.Helper()
	gitCommon := r.Run(t, "rev-parse", "--git-common-dir")
	if !filepath.IsAbs(gitCommon) {
		gitCommon = filepath.Join(r.Dir, gitCommon)
	}
	objectsDir := filepath.Join(gitCommon, "objects")
	corrupted := 0
	err := filepath.WalkDir(objectsDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		_ = os.Chmod(path, 0o600)
		if err := os.WriteFile(path, []byte("corrupted-git-object-bytes"), 0o600); err != nil {
			return err
		}
		corrupted++
		return nil
	})
	if err != nil {
		t.Fatalf("GitRepo.CorruptObjects(%s): %v", objectsDir, err)
	}
	if corrupted == 0 {
		t.Fatalf("GitRepo.CorruptObjects(%s): found no object files to corrupt", objectsDir)
	}
	return corrupted
}
