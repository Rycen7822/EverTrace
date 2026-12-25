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
	// DefaultGitAuthorName is the deterministic author/committer name for hermetic repos.
	DefaultGitAuthorName = "EverTrace Test"
	// DefaultGitAuthorEmail is the deterministic author/committer email for hermetic repos.
	DefaultGitAuthorEmail = "test@evertrace.local"
	// baseGitEpoch is 2025-10-09T08:53:20Z, incremented by 60s per commit for determinism.
	baseGitEpoch int64 = 1760000000
)

// GitRepo manages an isolated, hermetic git repository or linked worktree with
// cleared GIT_* variables and deterministic author/committer timestamps.
type GitRepo struct {
	Dir string

	mu        sync.Mutex
	commitSeq int64
}

// InitGitRepo initializes a new hermetic git repository at dir (creating dir
// with mode 0700 if needed) on branch "main".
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

// OpenGitRepo wraps an existing git repository or worktree directory.
func OpenGitRepo(dir string) *GitRepo {
	return &GitRepo{Dir: filepath.Clean(dir)}
}

// HermeticGitEnv constructs a clean git environment with all inherited GIT_*
// variables stripped, global/system gitconfig disabled, and deterministic
// author/committer identity and UTC timestamp.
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

// RunRaw executes git in r.Dir under a hermetic environment and returns
// stdout, stderr, and any execution error without failing t.
func (r *GitRepo) RunRaw(args ...string) (string, string, error) {
	return r.runRawAt(r.nextTimestamp(), args...)
}

func (r *GitRepo) runRawAt(epoch int64, args ...string) (string, string, error) {
	shArgs := append([]string{"-c", `umask 0077 && exec git "$@"`, "_"}, args...)
	cmd := exec.Command("/bin/sh", shArgs...)
	cmd.Dir = r.Dir
	cmd.Env = HermeticGitEnv(epoch)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	procUmaskMu.RLock()
	startErr := cmd.Start()
	procUmaskMu.RUnlock()
	if startErr != nil {
		return "", "", startErr
	}
	err := cmd.Wait()
	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), err
}

// Run executes git in r.Dir under a hermetic environment and fails t on error.
func (r *GitRepo) Run(t testing.TB, args ...string) string {
	t.Helper()
	stdout, stderr, err := r.RunRaw(args...)
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\nstdout: %s\nstderr: %s", args, r.Dir, err, stdout, stderr)
	}
	return stdout
}

// WriteFile writes content to relPath inside r.Dir (creating parent dirs).
func (r *GitRepo) WriteFile(t testing.TB, relPath string, content []byte) string {
	t.Helper()
	full := filepath.Join(r.Dir, relPath)
	Mkdir700(t, filepath.Dir(full))
	if err := os.WriteFile(full, content, 0o600); err != nil {
		t.Fatalf("GitRepo.WriteFile write %s: %v", full, err)
	}
	return full
}

// CommitFile writes relPath, stages it, creates a deterministic commit, and
// returns the resulting 40-character HEAD commit SHA.
func (r *GitRepo) CommitFile(t testing.TB, relPath string, content []byte, message string) string {
	t.Helper()
	r.WriteFile(t, relPath, content)
	r.Run(t, "add", "--", relPath)
	r.Run(t, "commit", "-m", message)
	return r.HeadSHA(t)
}

// CommitAll stages all changes in the worktree, creates a deterministic commit,
// and returns the resulting HEAD commit SHA.
func (r *GitRepo) CommitAll(t testing.TB, message string) string {
	t.Helper()
	r.Run(t, "add", "-A")
	r.Run(t, "commit", "-m", message)
	return r.HeadSHA(t)
}

// HeadSHA returns the current 40-character HEAD commit SHA.
func (r *GitRepo) HeadSHA(t testing.TB) string {
	t.Helper()
	return r.Run(t, "rev-parse", "HEAD")
}

// AddWorktree adds a linked worktree at dir. If branch is non-empty, creates
// that new branch from HEAD (or checks it out if it already exists); if branch
// is empty, attaches a detached worktree at HEAD.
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
		// Check if branch already exists.
		if _, _, err := r.RunRaw("show-ref", "--verify", "--quiet", "refs/heads/"+branch); err == nil {
			r.Run(t, "worktree", "add", absDir, branch)
		} else {
			r.Run(t, "worktree", "add", "-b", branch, absDir)
		}
	}
	_ = os.Chmod(absDir, 0o700)
	return &GitRepo{Dir: absDir, commitSeq: r.commitSeq + 100}
}

// RemoveWorktree removes a linked worktree directory.
func (r *GitRepo) RemoveWorktree(t testing.TB, dir string, force bool) {
	t.Helper()
	args := []string{"worktree", "remove"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, dir)
	r.Run(t, args...)
}

// SetRemote adds or updates a git remote URL (e.g. "origin").
func (r *GitRepo) SetRemote(t testing.TB, name, rawURL string) {
	t.Helper()
	if _, _, err := r.RunRaw("remote", "get-url", name); err == nil {
		r.Run(t, "remote", "set-url", name, rawURL)
	} else {
		r.Run(t, "remote", "add", name, rawURL)
	}
}

// CorruptObjects intentionally corrupts loose objects and packfiles under
// .git/objects to test damaged-repository continuity handling (T-22).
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
