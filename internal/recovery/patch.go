package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
)

// StrictPatchTarget validates a single-file unified diff patch and returns its
// relative target path. Rejects multi-file diffs, renames/copies/new/deleted
// files, binary patches, non-ASCII/unsafe path bytes, `.`/`..`, absolute paths,
// and `.git` at ANY directory depth.
func StrictPatchTarget(patch []byte) (string, bool) {
	if !utf8.Valid(patch) {
		return "", false
	}
	var (
		target    string
		hasTarget bool
		oldHeader string
		hasOld    bool
		newHeader string
		hasNew    bool
	)
	for _, rawLine := range strings.Split(string(patch), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		switch {
		case strings.HasPrefix(line, "diff --git a/"):
			val := strings.TrimPrefix(line, "diff --git a/")
			left, right, ok := strings.Cut(val, " b/")
			if !ok || hasTarget || left != right {
				return "", false
			}
			target = left
			hasTarget = true
		case strings.HasPrefix(line, "--- a/"):
			if hasOld {
				return "", false
			}
			oldHeader = strings.TrimPrefix(line, "--- a/")
			hasOld = true
		case strings.HasPrefix(line, "+++ b/"):
			if hasNew {
				return "", false
			}
			newHeader = strings.TrimPrefix(line, "+++ b/")
			hasNew = true
		case strings.HasPrefix(line, "--- "),
			strings.HasPrefix(line, "+++ "),
			strings.HasPrefix(line, "rename from "),
			strings.HasPrefix(line, "rename to "),
			strings.HasPrefix(line, "copy from "),
			strings.HasPrefix(line, "copy to "),
			strings.HasPrefix(line, "new file mode "),
			strings.HasPrefix(line, "deleted file mode "),
			strings.HasPrefix(line, "GIT binary patch"),
			strings.HasPrefix(line, "Binary files "):
			return "", false
		}
	}
	if !hasTarget || !hasOld || !hasNew || oldHeader != target || newHeader != target {
		return "", false
	}
	if target == "" || len(target) > 4096 || target[0] == '/' || target[len(target)-1] == '/' || strings.Contains(target, "//") {
		return "", false
	}
	for i := 0; i < len(target); i++ {
		b := target[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '/' || b == '_' || b == '-' || b == '.'
		if !ok {
			return "", false
		}
	}
	for _, seg := range strings.Split(target, "/") {
		if seg == "" || seg == "." || seg == ".." || seg == ".git" {
			return "", false
		}
	}
	return target, true
}

// ResolveCanonicalTargetPath resolves rawPath by canonicalizing its deepest
// existing ancestor and appending any not-yet-created suffix segments (for
// `write_file`). Rejects relative paths, `.`/`..` segments, and broken symlinks.
func ResolveCanonicalTargetPath(rawPath string) (string, bool) {
	if rawPath == "" || rawPath[0] != '/' || strings.IndexByte(rawPath, 0) >= 0 {
		return "", false
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	cur := filepath.Clean(rawPath)
	var missing []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", false
			}
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			if _, err := security.ValidateLexicalAbsolutePath(resolved); err != nil {
				return "", false
			}
			return resolved, true
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
}

// PatchApplyStatus classifies the verified outcome of ApplySupervisedPatch.
type PatchApplyStatus string

const (
	PatchApplied  PatchApplyStatus = "applied"
	PatchFailed   PatchApplyStatus = "failed"
	PatchRejected PatchApplyStatus = "rejected"
	PatchUnknown  PatchApplyStatus = "unknown"
)

// ApplyPatchReq requests supervised application of a bundle's tracked diff.
type ApplyPatchReq struct {
	BundleID     model.RecoveryBundleID
	WorktreeID   model.WorktreeID
	WorktreeRoot string
}

// ApplyPatchResult reports the verified supervised patch outcome.
type ApplyPatchResult struct {
	Status     PatchApplyStatus
	TargetPath string
	Reason     string
}

// ApplySupervisedPatch applies a single-file unified diff from a Complete,
// non-raced, non-redacted RecoveryBundle under per-worktree fence, confined
// ownership checks, pre/post AffectedPathGitProof, and `--reverse --check`.
func (s *RecoveryBarrierService) ApplySupervisedPatch(
	ctx context.Context,
	req ApplyPatchReq,
) (ApplyPatchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req.BundleID.Validate() != nil || req.WorktreeID.Validate() != nil || req.WorktreeRoot == "" {
		return ApplyPatchResult{Status: PatchRejected, Reason: "invalid_input"}, ErrInvalidInput
	}

	rec, found, err := s.store.GetBundle(ctx, req.BundleID)
	if err != nil {
		return ApplyPatchResult{Status: PatchUnknown, Reason: "store_error"}, errors.Join(ErrStoreFailed, err)
	}
	if !found {
		return ApplyPatchResult{Status: PatchRejected, Reason: "bundle_not_found"}, ErrBundleNotFound
	}
	var meta BundleMetadata
	if err := json.Unmarshal([]byte(rec.MetadataJSON), &meta); err != nil {
		return ApplyPatchResult{Status: PatchRejected, Reason: "corrupt_metadata"}, ErrBundleCorrupt
	}
	if rec.Status != StatusComplete || meta.OrderingIntegrity != OrderingComplete || len(meta.Omissions) > 0 {
		return ApplyPatchResult{Status: PatchRejected, Reason: "incomplete_or_raced_bundle"}, ErrPatchRejected
	}

	maxDecomp := max(s.budget.MaxBundleBytes*maxDecompressFactor, minDecompressCap)
	payload, err := DecodePayloadZstd(rec.PayloadZstd, maxDecomp)
	if err != nil {
		return ApplyPatchResult{Status: PatchRejected, Reason: "corrupt_payload"}, err
	}

	var trackedDiffs []BundleItem
	for _, it := range payload.Items {
		if it.Kind == ItemTrackedDiff {
			trackedDiffs = append(trackedDiffs, it)
		}
	}
	if len(trackedDiffs) != 1 || trackedDiffs[0].ItemRef != "git:tracked_diff" {
		return ApplyPatchResult{Status: PatchRejected, Reason: "ambiguous_patch_content"}, ErrPatchRejected
	}
	selected := trackedDiffs[0]
	if selected.RedactionSpans != 0 ||
		selected.SecretDigest != "" ||
		selected.ProtectedLength != selected.OriginalLength ||
		len(selected.ProtectedRelPath) > 0 {
		return ApplyPatchResult{Status: PatchRejected, Reason: "redacted_content"}, ErrPatchRejected
	}

	patchBytes := selected.ProtectedBytes
	if int64(len(patchBytes)) != selected.OriginalLength {
		return ApplyPatchResult{Status: PatchRejected, Reason: "length_mismatch"}, ErrBundleCorrupt
	}
	targetRel, ok := StrictPatchTarget(patchBytes)
	if !ok {
		return ApplyPatchResult{Status: PatchRejected, Reason: "unsupported_patch_shape"}, ErrPatchRejected
	}

	release, err := s.fence.TryAcquire(req.WorktreeID)
	if err != nil {
		return ApplyPatchResult{Status: PatchUnknown, Reason: "fence_busy"}, err
	}
	defer release()

	runCtx, cancel := context.WithTimeout(ctx, s.budget.Timeout)
	defer cancel()

	pinnedRoot, err := security.OpenOwnedPrivate(req.WorktreeRoot)
	if err != nil {
		return ApplyPatchResult{Status: PatchRejected, Reason: "unsafe_worktree_root"}, ErrNotAdmitted
	}
	defer pinnedRoot.Close()

	rootFS := repo.FilesystemIdentity{Device: pinnedRoot.Identity().Dev, Inode: pinnedRoot.Identity().Ino}
	pinnedDir, err := repo.OpenPinnedDir(req.WorktreeRoot, rootFS)
	if err != nil {
		return ApplyPatchResult{Status: PatchRejected, Reason: "pin_failed"}, ErrProbeFailed
	}
	defer pinnedDir.Close()

	readLim := security.ReadLimits{
		SingleFileRemaining:     s.budget.MaxBundleBytes,
		UntrackedTotalRemaining: s.budget.MaxBundleBytes,
		BundleRemaining:         s.budget.MaxBundleBytes,
	}
	beforeBytes, _, err := pinnedRoot.ReadFile(runCtx, targetRel, readLim)
	if err != nil {
		return ApplyPatchResult{Status: PatchRejected, Reason: "target_unreadable", TargetPath: targetRel}, ErrProbeFailed
	}
	probeLim := repo.DefaultProbeLimits()
	probeLim.MaxDuration = s.budget.Timeout
	gitBefore, err := repo.ProbeAffectedPathGitProofPinned(runCtx, pinnedDir, targetRel, probeLim)
	if err != nil || gitBefore == nil {
		return ApplyPatchResult{Status: PatchRejected, Reason: "git_proof_unavailable", TargetPath: targetRel}, ErrProbeFailed
	}

	checkRes, err := runGitApply(runCtx, pinnedDir.ProcPath(), patchBytes, patchCheck)
	if err != nil || !checkRes.success || checkRes.timedOut || checkRes.truncated {
		return ApplyPatchResult{Status: PatchRejected, Reason: "preflight_check_failed", TargetPath: targetRel}, ErrPatchRejected
	}
	afterCheckBytes, _, err := pinnedRoot.ReadFile(runCtx, targetRel, readLim)
	if err != nil || !bytes.Equal(beforeBytes, afterCheckBytes) {
		return ApplyPatchResult{Status: PatchRejected, Reason: "preflight_raced", TargetPath: targetRel}, ErrPatchRejected
	}
	gitAfterCheck, err := repo.ProbeAffectedPathGitProofPinned(runCtx, pinnedDir, targetRel, probeLim)
	if err != nil || gitAfterCheck == nil || *gitBefore != *gitAfterCheck {
		return ApplyPatchResult{Status: PatchRejected, Reason: "preflight_git_raced", TargetPath: targetRel}, ErrPatchRejected
	}
	if err := pinnedRoot.Revalidate(); err != nil {
		return ApplyPatchResult{Status: PatchRejected, Reason: "root_raced", TargetPath: targetRel}, ErrPatchRejected
	}

	applyRes, err := runGitApply(runCtx, pinnedDir.ProcPath(), patchBytes, patchApply)
	if err != nil || applyRes.timedOut || applyRes.truncated || applyRes.signaled {
		return ApplyPatchResult{Status: PatchUnknown, Reason: "apply_ambiguous", TargetPath: targetRel}, nil
	}
	if err := pinnedRoot.RevalidateStable(); err != nil {
		return ApplyPatchResult{Status: PatchUnknown, Reason: "post_root_changed", TargetPath: targetRel}, nil
	}
	gitPost, err := repo.ProbeAffectedPathGitProofPinned(runCtx, pinnedDir, targetRel, probeLim)
	if err != nil || gitPost == nil || *gitPost != *gitBefore {
		return ApplyPatchResult{Status: PatchUnknown, Reason: "post_git_changed", TargetPath: targetRel}, nil
	}

	if applyRes.success {
		revRes, err := runGitApply(runCtx, pinnedDir.ProcPath(), patchBytes, patchReverseCheck)
		if err == nil && revRes.success && !revRes.timedOut && !revRes.truncated && !revRes.signaled {
			return ApplyPatchResult{Status: PatchApplied, TargetPath: targetRel}, nil
		}
		return ApplyPatchResult{Status: PatchUnknown, Reason: "reverse_check_failed", TargetPath: targetRel}, nil
	}

	recheck, err := runGitApply(runCtx, pinnedDir.ProcPath(), patchBytes, patchCheck)
	if err != nil || !recheck.success || recheck.timedOut || recheck.truncated {
		return ApplyPatchResult{Status: PatchUnknown, Reason: "failure_unverified", TargetPath: targetRel}, nil
	}
	postBytes, _, err := pinnedRoot.ReadFileAfterOwnedMutation(runCtx, targetRel, readLim)
	if err == nil && bytes.Equal(postBytes, beforeBytes) {
		return ApplyPatchResult{Status: PatchFailed, Reason: "apply_failed_unchanged", TargetPath: targetRel}, nil
	}
	return ApplyPatchResult{Status: PatchUnknown, Reason: "post_state_diverged", TargetPath: targetRel}, nil
}

type patchMode uint8

const (
	patchCheck patchMode = iota + 1
	patchApply
	patchReverseCheck
)

type gitApplyResult struct {
	success   bool
	signaled  bool
	timedOut  bool
	truncated bool
}

func runGitApply(ctx context.Context, cwd string, patch []byte, mode patchMode) (gitApplyResult, error) {
	if ctx.Err() != nil {
		return gitApplyResult{timedOut: true}, ErrDeadlineExpired
	}
	var args []string
	switch mode {
	case patchCheck:
		args = []string{"--no-pager", "apply", "--check", "--whitespace=nowarn", "-"}
	case patchApply:
		args = []string{"--no-pager", "apply", "--whitespace=nowarn", "-"}
	case patchReverseCheck:
		args = []string{"--no-pager", "apply", "--reverse", "--check", "--whitespace=nowarn", "-"}
	default:
		return gitApplyResult{}, ErrInvalidInput
	}
	gitBin := "/usr/bin/git"
	if _, err := os.Stat(gitBin); err != nil {
		gitBin = "/bin/git"
	}
	cmd := exec.Command(gitBin, args...)
	cmd.Dir = cwd
	cmd.Env = repo.HermeticGitEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return gitApplyResult{}, ErrProbeFailed
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return gitApplyResult{}, ErrProbeFailed
	}
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return gitApplyResult{}, ErrProbeFailed
	}
	if err := cmd.Start(); err != nil {
		return gitApplyResult{}, ErrProbeFailed
	}

	pid := cmd.Process.Pid
	killGroup := func() {
		if pid > 0 {
			_ = unix.Kill(-pid, unix.SIGKILL)
		}
		_ = cmd.Process.Kill()
	}

	var (
		truncated atomic.Bool
		timedOut  atomic.Bool
		done      = make(chan struct{})
	)
	go func() {
		select {
		case <-ctx.Done():
			timedOut.Store(true)
			killGroup()
		case <-done:
		}
	}()

	drainBounded := func(r io.Reader) {
		var buf [4096]byte
		rem := gitApplyOutputLimit
		for {
			n, rerr := r.Read(buf[:])
			if n > 0 {
				if n > rem {
					if truncated.CompareAndSwap(false, true) {
						killGroup()
					}
					_, _ = io.Copy(io.Discard, r)
					return
				}
				rem -= n
			}
			if rerr != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); drainBounded(stdoutPipe) }()
	go func() { defer wg.Done(); drainBounded(stderrPipe) }()

	go func() {
		_, _ = stdinPipe.Write(patch)
		_ = stdinPipe.Close()
	}()

	wg.Wait()
	waitErr := cmd.Wait()
	close(done)

	res := gitApplyResult{
		timedOut:  timedOut.Load(),
		truncated: truncated.Load(),
	}
	if waitErr == nil {
		res.success = true
	} else {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				res.signaled = true
			}
		}
	}
	return res, nil
}
