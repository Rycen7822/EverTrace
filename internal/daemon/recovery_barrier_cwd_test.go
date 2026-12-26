//go:build linux

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestDaemonRecoveryBarrierResolvesTargetPathWhenHookCwdDiffers(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	env := newTestDaemonEnv(t, "")
	parentDir := filepath.Join(env.root, "workspace")
	repoA := filepath.Join(parentDir, "repo-a")
	repoB := filepath.Join(parentDir, "repo-b")
	unadmittedDir := filepath.Join(parentDir, "unadmitted")
	for _, dir := range []string{repoA, repoB, unadmittedDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	initDirtyRepo := func(dir, initial, modified string) {
		t.Helper()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
			}
		}
		runGit("init", "-q")
		filePath := filepath.Join(dir, "hello.txt")
		if err := os.WriteFile(filePath, []byte(initial), 0o600); err != nil {
			t.Fatalf("write initial hello.txt: %v", err)
		}
		runGit("add", "hello.txt")
		runGit("commit", "-q", "-m", "init")
		if err := os.WriteFile(filePath, []byte(modified), 0o600); err != nil {
			t.Fatalf("modify hello.txt: %v", err)
		}
	}

	initDirtyRepo(repoA, "a-v1\n", "a-v2-dirty\n")
	initDirtyRepo(repoB, "b-v1\n", "b-v2-dirty\n")

	symlinkRepoA := filepath.Join(parentDir, "symlink-repo-a")
	if err := os.Symlink(repoA, symlinkRepoA); err != nil {
		t.Fatalf("symlink repoA: %v", err)
	}

	repoAID := model.NewRepositoryID()
	wtAID := model.NewWorktreeID()
	repoBID := model.NewRepositoryID()
	wtBID := model.NewWorktreeID()

	admitWorktree := func(st *store.Store, rID model.RepositoryID, wID model.WorktreeID, dir string) {
		t.Helper()
		var gitStat syscall.Stat_t
		if err := syscall.Lstat(filepath.Join(dir, ".git"), &gitStat); err != nil {
			t.Fatalf("stat %s/.git: %v", dir, err)
		}
		nowUS := time.Now().UnixMicro()
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       rID.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       int64(gitStat.Dev),
				CommonDirIno:       int64(gitStat.Ino),
				CurrentPath:        dir,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			return tx.UpsertWorktree(store.Worktree{
				WorktreeID:       wID.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     rID.String(),
				Kind:             "main",
				Lifecycle:        "active",
				CurrentPath:      &dir,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{}`,
			})
		}); err != nil {
			t.Fatalf("admit %s: %v", dir, err)
		}
	}

	{
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatalf("pre-open store: %v", err)
		}
		admitWorktree(st, repoAID, wtAID, repoA)
		admitWorktree(st, repoBID, wtBID, repoB)
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{
		RecoveryAdapterManifestID: "manifest-barrier-cwd-test",
	})

	hookBin := filepath.Join(t.TempDir(), "evertrace-hook")
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", hookBin, "../../cmd/evertrace-hook")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build evertrace-hook: %v\n%s", err, out)
	}
	snapPath := hostwire.SnapshotPath(d.DataDir())

	bundleCountForWT := func(wtID model.WorktreeID) int {
		t.Helper()
		var cnt int
		err := d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`
				SELECT COUNT(*) FROM recovery_bundles
				WHERE worktree_id = ? AND status = 'complete'
			`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, wtID.String())
			if stmt.Step() {
				cnt = int(stmt.ColumnInt64(0))
			}
			return stmt.Err()
		})
		if err != nil {
			t.Fatalf("count recovery bundles: %v", err)
		}
		return cnt
	}

	runHook := func(procCwd string, payload map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		cmd := exec.Command(hookBin, "--runtime-snapshot", snapPath)
		cmd.Dir = procCwd
		cmd.Stdin = bytes.NewReader(raw)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("run evertrace-hook in %s: %v stderr=%q", procCwd, err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected hook stderr: %q", stderr.String())
		}
		return stdout.String()
	}

	const convID = "1ef42da6-2578-4c43-856c-b2f85c301c23"

	// 1. BUG-006 exact repro: Pi PreToolUse `bash` `git reset --hard` with payload cwd=repoA
	// while hook OS cwd=parentDir MUST capture a real recovery bundle (bundlesDelta >= 1).
	before := bundleCountForWT(wtAID)
	out := runHook(parentDir, map[string]any{
		"host_kind": "pi", "cwd": repoA, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug006-pi",
		"tool_input": map[string]any{"command": "git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_pi_reset", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi reset with parent OS cwd expected allow after capture, got %q", out)
	}
	if after := bundleCountForWT(wtAID); after != before+1 {
		t.Fatalf("Pi reset with parent OS cwd bundlesDelta = %d, want 1 (before=%d after=%d)", after-before, before, after)
	}

	// 2. Pi PreToolUse `cd repo-a && git reset --hard` with payload cwd=parentDir and OS cwd=parentDir.
	before = bundleCountForWT(wtAID)
	out = runHook(parentDir, map[string]any{
		"host_kind": "pi", "cwd": parentDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug006-pi",
		"tool_input": map[string]any{"command": "cd repo-a && git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_pi_cd", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi cd reset expected allow after capture, got %q", out)
	}
	if after := bundleCountForWT(wtAID); after != before+1 {
		t.Fatalf("Pi cd reset bundlesDelta = %d, want 1", after-before)
	}

	// 3. AGY PreToolUse `edit_file` targeting repo-a/hello.txt while payload cwd=parentDir & OS cwd=parentDir.
	before = bundleCountForWT(wtAID)
	out = runHook(parentDir, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": convID, "cwd": parentDir, "stepIdx": 1,
		"toolCall": map[string]any{
			"id": "call_agy_edit", "name": "edit_file",
			"args": map[string]any{"Path": filepath.Join(repoA, "hello.txt")},
		},
	})
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY edit_file expected allow after capture, got %q", out)
	}
	if after := bundleCountForWT(wtAID); after != before+1 {
		t.Fatalf("AGY edit_file bundlesDelta = %d, want 1", after-before)
	}

	// 4. AGY PreToolUse `write_file` creating a brand-new file in a not-yet-created subdir of repo-a.
	before = bundleCountForWT(wtAID)
	out = runHook(parentDir, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": convID, "cwd": parentDir, "stepIdx": 2,
		"toolCall": map[string]any{
			"id": "call_agy_write", "name": "write_file",
			"args": map[string]any{"Path": filepath.Join(repoA, "new-sub", "brand-new.txt")},
		},
	})
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY write_file expected allow after capture, got %q", out)
	}
	if after := bundleCountForWT(wtAID); after != before+1 {
		t.Fatalf("AGY write_file bundlesDelta = %d, want 1", after-before)
	}

	// 5. Symlinked target path pointing to repoA resolves via EvalSymlinks and captures repoA.
	before = bundleCountForWT(wtAID)
	out = runHook(parentDir, map[string]any{
		"host_kind": "pi", "cwd": symlinkRepoA, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug006-pi",
		"tool_input": map[string]any{"command": "git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_pi_symlink", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("symlink repoA reset expected allow after capture, got %q", out)
	}
	if after := bundleCountForWT(wtAID); after != before+1 {
		t.Fatalf("symlink repoA bundlesDelta = %d, want 1", after-before)
	}

	// 6. Unadmitted non-repo path behaves cleanly: ErrNotAdmitted -> allow with 0 bundles captured.
	beforeA, beforeB := bundleCountForWT(wtAID), bundleCountForWT(wtBID)
	out = runHook(parentDir, map[string]any{
		"host_kind": "pi", "cwd": unadmittedDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug006-pi",
		"tool_input": map[string]any{"command": "git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_unadmitted", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("unadmitted path expected allow, got %q", out)
	}
	if bundleCountForWT(wtAID) != beforeA || bundleCountForWT(wtBID) != beforeB {
		t.Fatalf("unadmitted path must not create recovery bundles: A=%d->%d B=%d->%d",
			beforeA, bundleCountForWT(wtAID), beforeB, bundleCountForWT(wtBID))
	}

	// 7. Cross-worktree destructive shell command spanning repoA AND repoB MUST fail closed (deny).
	out = runHook(parentDir, map[string]any{
		"host_kind": "pi", "cwd": parentDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug006-pi",
		"tool_input": map[string]any{"command": "cd repo-a && git reset --hard && cd ../repo-b && git reset --hard"},
		"tool_name":  "bash", "tool_use_id": "call_cross_wt", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("cross-worktree command must fail closed (deny), got %q", out)
	}

	// 8. When an admitted worktree is targeted and barrier capture fails (e.g. fence busy),
	// hook MUST fail closed (deny) rather than silently allowing.
	releaseFence, err := d.recoverySvc.Fence().TryAcquire(wtAID)
	if err != nil {
		t.Fatalf("TryAcquire wtA fence: %v", err)
	}
	out = runHook(parentDir, map[string]any{
		"host_kind": "pi", "cwd": repoA, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug006-pi",
		"tool_input": map[string]any{"command": "git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_fenced", "transcript_path": nil, "turn_id": "turn-1",
	})
	releaseFence()
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("fenced admitted worktree must fail closed (deny), got %q", out)
	}

	// 9. Direct daemon handler checks:
	// - Wrong peer UID (SO_PEERCRED mismatch) MUST be rejected even with an admitted TargetPath.
	// - Unadmitted TargetPath with non-admitted peer cwd MUST return ErrorUntrusted.
	// - Legacy omitted TargetPath with admitted /proc/<pid>/cwd still resolves cleanly.
	locAdmitted := ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-uid-check",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               repoA,
	}
	wrongUID := &ipc.ConnContext{
		ClientKind: ipc.ClientHook,
		PeerCred: &ipc.PeerCredentials{
			PID: int32(os.Getpid()),
			UID: uint32(os.Geteuid()) + 1,
		},
	}
	if _, err := d.handleRecoveryBarrier(context.Background(), wrongUID, locAdmitted); err == nil {
		t.Fatal("expected handleRecoveryBarrier to reject mismatched peer UID")
	} else if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("mismatched peer UID err = %v, want ErrorUntrusted", err)
	}

	// Direct UDS check: unadmitted TargetPath returns ipc.ErrNotAdmitted cleanly.
	hook, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientHook, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	_, err = hook.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-unadmitted",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               unadmittedDir,
	})
	if !errors.Is(err, ipc.ErrNotAdmitted) {
		t.Fatalf("unadmitted TargetPath err = %v, want ipc.ErrNotAdmitted", err)
	}

	// Legacy omitted TargetPath resolves via /proc/<pid>/cwd when hook OS cwd IS in repoB.
	beforeB = bundleCountForWT(wtBID)
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(repoB); err != nil {
		t.Fatalf("Chdir repoB: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	termLegacy, err := hook.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-legacy-proc-cwd",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
	})
	if err != nil || termLegacy.Status != ipc.RecoveryRequestComplete || termLegacy.RecoveryBundleID == nil {
		t.Fatalf("legacy omitted TargetPath failed: term=%+v err=%v", termLegacy, err)
	}
	if afterB := bundleCountForWT(wtBID); afterB != beforeB+1 {
		t.Fatalf("legacy omitted TargetPath bundlesDelta = %d, want 1", afterB-beforeB)
	}

	// 10. R2-BUG-020: dangling symlinks pointing into admitted repoA MUST resolve to repoA
	// and capture a real recovery bundle (never climbing out to unadmittedDir and allowing).
	outsideDir := filepath.Join(parentDir, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}
	danglingAbs := filepath.Join(outsideDir, "dangling_link.txt")
	if err := os.Symlink(filepath.Join(repoA, "brand_new_target.txt"), danglingAbs); err != nil {
		t.Fatalf("symlink danglingAbs: %v", err)
	}
	danglingRel := filepath.Join(outsideDir, "rel_dangling.txt")
	if err := os.Symlink("../repo-a/new-sub/rel_target.txt", danglingRel); err != nil {
		t.Fatalf("symlink danglingRel: %v", err)
	}
	chainTail := filepath.Join(outsideDir, "chain_tail.txt")
	if err := os.Symlink("../repo-a/chain_new.txt", chainTail); err != nil {
		t.Fatalf("symlink chainTail: %v", err)
	}
	chainHead := filepath.Join(outsideDir, "chain_head.txt")
	if err := os.Symlink("chain_tail.txt", chainHead); err != nil {
		t.Fatalf("symlink chainHead: %v", err)
	}
	danglingUnadmitted := filepath.Join(outsideDir, "dangling_unadmitted.txt")
	if err := os.Symlink(filepath.Join(unadmittedDir, "brand_new_unadmitted.txt"), danglingUnadmitted); err != nil {
		t.Fatalf("symlink danglingUnadmitted: %v", err)
	}
	loopA := filepath.Join(outsideDir, "loop_a.txt")
	loopB := filepath.Join(outsideDir, "loop_b.txt")
	if err := os.Symlink("loop_b.txt", loopA); err != nil {
		t.Fatalf("symlink loopA: %v", err)
	}
	if err := os.Symlink("loop_a.txt", loopB); err != nil {
		t.Fatalf("symlink loopB: %v", err)
	}

	// 10a. Pi write targeting danglingAbs with cwd=outsideDir -> captures bundle on repoA.
	before = bundleCountForWT(wtAID)
	out = runHook(outsideDir, map[string]any{
		"host_kind": "pi", "cwd": outsideDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug020-pi",
		"tool_input": map[string]any{"path": danglingAbs, "content": "hi"}, "tool_name": "write",
		"tool_use_id": "call_pi_dangling_abs", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi danglingAbs write expected allow after capture, got %q", out)
	}
	if after := bundleCountForWT(wtAID); after != before+1 {
		t.Fatalf("Pi danglingAbs write bundlesDelta = %d, want 1", after-before)
	}

	// 10b. AGY write_file targeting danglingAbs with cwd=outsideDir -> captures bundle on repoA.
	before = bundleCountForWT(wtAID)
	out = runHook(outsideDir, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": convID, "cwd": outsideDir, "stepIdx": 3,
		"toolCall": map[string]any{
			"id": "call_agy_dangling_abs", "name": "write_file",
			"args": map[string]any{"Path": danglingAbs, "Content": "hi"},
		},
	})
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY danglingAbs write_file expected allow after capture, got %q", out)
	}
	if after := bundleCountForWT(wtAID); after != before+1 {
		t.Fatalf("AGY danglingAbs write_file bundlesDelta = %d, want 1", after-before)
	}

	// 10c. Relative & chained dangling symlinks into repoA also capture recovery bundles.
	for i, linkPath := range []string{danglingRel, chainHead} {
		before = bundleCountForWT(wtAID)
		out = runHook(outsideDir, map[string]any{
			"host_kind": "pi", "cwd": outsideDir, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "bug020-pi",
			"tool_input": map[string]any{"path": linkPath, "content": "hi"}, "tool_name": "write",
			"tool_use_id": "call_pi_dangling_chain_" + string(rune('0'+i)), "transcript_path": nil, "turn_id": "turn-1",
		})
		if !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Fatalf("Pi dangling link %s expected allow after capture, got %q", linkPath, out)
		}
		if after := bundleCountForWT(wtAID); after != before+1 {
			t.Fatalf("Pi dangling link %s bundlesDelta = %d, want 1", linkPath, after-before)
		}
	}

	// 10d. Dangling symlink pointing to unadmitted target still allows with 0 bundles captured.
	beforeA, beforeB = bundleCountForWT(wtAID), bundleCountForWT(wtBID)
	out = runHook(outsideDir, map[string]any{
		"host_kind": "pi", "cwd": outsideDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug020-pi",
		"tool_input": map[string]any{"path": danglingUnadmitted, "content": "hi"}, "tool_name": "write",
		"tool_use_id": "call_pi_dangling_unadmitted", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi danglingUnadmitted expected allow, got %q", out)
	}
	if bundleCountForWT(wtAID) != beforeA || bundleCountForWT(wtBID) != beforeB {
		t.Fatalf("danglingUnadmitted must capture 0 bundles: A=%d->%d B=%d->%d",
			beforeA, bundleCountForWT(wtAID), beforeB, bundleCountForWT(wtBID))
	}

	// 10e. Symlink loop MUST fail closed (deny via hook AND ErrorScopeUnresolved over IPC).
	out = runHook(outsideDir, map[string]any{
		"host_kind": "pi", "cwd": outsideDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "bug020-pi",
		"tool_input": map[string]any{"path": loopA, "content": "hi"}, "tool_name": "write",
		"tool_use_id": "call_pi_symlink_loop", "transcript_path": nil, "turn_id": "turn-1",
	})
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("symlink loop must fail closed (deny), got %q", out)
	}
	hookLoop, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientHook, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect hookLoop: %v", err)
	}
	defer hookLoop.Close()

	_, err = hookLoop.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-symlink-loop",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               loopA,
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorScopeUnresolved {
		t.Fatalf("symlink loop barrier err = %v, want ErrorScopeUnresolved", err)
	}
}

func TestCanonicalizeExistingBarrierPathSymlinkEdges(t *testing.T) {
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("EvalSymlinks root: %v", err)
	}
	repoSub := filepath.Join(realRoot, "repo-a", "sub")
	outside := filepath.Join(realRoot, "outside")
	for _, d := range []string{repoSub, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// Symlink target with intermediate dir symlink followed by `..` MUST resolve
	// component-by-component (POSIX order), landing inside repo-a rather than outside.
	dirLink := filepath.Join(outside, "dir_to_repo_sub")
	if err := os.Symlink(repoSub, dirLink); err != nil {
		t.Fatalf("symlink dirLink: %v", err)
	}
	sneaky := filepath.Join(outside, "sneaky")
	if err := os.Symlink(dirLink+"/../new.txt", sneaky); err != nil {
		t.Fatalf("symlink sneaky: %v", err)
	}
	got, err := canonicalizeExistingBarrierPath(sneaky)
	want := filepath.Join(realRoot, "repo-a", "new.txt")
	if err != nil || got != want {
		t.Fatalf("canonicalizeExistingBarrierPath(sneaky) = (%q, %v), want (%q, nil)", got, err, want)
	}

	// Self-loop and >40-hop chain must return errBarrierSymlinkLoop.
	selfLoop := filepath.Join(outside, "self")
	if err := os.Symlink("self", selfLoop); err != nil {
		t.Fatalf("symlink self: %v", err)
	}
	if _, err := canonicalizeExistingBarrierPath(selfLoop); !errors.Is(err, errBarrierSymlinkLoop) {
		t.Fatalf("self-loop err = %v, want errBarrierSymlinkLoop", err)
	}

	prev := filepath.Join(realRoot, "repo-a", "deep_new.txt")
	for i := 0; i <= maxBarrierSymlinkHops; i++ {
		link := filepath.Join(outside, "hop_"+string(rune('a'+(i%26)))+"_"+string(rune('0'+(i/26))))
		if err := os.Symlink(prev, link); err != nil {
			t.Fatalf("symlink hop %d: %v", i, err)
		}
		prev = link
	}
	if _, err := canonicalizeExistingBarrierPath(prev); !errors.Is(err, errBarrierSymlinkLoop) {
		t.Fatalf(">40-hop chain err = %v, want errBarrierSymlinkLoop", err)
	}
}

func TestDaemonRecoveryBarrierFailsClosedOnAncestorTargets(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	env := newTestDaemonEnv(t, "")
	workDir := filepath.Join(env.root, "work")
	repoA := filepath.Join(workDir, "repoA")
	repoB := filepath.Join(workDir, "repoB")
	outsideDir := filepath.Join(env.root, "outside")
	for _, dir := range []string{repoA, repoB, outsideDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	initRepo := func(dir string) {
		t.Helper()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
			}
		}
		runGit("init", "-q")
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("v1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "a.txt")
		runGit("commit", "-q", "-m", "init")
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("v2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	initRepo(repoA)
	initRepo(repoB)

	linkToWork := filepath.Join(outsideDir, "link-to-work")
	if err := os.Symlink(workDir, linkToWork); err != nil {
		t.Fatalf("symlink linkToWork: %v", err)
	}

	wtAID := model.NewWorktreeID()
	wtBID := model.NewWorktreeID()
	admit := func(st *store.Store, wID model.WorktreeID, dir string) {
		t.Helper()
		var gitStat syscall.Stat_t
		if err := syscall.Lstat(filepath.Join(dir, ".git"), &gitStat); err != nil {
			t.Fatal(err)
		}
		rID := model.NewRepositoryID()
		nowUS := time.Now().UnixMicro()
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       rID.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       int64(gitStat.Dev),
				CommonDirIno:       int64(gitStat.Ino),
				CurrentPath:        dir,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			return tx.UpsertWorktree(store.Worktree{
				WorktreeID:       wID.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     rID.String(),
				Kind:             "main",
				Lifecycle:        "active",
				CurrentPath:      &dir,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{}`,
			})
		}); err != nil {
			t.Fatalf("admit %s: %v", dir, err)
		}
	}
	{
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatal(err)
		}
		admit(st, wtAID, repoA)
		admit(st, wtBID, repoB)
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{RecoveryAdapterManifestID: "manifest-r4-001"})
	cc := &ipc.ConnContext{
		ClientKind: ipc.ClientHook,
		PeerCred: &ipc.PeerCredentials{
			PID: int32(os.Getpid()),
			UID: uint32(os.Geteuid()),
		},
	}

	// Direct resolveAdmittedWorktreeForPeer must fail closed with ErrorScopeUnresolved
	// whenever any target candidate is a strict ancestor of an active admitted worktree.
	for _, tc := range []struct {
		name string
		loc  ipc.RecoveryBarrierLocator
	}{
		{"single_ancestor", ipc.RecoveryBarrierLocator{TargetPath: workDir}},
		{"outside_plus_ancestor", ipc.RecoveryBarrierLocator{
			TargetPath:  filepath.Join(outsideDir, "x"),
			TargetPaths: []string{filepath.Join(outsideDir, "x"), workDir},
		}},
		{"repoA_plus_ancestor", ipc.RecoveryBarrierLocator{
			TargetPath:  filepath.Join(repoA, "x"),
			TargetPaths: []string{filepath.Join(repoA, "x"), workDir},
		}},
		{"symlink_to_ancestor", ipc.RecoveryBarrierLocator{TargetPath: linkToWork}},
		{"filesystem_root", ipc.RecoveryBarrierLocator{TargetPath: "/"}},
	} {
		_, _, _, ok, err := d.resolveAdmittedWorktreeForPeer(context.Background(), cc, tc.loc)
		if ok || err == nil {
			t.Fatalf("%s: resolveAdmittedWorktreeForPeer = (ok=%v, err=%v), want ErrorScopeUnresolved", tc.name, ok, err)
		}
		if code, hasCode := ipc.ErrorCodeOf(err); !hasCode || code != model.ErrorScopeUnresolved {
			t.Fatalf("%s: err = %v, want ErrorScopeUnresolved", tc.name, err)
		}
	}

	// End-to-end live hook + daemon barrier check.
	hookBin := filepath.Join(t.TempDir(), "evertrace-hook")
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", hookBin, "../../cmd/evertrace-hook")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build evertrace-hook: %v\n%s", err, out)
	}
	snapPath := hostwire.SnapshotPath(d.DataDir())

	runPiBash := func(procCwd, payloadCwd, command, id string) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"host_kind": "pi", "cwd": payloadCwd, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "r4-001",
			"tool_input": map[string]any{"command": command}, "tool_name": "bash",
			"tool_use_id": id, "transcript_path": nil, "turn_id": "turn-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(hookBin, "--runtime-snapshot", snapPath)
		cmd.Dir = procCwd
		cmd.Stdin = bytes.NewReader(raw)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("evertrace-hook %q: %v stderr=%q", command, err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		return stdout.String()
	}

	denyCases := []struct {
		cwd string
		cmd string
	}{
		{outsideDir, "rm -rf " + workDir},
		{outsideDir, "rm -rf " + linkToWork},
		{outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && mv " + workDir + " " + filepath.Join(outsideDir, "gone")},
		{outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && rm -rf " + workDir + "/repo*/a.txt"},
		{repoA, "rm " + filepath.Join(repoA, "x") + " && rm -rf " + workDir + "/repo*/a.txt"},
		{repoA, "rm " + filepath.Join(repoA, "x") + " && rm -rf " + workDir + "/{repoA,repoB}/a.txt"},
		{repoA, "rm " + filepath.Join(repoA, "x") + " && rm -rf " + workDir},
	}
	for i, tc := range denyCases {
		out := runPiBash(tc.cwd, tc.cwd, tc.cmd, "call_r4_001_deny_"+string(rune('a'+i)))
		if !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("live hook (%q) = %q, want deny", tc.cmd, out)
		}
	}

	// Benign controls still allow cleanly.
	for i, tc := range []struct{ cwd, cmd string }{
		{outsideDir, "ls -la " + workDir},
		{workDir, "ls -la " + workDir},
		{outsideDir, "rm " + filepath.Join(workDir, "scratch.txt")},
	} {
		out := runPiBash(tc.cwd, tc.cwd, tc.cmd, "call_r4_001_allow_"+string(rune('a'+i)))
		if !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Errorf("benign live hook (%q) = %q, want allow", tc.cmd, out)
		}
	}

	// R4-BUG-002 + #1111/#1116 live hook+daemon checks: plain SegmentCommand mutators
	// and combined short -ft<dir> must deny across repoA+repoB and snapshot repoA from outsideDir.
	bundleCount := func(wID model.WorktreeID) int {
		t.Helper()
		var cnt int
		err := d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(
				`SELECT COUNT(*) FROM recovery_bundles WHERE worktree_id = ? AND status = 'complete'`,
			)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, wID.String())
			if stmt.Step() {
				cnt = int(stmt.ColumnInt64(0))
			}
			return stmt.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		return cnt
	}

	plainMutators := []string{
		"find %s -delete",
		"git -C %s rm -rf a.txt",
		"cd %s && git rm a.txt",
		"sed -i 's/a/b/' %s/a.txt",
		"truncate -s 0 %s/a.txt",
		"shred %s/a.txt",
		"dd if=/dev/zero of=%s/a.txt",
		"cp /dev/null %s/a.txt",
		"tee %s/a.txt",
		"mv -ft%s " + filepath.Join(outsideDir, "src"),
		"env mv -ft%s " + filepath.Join(outsideDir, "src"),
	}
	for i, tmpl := range plainMutators {
		crossCmd := "rm " + filepath.Join(repoA, "a.txt") + " && " + strings.ReplaceAll(tmpl, "%s", repoB)
		out := runPiBash(repoA, repoA, crossCmd, "call_r4_002_cross_"+string(rune('a'+i)))
		if !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("R4-BUG-002 cross-repo live (%q) = %q, want deny", crossCmd, out)
		}

		beforeA := bundleCount(wtAID)
		outCmd := "rm " + filepath.Join(outsideDir, "x") + " && " + strings.ReplaceAll(tmpl, "%s", repoA)
		out = runPiBash(outsideDir, outsideDir, outCmd, "call_r4_002_out_"+string(rune('a'+i)))
		if !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Errorf("R4-BUG-002 outside->repoA live (%q) = %q, want allow after capture", outCmd, out)
		}
		if afterA := bundleCount(wtAID); afterA != beforeA+1 {
			t.Errorf("R4-BUG-002 outside->repoA (%q) bundlesDelta=%d, want 1", outCmd, afterA-beforeA)
		}
	}
}

func TestDaemonRecoveryBarrierProtectedTargetsAndAllowAbsent(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	env := newTestDaemonEnv(t, "")
	workDir := filepath.Join(env.root, "work")
	repoA := filepath.Join(workDir, "repoA")
	subDir := filepath.Join(repoA, "subdir")
	outsideDir := filepath.Join(env.root, "outside")
	for _, dir := range []string{subDir, outsideDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoA}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	helloPath := filepath.Join(repoA, "hello.txt")
	subFile := filepath.Join(subDir, "nested.txt")
	if err := os.WriteFile(helloPath, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subFile, []byte("nested\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "hello.txt", "subdir/nested.txt")
	runGit("commit", "-q", "-m", "init")
	if err := os.WriteFile(helloPath, []byte("v2-dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(repoA, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", fifoPath, err)
	}

	repoAID := model.NewRepositoryID()
	wtAID := model.NewWorktreeID()
	{
		var gitStat syscall.Stat_t
		if err := syscall.Lstat(filepath.Join(repoA, ".git"), &gitStat); err != nil {
			t.Fatal(err)
		}
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatal(err)
		}
		nowUS := time.Now().UnixMicro()
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       repoAID.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       int64(gitStat.Dev),
				CommonDirIno:       int64(gitStat.Ino),
				CurrentPath:        repoA,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			return tx.UpsertWorktree(store.Worktree{
				WorktreeID:       wtAID.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     repoAID.String(),
				Kind:             "main",
				Lifecycle:        "active",
				CurrentPath:      &repoA,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{}`,
			})
		}); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{RecoveryAdapterManifestID: "manifest-gap5a"})
	hookBin := filepath.Join(t.TempDir(), "evertrace-hook")
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", hookBin, "../../cmd/evertrace-hook")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build evertrace-hook: %v\n%s", err, out)
	}
	snapPath := hostwire.SnapshotPath(d.DataDir())

	runHook := func(procCwd string, payload map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(hookBin, "--runtime-snapshot", snapPath)
		cmd.Dir = procCwd
		cmd.Stdin = bytes.NewReader(raw)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("evertrace-hook: %v stderr=%q", err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		return stdout.String()
	}

	latestBundle := func() (status, fp string, count int) {
		t.Helper()
		err := d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`
				SELECT status, COALESCE(fence_fingerprint, '')
				FROM recovery_bundles
				WHERE worktree_id = ?
				ORDER BY rowid DESC
				LIMIT 1
			`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, wtAID.String())
			if stmt.Step() {
				status = stmt.ColumnText(0)
				fp = stmt.ColumnText(1)
			}
			if err := stmt.Err(); err != nil {
				return err
			}
			cntStmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM recovery_bundles WHERE worktree_id = ?`)
			if err != nil {
				return err
			}
			defer cntStmt.Close()
			cntStmt.BindText(1, wtAID.String())
			if cntStmt.Step() {
				count = int(cntStmt.ColumnInt64(0))
			}
			return cntStmt.Err()
		})
		if err != nil {
			t.Fatalf("query recovery_bundles: %v", err)
		}
		return status, fp, count
	}

	const convID = "2ef42da6-2578-4c43-856c-b2f85c301c24"

	// 1. Existing target inside admitted worktree is validated & hashed in ProtectedTargets.
	// Compare fence_fingerprint for git reset --hard (no ProtectedTargets) vs AGY edit_file
	// on hello.txt vs Pi bash `rm hello.txt` on the exact same repo state.
	out := runHook(outsideDir, map[string]any{
		"host_kind": "pi", "cwd": repoA, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "gap5a",
		"tool_input": map[string]any{"command": "git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_git_reset", "transcript_path": nil, "turn_id": "t1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("git reset --hard expected allow, got %q", out)
	}
	stReset, fpReset, _ := latestBundle()
	if stReset != "complete" || !strings.HasPrefix(fpReset, "recovery-fence-v2:") {
		t.Fatalf("git reset bundle = (%q, %q), want complete + recovery-fence-v2", stReset, fpReset)
	}

	out = runHook(outsideDir, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": convID, "cwd": outsideDir, "stepIdx": 1,
		"toolCall": map[string]any{
			"id": "agy_edit_existing", "name": "edit_file",
			"args": map[string]any{"Path": helloPath},
		},
	})
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY edit_file existing expected allow, got %q", out)
	}
	stEdit, fpEdit, _ := latestBundle()
	if stEdit != "complete" || !strings.HasPrefix(fpEdit, "recovery-fence-v2:") {
		t.Fatalf("AGY edit_file bundle = (%q, %q), want complete + recovery-fence-v2", stEdit, fpEdit)
	}
	if fpEdit == fpReset {
		t.Fatalf("edit_file ProtectedTargets must hash target into fence_fingerprint: fpEdit == fpReset == %q", fpEdit)
	}

	// Pi bash `rm hello.txt` also hashes the existing regular target identically to edit_file.
	out = runHook(outsideDir, map[string]any{
		"host_kind": "pi", "cwd": outsideDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "gap5a",
		"tool_input": map[string]any{"command": "rm " + helloPath}, "tool_name": "bash",
		"tool_use_id": "call_rm_existing", "transcript_path": nil, "turn_id": "t1",
	})
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi bash rm existing expected allow, got %q", out)
	}
	stRm, fpRm, _ := latestBundle()
	if stRm != "complete" || fpRm != fpEdit {
		t.Fatalf("Pi bash rm existing bundle = (%q, %q), want (complete, %q)", stRm, fpRm, fpEdit)
	}

	// Updating hello.txt mtime without changing contents or git diff MUST change the
	// ProtectedTargets fence fingerprint for edit_file while leaving git reset unchanged.
	nextTime := time.Now().Add(5 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(helloPath, nextTime, nextTime); err != nil {
		t.Fatalf("Chtimes hello.txt: %v", err)
	}
	out = runHook(outsideDir, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": convID, "cwd": outsideDir, "stepIdx": 2,
		"toolCall": map[string]any{
			"id": "agy_edit_chtimes", "name": "edit_file",
			"args": map[string]any{"Path": helloPath},
		},
	})
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY edit_file after Chtimes expected allow, got %q", out)
	}
	_, fpEditAfter, _ := latestBundle()
	if fpEditAfter == fpEdit {
		t.Fatalf("changing protected target mtime must change fence_fingerprint: still %q", fpEditAfter)
	}

	// 2. write_file (and Pi write) on a brand-new absent file sets AllowAbsentTargets=true and succeeds.
	newFile := filepath.Join(repoA, "new-sub", "brand-new.txt")
	out = runHook(outsideDir, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": convID, "cwd": outsideDir, "stepIdx": 3,
		"toolCall": map[string]any{
			"id": "agy_write_absent", "name": "write_file",
			"args": map[string]any{"Path": newFile, "Content": "created"},
		},
	})
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY write_file absent expected allow, got %q", out)
	}
	stWrite, fpWrite, _ := latestBundle()
	if stWrite != "complete" || !strings.HasPrefix(fpWrite, "recovery-fence-v2:") {
		t.Fatalf("AGY write_file absent bundle = (%q, %q), want complete + recovery-fence-v2", stWrite, fpWrite)
	}
	if fpWrite == fpReset || fpWrite == fpEditAfter {
		t.Fatalf("write_file absent target must hash absent fence entry: fpWrite=%q fpReset=%q fpEdit=%q",
			fpWrite, fpReset, fpEditAfter)
	}

	// 3. edit_file (and Pi edit/edit_file) on absent, directory, or FIFO targets MUST fail closed.
	missingPath := filepath.Join(repoA, "does-not-exist.txt")
	for _, tc := range []struct {
		name     string
		toolName string
		path     string
	}{
		{"agy_edit_absent", "edit_file", missingPath},
		{"agy_edit_subdir", "edit_file", subDir},
		{"agy_edit_root", "edit_file", repoA},
		{"agy_edit_fifo", "edit_file", fifoPath},
		{"agy_write_subdir", "write_file", subDir},
		{"agy_write_fifo", "write_file", fifoPath},
	} {
		out = runHook(outsideDir, map[string]any{
			"hookEventName": "PreToolUse", "conversationId": convID, "cwd": outsideDir, "stepIdx": 4,
			"toolCall": map[string]any{
				"id": "call_" + tc.name, "name": tc.toolName,
				"args": map[string]any{"Path": tc.path},
			},
		})
		if !strings.Contains(out, `"decision":"deny"`) {
			t.Errorf("%s expected fail-closed deny, got %q", tc.name, out)
		}
		if st, _, _ := latestBundle(); st != "failed" {
			t.Errorf("%s expected terminal failed bundle row, got %q", tc.name, st)
		}
	}

	for _, toolName := range []string{"edit", "edit_file"} {
		out = runHook(outsideDir, map[string]any{
			"host_kind": "pi", "cwd": outsideDir, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "gap5a",
			"tool_input": map[string]any{"path": missingPath}, "tool_name": toolName,
			"tool_use_id": "call_pi_" + toolName + "_absent", "transcript_path": nil, "turn_id": "t1",
		})
		if !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("Pi %s on absent target expected fail-closed deny, got %q", toolName, out)
		}
	}

	// Direct UDS IPC check: edit_file on absent target returns ErrorInternal (NOT ErrNotAdmitted),
	// while write_file on absent target succeeds with StatusComplete.
	hook, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientHook, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	_, err = hook.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-direct-edit-absent",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               missingPath,
		ToolName:                 "edit_file",
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorInternal {
		t.Fatalf("direct edit_file absent err = %v, want ErrorInternal (fail closed)", err)
	}
	termWrite, err := hook.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-direct-write-absent",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               filepath.Join(repoA, "direct-new.txt"),
		ToolName:                 "write_file",
	})
	if err != nil || termWrite.Status != ipc.RecoveryRequestComplete || termWrite.RecoveryBundleID == nil {
		t.Fatalf("direct write_file absent failed: term=%+v err=%v", termWrite, err)
	}

	// 4. Bash / shell commands work cleanly without false denials on directories,
	// absent files, or shell redirections creating new files.
	bashAllowCases := []struct {
		name string
		cwd  string
		cmd  string
	}{
		{"rm_f_nonexistent", repoA, "rm -f " + missingPath},
		{"rm_rf_subdir", outsideDir, "rm -rf " + subDir},
		{"redir_new_file", outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && echo hi > " + filepath.Join(repoA, "redir-new.txt")},
		{"cp_new_file", outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && cp /dev/null " + filepath.Join(repoA, "cp-new.txt")},
		{"tee_new_file", outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && tee " + filepath.Join(repoA, "tee-new.txt")},
	}
	for _, tc := range bashAllowCases {
		_, _, beforeCnt := latestBundle()
		out = runHook(tc.cwd, map[string]any{
			"host_kind": "pi", "cwd": tc.cwd, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "gap5a",
			"tool_input": map[string]any{"command": tc.cmd}, "tool_name": "bash",
			"tool_use_id": "call_bash_" + tc.name, "transcript_path": nil, "turn_id": "t1",
		})
		if !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Errorf("Pi bash %s (%q) expected allow, got %q", tc.name, tc.cmd, out)
		}
		st, _, afterCnt := latestBundle()
		if st != "complete" || afterCnt != beforeCnt+1 {
			t.Errorf("Pi bash %s bundle = (status=%q count=%d->%d), want complete +1", tc.name, st, beforeCnt, afterCnt)
		}
	}

	for _, tc := range []struct{ name, cmd string }{
		{"agy_rm_f_nonexistent", "rm -f " + missingPath},
		{"agy_rm_rf_subdir", "rm -rf " + subDir},
	} {
		_, _, beforeCnt := latestBundle()
		out = runHook(outsideDir, map[string]any{
			"hookEventName": "PreToolUse", "conversationId": convID, "cwd": outsideDir, "stepIdx": 5,
			"toolCall": map[string]any{
				"id": "call_" + tc.name, "name": "run_command",
				"args": map[string]any{"CommandLine": tc.cmd},
			},
		})
		if !strings.Contains(out, `"decision":"allow"`) {
			t.Errorf("AGY run_command %s (%q) expected allow, got %q", tc.name, tc.cmd, out)
		}
		st, _, afterCnt := latestBundle()
		if st != "complete" || afterCnt != beforeCnt+1 {
			t.Errorf("AGY run_command %s bundle = (status=%q count=%d->%d), want complete +1", tc.name, st, beforeCnt, afterCnt)
		}
	}
}
