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

	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/storage/store"
)

func buildEvertraceHookBin(t *testing.T) string {
	t.Helper()
	hookBin := filepath.Join(t.TempDir(), "evertrace-hook")
	cmd := exec.Command("go", "build", "-trimpath", "-o", hookBin, "../../cmd/evertrace-hook")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build evertrace-hook: %v\n%s", err, out)
	}
	return hookBin
}

func runHookPayload(t *testing.T, hookBin, snapPath, procCwd string, payload map[string]any) string {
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

func piPreToolPayload(cwd, sessionID, toolName, toolUseID string, toolInput map[string]any) map[string]any {
	return map[string]any{
		"host_kind": "pi", "cwd": cwd, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": sessionID,
		"tool_input": toolInput, "tool_name": toolName,
		"tool_use_id": toolUseID, "transcript_path": nil, "turn_id": "turn-1",
	}
}

func agyPreToolPayload(convID, cwd string, stepIdx int, id, toolName string, args map[string]any) map[string]any {
	return map[string]any{
		"hookEventName": "PreToolUse", "conversationId": convID, "cwd": cwd, "stepIdx": stepIdx,
		"toolCall": map[string]any{"id": id, "name": toolName, "args": args},
	}
}

func completeBundleCount(t *testing.T, d *Daemon, wtID model.WorktreeID) int {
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

func latestBundleInfo(t *testing.T, d *Daemon, wtID model.WorktreeID) (status, fp string, count int) {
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
		stmt.BindText(1, wtID.String())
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
		cntStmt.BindText(1, wtID.String())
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

func TestDaemonRecoveryBarrierResolvesTargetPathWhenHookCwdDiffers(t *testing.T) {
	requireGit(t)

	env := newTestDaemonEnv(t, "")
	parentDir := filepath.Join(env.root, "workspace")
	repoA := filepath.Join(parentDir, "repo-a")
	repoB := filepath.Join(parentDir, "repo-b")
	unadmittedDir := filepath.Join(parentDir, "unadmitted")
	mustMkdirs(t, repoA, repoB, unadmittedDir)

	initDirtyGitRepo(t, repoA, "hello.txt", "a-v1\n", "a-v2-dirty\n", nil)
	initDirtyGitRepo(t, repoB, "hello.txt", "b-v1\n", "b-v2-dirty\n", nil)

	symlinkRepoA := filepath.Join(parentDir, "symlink-repo-a")
	mustSymlink(t, repoA, symlinkRepoA)

	wtAID, wtBID := model.NewWorktreeID(), model.NewWorktreeID()
	admitTestWorktrees(t, env.dataDir,
		worktreeAdmission{repoID: model.NewRepositoryID(), wtID: wtAID, dir: repoA},
		worktreeAdmission{repoID: model.NewRepositoryID(), wtID: wtBID, dir: repoB},
	)

	d, _, _ := startTestDaemon(t, env, Options{RecoveryAdapterManifestID: "manifest-barrier-cwd-test"})
	hookBin := buildEvertraceHookBin(t)
	snapPath := wire.SnapshotPath(d.DataDir())
	const convID = "1ef42da6-2578-4c43-856c-b2f85c301c23"

	allowCaptureCases := []struct {
		name     string
		wantText string
		payload  map[string]any
	}{
		{
			name:     "pi_reset_parent_os_cwd",
			wantText: `"permissionDecision":"allow"`,
			payload:  piPreToolPayload(repoA, "bug006-pi", "bash", "call_pi_reset", map[string]any{"command": "git reset --hard"}),
		},
		{
			name:     "pi_cd_reset",
			wantText: `"permissionDecision":"allow"`,
			payload:  piPreToolPayload(parentDir, "bug006-pi", "bash", "call_pi_cd", map[string]any{"command": "cd repo-a && git reset --hard"}),
		},
		{
			name:     "agy_edit_file",
			wantText: `"decision":"allow"`,
			payload:  agyPreToolPayload(convID, parentDir, 1, "call_agy_edit", "edit_file", map[string]any{"Path": filepath.Join(repoA, "hello.txt")}),
		},
		{
			name:     "agy_write_file",
			wantText: `"decision":"allow"`,
			payload: agyPreToolPayload(convID, parentDir, 2, "call_agy_write", "write_file",
				map[string]any{"Path": filepath.Join(repoA, "new-sub", "brand-new.txt")}),
		},
		{
			name:     "pi_symlink_repoA",
			wantText: `"permissionDecision":"allow"`,
			payload:  piPreToolPayload(symlinkRepoA, "bug006-pi", "bash", "call_pi_symlink", map[string]any{"command": "git reset --hard"}),
		},
	}
	for _, tc := range allowCaptureCases {
		before := completeBundleCount(t, d, wtAID)
		out := runHookPayload(t, hookBin, snapPath, parentDir, tc.payload)
		if !strings.Contains(out, tc.wantText) {
			t.Fatalf("%s expected %s, got %q", tc.name, tc.wantText, out)
		}
		if after := completeBundleCount(t, d, wtAID); after != before+1 {
			t.Fatalf("%s bundlesDelta = %d, want 1 (before=%d after=%d)", tc.name, after-before, before, after)
		}
	}

	beforeA, beforeB := completeBundleCount(t, d, wtAID), completeBundleCount(t, d, wtBID)
	out := runHookPayload(t, hookBin, snapPath, parentDir,
		piPreToolPayload(unadmittedDir, "bug006-pi", "bash", "call_unadmitted", map[string]any{"command": "git reset --hard"}))
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("unadmitted path expected allow, got %q", out)
	}
	if completeBundleCount(t, d, wtAID) != beforeA || completeBundleCount(t, d, wtBID) != beforeB {
		t.Fatalf("unadmitted path must not create recovery bundles: A=%d->%d B=%d->%d",
			beforeA, completeBundleCount(t, d, wtAID), beforeB, completeBundleCount(t, d, wtBID))
	}

	out = runHookPayload(t, hookBin, snapPath, parentDir, piPreToolPayload(parentDir, "bug006-pi", "bash", "call_cross_wt",
		map[string]any{"command": "cd repo-a && git reset --hard && cd ../repo-b && git reset --hard"}))
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("cross-worktree command must fail closed (deny), got %q", out)
	}

	releaseFence, err := d.recoverySvc.Fence().TryAcquire(wtAID)
	if err != nil {
		t.Fatalf("TryAcquire wtA fence: %v", err)
	}
	out = runHookPayload(t, hookBin, snapPath, parentDir,
		piPreToolPayload(repoA, "bug006-pi", "bash", "call_fenced", map[string]any{"command": "git reset --hard"}))
	releaseFence()
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("fenced admitted worktree must fail closed (deny), got %q", out)
	}

	wrongUID := &ipc.ConnContext{
		ClientKind: ipc.ClientHook,
		PeerCred:   &ipc.PeerCredentials{PID: int32(os.Getpid()), UID: uint32(os.Geteuid()) + 1},
	}
	_, err = d.handleRecoveryBarrier(context.Background(), wrongUID, ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-uid-check",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               repoA,
	})
	assertIPCErrorCode(t, err, model.ErrorUntrusted)

	hook := dialTestIPC(t, d, ipc.ClientHook, 5*time.Second)
	_, err = hook.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-unadmitted",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               unadmittedDir,
	})
	if !errors.Is(err, ipc.ErrNotAdmitted) {
		t.Fatalf("unadmitted TargetPath err = %v, want ipc.ErrNotAdmitted", err)
	}

	beforeB = completeBundleCount(t, d, wtBID)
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
	if afterB := completeBundleCount(t, d, wtBID); afterB != beforeB+1 {
		t.Fatalf("legacy omitted TargetPath bundlesDelta = %d, want 1", afterB-beforeB)
	}

	outsideDir := filepath.Join(parentDir, "outside")
	mustMkdirs(t, outsideDir)
	danglingAbs := filepath.Join(outsideDir, "dangling_link.txt")
	danglingRel := filepath.Join(outsideDir, "rel_dangling.txt")
	chainTail := filepath.Join(outsideDir, "chain_tail.txt")
	chainHead := filepath.Join(outsideDir, "chain_head.txt")
	danglingUnadmitted := filepath.Join(outsideDir, "dangling_unadmitted.txt")
	loopA := filepath.Join(outsideDir, "loop_a.txt")
	loopB := filepath.Join(outsideDir, "loop_b.txt")
	mustSymlink(t, filepath.Join(repoA, "brand_new_target.txt"), danglingAbs)
	mustSymlink(t, "../repo-a/new-sub/rel_target.txt", danglingRel)
	mustSymlink(t, "../repo-a/chain_new.txt", chainTail)
	mustSymlink(t, "chain_tail.txt", chainHead)
	mustSymlink(t, filepath.Join(unadmittedDir, "brand_new_unadmitted.txt"), danglingUnadmitted)
	mustSymlink(t, "loop_b.txt", loopA)
	mustSymlink(t, "loop_a.txt", loopB)

	danglingAllowCases := []struct {
		name     string
		wantText string
		payload  map[string]any
	}{
		{
			name:     "pi_dangling_abs",
			wantText: `"permissionDecision":"allow"`,
			payload:  piPreToolPayload(outsideDir, "bug020-pi", "write", "call_pi_dangling_abs", map[string]any{"path": danglingAbs, "content": "hi"}),
		},
		{
			name:     "agy_dangling_abs",
			wantText: `"decision":"allow"`,
			payload: agyPreToolPayload(convID, outsideDir, 3, "call_agy_dangling_abs", "write_file",
				map[string]any{"Path": danglingAbs, "Content": "hi"}),
		},
		{
			name:     "pi_dangling_rel",
			wantText: `"permissionDecision":"allow"`,
			payload:  piPreToolPayload(outsideDir, "bug020-pi", "write", "call_pi_dangling_chain_0", map[string]any{"path": danglingRel, "content": "hi"}),
		},
		{
			name:     "pi_dangling_chain",
			wantText: `"permissionDecision":"allow"`,
			payload:  piPreToolPayload(outsideDir, "bug020-pi", "write", "call_pi_dangling_chain_1", map[string]any{"path": chainHead, "content": "hi"}),
		},
	}
	for _, tc := range danglingAllowCases {
		before := completeBundleCount(t, d, wtAID)
		out := runHookPayload(t, hookBin, snapPath, outsideDir, tc.payload)
		if !strings.Contains(out, tc.wantText) {
			t.Fatalf("%s expected %s, got %q", tc.name, tc.wantText, out)
		}
		if after := completeBundleCount(t, d, wtAID); after != before+1 {
			t.Fatalf("%s bundlesDelta = %d, want 1", tc.name, after-before)
		}
	}

	beforeA, beforeB = completeBundleCount(t, d, wtAID), completeBundleCount(t, d, wtBID)
	out = runHookPayload(t, hookBin, snapPath, outsideDir, piPreToolPayload(outsideDir, "bug020-pi", "write",
		"call_pi_dangling_unadmitted", map[string]any{"path": danglingUnadmitted, "content": "hi"}))
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi danglingUnadmitted expected allow, got %q", out)
	}
	if completeBundleCount(t, d, wtAID) != beforeA || completeBundleCount(t, d, wtBID) != beforeB {
		t.Fatalf("danglingUnadmitted must capture 0 bundles: A=%d->%d B=%d->%d",
			beforeA, completeBundleCount(t, d, wtAID), beforeB, completeBundleCount(t, d, wtBID))
	}

	out = runHookPayload(t, hookBin, snapPath, outsideDir, piPreToolPayload(outsideDir, "bug020-pi", "write",
		"call_pi_symlink_loop", map[string]any{"path": loopA, "content": "hi"}))
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("symlink loop must fail closed (deny), got %q", out)
	}
	hookLoop := dialTestIPC(t, d, ipc.ClientHook, 5*time.Second)
	_, err = hookLoop.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-symlink-loop",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               loopA,
	})
	assertIPCErrorCode(t, err, model.ErrorScopeUnresolved)
}

func TestCanonicalizeExistingBarrierPathSymlinkEdges(t *testing.T) {
	realRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks root: %v", err)
	}
	repoSub := filepath.Join(realRoot, "repo-a", "sub")
	outside := filepath.Join(realRoot, "outside")
	mustMkdirs(t, repoSub, outside)

	dirLink := filepath.Join(outside, "dir_to_repo_sub")
	mustSymlink(t, repoSub, dirLink)
	sneaky := filepath.Join(outside, "sneaky")
	mustSymlink(t, dirLink+"/../new.txt", sneaky)
	got, err := canonicalizeExistingBarrierPath(sneaky)
	want := filepath.Join(realRoot, "repo-a", "new.txt")
	if err != nil || got != want {
		t.Fatalf("canonicalizeExistingBarrierPath(sneaky) = (%q, %v), want (%q, nil)", got, err, want)
	}

	selfLoop := filepath.Join(outside, "self")
	mustSymlink(t, "self", selfLoop)
	if _, err := canonicalizeExistingBarrierPath(selfLoop); !errors.Is(err, errBarrierSymlinkLoop) {
		t.Fatalf("self-loop err = %v, want errBarrierSymlinkLoop", err)
	}

	prev := filepath.Join(realRoot, "repo-a", "deep_new.txt")
	for i := 0; i <= maxBarrierSymlinkHops; i++ {
		link := filepath.Join(outside, "hop_"+string(rune('a'+(i%26)))+"_"+string(rune('0'+(i/26))))
		mustSymlink(t, prev, link)
		prev = link
	}
	if _, err := canonicalizeExistingBarrierPath(prev); !errors.Is(err, errBarrierSymlinkLoop) {
		t.Fatalf(">40-hop chain err = %v, want errBarrierSymlinkLoop", err)
	}
}

func TestDaemonRecoveryBarrierFailsClosedOnAncestorTargets(t *testing.T) {
	requireGit(t)

	env := newTestDaemonEnv(t, "")
	workDir := filepath.Join(env.root, "work")
	repoA := filepath.Join(workDir, "repoA")
	repoB := filepath.Join(workDir, "repoB")
	outsideDir := filepath.Join(env.root, "outside")
	mustMkdirs(t, repoA, repoB, outsideDir)

	initDirtyGitRepo(t, repoA, "a.txt", "v1\n", "v2\n", nil)
	initDirtyGitRepo(t, repoB, "a.txt", "v1\n", "v2\n", nil)
	linkToWork := filepath.Join(outsideDir, "link-to-work")
	mustSymlink(t, workDir, linkToWork)

	wtAID, wtBID := model.NewWorktreeID(), model.NewWorktreeID()
	admitTestWorktrees(t, env.dataDir,
		worktreeAdmission{repoID: model.NewRepositoryID(), wtID: wtAID, dir: repoA},
		worktreeAdmission{repoID: model.NewRepositoryID(), wtID: wtBID, dir: repoB},
	)

	d, _, _ := startTestDaemon(t, env, Options{RecoveryAdapterManifestID: "manifest-r4-001"})
	cc := &ipc.ConnContext{
		ClientKind: ipc.ClientHook,
		PeerCred:   &ipc.PeerCredentials{PID: int32(os.Getpid()), UID: uint32(os.Geteuid())},
	}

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
		assertIPCErrorCode(t, err, model.ErrorScopeUnresolved)
	}

	hookBin := buildEvertraceHookBin(t)
	snapPath := wire.SnapshotPath(d.DataDir())
	runPiBash := func(cwd, command, id string) string {
		t.Helper()
		return runHookPayload(t, hookBin, snapPath, cwd, piPreToolPayload(cwd, "r4-001", "bash", id, map[string]any{"command": command}))
	}

	for i, tc := range []struct{ cwd, cmd string }{
		{outsideDir, "rm -rf " + workDir},
		{outsideDir, "rm -rf " + linkToWork},
		{outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && mv " + workDir + " " + filepath.Join(outsideDir, "gone")},
		{outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && rm -rf " + workDir + "/repo*/a.txt"},
		{repoA, "rm " + filepath.Join(repoA, "x") + " && rm -rf " + workDir + "/repo*/a.txt"},
		{repoA, "rm " + filepath.Join(repoA, "x") + " && rm -rf " + workDir + "/{repoA,repoB}/a.txt"},
		{repoA, "rm " + filepath.Join(repoA, "x") + " && rm -rf " + workDir},
	} {
		if out := runPiBash(tc.cwd, tc.cmd, "call_r4_001_deny_"+string(rune('a'+i))); !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("live hook (%q) = %q, want deny", tc.cmd, out)
		}
	}

	for i, tc := range []struct{ cwd, cmd string }{
		{outsideDir, "ls -la " + workDir},
		{workDir, "ls -la " + workDir},
		{outsideDir, "rm " + filepath.Join(workDir, "scratch.txt")},
	} {
		if out := runPiBash(tc.cwd, tc.cmd, "call_r4_001_allow_"+string(rune('a'+i))); !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Errorf("benign live hook (%q) = %q, want allow", tc.cmd, out)
		}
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
		if out := runPiBash(repoA, crossCmd, "call_r4_002_cross_"+string(rune('a'+i))); !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("R4-BUG-002 cross-repo live (%q) = %q, want deny", crossCmd, out)
		}

		beforeA := completeBundleCount(t, d, wtAID)
		outCmd := "rm " + filepath.Join(outsideDir, "x") + " && " + strings.ReplaceAll(tmpl, "%s", repoA)
		if out := runPiBash(outsideDir, outCmd, "call_r4_002_out_"+string(rune('a'+i))); !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Errorf("R4-BUG-002 outside->repoA live (%q) = %q, want allow after capture", outCmd, out)
		}
		if afterA := completeBundleCount(t, d, wtAID); afterA != beforeA+1 {
			t.Errorf("R4-BUG-002 outside->repoA (%q) bundlesDelta=%d, want 1", outCmd, afterA-beforeA)
		}
	}
}

func TestDaemonRecoveryBarrierProtectedTargetsAndAllowAbsent(t *testing.T) {
	requireGit(t)

	env := newTestDaemonEnv(t, "")
	repoA := filepath.Join(env.root, "work", "repoA")
	subDir := filepath.Join(repoA, "subdir")
	outsideDir := filepath.Join(env.root, "outside")
	mustMkdirs(t, subDir, outsideDir)

	initDirtyGitRepo(t, repoA, "hello.txt", "v1\n", "v2-dirty\n", map[string]string{"subdir/nested.txt": "nested\n"})
	helloPath := filepath.Join(repoA, "hello.txt")
	fifoPath := filepath.Join(repoA, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", fifoPath, err)
	}

	wtAID := model.NewWorktreeID()
	admitTestWorktrees(t, env.dataDir, worktreeAdmission{repoID: model.NewRepositoryID(), wtID: wtAID, dir: repoA})

	d, _, _ := startTestDaemon(t, env, Options{RecoveryAdapterManifestID: "manifest-gap5a"})
	hookBin := buildEvertraceHookBin(t)
	snapPath := wire.SnapshotPath(d.DataDir())
	const convID = "2ef42da6-2578-4c43-856c-b2f85c301c24"

	out := runHookPayload(t, hookBin, snapPath, outsideDir,
		piPreToolPayload(repoA, "gap5a", "bash", "call_git_reset", map[string]any{"command": "git reset --hard"}))
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("git reset --hard expected allow, got %q", out)
	}
	stReset, fpReset, _ := latestBundleInfo(t, d, wtAID)
	if stReset != "complete" || !strings.HasPrefix(fpReset, "recovery-fence-v2:") {
		t.Fatalf("git reset bundle = (%q, %q), want complete + recovery-fence-v2", stReset, fpReset)
	}

	out = runHookPayload(t, hookBin, snapPath, outsideDir,
		agyPreToolPayload(convID, outsideDir, 1, "agy_edit_existing", "edit_file", map[string]any{"Path": helloPath}))
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY edit_file existing expected allow, got %q", out)
	}
	stEdit, fpEdit, _ := latestBundleInfo(t, d, wtAID)
	if stEdit != "complete" || !strings.HasPrefix(fpEdit, "recovery-fence-v2:") || fpEdit == fpReset {
		t.Fatalf("AGY edit_file bundle = (%q, %q) vs fpReset=%q", stEdit, fpEdit, fpReset)
	}

	out = runHookPayload(t, hookBin, snapPath, outsideDir,
		piPreToolPayload(outsideDir, "gap5a", "bash", "call_rm_existing", map[string]any{"command": "rm " + helloPath}))
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi bash rm existing expected allow, got %q", out)
	}
	if stRm, fpRm, _ := latestBundleInfo(t, d, wtAID); stRm != "complete" || fpRm != fpEdit {
		t.Fatalf("Pi bash rm existing bundle = (%q, %q), want (complete, %q)", stRm, fpRm, fpEdit)
	}

	nextTime := time.Now().Add(5 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(helloPath, nextTime, nextTime); err != nil {
		t.Fatalf("Chtimes hello.txt: %v", err)
	}
	out = runHookPayload(t, hookBin, snapPath, outsideDir,
		agyPreToolPayload(convID, outsideDir, 2, "agy_edit_chtimes", "edit_file", map[string]any{"Path": helloPath}))
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY edit_file after Chtimes expected allow, got %q", out)
	}
	_, fpEditAfter, _ := latestBundleInfo(t, d, wtAID)
	if fpEditAfter == fpEdit {
		t.Fatalf("changing protected target mtime must change fence_fingerprint: still %q", fpEditAfter)
	}

	newFile := filepath.Join(repoA, "new-sub", "brand-new.txt")
	out = runHookPayload(t, hookBin, snapPath, outsideDir,
		agyPreToolPayload(convID, outsideDir, 3, "agy_write_absent", "write_file", map[string]any{"Path": newFile, "Content": "created"}))
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY write_file absent expected allow, got %q", out)
	}
	stWrite, fpWrite, _ := latestBundleInfo(t, d, wtAID)
	if stWrite != "complete" || !strings.HasPrefix(fpWrite, "recovery-fence-v2:") || fpWrite == fpReset || fpWrite == fpEditAfter {
		t.Fatalf("write_file absent bundle = (%q, %q) vs reset=%q edit=%q", stWrite, fpWrite, fpReset, fpEditAfter)
	}

	missingPath := filepath.Join(repoA, "does-not-exist.txt")
	for _, tc := range []struct{ name, toolName, path string }{
		{"agy_edit_absent", "edit_file", missingPath},
		{"agy_edit_subdir", "edit_file", subDir},
		{"agy_edit_root", "edit_file", repoA},
		{"agy_edit_fifo", "edit_file", fifoPath},
		{"agy_write_subdir", "write_file", subDir},
		{"agy_write_fifo", "write_file", fifoPath},
	} {
		out = runHookPayload(t, hookBin, snapPath, outsideDir,
			agyPreToolPayload(convID, outsideDir, 4, "call_"+tc.name, tc.toolName, map[string]any{"Path": tc.path}))
		if !strings.Contains(out, `"decision":"deny"`) {
			t.Errorf("%s expected fail-closed deny, got %q", tc.name, out)
		}
		if st, _, _ := latestBundleInfo(t, d, wtAID); st != "failed" {
			t.Errorf("%s expected terminal failed bundle row, got %q", tc.name, st)
		}
	}

	for _, toolName := range []string{"edit", "edit_file"} {
		out = runHookPayload(t, hookBin, snapPath, outsideDir,
			piPreToolPayload(outsideDir, "gap5a", toolName, "call_pi_"+toolName+"_absent", map[string]any{"path": missingPath}))
		if !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("Pi %s on absent target expected fail-closed deny, got %q", toolName, out)
		}
	}

	hook := dialTestIPC(t, d, ipc.ClientHook, 5*time.Second)
	_, err := hook.RequestRecoveryBarrier(context.Background(), ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-direct-edit-absent",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
		TargetPath:               missingPath,
		ToolName:                 "edit_file",
	})
	assertIPCErrorCode(t, err, model.ErrorInternal)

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

	for _, tc := range []struct{ name, cwd, cmd string }{
		{"rm_f_nonexistent", repoA, "rm -f " + missingPath},
		{"rm_rf_subdir", outsideDir, "rm -rf " + subDir},
		{"redir_new_file", outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && echo hi > " + filepath.Join(repoA, "redir-new.txt")},
		{"cp_new_file", outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && cp /dev/null " + filepath.Join(repoA, "cp-new.txt")},
		{"tee_new_file", outsideDir, "rm " + filepath.Join(outsideDir, "x") + " && tee " + filepath.Join(repoA, "tee-new.txt")},
	} {
		_, _, beforeCnt := latestBundleInfo(t, d, wtAID)
		out = runHookPayload(t, hookBin, snapPath, tc.cwd,
			piPreToolPayload(tc.cwd, "gap5a", "bash", "call_bash_"+tc.name, map[string]any{"command": tc.cmd}))
		if !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Errorf("Pi bash %s (%q) expected allow, got %q", tc.name, tc.cmd, out)
		}
		if st, _, afterCnt := latestBundleInfo(t, d, wtAID); st != "complete" || afterCnt != beforeCnt+1 {
			t.Errorf("Pi bash %s bundle = (status=%q count=%d->%d), want complete +1", tc.name, st, beforeCnt, afterCnt)
		}
	}

	for _, tc := range []struct{ name, cmd string }{
		{"agy_rm_f_nonexistent", "rm -f " + missingPath},
		{"agy_rm_rf_subdir", "rm -rf " + subDir},
	} {
		_, _, beforeCnt := latestBundleInfo(t, d, wtAID)
		out = runHookPayload(t, hookBin, snapPath, outsideDir,
			agyPreToolPayload(convID, outsideDir, 5, "call_"+tc.name, "run_command", map[string]any{"CommandLine": tc.cmd}))
		if !strings.Contains(out, `"decision":"allow"`) {
			t.Errorf("AGY run_command %s (%q) expected allow, got %q", tc.name, tc.cmd, out)
		}
		if st, _, afterCnt := latestBundleInfo(t, d, wtAID); st != "complete" || afterCnt != beforeCnt+1 {
			t.Errorf("AGY run_command %s bundle = (status=%q count=%d->%d), want complete +1", tc.name, st, beforeCnt, afterCnt)
		}
	}
}
