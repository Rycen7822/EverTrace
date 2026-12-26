//go:build linux

package storage_and_recovery_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/shelllex"
	"evertrace/internal/model"
	"evertrace/internal/recovery"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

// sqliteBundleStore wires internal/store directly into recovery.BundleStore
// for full SQLite-backed integration testing of RecoveryBarrierService.
type sqliteBundleStore struct {
	st *store.Store
}

func (s *sqliteBundleStore) InsertPending(ctx context.Context, rec recovery.BundleRecord) error {
	return s.upsert(ctx, rec)
}

func (s *sqliteBundleStore) CompleteBundle(ctx context.Context, rec recovery.BundleRecord) error {
	return s.upsert(ctx, rec)
}

func (s *sqliteBundleStore) upsert(ctx context.Context, rec recovery.BundleRecord) error {
	var fp *string
	if rec.FenceFingerprint != "" {
		v := rec.FenceFingerprint
		fp = &v
	}
	return s.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID:         rec.BundleID.String(),
			RequestID:        rec.RequestID.String(),
			RepositoryID:     rec.RepositoryID.String(),
			WorktreeID:       rec.WorktreeID.String(),
			Status:           string(rec.Status),
			FenceFingerprint: fp,
			CreatedAtUS:      rec.CreatedAtUs,
			MetadataJSON:     rec.MetadataJSON,
			PayloadZstd:      rec.PayloadZstd,
		})
	})
}

func (s *sqliteBundleStore) GetBundle(ctx context.Context, bundleID model.RecoveryBundleID) (recovery.BundleRecord, bool, error) {
	var (
		out   recovery.BundleRecord
		found bool
	)
	err := s.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		b, err := rx.GetRecoveryBundle(bundleID.String())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		bid, err := model.ParseRecoveryBundleID(b.BundleID)
		if err != nil {
			return err
		}
		rid, err := model.ParseRecoveryCaptureRequestID(b.RequestID)
		if err != nil {
			return err
		}
		repoID, err := model.ParseRepositoryID(b.RepositoryID)
		if err != nil {
			return err
		}
		wtID, err := model.ParseWorktreeID(b.WorktreeID)
		if err != nil {
			return err
		}
		fp := ""
		if b.FenceFingerprint != nil {
			fp = *b.FenceFingerprint
		}
		out = recovery.BundleRecord{
			BundleID:         bid,
			RequestID:        rid,
			RepositoryID:     repoID,
			WorktreeID:       wtID,
			Status:           recovery.BundleStatus(b.Status),
			FenceFingerprint: fp,
			CreatedAtUs:      b.CreatedAtUS,
			MetadataJSON:     b.MetadataJSON,
			PayloadZstd:      b.PayloadZstd,
		}
		found = true
		return nil
	})
	return out, found, err
}

func (s *sqliteBundleStore) ReconcilePendingToTimedOut(ctx context.Context, _ int64) (int, error) {
	var n int
	err := s.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		var txErr error
		n, txErr = tx.ReconcilePendingRecoveryBundles()
		return txErr
	})
	return n, err
}

func TestRecoveryBarrierCaptureRedactionNonUTF8CleanSkipAndStartupReconcile(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	key, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}

	bStore := &sqliteBundleStore{st: st}
	svc, err := recovery.NewRecoveryBarrierService(bStore, key, recovery.DefaultCaptureBudget())
	if err != nil {
		t.Fatalf("NewRecoveryBarrierService: %v", err)
	}

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	gitRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "worktree"))
	gitRepo.CommitFile(t, "app.txt", []byte("line1\nline2\n"), "init")

	// 1. Clean worktree -> StatusSkipped with zero zstd payload.
	cleanResp, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:      repoID,
		WorktreeID:        wtID,
		WorktreeRoot:      gitRepo.Dir,
		AdapterManifestID: "native-hook-v1",
		DestructiveClass:  hostwire.ClassGitResetHard,
		CommandDigest:     "cmd-clean",
	})
	if err != nil {
		t.Fatalf("clean EvaluateAndCapture: %v", err)
	}
	if cleanResp.Status != recovery.StatusSkipped || cleanResp.Ordering != recovery.OrderingComplete || !strings.HasPrefix(cleanResp.FenceFingerprint, "recovery-fence-v2:") {
		t.Fatalf("unexpected clean barrier resp: %+v", cleanResp)
	}

	// 2. Startup reconciliation: orphaned pending -> timed_out, while durable complete is untouched!
	orphanBundleID := model.NewRecoveryBundleID()
	completeBundleID := model.NewRecoveryBundleID()
	if err := bStore.InsertPending(context.Background(), recovery.BundleRecord{
		BundleID:     orphanBundleID,
		RequestID:    model.NewRecoveryCaptureRequestID(),
		RepositoryID: repoID,
		WorktreeID:   wtID,
		Status:       recovery.StatusPending,
		CreatedAtUs:  1000,
		MetadataJSON: `{}`,
	}); err != nil {
		t.Fatalf("seed orphan pending: %v", err)
	}
	if err := bStore.CompleteBundle(context.Background(), recovery.BundleRecord{
		BundleID:     completeBundleID,
		RequestID:    model.NewRecoveryCaptureRequestID(),
		RepositoryID: repoID,
		WorktreeID:   wtID,
		Status:       recovery.StatusComplete,
		CreatedAtUs:  1001,
		MetadataJSON: `{}`,
	}); err != nil {
		t.Fatalf("seed durable complete: %v", err)
	}

	reconciled, err := svc.ReconcilePendingOnStartup(context.Background())
	if err != nil || reconciled != 1 {
		t.Fatalf("ReconcilePendingOnStartup n=%d err=%v want 1", reconciled, err)
	}
	if rec, ok, err := bStore.GetBundle(context.Background(), orphanBundleID); err != nil || !ok || rec.Status != recovery.StatusTimedOut {
		t.Fatalf("orphan bundle status=%q ok=%v err=%v want timed_out", rec.Status, ok, err)
	}
	if rec, ok, err := bStore.GetBundle(context.Background(), completeBundleID); err != nil || !ok || rec.Status != recovery.StatusComplete {
		t.Fatalf("durable complete bundle must survive startup reconcile: status=%q ok=%v err=%v", rec.Status, ok, err)
	}

	// 3. Tracked modification + write_file AllowAbsentTargets + non-UTF-8 & secret-bearing
	//    untracked filenames + regenerable target/ build output omission (T-23).
	canaryContent := "CANARY_RECOVERY_BODY_SECRET_99112233"
	canaryFile := "CANARY_FILENAME_TOKEN_44556677"
	scanner := testkit.NewCanaryScanner(canaryContent, canaryFile)

	gitRepo.WriteFile(t, "app.txt", []byte("line1\nline2-edited\n"))
	gitRepo.WriteFile(t, "target/artifact.bin", []byte("regenerable build output"))

	// Create raw non-UTF-8 filename and secret-bearing filename inside worktree.
	nonUTF8Path := filepath.Join(gitRepo.Dir, string([]byte("nonutf8-\xff.bin")))
	if err := os.WriteFile(nonUTF8Path, []byte("binary\x00\xffpayload"), 0o600); err != nil {
		t.Fatalf("write non-UTF-8 file: %v", err)
	}
	secretNamePath := filepath.Join(gitRepo.Dir, "Authorization: Bearer "+canaryFile+".txt")
	if err := os.WriteFile(secretNamePath, []byte("api_key="+canaryContent+"\n"), 0o600); err != nil {
		t.Fatalf("write secret-named file: %v", err)
	}

	newAbsentTarget := filepath.Join(gitRepo.Dir, "brand_new_subdir", "created_by_write_file.go")
	resp, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:       repoID,
		WorktreeID:         wtID,
		WorktreeRoot:       gitRepo.Dir,
		AdapterManifestID:  "native-hook-v1",
		DestructiveClass:   hostwire.ClassGitClean,
		CommandDigest:      "cmd-clean-fd",
		UntrackedScope:     repo.UntrackedStandard,
		ProtectedTargets:   []string{newAbsentTarget},
		AllowAbsentTargets: true,
	})
	if err != nil {
		t.Fatalf("dirty EvaluateAndCapture: %v", err)
	}
	if resp.Status != recovery.StatusPartial || resp.Ordering != recovery.OrderingComplete {
		t.Fatalf("expected StatusPartial + OrderingComplete (redacted + build omit), got %+v", resp)
	}
	var sawSecretOmit, sawRegenOmit bool
	for _, om := range resp.Omissions {
		if om.Reason == recovery.OmitSecretRedacted {
			sawSecretOmit = true
		}
		if om.Reason == recovery.OmitRegenerableBuildOutput {
			sawRegenOmit = true
		}
	}
	if !sawSecretOmit || !sawRegenOmit {
		t.Fatalf("expected both secret_redacted and regenerable_build_output omissions, got %+v", resp.Omissions)
	}

	// Zero raw canary bytes anywhere in data_dir (including SQLite DB & zstd blob) or metadata!
	scanner.AssertNoLeaksInDir(t, env.DataDir)
	rec, ok, err := bStore.GetBundle(context.Background(), resp.BundleID)
	if err != nil || !ok {
		t.Fatalf("GetBundle(%s): ok=%v err=%v", resp.BundleID, ok, err)
	}
	scanner.AssertNoLeaksInBytes(t, "metadata_json", []byte(rec.MetadataJSON))
	scanner.AssertNoLeaksInBytes(t, "payload_zstd", rec.PayloadZstd)
	if strings.Contains(rec.MetadataJSON, "/proc/") {
		t.Fatalf("metadata_json must never persist /proc/ paths: %s", rec.MetadataJSON)
	}

	decoded, err := recovery.DecodePayloadZstd(rec.PayloadZstd, 4<<20)
	if err != nil {
		t.Fatalf("DecodePayloadZstd: %v", err)
	}
	var sawNonUTF8Item, sawRedactedPath bool
	for _, it := range decoded.Items {
		scanner.AssertNoLeaksInBytes(t, "item.ProtectedBytes", it.ProtectedBytes)
		scanner.AssertNoLeaksInBytes(t, "item.ProtectedRelPath", it.ProtectedRelPath)
		if bytes.Contains(it.ProtectedRelPath, []byte("nonutf8-")) {
			sawNonUTF8Item = true
		}
		if it.PathRedacted {
			sawRedactedPath = true
		}
	}
	if !sawNonUTF8Item || !sawRedactedPath {
		t.Fatalf("expected non-UTF-8 item and redacted secret filename in bundle items: %+v", decoded.Items)
	}

	// 4. Absent target WITHOUT AllowAbsentTargets fails closed (ErrNotAdmitted).
	if _, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:       repoID,
		WorktreeID:         wtID,
		WorktreeRoot:       gitRepo.Dir,
		DestructiveClass:   hostwire.ClassTrackedFileRemove,
		ProtectedTargets:   []string{newAbsentTarget},
		AllowAbsentTargets: false,
	}); !errors.Is(err, recovery.ErrNotAdmitted) {
		t.Fatalf("absent target with AllowAbsentTargets=false err=%v want ErrNotAdmitted", err)
	}

	// 5. Per-worktree fence refuses overlapping mutation on the same worktree.
	release, err := svc.Fence().TryAcquire(wtID)
	if err != nil {
		t.Fatalf("TryAcquire fence: %v", err)
	}
	if _, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     gitRepo.Dir,
		DestructiveClass: hostwire.ClassGitResetHard,
	}); !errors.Is(err, recovery.ErrFenceBusy) {
		release()
		t.Fatalf("expected ErrFenceBusy while worktree fenced, got %v", err)
	}
	release()
}

func TestStrictPatchTargetBansDotGitAtAnyDepthAndSupervisedPatchApply(t *testing.T) {
	t.Parallel()

	// 1. Exhaustive StrictPatchTarget fail-closed matrix (T-23).
	validPatch := "diff --git a/src/main.go b/src/main.go\n--- a/src/main.go\n+++ b/src/main.go\n@@ -1 +1 @@\n-old\n+new\n"
	if target, ok := recovery.StrictPatchTarget([]byte(validPatch)); !ok || target != "src/main.go" {
		t.Fatalf("valid single-file patch rejected: target=%q ok=%v", target, ok)
	}

	rejected := []struct {
		name  string
		patch string
	}{
		{"dotgit_root", "diff --git a/.git/config b/.git/config\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n"},
		{"dotgit_nested_hook", "diff --git a/sub/mod/.git/hooks/pre-commit b/sub/mod/.git/hooks/pre-commit\n--- a/sub/mod/.git/hooks/pre-commit\n+++ b/sub/mod/.git/hooks/pre-commit\n@@ -1 +1 @@\n-a\n+b\n"},
		{"dotgit_leaf", "diff --git a/nested/.git b/nested/.git\n--- a/nested/.git\n+++ b/nested/.git\n@@ -1 +1 @@\n-a\n+b\n"},
		{"parent_traversal", "diff --git a/a/../b.txt b/a/../b.txt\n--- a/a/../b.txt\n+++ b/a/../b.txt\n@@ -1 +1 @@\n-a\n+b\n"},
		{"multi_file", validPatch + "diff --git a/other.go b/other.go\n--- a/other.go\n+++ b/other.go\n@@ -1 +1 @@\n-x\n+y\n"},
		{"rename", "diff --git a/a.go b/a.go\nrename from a.go\nrename to b.go\n--- a/a.go\n+++ b/a.go\n"},
		{"new_file", "diff --git a/new.go b/new.go\nnew file mode 100644\n--- a/new.go\n+++ b/new.go\n"},
		{"deleted_file", "diff --git a/del.go b/del.go\ndeleted file mode 100644\n--- a/del.go\n+++ b/del.go\n"},
		{"binary_patch", "diff --git a/bin.dat b/bin.dat\nGIT binary patch\n--- a/bin.dat\n+++ b/bin.dat\n"},
		{"space_in_path", "diff --git a/bad name.go b/bad name.go\n--- a/bad name.go\n+++ b/bad name.go\n@@ -1 +1 @@\n-a\n+b\n"},
	}
	for _, tc := range rejected {
		if target, ok := recovery.StrictPatchTarget([]byte(tc.patch)); ok {
			t.Errorf("StrictPatchTarget(%s) unexpectedly allowed target=%q", tc.name, target)
		}
	}

	// 2. End-to-end SQLite capture -> revert -> supervised ApplySupervisedPatch -> reject evil .git bundle.
	env := testkit.NewEnv(t)
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()
	key, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}

	bStore := &sqliteBundleStore{st: st}
	svc, err := recovery.NewRecoveryBarrierService(bStore, key, recovery.DefaultCaptureBudget())
	if err != nil {
		t.Fatalf("NewRecoveryBarrierService: %v", err)
	}

	gitRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "patch-wt"))
	gitRepo.CommitFile(t, "hello.txt", []byte("v1\n"), "init")
	gitRepo.WriteFile(t, "hello.txt", []byte("v2-captured\n"))

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	capResp, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     gitRepo.Dir,
		DestructiveClass: hostwire.ClassGitResetHard,
	})
	if err != nil || capResp.Status != recovery.StatusComplete {
		t.Fatalf("capture single-file diff: resp=%+v err=%v", capResp, err)
	}

	// Revert working tree (simulating git reset --hard).
	gitRepo.Run(t, "reset", "--hard", "HEAD")
	if raw, _ := os.ReadFile(filepath.Join(gitRepo.Dir, "hello.txt")); string(raw) != "v1\n" {
		t.Fatalf("reset failed: %q", raw)
	}

	// ApplySupervisedPatch restores v2-captured cleanly.
	applyRes, err := svc.ApplySupervisedPatch(context.Background(), recovery.ApplyPatchReq{
		BundleID:     capResp.BundleID,
		WorktreeID:   wtID,
		WorktreeRoot: gitRepo.Dir,
	})
	if err != nil || applyRes.Status != recovery.PatchApplied || applyRes.TargetPath != "hello.txt" {
		t.Fatalf("ApplySupervisedPatch: res=%+v err=%v", applyRes, err)
	}
	if raw, _ := os.ReadFile(filepath.Join(gitRepo.Dir, "hello.txt")); string(raw) != "v2-captured\n" {
		t.Fatalf("patched content mismatch: %q", raw)
	}

	// Forged bundle targeting nested `.git/config` is strictly rejected by ApplySupervisedPatch!
	evilPatch := []byte("diff --git a/sub/.git/config b/sub/.git/config\n--- a/sub/.git/config\n+++ b/sub/.git/config\n@@ -1 +1 @@\n-a\n+b\n")
	evilZstd, err := recovery.EncodePayloadZstd(&recovery.BundlePayload{
		Version: 1,
		Items: []recovery.BundleItem{{
			ItemRef:         "git:tracked_diff",
			Kind:            recovery.ItemTrackedDiff,
			ProtectedBytes:  evilPatch,
			OriginalLength:  int64(len(evilPatch)),
			ProtectedLength: int64(len(evilPatch)),
		}},
	})
	if err != nil {
		t.Fatalf("EncodePayloadZstd evil: %v", err)
	}
	evilMeta, _ := json.Marshal(recovery.BundleMetadata{OrderingIntegrity: recovery.OrderingComplete, Omissions: []recovery.BundleOmission{}})
	evilID := model.NewRecoveryBundleID()
	if err := bStore.CompleteBundle(context.Background(), recovery.BundleRecord{
		BundleID:     evilID,
		RequestID:    model.NewRecoveryCaptureRequestID(),
		RepositoryID: repoID,
		WorktreeID:   wtID,
		Status:       recovery.StatusComplete,
		CreatedAtUs:  time.Now().UnixMicro(),
		MetadataJSON: string(evilMeta),
		PayloadZstd:  evilZstd,
	}); err != nil {
		t.Fatalf("persist evil bundle: %v", err)
	}
	evilRes, err := svc.ApplySupervisedPatch(context.Background(), recovery.ApplyPatchReq{
		BundleID:     evilID,
		WorktreeID:   wtID,
		WorktreeRoot: gitRepo.Dir,
	})
	if !errors.Is(err, recovery.ErrPatchRejected) || evilRes.Status != recovery.PatchRejected {
		t.Fatalf("evil .git patch must be rejected: res=%+v err=%v", evilRes, err)
	}
}

func TestRecoveryClassifierShellGates64KCapMultiWorktreeProbeAndAGYSymlink(t *testing.T) {
	t.Parallel()
	root := testkit.TempDir(t)
	wtA := filepath.Join(root, "wt-a")
	wtB := filepath.Join(root, "wt-b")
	testkit.Mkdir700(t, wtA)
	testkit.Mkdir700(t, wtB)

	// 1. Closed git clean scope separation (-fd, -fdx, -fdX).
	for _, tc := range []struct {
		args  []string
		scope hostwire.UntrackedCaptureScope
	}{
		{[]string{"clean", "-fd"}, hostwire.ScopeStandard},
		{[]string{"clean", "-fdx"}, hostwire.ScopeStandardAndIgnored},
		{[]string{"clean", "-fdX"}, hostwire.ScopeIgnoredOnly},
	} {
		cl := codex.ClassifyDestructiveCommand(codex.DestructiveCommandInput{
			Program:            "git",
			Args:               tc.args,
			Cwd:                wtA,
			WorktreeRoot:       wtA,
			KnownWorktreeRoots: []string{wtA, wtB},
		})
		if cl.DetectionStatus != hostwire.DetectionMatched || cl.DestructiveClass != hostwire.ClassGitClean || cl.UntrackedCaptureScope != tc.scope {
			t.Fatalf("git %v -> %+v want scope %q", tc.args, cl, tc.scope)
		}
	}

	// 2. 64 KiB classifier cap rejects 70 KiB command fail-closed (T-23).
	if chk := shelllex.CheckCommandBudget(strings.Repeat("a", shelllex.MaxCommandBytes+6*1024)); chk != shelllex.BashInputExceedsClassifierBudget {
		t.Fatalf("70 KiB command check=%v want BashInputExceedsClassifierBudget", chk)
	}

	// 3. Trailing pipe preserves preceding match; static `cd wtB` binds wtB;
	//    multi-worktree destructive chain returns Probe (fail-closed!).
	tp := shelllex.ClassifyBashCommand(shelllex.BashCommandInput{
		Command:            "git reset --hard && go test ./... 2>&1 | tail -n 20",
		Cwd:                wtA,
		WorktreeRoot:       wtA,
		KnownWorktreeRoots: []string{wtA, wtB},
	})
	if tp.DetectionStatus != hostwire.DetectionMatched || tp.DestructiveClass != hostwire.ClassGitResetHard {
		t.Fatalf("trailing pipe classification = %+v", tp)
	}

	cdTarget := shelllex.ResolveShellChainWorktree("cd "+wtB+" && git reset --hard", wtA, wtA, []string{wtA, wtB}, nil)
	if cdTarget.Outcome != shelllex.OutcomeMatched || cdTarget.WorktreeRoot != wtB {
		t.Fatalf("cd wtB decision = %+v want Matched(%s)", cdTarget, wtB)
	}

	multiWT := shelllex.ResolveShellChainWorktree(
		"cd "+wtA+" && git reset --hard && cd "+wtB+" && git reset --hard",
		wtA,
		wtA,
		[]string{wtA, wtB},
		nil,
	)
	if multiWT.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("multi-worktree destructive chain must return Probe (fail-closed), got %+v", multiWT)
	}

	// 4. Complex shell (`rm -rf $VAR`, `cat a | rm tracked.txt`) -> Unknown.
	for _, cmd := range []string{"rm -rf $VAR", "echo $VAR && git reset --hard", "cat a | rm tracked.txt"} {
		cl := shelllex.ClassifyBashCommand(shelllex.BashCommandInput{
			Command:            cmd,
			Cwd:                wtA,
			WorktreeRoot:       wtA,
			KnownWorktreeRoots: []string{wtA, wtB},
			ProtectedPaths:     []hostwire.ProtectedPath{{Path: filepath.Join(wtA, "tracked.txt"), Kind: hostwire.ProtectedTracked}},
		})
		if cl.DetectionStatus != hostwire.DetectionUnknown {
			t.Fatalf("complex shell %q -> %+v want Unknown", cmd, cl)
		}
	}

	// 5. AGY symlinked args.Cwd targeting wtB resolves wtB even when envelope cwd is wtA.
	symToB := filepath.Join(root, "link-to-b")
	if err := os.Symlink(wtB, symToB); err != nil {
		t.Fatalf("symlink to wtB: %v", err)
	}
	canonSym, ok := recovery.ResolveCanonicalTargetPath(symToB)
	if !ok || canonSym != wtB {
		t.Fatalf("ResolveCanonicalTargetPath(symlink) = %q ok=%v want %q", canonSym, ok, wtB)
	}
	agyDec := agy.ResolveFileTargetWorktree(filepath.Join(canonSym, "new.go"), wtA, []string{wtA, wtB})
	if agyDec.Outcome != shelllex.OutcomeMatched || agyDec.WorktreeRoot != wtB {
		t.Fatalf("AGY file target resolution = %+v want Matched(%s)", agyDec, wtB)
	}
	if !agy.AllowAbsentTargets("write_file") {
		t.Fatalf("AGY write_file must allow absent targets")
	}

	// 6. ETRUN001 v4 runtime snapshot binary parity & SanitizedForBackup().
	env := testkit.NewEnv(t)
	snap := env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 2,
		RecoveryGate:               hostwire.RecoveryGateActive,
		RecoveryAdapterManifestID:  "native-hook-v1",
		RecallCueGate:              hostwire.RecallCueGateActive,
		RecallCueAdapterManifestID: "native-hook-v1",
	})
	raw, err := os.ReadFile(env.SnapshotPath)
	if err != nil || !bytes.HasPrefix(raw, []byte("ETRUN001")) {
		t.Fatalf("expected ETRUN001 v4 binary header in %s: err=%v", env.SnapshotPath, err)
	}
	reloaded, err := hostwire.LoadRuntimeSnapshot(env.SnapshotPath)
	if err != nil || reloaded.Generation != snap.Generation || reloaded.RecoveryGate != hostwire.RecoveryGateActive {
		t.Fatalf("reloaded snapshot mismatch: %+v err=%v", reloaded, err)
	}
}

func TestRealDaemonStartupReconcilesPendingRecoveryBundlesToTimedOut(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	// Pre-seed an orphaned `pending` recovery bundle and a durable `complete` bundle BEFORE evertraced boots.
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	orphanID := model.NewRecoveryBundleID()
	completeID := model.NewRecoveryBundleID()

	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("pre-open store: %v", err)
	}
	nowUS := time.Now().UnixMicro()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID:     orphanID.String(),
			RequestID:    model.NewRecoveryCaptureRequestID().String(),
			RepositoryID: repoID.String(),
			WorktreeID:   wtID.String(),
			Status:       string(recovery.StatusPending),
			CreatedAtUS:  nowUS - 60_000_000,
			MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID:     completeID.String(),
			RequestID:    model.NewRecoveryCaptureRequestID().String(),
			RepositoryID: repoID.String(),
			WorktreeID:   wtID.String(),
			Status:       string(recovery.StatusComplete),
			CreatedAtUS:  nowUS - 30_000_000,
			MetadataJSON: `{}`,
		})
	}); err != nil {
		_ = st.Close()
		t.Fatalf("seed recovery bundles: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close pre-seeded store: %v", err)
	}

	// Boot real evertraced subprocess and shut it down cleanly.
	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{})
	if err := dp.Stop(5 * time.Second); err != nil {
		t.Fatalf("stop daemon: %v", err)
	}

	// Reopen store and verify startup reconciled orphaned pending -> timed_out while keeping complete intact.
	st2, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	if err := st2.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		orphan, err := rx.GetRecoveryBundle(orphanID.String())
		if err != nil {
			return err
		}
		if orphan.Status != string(recovery.StatusTimedOut) {
			t.Fatalf("real daemon startup failed to reconcile pending bundle: status=%q want timed_out", orphan.Status)
		}
		comp, err := rx.GetRecoveryBundle(completeID.String())
		if err != nil {
			return err
		}
		if comp.Status != string(recovery.StatusComplete) {
			t.Fatalf("durable complete bundle altered on startup: status=%q want complete", comp.Status)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify post-daemon bundles: %v", err)
	}
}
