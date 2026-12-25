package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/security"
)

type memBundleStore struct {
	mu      sync.Mutex
	bundles map[model.RecoveryBundleID]BundleRecord
}

func newMemBundleStore() *memBundleStore {
	return &memBundleStore{
		bundles: make(map[model.RecoveryBundleID]BundleRecord),
	}
}

func (m *memBundleStore) InsertPending(_ context.Context, rec BundleRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bundles[rec.BundleID] = rec
	return nil
}

func (m *memBundleStore) CompleteBundle(_ context.Context, rec BundleRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bundles[rec.BundleID] = rec
	return nil
}

func (m *memBundleStore) GetBundle(_ context.Context, bundleID model.RecoveryBundleID) (BundleRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.bundles[bundleID]
	return rec, ok, nil
}

func (m *memBundleStore) ReconcilePendingToTimedOut(_ context.Context, _ int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for id, rec := range m.bundles {
		if rec.Status == StatusPending {
			rec.Status = StatusTimedOut
			m.bundles[id] = rec
			count++
		}
	}
	return count, nil
}

func runGitRec(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=RecoveryTest",
		"GIT_AUTHOR_EMAIL=recovery@example.invalid",
		"GIT_COMMITTER_NAME=RecoveryTest",
		"GIT_COMMITTER_EMAIL=recovery@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
}

func setupRecoveryRepo(t *testing.T) (string, *security.DeviceKey) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(base, "worktree")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitRec(t, repoDir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("line1\nline2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitRec(t, repoDir, "add", "tracked.txt")
	runGitRec(t, repoDir, "commit", "-q", "-m", "initial")

	key, err := security.LoadOrCreateDeviceKey(filepath.Join(base, "keys"))
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	return repoDir, key
}

func TestStrictPatchTargetForbidsGitAtAnyDepth(t *testing.T) {
	makePatch := func(path string) []byte {
		return []byte("diff --git a/" + path + " b/" + path + "\n--- a/" + path + "\n+++ b/" + path + "\n@@ -1 +1 @@\n-old\n+new\n")
	}

	if got, ok := StrictPatchTarget(makePatch("tracked.txt")); !ok || got != "tracked.txt" {
		t.Fatalf("expected tracked.txt accepted, got (%q, %v)", got, ok)
	}
	if got, ok := StrictPatchTarget(makePatch("internal/pkg/file_v2.go")); !ok || got != "internal/pkg/file_v2.go" {
		t.Fatalf("expected nested file accepted, got (%q, %v)", got, ok)
	}

	for _, forbiddenPath := range []string{
		".git/config",
		"sub/.git/config",
		"a/b/.git/hooks/pre-commit",
		".git",
		"../outside.txt",
		"a/../b.txt",
		"/abs/file.txt",
		"bad name with spaces.txt",
	} {
		if got, ok := StrictPatchTarget(makePatch(forbiddenPath)); ok {
			t.Fatalf("expected rejection for %q, got %q", forbiddenPath, got)
		}
	}

	// Reject multi-file, rename, binary, new/deleted patches.
	multi := append(makePatch("a.txt"), makePatch("b.txt")...)
	if _, ok := StrictPatchTarget(multi); ok {
		t.Fatalf("multi-file patch must be rejected")
	}
	binaryPatch := []byte("diff --git a/a.bin b/a.bin\n--- a/a.bin\n+++ b/a.bin\nGIT binary patch\n")
	if _, ok := StrictPatchTarget(binaryPatch); ok {
		t.Fatalf("binary patch must be rejected")
	}
	newFilePatch := []byte("diff --git a/n.txt b/n.txt\nnew file mode 100644\n--- /dev/null\n+++ b/n.txt\n")
	if _, ok := StrictPatchTarget(newFilePatch); ok {
		t.Fatalf("new-file patch must be rejected")
	}
}

func TestBarrierCleanSkippedAndDirtyCompleteWithZstdRoundTrip(t *testing.T) {
	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()

	// Clean worktree -> StatusSkipped, zero payload.
	cleanResp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     repoDir,
		DestructiveClass: codex.ClassGitResetHard,
	})
	if err != nil || cleanResp.Status != StatusSkipped {
		t.Fatalf("expected clean StatusSkipped, got (%+v, %v)", cleanResp, err)
	}
	cleanRec, ok, _ := store.GetBundle(context.Background(), cleanResp.BundleID)
	if !ok || len(cleanRec.PayloadZstd) != 0 {
		t.Fatalf("skipped bundle should have empty PayloadZstd")
	}

	// Mutate tracked file + add normal untracked file + regenerable build outputs.
	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("line1\nline2-edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "notes.txt"), []byte("important scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, skipDir := range []string{"target", "node_modules", "build", "dist"} {
		d := filepath.Join(repoDir, skipDir)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "artifact.o"), []byte("build"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	resp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     repoDir,
		DestructiveClass: codex.ClassGitResetHard,
	})
	if err != nil {
		t.Fatalf("EvaluateAndCapture failed: %v", err)
	}
	if resp.Status != StatusPartial || resp.Ordering != OrderingComplete || resp.FenceFingerprint == "" {
		t.Fatalf("expected Partial (due to skipped build dirs) with Complete ordering, got %+v", resp)
	}

	skipCount := 0
	for _, om := range resp.Omissions {
		if om.Reason == OmitRegenerableBuildOutput {
			skipCount++
		}
	}
	if skipCount != 4 {
		t.Fatalf("expected 4 skipped regenerable build outputs, got %d: %+v", skipCount, resp.Omissions)
	}

	rec, found, _ := store.GetBundle(context.Background(), resp.BundleID)
	if !found || len(rec.PayloadZstd) == 0 {
		t.Fatalf("expected zstd payload persisted in BundleStore")
	}
	payload, err := DecodePayloadZstd(rec.PayloadZstd, DefaultMaxBundleBytes)
	if err != nil {
		t.Fatalf("DecodePayloadZstd: %v", err)
	}
	if len(payload.Items) != 2 {
		t.Fatalf("expected tracked_diff + notes.txt (2 items), got %d", len(payload.Items))
	}
}

func TestBarrierRedactsSecretsAndHandlesNonUTF8AndSecretFilenames(t *testing.T) {
	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Secret-bearing filename + secret content.
	secretValue := "CANARY_SECRET_987654321"
	secretFile := filepath.Join(repoDir, "api_key="+secretValue+".txt")
	if err := os.WriteFile(secretFile, []byte("Authorization: Bearer "+secretValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 2. Non-UTF-8 Linux filename.
	nonUTF8Rel := []byte{'r', 'a', 'w', '_', 0xff, 0xfe, '.', 'b', 'i', 'n'}
	if err := os.WriteFile(filepath.Join(repoDir, string(nonUTF8Rel)), []byte("binary-payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID:     model.NewRepositoryID(),
		WorktreeID:       model.NewWorktreeID(),
		WorktreeRoot:     repoDir,
		DestructiveClass: codex.ClassGitClean,
	})
	if err != nil {
		t.Fatalf("EvaluateAndCapture: %v", err)
	}
	if resp.Status != StatusPartial {
		t.Fatalf("expected Partial when secrets redacted, got %s", resp.Status)
	}

	rec, found, _ := store.GetBundle(context.Background(), resp.BundleID)
	if !found {
		t.Fatal("bundle not stored")
	}
	if strings.Contains(rec.MetadataJSON, secretValue) {
		t.Fatalf("raw secret leaked into metadata_json: %s", rec.MetadataJSON)
	}
	payload, err := DecodePayloadZstd(rec.PayloadZstd, DefaultMaxBundleBytes)
	if err != nil {
		t.Fatalf("DecodePayloadZstd: %v", err)
	}
	rawJSON, _ := json.Marshal(payload)
	if bytes.Contains(rawJSON, []byte(secretValue)) {
		t.Fatalf("raw secret leaked into persisted payload_zstd!")
	}

	foundNonUTF8 := false
	foundSecretRedacted := false
	for _, it := range payload.Items {
		if bytes.Equal(it.ProtectedRelPath, nonUTF8Rel) && bytes.Equal(it.ProtectedBytes, []byte("binary-payload")) {
			foundNonUTF8 = true
		}
		if it.RedactionSpans > 0 && it.PathRedacted && bytes.Contains(it.ProtectedBytes, []byte("[REDACTED]")) {
			foundSecretRedacted = true
		}
	}
	if !foundNonUTF8 {
		t.Fatalf("non-UTF-8 untracked file did not round-trip safely through bundle")
	}
	if !foundSecretRedacted {
		t.Fatalf("secret content & secret filename were not both redacted")
	}
}

func TestBarrierDetectsMutationRaceAndFenceBusy(t *testing.T) {
	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}
	wtID := model.NewWorktreeID()
	repoID := model.NewRepositoryID()

	// Verify exclusive RecoveryMutationFence rejects concurrent barrier on same worktree.
	release, err := svc.Fence().TryAcquire(wtID)
	if err != nil {
		t.Fatalf("first TryAcquire failed: %v", err)
	}
	if _, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID: repoID,
		WorktreeID:   wtID,
		WorktreeRoot: repoDir,
	}); !errors.Is(err, ErrFenceBusy) {
		t.Fatalf("expected ErrFenceBusy when worktree fenced, got %v", err)
	}
	release()

	// Concurrent race during capture -> StatusRaced + OrderingRaced!
	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("before-race\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc.testBeforeVerifyHook = func() {
		_ = os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("concurrent-edit\n"), 0o600)
	}
	resp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID: repoID,
		WorktreeID:   wtID,
		WorktreeRoot: repoDir,
	})
	if err != nil {
		t.Fatalf("EvaluateAndCapture during race returned err: %v", err)
	}
	if resp.Status != StatusRaced || resp.Ordering != OrderingRaced {
		t.Fatalf("expected StatusRaced/OrderingRaced, got %+v", resp)
	}
}

func TestWriteFileAbsentTargetAndStartupPendingReconciliation(t *testing.T) {
	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}

	// write_file creating a not-yet-existing file inside worktree.
	newFile := filepath.Join(repoDir, "newdir", "created.txt")
	if canon, ok := ResolveCanonicalTargetPath(newFile); !ok || canon != newFile {
		t.Fatalf("ResolveCanonicalTargetPath failed for absent file: (%q, %v)", canon, ok)
	}
	if _, ok := ResolveCanonicalTargetPath(repoDir + "/newdir/../escape.txt"); ok {
		t.Fatalf("ResolveCanonicalTargetPath must reject '..' traversal")
	}

	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("line1\nchanged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID:       model.NewRepositoryID(),
		WorktreeID:         model.NewWorktreeID(),
		WorktreeRoot:       repoDir,
		ProtectedTargets:   []string{newFile},
		AllowAbsentTargets: true,
	})
	if err != nil || resp.Status != StatusComplete {
		t.Fatalf("expected Complete for write_file absent target, got (%+v, %v)", resp, err)
	}

	// Startup reconciliation transitions orphaned pending rows to timed_out.
	pendingID := model.NewRecoveryBundleID()
	if err := store.InsertPending(context.Background(), BundleRecord{
		BundleID:     pendingID,
		RequestID:    model.NewRecoveryCaptureRequestID(),
		RepositoryID: model.NewRepositoryID(),
		WorktreeID:   model.NewWorktreeID(),
		Status:       StatusPending,
		CreatedAtUs:  1,
		MetadataJSON: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	reconciled, err := svc.ReconcilePendingOnStartup(context.Background())
	if err != nil || reconciled != 1 {
		t.Fatalf("expected 1 pending reconciled, got (%d, %v)", reconciled, err)
	}
	after, _, _ := store.GetBundle(context.Background(), pendingID)
	if after.Status != StatusTimedOut {
		t.Fatalf("expected orphaned pending transitioned to timed_out, got %s", after.Status)
	}
	orig, _, _ := store.GetBundle(context.Background(), resp.BundleID)
	if orig.Status != StatusComplete {
		t.Fatalf("completed bundle must not be touched by startup reconciliation, got %s", orig.Status)
	}
}

func TestSupervisedPatchApplyAndRedactedRefusal(t *testing.T) {
	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	ctx := context.Background()

	// Edit tracked.txt -> capture Complete bundle -> reset hard -> ApplySupervisedPatch restores it!
	edited := []byte("line1\nrestored-by-recovery\n")
	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), edited, 0o600); err != nil {
		t.Fatal(err)
	}
	capResp, err := svc.EvaluateAndCapture(ctx, RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     repoDir,
		DestructiveClass: codex.ClassGitResetHard,
	})
	if err != nil || capResp.Status != StatusComplete {
		t.Fatalf("capture failed: (%+v, %v)", capResp, err)
	}

	// Simulate destructive git reset --hard.
	runGitRec(t, repoDir, "reset", "--hard", "-q")
	resetBytes, _ := os.ReadFile(filepath.Join(repoDir, "tracked.txt"))
	if bytes.Equal(resetBytes, edited) {
		t.Fatal("reset did not clear edit")
	}

	applyRes, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     capResp.BundleID,
		WorktreeID:   wtID,
		WorktreeRoot: repoDir,
	})
	if err != nil || applyRes.Status != PatchApplied || applyRes.TargetPath != "tracked.txt" {
		t.Fatalf("ApplySupervisedPatch failed: (%+v, %v)", applyRes, err)
	}
	restored, _ := os.ReadFile(filepath.Join(repoDir, "tracked.txt"))
	if !bytes.Equal(restored, edited) {
		t.Fatalf("file not restored: got %q want %q", restored, edited)
	}

	// Redacted bundle MUST be refused by ApplySupervisedPatch!
	if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("line1\napi_key = \"TOP_SECRET_VALUE_12345\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	redactedResp, err := svc.EvaluateAndCapture(ctx, RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     repoDir,
		DestructiveClass: codex.ClassGitResetHard,
	})
	if err != nil || redactedResp.Status != StatusPartial {
		t.Fatalf("expected Partial for redacted capture, got (%+v, %v)", redactedResp, err)
	}
	runGitRec(t, repoDir, "reset", "--hard", "-q")
	rejRes, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     redactedResp.BundleID,
		WorktreeID:   wtID,
		WorktreeRoot: repoDir,
	})
	if !errors.Is(err, ErrPatchRejected) || rejRes.Status != PatchRejected {
		t.Fatalf("expected redacted bundle rejected, got (%+v, %v)", rejRes, err)
	}

	// Forged Complete bundle targeting `sub/.git/config` MUST be refused by StrictPatchTarget!
	evilPatch := []byte("diff --git a/sub/.git/config b/sub/.git/config\n--- a/sub/.git/config\n+++ b/sub/.git/config\n@@ -1 +1 @@\n-a\n+b\n")
	evilPayload, err := EncodePayloadZstd(&BundlePayload{
		Version: 1,
		Items: []BundleItem{{
			ItemRef:         "git:tracked_diff",
			Kind:            ItemTrackedDiff,
			ProtectedBytes:  evilPatch,
			OriginalLength:  int64(len(evilPatch)),
			ProtectedLength: int64(len(evilPatch)),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	evilID := model.NewRecoveryBundleID()
	evilMeta, _ := json.Marshal(BundleMetadata{OrderingIntegrity: OrderingComplete, Omissions: []BundleOmission{}})
	_ = store.CompleteBundle(ctx, BundleRecord{
		BundleID:     evilID,
		RequestID:    model.NewRecoveryCaptureRequestID(),
		RepositoryID: repoID,
		WorktreeID:   wtID,
		Status:       StatusComplete,
		CreatedAtUs:  1,
		MetadataJSON: string(evilMeta),
		PayloadZstd:  evilPayload,
	})
	evilRes, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     evilID,
		WorktreeID:   wtID,
		WorktreeRoot: repoDir,
	})
	if !errors.Is(err, ErrPatchRejected) || evilRes.Reason != "unsupported_patch_shape" {
		t.Fatalf("expected .git patch rejected as unsupported_patch_shape, got (%+v, %v)", evilRes, err)
	}
}

func TestBarrierFIFONoHangBudgetsAndZipBombGuard(t *testing.T) {
	var _ BarrierService = (*RecoveryBarrierService)(nil)

	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	budget := DefaultCaptureBudget()
	budget.MaxUntrackedFileBytes = 64
	budget.MaxUntrackedTotalBytes = 128
	budget.MaxBundleBytes = 4096
	budget.MaxUntrackedFiles = 3
	svc, err := NewRecoveryBarrierService(store, key, budget)
	if err != nil {
		t.Fatal(err)
	}

	// Create an untracked symlink (listed by git ls-files --others -> ConfinedRoot rejects as UnsupportedKind).
	if err := os.Symlink("/etc/hosts", filepath.Join(repoDir, "a_sym.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	// Oversized file (>64B).
	if err := os.WriteFile(filepath.Join(repoDir, "b_big.txt"), bytes.Repeat([]byte("x"), 100), 0o600); err != nil {
		t.Fatal(err)
	}
	// Two normal small files (total 4 untracked > MaxUntrackedFiles=3).
	if err := os.WriteFile(filepath.Join(repoDir, "c_ok1.txt"), []byte("ok1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "d_ok2.txt"), []byte("ok2"), 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID: model.NewRepositoryID(),
		WorktreeID:   model.NewWorktreeID(),
		WorktreeRoot: repoDir,
	})
	if err != nil {
		t.Fatalf("EvaluateAndCapture with symlink/budget failed: %v", err)
	}
	if resp.Status != StatusPartial {
		t.Fatalf("expected StatusPartial, got %+v", resp)
	}
	var sawUnsupported, sawBig, sawMaxFiles bool
	for _, om := range resp.Omissions {
		switch om.Reason {
		case OmitUnsupportedKind:
			sawUnsupported = true
		case OmitFileTooLarge:
			sawBig = true
		case OmitBundleBudgetExceeded:
			if om.ItemRef == "git:untracked_manifest" {
				sawMaxFiles = true
			}
		}
	}
	if !sawUnsupported || !sawBig || !sawMaxFiles {
		t.Fatalf("expected UnsupportedKind(%v) + FileTooLarge(%v) + MaxFiles(%v) omissions, got %+v", sawUnsupported, sawBig, sawMaxFiles, resp.Omissions)
	}

	// Directly verify a FIFO (e.g. raced into a listed filename) fails closed via O_NONBLOCK without hanging.
	fifoPath := filepath.Join(repoDir, "raced_fifo")
	if err := exec.Command("mkfifo", fifoPath).Run(); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	confined, err := security.OpenOwnedPrivate(repoDir)
	if err != nil {
		t.Fatalf("OpenOwnedPrivate: %v", err)
	}
	defer confined.Close()
	_, fifoOms, _ := captureUntrackedItems(context.Background(), confined, [][]byte{[]byte("raced_fifo")}, key, budget, 0)
	if len(fifoOms) != 1 || fifoOms[0].Reason != OmitUnsupportedKind {
		t.Fatalf("expected FIFO omitted as OmitUnsupportedKind without hanging, got %+v", fifoOms)
	}

	// Zip-bomb decompression cap test.
	bombPayload := &BundlePayload{
		Version: 1,
		Items: []BundleItem{{
			ItemRef:        "untracked:bomb",
			Kind:           ItemUntrackedFile,
			ProtectedBytes: bytes.Repeat([]byte("A"), 256*1024),
		}},
	}
	compressed, err := EncodePayloadZstd(bombPayload)
	if err != nil {
		t.Fatalf("EncodePayloadZstd: %v", err)
	}
	if _, err := DecodePayloadZstd(compressed, 4096); !errors.Is(err, ErrBundleCorrupt) {
		t.Fatalf("expected ErrBundleCorrupt when zstd exceeds maxBytes, got %v", err)
	}
}
