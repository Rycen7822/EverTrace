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

func TestSupervisedPatchRejectsCrossWorktreeApply(t *testing.T) {
	repoDirA, key := setupRecoveryRepo(t)
	repoDirB, _ := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtA := model.NewWorktreeID()
	wtB := model.NewWorktreeID()

	// Edit tracked.txt in worktree A, capture Complete bundle, then reset worktree A.
	editedA := []byte("line1\nworktree-a-only-edit\n")
	if err := os.WriteFile(filepath.Join(repoDirA, "tracked.txt"), editedA, 0o600); err != nil {
		t.Fatal(err)
	}
	capResp, err := svc.EvaluateAndCapture(ctx, RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtA,
		WorktreeRoot:     repoDirA,
		DestructiveClass: codex.ClassGitResetHard,
	})
	if err != nil || capResp.Status != StatusComplete {
		t.Fatalf("capture in wtA failed: (%+v, %v)", capResp, err)
	}
	runGitRec(t, repoDirA, "reset", "--hard", "-q")

	origB, err := os.ReadFile(filepath.Join(repoDirB, "tracked.txt"))
	if err != nil {
		t.Fatal(err)
	}

	// Even when wtB's fence is busy, mismatched worktree must be rejected first as worktree_mismatch.
	releaseB, err := svc.Fence().TryAcquire(wtB)
	if err != nil {
		t.Fatalf("TryAcquire(wtB): %v", err)
	}
	resBusy, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     capResp.BundleID,
		WorktreeID:   wtB,
		WorktreeRoot: repoDirB,
	})
	releaseB()
	if !errors.Is(err, ErrPatchRejected) || resBusy.Status != PatchRejected || resBusy.Reason != "worktree_mismatch" || resBusy.TargetPath != "" {
		t.Fatalf("expected worktree_mismatch before fence check, got (%+v, %v)", resBusy, err)
	}

	// Cross-worktree apply with free fence must be rejected with zero mutation in worktree B.
	resCross, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     capResp.BundleID,
		WorktreeID:   wtB,
		WorktreeRoot: repoDirB,
	})
	if !errors.Is(err, ErrPatchRejected) || resCross.Status != PatchRejected || resCross.Reason != "worktree_mismatch" || resCross.TargetPath != "" {
		t.Fatalf("expected cross-worktree rejection, got (%+v, %v)", resCross, err)
	}
	afterB, err := os.ReadFile(filepath.Join(repoDirB, "tracked.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterB, origB) {
		t.Fatalf("worktree B was mutated by worktree A bundle: got %q want %q", afterB, origB)
	}

	// Cross-worktree check must happen before opening req.WorktreeRoot.
	resNoOpen, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     capResp.BundleID,
		WorktreeID:   wtB,
		WorktreeRoot: filepath.Join(repoDirB, "nonexistent-root"),
	})
	if !errors.Is(err, ErrPatchRejected) || resNoOpen.Reason != "worktree_mismatch" {
		t.Fatalf("expected worktree_mismatch before opening WorktreeRoot, got (%+v, %v)", resNoOpen, err)
	}

	// Applying the same bundle to its owning worktree A succeeds cleanly.
	resMatch, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     capResp.BundleID,
		WorktreeID:   wtA,
		WorktreeRoot: repoDirA,
	})
	if err != nil || resMatch.Status != PatchApplied || resMatch.TargetPath != "tracked.txt" {
		t.Fatalf("expected matching wtA apply to succeed, got (%+v, %v)", resMatch, err)
	}
	restoredA, err := os.ReadFile(filepath.Join(repoDirA, "tracked.txt"))
	if err != nil || !bytes.Equal(restoredA, editedA) {
		t.Fatalf("worktree A not restored: got %q want %q (err=%v)", restoredA, editedA, err)
	}
}

func TestStrictPatchTargetHunkAwareParsing(t *testing.T) {
	validCases := []struct {
		name   string
		target string
		patch  string
	}{
		{
			name:   "sql_comments_and_markdown_rules_and_plus_markers",
			target: "query.sql",
			patch: "diff --git a/query.sql b/query.sql\n" +
				"index aa95ee6..e59d974 100644\n" +
				"--- a/query.sql\n" +
				"+++ b/query.sql\n" +
				"@@ -1,3 +1,3 @@\n" +
				"--- initial comment\n" +
				"---- rule\n" +
				"+++ expr\n" +
				"++++ marker\n" +
				" SELECT 1;\n",
		},
		{
			name:   "header_lookalikes_inside_hunk_body",
			target: "docs/patch_examples.md",
			patch: "diff --git a/docs/patch_examples.md b/docs/patch_examples.md\n" +
				"index 1234567..89abcdef 100644\n" +
				"--- a/docs/patch_examples.md\n" +
				"+++ b/docs/patch_examples.md\n" +
				"@@ -1,5 +1,5 @@\n" +
				"--- a/other.txt\n" +
				"-rename from x.txt\n" +
				"-Binary files a/x and b/x differ\n" +
				"-GIT binary patch\n" +
				"-diff --git a/other.txt b/other.txt\n" +
				"+++ b/other.txt\n" +
				"+rename to y.txt\n" +
				"+Binary files a/y and b/y differ\n" +
				"+GIT binary patch\n" +
				"+diff --git a/other.txt b/other.txt\n",
		},
		{
			name:   "multi_hunk_with_heading_and_no_newline_both_sides",
			target: "pkg/main.go",
			patch: "diff --git a/pkg/main.go b/pkg/main.go\n" +
				"index 75ada4d..ca577e3 100644\n" +
				"--- a/pkg/main.go\n" +
				"+++ b/pkg/main.go\n" +
				"@@ -1,2 +1,2 @@ func add(a + b) // @@ tag @@\n" +
				"--- old\n" +
				"+++ new\n" +
				" keep\n" +
				"@@ -10 +10 @@\n" +
				"-tail\n" +
				"\\ No newline at end of file\n" +
				"+tail-edited\n" +
				"\\ No newline at end of file\n",
		},
		{
			name:   "empty_file_to_single_line_no_newline",
			target: "empty.txt",
			patch: "diff --git a/empty.txt b/empty.txt\n" +
				"index e69de29..9c59e24 100644\n" +
				"--- a/empty.txt\n" +
				"+++ b/empty.txt\n" +
				"@@ -0,0 +1 @@\n" +
				"+first\n" +
				"\\ No newline at end of file\n",
		},
		{
			name:   "truncate_file_to_empty",
			target: "blank.txt",
			patch: "diff --git a/blank.txt b/blank.txt\n" +
				"index 2911345..e69de29 100644\n" +
				"--- a/blank.txt\n" +
				"+++ b/blank.txt\n" +
				"@@ -1,2 +0,0 @@\n" +
				"--- header\n" +
				"-\n",
		},
		{
			name:   "regular_file_mode_change_with_content_edit",
			target: "run.sh",
			patch: "diff --git a/run.sh b/run.sh\n" +
				"old mode 100644\n" +
				"new mode 100755\n" +
				"index aa95ee6..e59d974\n" +
				"--- a/run.sh\n" +
				"+++ b/run.sh\n" +
				"@@ -1 +1 @@\n" +
				"-echo a\n" +
				"+echo b\n",
		},
		{
			name:   "crlf_context_eof_no_newline",
			target: "win.txt",
			patch: "diff --git a/win.txt b/win.txt\r\n" +
				"--- a/win.txt\r\n" +
				"+++ b/win.txt\r\n" +
				"@@ -1,2 +1,2 @@\r\n" +
				"--- old\r\n" +
				"+++ new\r\n" +
				" tail\r\n" +
				"\\ No newline at end of file\r\n",
		},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			got, ok := StrictPatchTarget([]byte(tc.patch))
			if !ok || got != tc.target {
				t.Fatalf("StrictPatchTarget(%s) = (%q, %v), want (%q, true)", tc.name, got, ok, tc.target)
			}
		})
	}

	invalidCases := []struct {
		name  string
		patch string
	}{
		{
			name: "multi_file_after_hunk",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n" +
				"diff --git a/b.txt b/b.txt\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-c\n+d\n",
		},
		{
			name: "second_file_headers_without_diff_git_after_hunk",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n" +
				"--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-c\n+d\n",
		},
		{
			name: "rename_headers",
			patch: "diff --git a/a.txt b/a.txt\nrename from a.txt\nrename to b.txt\n" +
				"--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "copy_headers",
			patch: "diff --git a/a.txt b/a.txt\ncopy from a.txt\ncopy to b.txt\n" +
				"--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "binary_files_header",
			patch: "diff --git a/a.bin b/a.bin\nindex 1111111..2222222 100644\n" +
				"Binary files a/a.bin and b/a.bin differ\n",
		},
		{
			name: "git_binary_patch_after_headers",
			patch: "diff --git a/a.bin b/a.bin\n--- a/a.bin\n+++ b/a.bin\nGIT binary patch\nliteral 1\n",
		},
		{
			name: "symlink_index_mode",
			patch: "diff --git a/link b/link\nindex 1111111..2222222 120000\n" +
				"--- a/link\n+++ b/link\n@@ -1 +1 @@\n-/etc/a\n+/etc/b\n",
		},
		{
			name: "symlink_new_mode",
			patch: "diff --git a/f.txt b/f.txt\nold mode 100644\nnew mode 120000\n" +
				"--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-a\n+/etc/passwd\n",
		},
		{
			name: "submodule_index_mode",
			patch: "diff --git a/sub b/sub\nindex 1111111..2222222 160000\n" +
				"--- a/sub\n+++ b/sub\n@@ -1 +1 @@\n-Subproject commit 1111\n+Subproject commit 2222\n",
		},
		{
			name: "truncated_hunk",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
				"@@ -1,3 +1,3 @@\n-old\n+new\n",
		},
		{
			name: "overflowing_hunk_deletes",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
				"@@ -1 +1 @@\n-old1\n-old2\n+new\n",
		},
		{
			name: "extra_body_line_after_hunk",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
				"@@ -1 +1 @@\n-old\n+new\n+stray\n",
		},
		{
			name:  "zero_hunks_header_only",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n",
		},
		{
			name:  "zero_count_both_sides",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +0,0 @@\n",
		},
		{
			name:  "zero_start_with_positive_count",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,1 +1,1 @@\n-a\n+b\n",
		},
		{
			name:  "malformed_hunk_header_tail",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@garbage\n-a\n+b\n",
		},
		{
			name: "duplicate_no_newline_marker",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
				"@@ -1 +1 @@\n-a\n\\ No newline at end of file\n\\ No newline at end of file\n+b\n",
		},
		{
			name: "mid_hunk_no_newline_marker",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
				"@@ -1,2 +1,2 @@\n-a\n\\ No newline at end of file\n-b\n+c\n+d\n",
		},
		{
			name: "hunk_after_eof_no_newline",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
				"@@ -1 +1 @@\n-a\n+b\n\\ No newline at end of file\n@@ -2 +2 @@\n-c\n+d\n",
		},
		{
			name:  "nul_byte_in_patch",
			patch: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\x00\n",
		},
		{
			name:  "git_dir_case_variant",
			patch: "diff --git a/sub/.GIT/config b/sub/.GIT/config\n--- a/sub/.GIT/config\n+++ b/sub/.GIT/config\n@@ -1 +1 @@\n-a\n+b\n",
		},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if got, ok := StrictPatchTarget([]byte(tc.patch)); ok {
				t.Fatalf("StrictPatchTarget(%s) unexpectedly accepted %q", tc.name, got)
			}
		})
	}
}

func TestSupervisedPatchAppliesDiffWithDashAndPlusPrefixedLines(t *testing.T) {
	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()

	// Commit a SQL/Markdown file with `-- ` and `--- ` lines, plus a no-trailing-newline file.
	sqlPath := filepath.Join(repoDir, "query.sql")
	initialSQL := []byte("-- initial comment\n--- rule\nSELECT 1;\n")
	if err := os.WriteFile(sqlPath, initialSQL, 0o600); err != nil {
		t.Fatal(err)
	}
	noNLPath := filepath.Join(repoDir, "tail.sql")
	initialNoNL := []byte("-- tail comment")
	if err := os.WriteFile(noNLPath, initialNoNL, 0o600); err != nil {
		t.Fatal(err)
	}
	runGitRec(t, repoDir, "add", "query.sql", "tail.sql")
	runGitRec(t, repoDir, "commit", "-q", "-m", "add sql fixtures")

	// 1. Delete `-- initial comment` & `--- rule`, add `++ expr` & `+++ marker`.
	editedSQL := []byte("++ expr\n+++ marker\nSELECT 1;\n")
	if err := os.WriteFile(sqlPath, editedSQL, 0o600); err != nil {
		t.Fatal(err)
	}
	capResp, err := svc.EvaluateAndCapture(ctx, RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     repoDir,
		DestructiveClass: codex.ClassGitResetHard,
	})
	if err != nil || capResp.Status != StatusComplete {
		t.Fatalf("capture query.sql failed: (%+v, %v)", capResp, err)
	}
	runGitRec(t, repoDir, "reset", "--hard", "-q")

	applyRes, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     capResp.BundleID,
		WorktreeID:   wtID,
		WorktreeRoot: repoDir,
	})
	if err != nil || applyRes.Status != PatchApplied || applyRes.TargetPath != "query.sql" {
		t.Fatalf("ApplySupervisedPatch(query.sql) failed: (%+v, %v)", applyRes, err)
	}
	restoredSQL, err := os.ReadFile(sqlPath)
	if err != nil || !bytes.Equal(restoredSQL, editedSQL) {
		t.Fatalf("query.sql not restored: got %q want %q (err=%v)", restoredSQL, editedSQL, err)
	}
	runGitRec(t, repoDir, "reset", "--hard", "-q")

	// 2. No-trailing-newline file deleting `-- tail comment` and adding `+++ marker` (also no trailing newline).
	editedNoNL := []byte("+++ marker")
	if err := os.WriteFile(noNLPath, editedNoNL, 0o600); err != nil {
		t.Fatal(err)
	}
	capNoNL, err := svc.EvaluateAndCapture(ctx, RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     repoDir,
		DestructiveClass: codex.ClassGitResetHard,
	})
	if err != nil || capNoNL.Status != StatusComplete {
		t.Fatalf("capture tail.sql failed: (%+v, %v)", capNoNL, err)
	}
	runGitRec(t, repoDir, "reset", "--hard", "-q")

	applyNoNL, err := svc.ApplySupervisedPatch(ctx, ApplyPatchReq{
		BundleID:     capNoNL.BundleID,
		WorktreeID:   wtID,
		WorktreeRoot: repoDir,
	})
	if err != nil || applyNoNL.Status != PatchApplied || applyNoNL.TargetPath != "tail.sql" {
		t.Fatalf("ApplySupervisedPatch(tail.sql) failed: (%+v, %v)", applyNoNL, err)
	}
	restoredNoNL, err := os.ReadFile(noNLPath)
	if err != nil || !bytes.Equal(restoredNoNL, editedNoNL) {
		t.Fatalf("tail.sql not restored: got %q want %q (err=%v)", restoredNoNL, editedNoNL, err)
	}
}
