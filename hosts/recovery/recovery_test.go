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

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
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

func TestBarrierCleanSkippedAndDirtyCompleteWithZstdRoundTrip(t *testing.T) {
	repoDir, key := setupRecoveryRepo(t)
	store := newMemBundleStore()
	svc, err := NewRecoveryBarrierService(store, key, DefaultCaptureBudget())
	if err != nil {
		t.Fatal(err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()

	cleanResp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     repoDir,
		DestructiveClass: wire.ClassGitResetHard,
	})
	if err != nil || cleanResp.Status != StatusSkipped {
		t.Fatalf("expected clean StatusSkipped, got (%+v, %v)", cleanResp, err)
	}
	cleanRec, ok, _ := store.GetBundle(context.Background(), cleanResp.BundleID)
	if !ok || len(cleanRec.PayloadZstd) != 0 {
		t.Fatalf("skipped bundle should have empty PayloadZstd")
	}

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
		DestructiveClass: wire.ClassGitResetHard,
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

	secretValue := "CANARY_SECRET_987654321"
	secretFile := filepath.Join(repoDir, "api_key="+secretValue+".txt")
	if err := os.WriteFile(secretFile, []byte("Authorization: Bearer "+secretValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nonUTF8Rel := []byte{'r', 'a', 'w', '_', 0xff, 0xfe, '.', 'b', 'i', 'n'}
	if err := os.WriteFile(filepath.Join(repoDir, string(nonUTF8Rel)), []byte("binary-payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.EvaluateAndCapture(context.Background(), RecoveryBarrierReq{
		RepositoryID:     model.NewRepositoryID(),
		WorktreeID:       model.NewWorktreeID(),
		WorktreeRoot:     repoDir,
		DestructiveClass: wire.ClassGitClean,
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

func TestBarrierFIFONoHangBudgetsAndZipBombGuard(t *testing.T) {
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

	if err := os.Symlink("/etc/hosts", filepath.Join(repoDir, "a_sym.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "b_big.txt"), bytes.Repeat([]byte("x"), 100), 0o600); err != nil {
		t.Fatal(err)
	}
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

