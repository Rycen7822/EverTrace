//go:build linux

package storage_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/recovery"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.CleanupBinaries()
	os.Exit(code)
}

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
	st := memtest.OpenWriter(t, env.DataDir)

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

	cleanResp, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:      repoID,
		WorktreeID:        wtID,
		WorktreeRoot:      gitRepo.Dir,
		AdapterManifestID: "native-hook-v1",
		DestructiveClass:  wire.ClassGitResetHard,
		CommandDigest:     "cmd-clean",
	})
	if err != nil {
		t.Fatalf("clean EvaluateAndCapture: %v", err)
	}
	if cleanResp.Status != recovery.StatusSkipped || cleanResp.Ordering != recovery.OrderingComplete ||
		!strings.HasPrefix(cleanResp.FenceFingerprint, "recovery-fence-v2:") {
		t.Fatalf("unexpected clean barrier resp: %+v", cleanResp)
	}

	orphanBundleID := model.NewRecoveryBundleID()
	completeBundleID := model.NewRecoveryBundleID()
	if err := bStore.InsertPending(context.Background(), recovery.BundleRecord{
		BundleID: orphanBundleID, RequestID: model.NewRecoveryCaptureRequestID(),
		RepositoryID: repoID, WorktreeID: wtID, Status: recovery.StatusPending,
		CreatedAtUs: 1000, MetadataJSON: `{}`,
	}); err != nil {
		t.Fatalf("seed orphan pending: %v", err)
	}
	if err := bStore.CompleteBundle(context.Background(), recovery.BundleRecord{
		BundleID: completeBundleID, RequestID: model.NewRecoveryCaptureRequestID(),
		RepositoryID: repoID, WorktreeID: wtID, Status: recovery.StatusComplete,
		CreatedAtUs: 1001, MetadataJSON: `{}`,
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

	canaryContent := "CANARY_RECOVERY_BODY_SECRET_99112233"
	canaryFile := "CANARY_FILENAME_TOKEN_44556677"
	scanner := testkit.NewCanaryScanner(canaryContent, canaryFile)

	gitRepo.WriteFile(t, "app.txt", []byte("line1\nline2-edited\n"))
	gitRepo.WriteFile(t, "target/artifact.bin", []byte("regenerable build output"))
	if err := os.WriteFile(filepath.Join(gitRepo.Dir, string([]byte("nonutf8-\xff.bin"))), []byte("binary\x00\xffpayload"), 0o600); err != nil {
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
		DestructiveClass:   wire.ClassGitClean,
		CommandDigest:      "cmd-clean-fd",
		UntrackedScope:     repo.UntrackedStandard,
		ProtectedTargets:   []string{newAbsentTarget},
		AllowAbsentTargets: true,
	})
	if err != nil {
		t.Fatalf("dirty EvaluateAndCapture: %v", err)
	}
	if resp.Status != recovery.StatusPartial || resp.Ordering != recovery.OrderingComplete {
		t.Fatalf("expected StatusPartial + OrderingComplete, got %+v", resp)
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
		t.Fatalf("expected secret_redacted and regenerable_build_output omissions, got %+v", resp.Omissions)
	}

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
		t.Fatalf("expected non-UTF-8 item and redacted secret filename: %+v", decoded.Items)
	}

	if _, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:       repoID,
		WorktreeID:         wtID,
		WorktreeRoot:       gitRepo.Dir,
		DestructiveClass:   wire.ClassTrackedFileRemove,
		ProtectedTargets:   []string{newAbsentTarget},
		AllowAbsentTargets: false,
	}); !errors.Is(err, recovery.ErrNotAdmitted) {
		t.Fatalf("absent target with AllowAbsentTargets=false err=%v want ErrNotAdmitted", err)
	}

	release, err := svc.Fence().TryAcquire(wtID)
	if err != nil {
		t.Fatalf("TryAcquire fence: %v", err)
	}
	if _, err := svc.EvaluateAndCapture(context.Background(), recovery.RecoveryBarrierReq{
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		WorktreeRoot:     gitRepo.Dir,
		DestructiveClass: wire.ClassGitResetHard,
	}); !errors.Is(err, recovery.ErrFenceBusy) {
		release()
		t.Fatalf("expected ErrFenceBusy while worktree fenced, got %v", err)
	}
	release()
}

func TestRealDaemonStartupReconcilesPendingRecoveryBundlesToTimedOut(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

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
			BundleID: orphanID.String(), RequestID: model.NewRecoveryCaptureRequestID().String(),
			RepositoryID: repoID.String(), WorktreeID: wtID.String(),
			Status: string(recovery.StatusPending), CreatedAtUS: nowUS - 60_000_000, MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID: completeID.String(), RequestID: model.NewRecoveryCaptureRequestID().String(),
			RepositoryID: repoID.String(), WorktreeID: wtID.String(),
			Status: string(recovery.StatusComplete), CreatedAtUS: nowUS - 30_000_000, MetadataJSON: `{}`,
		})
	}); err != nil {
		_ = st.Close()
		t.Fatalf("seed recovery bundles: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close pre-seeded store: %v", err)
	}

	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{})
	if err := dp.Stop(5 * time.Second); err != nil {
		t.Fatalf("stop daemon: %v", err)
	}

	st2 := memtest.OpenWriter(t, env.DataDir)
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
