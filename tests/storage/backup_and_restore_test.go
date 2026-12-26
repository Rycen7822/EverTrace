//go:build linux

package storage_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func TestQuiescedBackupSnapshotSanitizeAndTamperRejections(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	keyStore := security.NewDeviceKeyStore(env.KeysDir)
	if _, err := keyStore.LoadOrCreate(); err != nil {
		t.Fatalf("LoadOrCreate device key: %v", err)
	}

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                1,
		RecoveryGate:              wire.RecoveryGateActive,
		RecoveryAdapterManifestID: "native-hook-v1-generation-1",
	})

	st := memtest.OpenWriter(t, env.DataDir)
	memtest.SeedAtomWithSearchDoc(
		t, st, model.NewAtomID(), model.NewRevisionID(), "global", nil,
		"backup", "immutable backup integrity check", 1000,
	)
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		_, err := rx.GetStoreMeta()
		return err
	}); err != nil {
		t.Fatalf("warm RO pool: %v", err)
	}

	res, err := st.CreateBackup(context.Background(), store.BackupOptions{
		JobID:                   "bkp-immutable-1",
		SanitizeRuntimeSnapshot: memtest.SanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: memtest.ValidateRuntimeSnapshotForBackup,
	})
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}

	for _, entry := range res.Manifest.Files {
		if strings.HasPrefix(entry.RelPath, "keys/") || strings.HasPrefix(entry.RelPath, "backups/") ||
			strings.HasSuffix(entry.RelPath, ".sock") || strings.HasSuffix(entry.RelPath, "-wal") ||
			strings.HasSuffix(entry.RelPath, "-shm") {
			t.Fatalf("forbidden path included in backup manifest: %q", entry.RelPath)
		}
	}

	if _, err := wire.LoadRuntimeSnapshot(env.SnapshotPath); err != nil {
		t.Fatalf("live runtime snapshot invalid: %v", err)
	}
	bkpSnapRaw, err := os.ReadFile(filepath.Join(res.BackupDir, store.RuntimeSnapshotRelPath))
	if err != nil {
		t.Fatalf("read backup runtime snapshot: %v", err)
	}
	if _, err := wire.DecodeSnapshot(bkpSnapRaw); err != nil {
		t.Fatalf("backup runtime snapshot invalid: %v", err)
	}

	if _, err := store.VerifyBackup(res.BackupDir, store.VerifyBackupOptions{
		ValidateRuntimeSnapshot: memtest.ValidateRuntimeSnapshotForBackup,
	}); err != nil {
		t.Fatalf("VerifyBackup valid: %v", err)
	}
	bkpDB := filepath.Join(res.BackupDir, "store", "evertrace.sqlite")
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(bkpDB + suf); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("immutable VerifyBackup created sidecar %s%s", bkpDB, suf)
		}
	}

	cp := copyBackupDir(t, res.BackupDir)
	liveRaw, err := os.ReadFile(env.SnapshotPath)
	if err != nil {
		t.Fatalf("read live snap: %v", err)
	}
	badRaw := append([]byte(nil), liveRaw...)
	badRaw[len(badRaw)-1] = 1
	snapDest := filepath.Join(cp, store.RuntimeSnapshotRelPath)
	if err := os.WriteFile(snapDest, badRaw, 0o600); err != nil {
		t.Fatalf("overwrite snap: %v", err)
	}
	sum := sha256.Sum256(badRaw)
	mutateManifest(t, cp, func(m *store.BackupManifest) {
		for i := range m.Files {
			if m.Files[i].RelPath == store.RuntimeSnapshotRelPath {
				m.Files[i].Size = int64(len(badRaw))
				m.Files[i].SHA256 = hex.EncodeToString(sum[:])
			}
		}
	})
	if _, err := store.VerifyBackup(cp, store.VerifyBackupOptions{
		ValidateRuntimeSnapshot: memtest.ValidateRuntimeSnapshotForBackup,
	}); !errors.Is(err, store.ErrBackupCorrupt) {
		t.Fatalf("expected ErrBackupCorrupt for corrupt snapshot trailer, got %v", err)
	}
}

func TestOfflineRestoreAntiResurrectionJobAndRecallResetAndRollback(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	keyStore := security.NewDeviceKeyStore(env.KeysDir)
	origKey, err := keyStore.LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                1,
		RecoveryGate:              wire.RecoveryGateActive,
		RecoveryAdapterManifestID: "native-hook-v1-generation-1",
	})

	vecIdx := vector.NewIndex()
	st, err := store.OpenWriter(env.DataDir, store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}

	repoR1, repoR2 := model.NewRepositoryID(), model.NewRepositoryID()
	wtR1, wtR2 := model.NewWorktreeID(), model.NewWorktreeID()
	atomA1, atomA1Rev := model.NewAtomID(), model.NewRevisionID()
	atomA2, atomA2Rev := model.NewAtomID(), model.NewRevisionID()
	atomR1, atomR1Rev := model.NewAtomID(), model.NewRevisionID()
	atomR2, atomR2Rev := model.NewAtomID(), model.NewRevisionID()
	leasedJobID := model.NewJobID().String()
	hashA1Exclusive := strings.Repeat("c", 64)
	backoffUS := int64(9_999_000)

	memtest.SeedRepository(t, st, repoR1, "/tmp/repo-r1", 101, 100)
	memtest.SeedRepository(t, st, repoR2, "/tmp/repo-r2", 102, 100)
	memtest.SeedWorktree(t, st, wtR1, repoR1, "/tmp/repo-r1", 100)
	memtest.SeedWorktree(t, st, wtR2, repoR2, "/tmp/repo-r2", 100)
	memtest.SeedAtomWithSearchDoc(t, st, atomA2, atomA2Rev, "global", nil, "s", "surviving global atom A2", 101)
	memtest.SeedAtomWithSearchDoc(t, st, atomR1, atomR1Rev, "repository", &repoR1, "s", "purged repo R1 atom", 102)
	memtest.SeedAtomWithSearchDoc(t, st, atomR2, atomR2Rev, "repository", &repoR2, "s", "surviving repo R2 atom", 103)

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomA1Rev.String(), AtomID: atomA1.String(), IsCurrent: true,
			Kind: "fact", ScopeKind: "global", LifecycleStatus: "active",
			EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "s", Predicate: "p", Text: "forgotten global atom A1",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: atomA1Rev.String(), RowVariant: "object", SourceRef: memtest.StrPtr(atomA1.String()),
			ObjectKind: memtest.StrPtr("atom_revision"), Currentness: memtest.StrPtr("current"),
			Lifecycle: memtest.StrPtr("active"), InstructionAuthority: "none",
			SuppressionRefHash: &hashA1Exclusive, Text: "forgotten global atom A1",
		}); err != nil {
			return err
		}
		if err := tx.UpsertVectors("test-emb-v1", 4, []vector.UpsertEntry{
			{DocID: atomA1Rev.String(), ContentHash: "ha1", ObjectKind: "atom_revision", Embedding: memtest.UnitVec(4, 0)},
			{DocID: atomA2Rev.String(), ContentHash: "ha2", ObjectKind: "atom_revision", Embedding: memtest.UnitVec(4, 1)},
			{DocID: atomR1Rev.String(), ContentHash: "hr1", ObjectKind: "atom_revision", RepoID: repoR1.String(), Embedding: memtest.UnitVec(4, 2)},
			{DocID: atomR2Rev.String(), ContentHash: "hr2", ObjectKind: "atom_revision", RepoID: repoR2.String(), Embedding: memtest.UnitVec(4, 3)},
		}, 1000); err != nil {
			return err
		}
		return tx.UpsertJob(store.Job{
			JobID: leasedJobID, IdempotencyKey: "restore-leased-job", Kind: "synthesis",
			TargetRevision: "eprev:1", AlgorithmRevision: "v1", Priority: 10, State: "leased",
			Attempt: 3, LeaseUntilUS: memtest.Int64Ptr(5_000_000), BackoffUntilUS: &backoffUS,
			BudgetJSON: `{}`, OccurredAtUS: 100,
		})
	}); err != nil {
		t.Fatalf("seed pre-B1 state: %v", err)
	}

	b1Res, err := st.CreateBackup(context.Background(), store.BackupOptions{
		JobID:                   "b1",
		SanitizeRuntimeSnapshot: memtest.SanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: memtest.ValidateRuntimeSnapshotForBackup,
	})
	if err != nil {
		t.Fatalf("CreateBackup B1: %v", err)
	}
	externalB1 := copyBackupDir(t, b1Res.BackupDir)

	if _, err := st.ForgetObject(context.Background(), store.ForgetObjectRequest{
		TargetKind: "atom", TargetID: atomA1.String(), Guards: memtest.TestGuards(1), RecordedAtUS: 5000,
	}); err != nil {
		t.Fatalf("ForgetObject A1: %v", err)
	}
	if _, err := st.PurgeRepository(context.Background(), store.PurgeRepositoryRequest{
		RepositoryID: repoR1.String(), RecordedAtUS: 5100,
	}); err != nil {
		t.Fatalf("PurgeRepository R1: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close store before restore: %v", err)
	}
	_ = vecIdx.Close()

	newCfgFile := filepath.Join(env.Root, "backup-config.toml")
	testkit.WriteFile600(t, newCfgFile, []byte("config_version = 1\n\n[runtime]\ndata_dir = \""+env.DataDir+"\"\n"))
	injectedErr := errors.New("simulated config swap failure")
	_, err = store.RestoreOffline(context.Background(), store.RestoreOfflineOptions{
		DataDir:                 env.DataDir,
		BackupDir:               externalB1,
		JobID:                   "restore-rollback-test",
		ConfigPath:              env.ConfigPath,
		BackupConfigPath:        newCfgFile,
		SanitizeRuntimeSnapshot: memtest.SanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: memtest.ValidateRuntimeSnapshotForBackup,
		BeforeConfigSwapHook:    func() error { return injectedErr },
	})
	var restErr *store.RestoreError
	if !errors.As(err, &restErr) || !errors.Is(err, store.ErrRestoreFailed) || restErr.RollbackFailed {
		t.Fatalf("expected clean rolled-back RestoreError, got %v", err)
	}

	nestedCfgPath := filepath.Join(env.DataDir, "config.toml")
	testkit.WriteFile600(t, nestedCfgPath, []byte("config_version = 1\n"))
	restoreRes, err := store.RestoreOffline(context.Background(), store.RestoreOfflineOptions{
		DataDir:                 env.DataDir,
		BackupDir:               externalB1,
		JobID:                   "restore-b1-anti-resurrect",
		ConfigPath:              nestedCfgPath,
		BackupConfigPath:        newCfgFile,
		SanitizeRuntimeSnapshot: memtest.SanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: memtest.ValidateRuntimeSnapshotForBackup,
	})
	if err != nil {
		t.Fatalf("RestoreOffline B1: %v", err)
	}
	if restoreRes.ImportedObjectDeletions != 1 || restoreRes.ImportedScopePurges != 1 || restoreRes.ResetLeasedJobs != 1 {
		t.Fatalf("unexpected restore counts: %+v", restoreRes)
	}
	if _, err := os.Stat(restoreRes.RollbackDir); err != nil {
		t.Fatalf("rollback directory must be permanently preserved: %v", err)
	}

	restoredKey, err := security.NewDeviceKeyStore(env.KeysDir).Load()
	if err != nil || !origKey.Equal(restoredKey) {
		t.Fatalf("live device key not preserved across restore: err=%v equal=%v", err, origKey.Equal(restoredKey))
	}
	if _, err := wire.LoadRuntimeSnapshot(env.SnapshotPath); err != nil {
		t.Fatalf("restored runtime snapshot invalid: %v", err)
	}

	vecIdx2 := vector.NewIndex()
	defer vecIdx2.Close()
	st2 := memtest.OpenWriter(t, env.DataDir, store.WithVectorIndex(vecIdx2))

	if err := st2.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomA1.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("forgotten atom A1 resurrected: %v", err)
		}
		if _, err := rx.GetCurrentAtom(atomA2.String()); err != nil {
			t.Fatalf("surviving atom A2 missing: %v", err)
		}
		if _, err := rx.GetRepository(repoR1.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("purged repo R1 resurrected: %v", err)
		}
		if _, err := rx.GetCurrentAtom(atomR1.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("purged repo R1 atom resurrected: %v", err)
		}
		if _, err := rx.GetRepository(repoR2.String()); err != nil {
			t.Fatalf("surviving repo R2 missing: %v", err)
		}
		if _, err := rx.GetCurrentAtom(atomR2.String()); err != nil {
			t.Fatalf("surviving repo R2 atom missing: %v", err)
		}
		if cnt := memtest.CountSQLRows(t, rx.Conn(),
			`SELECT COUNT(*) FROM suppression_hashes WHERE ref_hash=?`, hashA1Exclusive); cnt != 1 {
			t.Fatalf("suppression_hash for A1 missing: cnt=%d", cnt)
		}
		if cnt := memtest.CountSQLRows(t, rx.Conn(),
			`SELECT COUNT(*) FROM search_vectors WHERE doc_id IN (?, ?)`, atomA1Rev.String(), atomR1Rev.String()); cnt != 0 {
			t.Fatalf("vectors for A1/R1 resurrected in SQLite: cnt=%d", cnt)
		}
		hits, err := rx.SearchVectors(context.Background(), "test-emb-v1", []float32{1, 1, 1, 1}, vector.ScopeFilter{}, 10)
		if err != nil {
			t.Fatalf("SearchVectors after restore: %v", err)
		}
		if len(hits) != 2 {
			t.Fatalf("expected exactly 2 surviving vectors (A2, R2), got %d: %+v", len(hits), hits)
		}
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs != 2 || fts != 2 {
			t.Fatalf("restored FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		job, err := rx.GetJob(leasedJobID)
		if err != nil {
			t.Fatalf("GetJob: %v", err)
		}
		if job.State != "queued" || job.Attempt != 3 || job.LeaseUntilUS != nil ||
			job.BackoffUntilUS == nil || *job.BackoffUntilUS != backoffUS {
			t.Fatalf("restored job mismatch: %+v", job)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-restore verification: %v", err)
	}
}

func copyBackupDir(t *testing.T, srcDir string) string {
	t.Helper()
	dstDir := filepath.Join(testkit.TempDir(t), "backup-copy")
	testkit.Mkdir700(t, dstDir)
	err := filepath.WalkDir(srcDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			testkit.Mkdir700(t, target)
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		testkit.WriteFile600(t, target, raw)
		return nil
	})
	if err != nil {
		t.Fatalf("copyBackupDir(%s): %v", srcDir, err)
	}
	return dstDir
}

func mutateManifest(t *testing.T, backupDir string, fn func(*store.BackupManifest)) {
	t.Helper()
	mp := filepath.Join(backupDir, store.BackupManifestFileName)
	raw, err := os.ReadFile(mp)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m store.BackupManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	fn(&m)
	out, err := codec.MarshalCanonical(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(mp, out, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}
