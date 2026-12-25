//go:build linux

package storage_and_recovery_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"
)

func sanitizeRuntimeSnapshotForBackup(raw []byte) ([]byte, error) {
	snap, err := hostwire.DecodeSnapshot(raw)
	if err != nil {
		return nil, err
	}
	san, err := snap.SanitizedForBackup()
	if err != nil {
		return nil, err
	}
	return san.Encode()
}

func validateRuntimeSnapshotForBackup(raw []byte) error {
	snap, err := hostwire.DecodeSnapshot(raw)
	if err != nil {
		return err
	}
	if len(snap.RecallCues) > 0 {
		return errors.New("backup runtime snapshot must not contain live recall_cues")
	}
	return nil
}

func TestQuiescedBackupImmutableVerifyAndTamperRejections(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	// Seed a real DeviceKey inside keys/ (must be excluded from backup!)
	keyStore := security.NewDeviceKeyStore(env.KeysDir)
	if _, err := keyStore.LoadOrCreate(); err != nil {
		t.Fatalf("LoadOrCreate device key: %v", err)
	}

	// Publish a live ETRUN001 v4 runtime snapshot carrying an active recall cue.
	cue := hostwire.RecallCueSnapshot{
		SessionID:             "sess-backup-1",
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           "codex:main",
		AdapterManifestID:     "native-hook-v1-generation-1",
		RuntimeGeneration:     1,
		RecallNeedHash:        hostwire.Digest32(sha256.Sum256([]byte("need-backup-1"))),
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           time.Now().Add(10 * time.Minute).UnixMicro(),
	}
	cue.Seal()
	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecoveryGate:               hostwire.RecoveryGateActive,
		RecoveryAdapterManifestID:  "native-hook-v1-generation-1",
		RecallCueGate:              hostwire.RecallCueGateActive,
		RecallCueAdapterManifestID: "native-hook-v1-generation-1",
		RecallCues:                 []hostwire.RecallCueSnapshot{cue},
	})

	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	// Seed data and warm up the pooled RO reader so QuiesceForBackup must drain it.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      "arev:bkp-1",
			AtomID:          "atom:bkp-1",
			IsCurrent:       true,
			Kind:            "fact",
			ScopeKind:       "global",
			LifecycleStatus: "active",
			EpistemicStatus: "supported",
			Authority:       "user_explicit",
			Subject:         "backup",
			Predicate:       "verifies",
			Text:            "immutable backup integrity check",
			CreatedAtUS:     1000,
			OccurredAtUS:    1000,
			IngestedAtUS:    1000,
			PayloadJSON:     `{}`,
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                "arev:bkp-1",
			RowVariant:           "object",
			SourceRef:            strPtr("atom:bkp-1"),
			ObjectKind:           strPtr("atom_revision"),
			Currentness:          strPtr("current"),
			Lifecycle:            strPtr("active"),
			InstructionAuthority: "none",
			Text:                 "immutable backup integrity check",
		})
		return err
	}); err != nil {
		t.Fatalf("seed backup store: %v", err)
	}
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		_, err := rx.GetStoreMeta()
		return err
	}); err != nil {
		t.Fatalf("warm RO pool: %v", err)
	}

	// Execute quiesced backup.
	res, err := st.CreateBackup(context.Background(), store.BackupOptions{
		JobID:                   "bkp-immutable-1",
		SanitizeRuntimeSnapshot: sanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: validateRuntimeSnapshotForBackup,
	})
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}

	// Verify backup excludes keys/, backups/, *.sock, -wal/-shm.
	for _, entry := range res.Manifest.Files {
		if strings.HasPrefix(entry.RelPath, "keys/") || strings.HasPrefix(entry.RelPath, "backups/") ||
			strings.HasSuffix(entry.RelPath, ".sock") || strings.HasSuffix(entry.RelPath, "-wal") || strings.HasSuffix(entry.RelPath, "-shm") {
			t.Fatalf("forbidden path included in backup manifest: %q", entry.RelPath)
		}
	}

	// Live runtime snapshot MUST keep its recall_cues intact, while backup copy MUST have 0 recall_cues.
	liveSnap, err := hostwire.LoadRuntimeSnapshot(env.SnapshotPath)
	if err != nil || len(liveSnap.RecallCues) != 1 {
		t.Fatalf("live runtime snapshot lost recall_cues: len=%d err=%v", len(liveSnap.RecallCues), err)
	}
	bkpSnapRaw, err := os.ReadFile(filepath.Join(res.BackupDir, store.RuntimeSnapshotRelPath))
	if err != nil {
		t.Fatalf("read backup runtime snapshot: %v", err)
	}
	bkpSnap, err := hostwire.DecodeSnapshot(bkpSnapRaw)
	if err != nil || len(bkpSnap.RecallCues) != 0 {
		t.Fatalf("backup runtime snapshot must strip recall_cues: len=%d err=%v", len(bkpSnap.RecallCues), err)
	}

	// Explicit VerifyBackup with ?immutable=1 succeeds and creates ZERO -wal/-shm sidecars.
	if _, err := store.VerifyBackup(res.BackupDir, store.VerifyBackupOptions{
		ValidateRuntimeSnapshot: validateRuntimeSnapshotForBackup,
	}); err != nil {
		t.Fatalf("VerifyBackup valid: %v", err)
	}
	bkpDB := filepath.Join(res.BackupDir, "store", "evertrace.sqlite")
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(bkpDB + suf); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("immutable VerifyBackup created sidecar %s%s", bkpDB, suf)
		}
	}

	// Insufficient disk space aborts cleanly with zero residual staging directory.
	zeroSpace := uint64(1024)
	if _, err := st.CreateBackup(context.Background(), store.BackupOptions{
		JobID:                  "bkp-low-space",
		AvailableSpaceOverride: &zeroSpace,
	}); !errors.Is(err, store.ErrInsufficientSpace) {
		t.Fatalf("low space backup err=%v want ErrInsufficientSpace", err)
	}
	if _, err := os.Lstat(filepath.Join(env.DataDir, "backups", ".staging-bkp-low-space")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("low space backup left residual staging dir")
	}

	// Tamper matrix against isolated backup copies:
	// (a) extra unexpected directory (e.g. exports/)
	t.Run("rejects_extra_dir", func(t *testing.T) {
		cp := copyBackupDir(t, res.BackupDir)
		testkit.Mkdir700(t, filepath.Join(cp, "exports"))
		if _, err := store.VerifyBackup(cp, store.VerifyBackupOptions{}); !errors.Is(err, store.ErrBackupCorrupt) {
			t.Fatalf("expected ErrBackupCorrupt for extra dir, got %v", err)
		}
	})

	// (b) symlink inside backup tree
	t.Run("rejects_symlink", func(t *testing.T) {
		cp := copyBackupDir(t, res.BackupDir)
		if err := os.Symlink("/etc/passwd", filepath.Join(cp, "config.toml")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := store.VerifyBackup(cp, store.VerifyBackupOptions{}); !errors.Is(err, store.ErrBackupCorrupt) {
			t.Fatalf("expected ErrBackupCorrupt for symlink, got %v", err)
		}
	})

	// (c) path traversal `../` in manifest.json
	t.Run("rejects_manifest_traversal", func(t *testing.T) {
		cp := copyBackupDir(t, res.BackupDir)
		mutateManifest(t, cp, func(m *store.BackupManifest) {
			m.Files = append(m.Files, store.BackupFileEntry{RelPath: "../escape", Size: 1, SHA256: strings.Repeat("a", 64)})
		})
		if _, err := store.VerifyBackup(cp, store.VerifyBackupOptions{}); !errors.Is(err, store.ErrBackupCorrupt) {
			t.Fatalf("expected ErrBackupCorrupt for traversal, got %v", err)
		}
	})

	// (d) duplicate path in manifest.json
	t.Run("rejects_manifest_duplicate_path", func(t *testing.T) {
		cp := copyBackupDir(t, res.BackupDir)
		mutateManifest(t, cp, func(m *store.BackupManifest) {
			m.Files = append(m.Files, m.Files[0])
		})
		if _, err := store.VerifyBackup(cp, store.VerifyBackupOptions{}); !errors.Is(err, store.ErrBackupCorrupt) {
			t.Fatalf("expected ErrBackupCorrupt for duplicate path, got %v", err)
		}
	})

	// (e) non-empty recall_cues in backup runtime snapshot (even with recomputed SHA-256!)
	t.Run("rejects_nonempty_recall_cues_with_recomputed_sha", func(t *testing.T) {
		cp := copyBackupDir(t, res.BackupDir)
		liveRaw, err := os.ReadFile(env.SnapshotPath)
		if err != nil {
			t.Fatalf("read live snap: %v", err)
		}
		snapDest := filepath.Join(cp, store.RuntimeSnapshotRelPath)
		if err := os.WriteFile(snapDest, liveRaw, 0o600); err != nil {
			t.Fatalf("overwrite snap: %v", err)
		}
		sum := sha256.Sum256(liveRaw)
		mutateManifest(t, cp, func(m *store.BackupManifest) {
			for i := range m.Files {
				if m.Files[i].RelPath == store.RuntimeSnapshotRelPath {
					m.Files[i].Size = int64(len(liveRaw))
					m.Files[i].SHA256 = hexSum(sum)
				}
			}
		})
		if _, err := store.VerifyBackup(cp, store.VerifyBackupOptions{
			ValidateRuntimeSnapshot: validateRuntimeSnapshotForBackup,
		}); !errors.Is(err, store.ErrBackupCorrupt) {
			t.Fatalf("expected ErrBackupCorrupt for non-empty recall_cues, got %v", err)
		}
	})
}

func TestBackupWALPinnedBusyIsNonFatalAndKeepsWriterHealthy(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	// Write a row so WAL exists.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        model.NewTaskID().String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "wal pin initial",
			CreatedAtUS:   100,
			OccurredAtUS:  100,
			IngestedAtUS:  100,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("initial write: %v", err)
	}

	// Open an external read-only SQLite connection holding an open read transaction
	// to pin the WAL frame before a second write occurs.
	extRO, err := sqlite3.OpenFlags(st.DBPath(), sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open ext RO: %v", err)
	}
	defer extRO.Close()
	if err := extRO.Exec(`BEGIN DEFERRED`); err != nil {
		t.Fatalf("ext BEGIN: %v", err)
	}
	_ = countTableRows(t, extRO, `SELECT COUNT(*) FROM tasks`)

	// Advance WAL past extRO's pinned read mark.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        model.NewTaskID().String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "wal pin second frame",
			CreatedAtUS:   200,
			OccurredAtUS:  200,
			IngestedAtUS:  200,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("second write: %v", err)
	}

	// QuiesceForBackup MUST return ErrBackupWALBusy, leave ZERO staging/backup dirs,
	// and keep the writer 100% healthy (not poisoned!).
	if _, err := st.QuiesceForBackup(context.Background(), store.BackupOptions{JobID: "wal-busy-1"}); !errors.Is(err, store.ErrBackupWALBusy) {
		t.Fatalf("WAL-pinned backup err=%v want ErrBackupWALBusy", err)
	}
	if st.Poisoned() {
		t.Fatalf("WAL-pinned backup must not poison writer handle")
	}
	for _, p := range []string{
		filepath.Join(env.DataDir, "backups", ".staging-wal-busy-1"),
		filepath.Join(env.DataDir, "backups", "backup-wal-busy-1"),
	} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("WAL-pinned backup left residual path %s", p)
		}
	}

	// Writer remains completely healthy and accepts new writes.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        model.NewTaskID().String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "after wal busy still healthy",
			CreatedAtUS:   300,
			OccurredAtUS:  300,
			IngestedAtUS:  300,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("write after WAL busy failed: %v", err)
	}

	// Release external RO snapshot -> next backup succeeds cleanly!
	_ = extRO.Exec(`ROLLBACK`)
	_ = extRO.Close()

	res, err := st.QuiesceForBackup(context.Background(), store.BackupOptions{JobID: "wal-clear-1"})
	if err != nil {
		t.Fatalf("backup after releasing WAL pin failed: %v", err)
	}
	if _, err := store.VerifyBackup(res.BackupDir, store.VerifyBackupOptions{}); err != nil {
		t.Fatalf("VerifyBackup after WAL clear: %v", err)
	}
}

func TestOfflineRestoreAntiResurrectionJobAndRecallResetAndRollback(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	// Persist live DeviceKey (must be preserved across offline restore!).
	keyStore := security.NewDeviceKeyStore(env.KeysDir)
	origKey, err := keyStore.LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}

	// Publish live snapshot with recall cue (must be stripped on restore).
	cue := hostwire.RecallCueSnapshot{
		SessionID:             "sess-restore-cue",
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           "codex:main",
		AdapterManifestID:     "native-hook-v1-generation-1",
		RuntimeGeneration:     1,
		RecallNeedHash:        hostwire.Digest32(sha256.Sum256([]byte("need-restore-1"))),
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           time.Now().Add(10 * time.Minute).UnixMicro(),
	}
	cue.Seal()
	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecoveryGate:               hostwire.RecoveryGateActive,
		RecoveryAdapterManifestID:  "native-hook-v1-generation-1",
		RecallCueGate:              hostwire.RecallCueGateActive,
		RecallCueAdapterManifestID: "native-hook-v1-generation-1",
		RecallCues:                 []hostwire.RecallCueSnapshot{cue},
	})

	vecIdx := vector.NewIndex()
	st, err := store.OpenWriter(env.DataDir, store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}

	repoR1 := model.NewRepositoryID().String()
	repoR2 := model.NewRepositoryID().String()
	wtR1 := model.NewWorktreeID().String()
	wtR2 := model.NewWorktreeID().String()
	atomA1 := model.NewAtomID().String()
	atomA1Rev := model.NewRevisionID().String()
	atomA2 := model.NewAtomID().String()
	atomA2Rev := model.NewRevisionID().String()
	atomR1 := model.NewAtomID().String()
	atomR1Rev := model.NewRevisionID().String()
	atomR2 := model.NewAtomID().String()
	atomR2Rev := model.NewRevisionID().String()
	leasedJobID := model.NewJobID().String()
	needClaimedID := model.NewRecallNeedID().String()
	needEmittedID := model.NewRecallNeedID().String()
	needRetClaimedID := model.NewRecallNeedID().String()
	hashA1Exclusive := strings.Repeat("c", 64)
	backoffUS := int64(9_999_000)

	// Seed rich state BEFORE Backup B1.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		// Repositories R1 (will be purged after B1) and R2 (surviving).
		for _, r := range []store.Repository{
			{RepositoryID: repoR1, RepositoryRevision: 1, ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 101, CurrentPath: "/tmp/repo-r1", RecordedAtUS: 100, PayloadJSON: `{}`},
			{RepositoryID: repoR2, RepositoryRevision: 1, ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 102, CurrentPath: "/tmp/repo-r2", RecordedAtUS: 100, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertRepository(r); err != nil {
				return err
			}
		}
		for _, wt := range []store.Worktree{
			{WorktreeID: wtR1, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoR1, Kind: "main", Lifecycle: "active", CurrentPath: strPtr("/tmp/repo-r1"), RecordedAtUS: 100, PayloadJSON: `{}`},
			{WorktreeID: wtR2, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoR2, Kind: "main", Lifecycle: "active", CurrentPath: strPtr("/tmp/repo-r2"), RecordedAtUS: 100, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertWorktree(wt); err != nil {
				return err
			}
		}

		// Global atoms A1 (will be forgotten after B1) & A2 (surviving), plus R1 & R2 atoms.
		atoms := []store.Atom{
			{RevisionID: atomA1Rev, AtomID: atomA1, IsCurrent: true, Kind: "fact", ScopeKind: "global", LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "forgotten global atom A1", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`},
			{RevisionID: atomA2Rev, AtomID: atomA2, IsCurrent: true, Kind: "fact", ScopeKind: "global", LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "surviving global atom A2", CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`},
			{RevisionID: atomR1Rev, AtomID: atomR1, IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &repoR1, LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "purged repo R1 atom", CreatedAtUS: 102, OccurredAtUS: 102, IngestedAtUS: 102, PayloadJSON: `{}`},
			{RevisionID: atomR2Rev, AtomID: atomR2, IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &repoR2, LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "surviving repo R2 atom", CreatedAtUS: 103, OccurredAtUS: 103, IngestedAtUS: 103, PayloadJSON: `{}`},
		}
		for _, a := range atoms {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		for _, d := range []store.SearchDoc{
			{DocID: atomA1Rev, RowVariant: "object", SourceRef: &atomA1, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", SuppressionRefHash: &hashA1Exclusive, Text: "forgotten global atom A1"},
			{DocID: atomA2Rev, RowVariant: "object", SourceRef: &atomA2, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", Text: "surviving global atom A2"},
			{DocID: atomR1Rev, RowVariant: "object", SourceRef: &atomR1, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", RepositoryID: &repoR1, Text: "purged repo R1 atom"},
			{DocID: atomR2Rev, RowVariant: "object", SourceRef: &atomR2, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", RepositoryID: &repoR2, Text: "surviving repo R2 atom"},
		} {
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		if err := tx.UpsertVectors("test-emb-v1", 4, []vector.UpsertEntry{
			{DocID: atomA1Rev, ContentHash: "ha1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: atomA2Rev, ContentHash: "ha2", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
			{DocID: atomR1Rev, ContentHash: "hr1", ObjectKind: "atom_revision", RepoID: repoR1, Embedding: []float32{0, 0, 1, 0}},
			{DocID: atomR2Rev, ContentHash: "hr2", ObjectKind: "atom_revision", RepoID: repoR2, Embedding: []float32{0, 0, 0, 1}},
		}, 1000); err != nil {
			return err
		}

		// Leased job (attempt=3, backoff_until_us preserved on restore, state -> queued).
		if err := tx.UpsertJob(store.Job{
			JobID:             leasedJobID,
			IdempotencyKey:    "restore-leased-job",
			Kind:              "synthesis",
			TargetRevision:    "eprev:1",
			AlgorithmRevision: "v1",
			Priority:          10,
			State:             "leased",
			Attempt:           3,
			LeaseUntilUS:      int64Ptr(5_000_000),
			BackoffUntilUS:    &backoffUS,
			BudgetJSON:        `{}`,
			OccurredAtUS:      100,
		}); err != nil {
			return err
		}

		// Recall needs: ClaimedForBoundary -> PresentationUnknown, Emitted -> preserved,
		// retrieval_claimed -> retrieval_unknown.
		for _, rn := range []store.RecallNeed{
			{
				RecallNeedID: needClaimedID, RevisionID: model.NewRevisionID().String(),
				SessionID: "sess-r2", ExecutionLaneID: model.NewExecutionLaneID().String(),
				TaskID: model.NewTaskID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				EpisodeRevisionID: model.NewRevisionID().String(), RepositoryID: &repoR2,
				ObligationState: "active", DeliveryState: "claimed_for_boundary", AgentResponse: "none",
				PayloadJSON: `{}`,
			},
			{
				RecallNeedID: needEmittedID, RevisionID: model.NewRevisionID().String(),
				SessionID: "sess-r2", ExecutionLaneID: model.NewExecutionLaneID().String(),
				TaskID: model.NewTaskID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				EpisodeRevisionID: model.NewRevisionID().String(), RepositoryID: &repoR2,
				ObligationState: "active", DeliveryState: "emitted", AgentResponse: "none",
				PayloadJSON: `{}`,
			},
			{
				RecallNeedID: needRetClaimedID, RevisionID: model.NewRevisionID().String(),
				SessionID: "sess-r2", ExecutionLaneID: model.NewExecutionLaneID().String(),
				TaskID: model.NewTaskID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				EpisodeRevisionID: model.NewRevisionID().String(), RepositoryID: &repoR2,
				ObligationState: "active", DeliveryState: "emitted", AgentResponse: "retrieval_claimed",
				PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertRecallNeed(rn); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed pre-B1 state: %v", err)
	}

	// Step 1: Create Backup B1 and copy it outside DataDir so it stays intact across restore swap.
	b1Res, err := st.CreateBackup(context.Background(), store.BackupOptions{
		JobID:                   "b1",
		SanitizeRuntimeSnapshot: sanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: validateRuntimeSnapshotForBackup,
	})
	if err != nil {
		t.Fatalf("CreateBackup B1: %v", err)
	}
	externalB1 := copyBackupDir(t, b1Res.BackupDir)

	// Step 2: AFTER B1, permanently forget A1 and hard-purge repository R1 on the live store!
	if _, err := st.ForgetObject(context.Background(), store.ForgetObjectRequest{
		TargetKind:   "atom",
		TargetID:     atomA1,
		Guards:       testGuards(1),
		RecordedAtUS: 5000,
	}); err != nil {
		t.Fatalf("ForgetObject A1: %v", err)
	}
	if _, err := st.PurgeRepository(context.Background(), store.PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 5100,
	}); err != nil {
		t.Fatalf("PurgeRepository R1: %v", err)
	}

	// Close live store and vector index before offline restore.
	if err := st.Close(); err != nil {
		t.Fatalf("Close store before restore: %v", err)
	}
	_ = vecIdx.Close()

	// Step 3: Verify rollback safety first (inject BeforeConfigSwapHook failure).
	newCfgFile := filepath.Join(env.Root, "backup-config.toml")
	testkit.WriteFile600(t, newCfgFile, []byte("config_version = 1\n\n[runtime]\ndata_dir = \""+env.DataDir+"\"\n"))
	injectedErr := errors.New("simulated config swap failure")
	_, err = store.RestoreOffline(context.Background(), store.RestoreOfflineOptions{
		DataDir:                 env.DataDir,
		BackupDir:               externalB1,
		JobID:                   "restore-rollback-test",
		ConfigPath:              env.ConfigPath,
		BackupConfigPath:        newCfgFile,
		SanitizeRuntimeSnapshot: sanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: validateRuntimeSnapshotForBackup,
		BeforeConfigSwapHook:    func() error { return injectedErr },
	})
	var restErr *store.RestoreError
	if !errors.As(err, &restErr) || !errors.Is(err, store.ErrRestoreFailed) || restErr.RollbackFailed {
		t.Fatalf("expected clean rolled-back RestoreError, got %v", err)
	}

	// Step 4: Execute real offline restore from B1 (including nested config.toml inside DataDir).
	nestedCfgPath := filepath.Join(env.DataDir, "config.toml")
	testkit.WriteFile600(t, nestedCfgPath, []byte("config_version = 1\n"))
	restoreRes, err := store.RestoreOffline(context.Background(), store.RestoreOfflineOptions{
		DataDir:                 env.DataDir,
		BackupDir:               externalB1,
		JobID:                   "restore-b1-anti-resurrect",
		ConfigPath:              nestedCfgPath,
		BackupConfigPath:        newCfgFile,
		SanitizeRuntimeSnapshot: sanitizeRuntimeSnapshotForBackup,
		ValidateRuntimeSnapshot: validateRuntimeSnapshotForBackup,
	})
	if err != nil {
		t.Fatalf("RestoreOffline B1: %v", err)
	}
	if restoreRes.ImportedObjectDeletions != 1 || restoreRes.ImportedScopePurges != 1 {
		t.Fatalf("expected 1 imported deletion + 1 imported scope purge, got %+v", restoreRes)
	}
	if restoreRes.ResetLeasedJobs != 1 || restoreRes.DowngradedRecallBoundaries != 1 {
		t.Fatalf("expected 1 reset leased job + 1 downgraded recall boundary, got %+v", restoreRes)
	}
	if _, err := os.Stat(restoreRes.RollbackDir); err != nil {
		t.Fatalf("rollback directory must be permanently preserved: %v", err)
	}

	// Verify live DeviceKey was preserved across offline restore.
	restoredKey, err := security.NewDeviceKeyStore(env.KeysDir).Load()
	if err != nil || !origKey.Equal(restoredKey) {
		t.Fatalf("live device key not preserved across restore: err=%v equal=%v", err, origKey.Equal(restoredKey))
	}

	// Verify restored runtime snapshot has 0 recall_cues.
	restoredSnap, err := hostwire.LoadRuntimeSnapshot(env.SnapshotPath)
	if err != nil || len(restoredSnap.RecallCues) != 0 {
		t.Fatalf("restored runtime snapshot must have 0 recall_cues: len=%d err=%v", len(restoredSnap.RecallCues), err)
	}

	// Step 5: Reopen store + fresh vector index and assert anti-resurrection and state resets!
	vecIdx2 := vector.NewIndex()
	defer vecIdx2.Close()
	st2, err := store.OpenWriter(env.DataDir, store.WithVectorIndex(vecIdx2))
	if err != nil {
		t.Fatalf("reopen store after restore: %v", err)
	}
	defer st2.Close()

	if err := st2.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		// A1 NEVER resurrects; A2 survives.
		if _, err := rx.GetCurrentAtom(atomA1); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("anti-resurrection violated: forgotten atom A1 resurrected! err=%v", err)
		}
		if _, err := rx.GetCurrentAtom(atomA2); err != nil {
			t.Fatalf("surviving atom A2 missing after restore: %v", err)
		}

		// R1 NEVER resurrects; R2 survives.
		if _, err := rx.GetRepository(repoR1); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("anti-resurrection violated: purged repo R1 resurrected! err=%v", err)
		}
		if _, err := rx.GetCurrentAtom(atomR1); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("anti-resurrection violated: purged repo R1 atom resurrected! err=%v", err)
		}
		if _, err := rx.GetRepository(repoR2); err != nil {
			t.Fatalf("surviving repo R2 missing after restore: %v", err)
		}
		if _, err := rx.GetCurrentAtom(atomR2); err != nil {
			t.Fatalf("surviving repo R2 atom missing after restore: %v", err)
		}

		// Tombstones & suppression hashes preserved in restored DB.
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM object_deletions WHERE target_kind='atom' AND target_id=? AND phase='purged'`, atomA1); cnt != 1 {
			t.Fatalf("object_deletions tombstone for A1 missing: cnt=%d", cnt)
		}
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM suppression_hashes WHERE ref_hash=?`, hashA1Exclusive); cnt != 1 {
			t.Fatalf("suppression_hash for A1 missing: cnt=%d", cnt)
		}
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM scope_purges WHERE repository_id=? AND stage='purged'`, repoR1); cnt != 1 {
			t.Fatalf("scope_purges tombstone for R1 missing: cnt=%d", cnt)
		}

		// Zero residual vectors for A1 and R1 in SQLite and in freshly loaded SQ8Index!
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id IN (?, ?)`, atomA1Rev, atomR1Rev); cnt != 0 {
			t.Fatalf("vectors for A1/R1 resurrected in SQLite: cnt=%d", cnt)
		}
		hits, err := rx.SearchVectors(context.Background(), "test-emb-v1", []float32{1, 1, 1, 1}, vector.ScopeFilter{}, 10)
		if err != nil {
			t.Fatalf("SearchVectors after restore: %v", err)
		}
		for _, h := range hits {
			if h.DocID == atomA1Rev || h.DocID == atomR1Rev {
				t.Fatalf("resurrected vector returned by SQ8Index: %+v", h)
			}
		}
		if len(hits) != 2 {
			t.Fatalf("expected exactly 2 surviving vectors (A2, R2), got %d: %+v", len(hits), hits)
		}

		// FTS parity holds with only A2 + R2 indexed.
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs != 2 || fts != 2 {
			t.Fatalf("restored FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}

		// Leased job -> queued with attempt=3 and backoff_until_us intact, lease_until_us nil.
		job, err := rx.GetJob(leasedJobID)
		if err != nil {
			t.Fatalf("GetJob: %v", err)
		}
		if job.State != "queued" || job.Attempt != 3 || job.LeaseUntilUS != nil || job.BackoffUntilUS == nil || *job.BackoffUntilUS != backoffUS {
			t.Fatalf("restored job mismatch: %+v", job)
		}

		// ClaimedForBoundary -> presentation_unknown; Emitted preserved; retrieval_claimed -> retrieval_unknown.
		rnClaimed, err := rx.GetRecallNeed(needClaimedID)
		if err != nil || rnClaimed.DeliveryState != "presentation_unknown" {
			t.Fatalf("claimed_for_boundary recall need not downgraded: %+v err=%v", rnClaimed, err)
		}
		rnEmitted, err := rx.GetRecallNeed(needEmittedID)
		if err != nil || rnEmitted.DeliveryState != "emitted" {
			t.Fatalf("emitted recall need was not preserved: %+v err=%v", rnEmitted, err)
		}
		rnRet, err := rx.GetRecallNeed(needRetClaimedID)
		if err != nil || rnRet.AgentResponse != "retrieval_unknown" || rnRet.DeliveryState != "emitted" {
			t.Fatalf("retrieval_claimed recall need not downgraded: %+v err=%v", rnRet, err)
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

func hexSum(b [32]byte) string {
	const digits = "0123456789abcdef"
	var out [64]byte
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out[:])
}
