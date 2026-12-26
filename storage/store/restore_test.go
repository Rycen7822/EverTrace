package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreOfflineRoundTripAndGuards(t *testing.T) {
	ctx := context.Background()
	dataDir := filepath.Join(t.TempDir(), "data")

	s, err := OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	mustWriteTx(t, s, func(tx *Tx) error {
		if err := seedAtom(tx, "arev:1", "atom:1", "global", nil, nil, "before backup"); err != nil {
			return err
		}
		return seedObjDoc(tx, "arev:1", "arev:1", "atom:1", "atom_revision", nil, nil, nil, "before backup")
	})

	bkRes, err := s.CreateBackup(ctx, BackupOptions{JobID: "bk-restore-1"})
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}

	// Copy backup outside dataDir so it's independent of restore.
	extBackup := filepath.Join(t.TempDir(), "backup.sqlite")
	raw, err := os.ReadFile(bkRes.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extBackup, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Mutate live DB after backup.
	mustWriteTx(t, s, func(tx *Tx) error {
		return seedAtom(tx, "arev:2", "atom:2", "global", nil, nil, "after backup")
	})

	// RestoreOffline must reject while live writer holds SiblingWriterLock.
	if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir: dataDir, BackupDir: extBackup, JobID: "r-live-lock",
	}); !errors.Is(err, ErrWriterAlreadyRunning) {
		t.Fatalf("expected ErrWriterAlreadyRunning while store open, got %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Corrupt backup rejected before touching live DB.
	badBackup := filepath.Join(t.TempDir(), "corrupt.sqlite")
	if err := os.WriteFile(badBackup, []byte("not-a-sqlite-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir: dataDir, BackupDir: badBackup, JobID: "r-bad",
	}); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("expected ErrBackupCorrupt, got %v", err)
	}

	// Valid restore succeeds and preserves rollback copy.
	rRes, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir: dataDir, BackupDir: extBackup, JobID: "r-ok",
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rRes.RollbackDir, dbFileName)); err != nil {
		t.Fatalf("expected rollback DB preserved at %s: %v", rRes.RollbackDir, err)
	}

	s2, err := OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("OpenWriter after restore: %v", err)
	}
	defer s2.Close()

	mustReadTx(t, s2, func(rx *ReadTx) error {
		if err := rx.VerifyStoreIntegrity(); err != nil {
			t.Fatalf("VerifyStoreIntegrity: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:1"); err != nil {
			t.Fatalf("expected atom:1 restored: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:2"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected post-backup atom:2 absent after restore, got %v", err)
		}
		return nil
	})
}
