package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func setupPrivateBackupFixture(t *testing.T) (parent, dataDir, extBackup string) {
	t.Helper()
	ctx := context.Background()
	parent = t.TempDir()
	dataDir = filepath.Join(parent, "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	runtimeDir := filepath.Join(dataDir, "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(dataDir, filepath.FromSlash(RuntimeSnapshotRelPath))
	if err := os.WriteFile(snapPath, []byte(`{"recall_cues":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(snapPath, 0o600); err != nil {
		t.Fatal(err)
	}

	bRes, err := s.QuiesceForBackup(ctx, BackupOptions{JobID: "bk-priv-check"})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	extBackup = filepath.Join(parent, "clean-backup")
	if err := copyOptionalPrivateSubtree(bRes.BackupDir, extBackup); err != nil {
		t.Fatalf("copy backup outside dataDir: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return parent, dataDir, extBackup
}

func clonePrivateBackup(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "backup-clone")
	if err := copyOptionalPrivateSubtree(src, dst); err != nil {
		t.Fatalf("clonePrivateBackup: %v", err)
	}
	return dst
}

func TestVerifyBackupAndRestoreRejectNonPrivatePermissions(t *testing.T) {
	ctx := context.Background()
	_, dataDir, cleanBackup := setupPrivateBackupFixture(t)

	// Control: clean 0700/0600 backup passes VerifyBackup cleanly.
	if _, err := VerifyBackup(cleanBackup, VerifyBackupOptions{}); err != nil {
		t.Fatalf("VerifyBackup(clean 0700/0600) failed: %v", err)
	}

	cases := []struct {
		name   string
		rel    string
		perm   os.FileMode
		isRoot bool
	}{
		{"root_0755", "", 0o755, true},
		{"root_0777", "", 0o777, true},
		{"root_0770", "", 0o770, true},
		{"manifest_0644", BackupManifestFileName, 0o644, false},
		{"manifest_0666", BackupManifestFileName, 0o666, false},
		{"manifest_0700", BackupManifestFileName, 0o700, false},
		{"store_dir_0755", storeSubdirName, 0o755, false},
		{"store_dir_0777", storeSubdirName, 0o777, false},
		{"db_file_0644", filepath.Join(storeSubdirName, dbFileName), 0o644, false},
		{"db_file_0666", filepath.Join(storeSubdirName, dbFileName), 0o666, false},
		{"runtime_dir_0755", "runtime", 0o755, false},
		{"runtime_snap_0644", filepath.FromSlash(RuntimeSnapshotRelPath), 0o644, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := clonePrivateBackup(t, cleanBackup)
			target := cp
			if !tc.isRoot {
				target = filepath.Join(cp, tc.rel)
			}
			if err := os.Chmod(target, tc.perm); err != nil {
				t.Fatalf("Chmod(%s, %#o): %v", target, tc.perm, err)
			}
			defer func() {
				if tc.isRoot {
					_ = os.Chmod(target, 0o700)
				}
			}()

			_, err := VerifyBackup(cp, VerifyBackupOptions{})
			if !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("VerifyBackup(%s mode %#o) = %v, want ErrBackupCorrupt+ErrUnsafePath", tc.name, tc.perm, err)
			}
			_, rErr := RestoreOffline(ctx, RestoreOfflineOptions{
				DataDir:   dataDir,
				BackupDir: cp,
				JobID:     "rej-" + tc.name,
			})
			if !errors.Is(rErr, ErrBackupCorrupt) || !errors.Is(rErr, ErrUnsafePath) {
				t.Fatalf("RestoreOffline(%s mode %#o) = %v, want ErrBackupCorrupt+ErrUnsafePath", tc.name, tc.perm, rErr)
			}
		})
	}
}

func TestVerifyBackupRejectsSymlinkAncestorsManifestDBAndFIFO(t *testing.T) {
	ctx := context.Background()
	parent, dataDir, cleanBackup := setupPrivateBackupFixture(t)

	t.Run("symlink_backup_root", func(t *testing.T) {
		linkRoot := filepath.Join(parent, "backup-root-link")
		if err := os.Symlink(cleanBackup, linkRoot); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyBackup(linkRoot, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrBackupCorrupt+ErrUnsafePath for symlink root, got %v", err)
		}
	})

	t.Run("symlink_backup_ancestor", func(t *testing.T) {
		ancLink := filepath.Join(parent, "backup-parent-link")
		if err := os.Symlink(parent, ancLink); err != nil {
			t.Fatal(err)
		}
		viaAnc := filepath.Join(ancLink, filepath.Base(cleanBackup))
		if _, err := VerifyBackup(viaAnc, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrBackupCorrupt+ErrUnsafePath for symlink ancestor, got %v", err)
		}
		if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:   dataDir,
			BackupDir: viaAnc,
			JobID:     "rej-sym-anc",
		}); !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("RestoreOffline via symlink ancestor = %v, want ErrBackupCorrupt+ErrUnsafePath", err)
		}
	})

	t.Run("symlink_manifest_json", func(t *testing.T) {
		cp := clonePrivateBackup(t, cleanBackup)
		outsideManifest := filepath.Join(t.TempDir(), "manifest.json")
		raw, err := os.ReadFile(filepath.Join(cp, BackupManifestFileName))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outsideManifest, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outsideManifest, 0o600); err != nil {
			t.Fatal(err)
		}
		mp := filepath.Join(cp, BackupManifestFileName)
		if err := os.Remove(mp); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideManifest, mp); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyBackup(cp, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrBackupCorrupt+ErrUnsafePath for symlink manifest.json, got %v", err)
		}
	})

	t.Run("fifo_manifest_json", func(t *testing.T) {
		cp := clonePrivateBackup(t, cleanBackup)
		mp := filepath.Join(cp, BackupManifestFileName)
		if err := os.Remove(mp); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(mp, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyBackup(cp, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrBackupCorrupt+ErrUnsafePath for FIFO manifest.json, got %v", err)
		}
	})

	t.Run("symlink_db_file", func(t *testing.T) {
		cp := clonePrivateBackup(t, cleanBackup)
		dbPath := filepath.Join(cp, storeSubdirName, dbFileName)
		outsideDB := filepath.Join(t.TempDir(), dbFileName)
		raw, err := os.ReadFile(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outsideDB, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outsideDB, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(dbPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDB, dbPath); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyBackup(cp, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrBackupCorrupt+ErrUnsafePath for symlink DB file, got %v", err)
		}
	})

	t.Run("dotdot_backup_path", func(t *testing.T) {
		badPath := parent + "/sub/../" + filepath.Base(cleanBackup)
		if _, err := VerifyBackup(badPath, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrBackupCorrupt+ErrUnsafePath for dotdot backupDir, got %v", err)
		}
	})
}
