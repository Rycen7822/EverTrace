package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/security"
	"golang.org/x/sys/unix"
)

func setupRestoreConfinementFixture(t *testing.T) (parent, dataDir, extBackup, backupCfg string) {
	t.Helper()
	ctx := context.Background()
	parent = t.TempDir()
	dataDir = filepath.Join(parent, "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		return tx.UpsertAtom(Atom{
			RevisionID:      "arev:confine-1",
			AtomID:          "atom:confine-1",
			IsCurrent:       true,
			Kind:            "fact",
			ScopeKind:       "global",
			LifecycleStatus: "active",
			EpistemicStatus: "supported",
			Authority:       "user_explicit",
			Subject:         "s",
			Predicate:       "p",
			Text:            "baseline atom before restore",
			CreatedAtUS:     100,
			OccurredAtUS:    100,
			IngestedAtUS:    100,
			PayloadJSON:     `{}`,
		})
	}); err != nil {
		t.Fatalf("seed atom: %v", err)
	}

	bRes, err := s.QuiesceForBackup(ctx, BackupOptions{JobID: "bk-confine"})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	extBackup = filepath.Join(parent, "external-backup")
	if err := copyOptionalPrivateSubtree(bRes.BackupDir, extBackup); err != nil {
		t.Fatalf("copy backup outside dataDir: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	backupCfg = filepath.Join(parent, "backup-config.toml")
	if err := os.WriteFile(backupCfg, []byte("config_version = 1\n# restored\n"), 0o600); err != nil {
		t.Fatalf("write backup config: %v", err)
	}
	if err := os.Chmod(backupCfg, 0o600); err != nil {
		t.Fatalf("chmod backup config: %v", err)
	}
	return parent, dataDir, extBackup, backupCfg
}

func assertNoRollbackDirs(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", parent, err)
	}
	for _, de := range entries {
		if strings.Contains(de.Name(), ".rollback-") || strings.Contains(de.Name(), ".restore-") {
			t.Fatalf("unexpected staging/rollback dir left behind on pre-swap rejection: %s", de.Name())
		}
	}
}

func TestRestoreOfflineRejectsSymlinkedConfigParentNoPlantOrOverwrite(t *testing.T) {
	ctx := context.Background()
	parent, dataDir, extBackup, backupCfg := setupRestoreConfinementFixture(t)

	victimDir := t.TempDir()
	existingVictim := filepath.Join(victimDir, "victim.toml")
	const victimOrig = "config_version = 1\n# victim-untouched\n"
	if err := os.WriteFile(existingVictim, []byte(victimOrig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existingVictim, 0o600); err != nil {
		t.Fatal(err)
	}

	symlinkParent := filepath.Join(parent, "cfg-parent-link")
	if err := os.Symlink(victimDir, symlinkParent); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		cfgPath string
	}{
		{"plant_new_file", filepath.Join(symlinkParent, "planted.toml")},
		{"overwrite_existing_file", filepath.Join(symlinkParent, "victim.toml")},
		{"missing_subdir_under_symlink", filepath.Join(symlinkParent, "sub", "planted.toml")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RestoreOffline(ctx, RestoreOfflineOptions{
				DataDir:          dataDir,
				BackupDir:        extBackup,
				JobID:            "rej-" + tc.name,
				ConfigPath:       tc.cfgPath,
				BackupConfigPath: backupCfg,
			})
			if !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("expected ErrUnsafePath for %s, got %v", tc.name, err)
			}
			// Verify ZERO files planted, ZERO temp files created, existing victim untouched.
			entries, err := os.ReadDir(victimDir)
			if err != nil {
				t.Fatalf("ReadDir(victimDir): %v", err)
			}
			if len(entries) != 1 || entries[0].Name() != "victim.toml" {
				var names []string
				for _, de := range entries {
					names = append(names, de.Name())
				}
				t.Fatalf("victimDir mutated through symlink parent: entries=%v", names)
			}
			got, err := os.ReadFile(existingVictim)
			if err != nil || string(got) != victimOrig {
				t.Fatalf("victim.toml overwritten: got=%q err=%v", got, err)
			}
			assertNoRollbackDirs(t, parent)
		})
	}
}

func TestRestoreOfflineRejectsSymlinkedBackupConfigPathNoDisclosure(t *testing.T) {
	ctx := context.Background()
	parent, dataDir, extBackup, _ := setupRestoreConfinementFixture(t)

	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "secret.toml")
	const secretBody = "config_version = 1\n# TOP_SECRET_OUTSIDE\n"
	if err := os.WriteFile(secretFile, []byte(secretBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretFile, 0o600); err != nil {
		t.Fatal(err)
	}

	activeCfg := filepath.Join(parent, "active-config.toml")
	const activeOrig = "config_version = 1\n# active-original\n"
	if err := os.WriteFile(activeCfg, []byte(activeOrig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(activeCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: direct symlink BackupConfigPath -> outside secret.
	backupLink := filepath.Join(parent, "backup-link.toml")
	if err := os.Symlink(secretFile, backupLink); err != nil {
		t.Fatal(err)
	}
	// Case 2: symlinked parent directory for BackupConfigPath.
	backupDirLink := filepath.Join(parent, "backup-dir-link")
	if err := os.Symlink(outsideDir, backupDirLink); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"symlink_file", backupLink},
		{"symlink_parent", filepath.Join(backupDirLink, "secret.toml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RestoreOffline(ctx, RestoreOfflineOptions{
				DataDir:          dataDir,
				BackupDir:        extBackup,
				JobID:            "rej-bk-" + tc.name,
				ConfigPath:       activeCfg,
				BackupConfigPath: tc.path,
			})
			if !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("expected ErrUnsafePath for %s, got %v", tc.name, err)
			}
			got, err := os.ReadFile(activeCfg)
			if err != nil || string(got) != activeOrig {
				t.Fatalf("active config modified or disclosed secret: got=%q err=%v", got, err)
			}
			assertNoRollbackDirs(t, parent)
		})
	}
}

func TestRestoreOfflineRejectsSymlinkedConfigPathTargetUntouched(t *testing.T) {
	ctx := context.Background()
	parent, dataDir, extBackup, backupCfg := setupRestoreConfinementFixture(t)

	outsideDir := t.TempDir()
	victimFile := filepath.Join(outsideDir, "victim.toml")
	const victimOrig = "config_version = 1\n# outside-victim\n"
	if err := os.WriteFile(victimFile, []byte(victimOrig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victimFile, 0o600); err != nil {
		t.Fatal(err)
	}

	liveLink := filepath.Join(parent, "live-cfg-link.toml")
	if err := os.Symlink(victimFile, liveLink); err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(parent, "dangling-cfg-link.toml")
	if err := os.Symlink(filepath.Join(outsideDir, "does-not-exist.toml"), danglingLink); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"live_symlink", liveLink},
		{"dangling_symlink", danglingLink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RestoreOffline(ctx, RestoreOfflineOptions{
				DataDir:          dataDir,
				BackupDir:        extBackup,
				JobID:            "rej-cfg-" + tc.name,
				ConfigPath:       tc.path,
				BackupConfigPath: backupCfg,
			})
			if !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("expected ErrUnsafePath for %s, got %v", tc.name, err)
			}
			// Symlink itself must remain intact and target untouched.
			fi, err := os.Lstat(tc.path)
			if err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("symlink %s was altered or removed: fi=%v err=%v", tc.path, fi, err)
			}
			got, err := os.ReadFile(victimFile)
			if err != nil || string(got) != victimOrig {
				t.Fatalf("outside victim touched: got=%q err=%v", got, err)
			}
			assertNoRollbackDirs(t, parent)
		})
	}
}

func TestRestoreOfflineRejectsNonPrivatePermissionsAndUnsafeTypes(t *testing.T) {
	ctx := context.Background()
	parent, dataDir, extBackup, backupCfg := setupRestoreConfinementFixture(t)

	validActive := filepath.Join(parent, "valid-active.toml")
	if err := os.WriteFile(validActive, []byte("config_version = 1\n# orig\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(validActive, 0o600); err != nil {
		t.Fatal(err)
	}

	// Non-private ConfigPath modes (0644, 0666).
	for _, perm := range []os.FileMode{0o644, 0o666} {
		badCfg := filepath.Join(parent, "cfg-bad-perm.toml")
		if err := os.WriteFile(badCfg, []byte("config_version = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badCfg, perm); err != nil {
			t.Fatal(err)
		}
		_, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "rej-cfg-perm",
			ConfigPath:       badCfg,
			BackupConfigPath: backupCfg,
		})
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for ConfigPath mode %#o, got %v", perm, err)
		}
		_ = os.Remove(badCfg)
	}

	// Non-private BackupConfigPath modes (0644, 0666).
	for _, perm := range []os.FileMode{0o644, 0o666} {
		badBk := filepath.Join(parent, "bk-bad-perm.toml")
		if err := os.WriteFile(badBk, []byte("config_version = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badBk, perm); err != nil {
			t.Fatal(err)
		}
		_, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "rej-bk-perm",
			ConfigPath:       validActive,
			BackupConfigPath: badBk,
		})
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for BackupConfigPath mode %#o, got %v", perm, err)
		}
		_ = os.Remove(badBk)
	}

	// Group-writable and world-writable parent directories (for existing and missing child dirs).
	for _, dirPerm := range []os.FileMode{0o770, 0o777} {
		badParent := filepath.Join(parent, "gw-parent")
		if err := os.Mkdir(badParent, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badParent, dirPerm); err != nil {
			t.Fatal(err)
		}
		badCfg := filepath.Join(badParent, "config.toml")
		if err := os.WriteFile(badCfg, []byte("config_version = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badCfg, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "rej-gw-cfg-parent",
			ConfigPath:       badCfg,
			BackupConfigPath: backupCfg,
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for ConfigPath parent mode %#o, got %v", dirPerm, err)
		}
		if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "rej-gw-bk-parent",
			ConfigPath:       validActive,
			BackupConfigPath: badCfg,
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for BackupConfigPath parent mode %#o, got %v", dirPerm, err)
		}
		missingSub := filepath.Join(badParent, "new-sub", "config.toml")
		if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "rej-gw-missing-sub",
			ConfigPath:       missingSub,
			BackupConfigPath: backupCfg,
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for missing subdir under mode %#o, got %v", dirPerm, err)
		}
		if _, err := os.Lstat(filepath.Join(badParent, "new-sub")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not create subdir under unsafe parent %#o, err=%v", dirPerm, err)
		}
		_ = os.RemoveAll(badParent)
	}

	// Non-regular files (FIFO) must fail immediately without blocking.
	fifoPath := filepath.Join(parent, "config.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:          dataDir,
		BackupDir:        extBackup,
		JobID:            "rej-fifo-cfg",
		ConfigPath:       fifoPath,
		BackupConfigPath: backupCfg,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath for FIFO ConfigPath, got %v", err)
	}
	if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:          dataDir,
		BackupDir:        extBackup,
		JobID:            "rej-fifo-bk",
		ConfigPath:       validActive,
		BackupConfigPath: fifoPath,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath for FIFO BackupConfigPath, got %v", err)
	}

	// Relative / traversal lexical paths must fail closed with ErrUnsafePath.
	if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:          dataDir,
		BackupDir:        extBackup,
		JobID:            "rej-dotdot",
		ConfigPath:       parent + "/sub/../valid-active.toml",
		BackupConfigPath: backupCfg,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath for dotdot ConfigPath, got %v", err)
	}
	assertNoRollbackDirs(t, parent)
}

func TestRestoreOfflineTOCTOUConfigSwapRollsBackCleanly(t *testing.T) {
	ctx := context.Background()
	parent, dataDir, extBackup, backupCfg := setupRestoreConfinementFixture(t)

	cfgDir := filepath.Join(parent, "cfgdir")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("config_version = 1\n# orig\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o600); err != nil {
		t.Fatal(err)
	}

	outsideVictim := filepath.Join(t.TempDir(), "victim.toml")
	const victimBody = "config_version = 1\n# victim\n"
	if err := os.WriteFile(outsideVictim, []byte(victimBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outsideVictim, 0o600); err != nil {
		t.Fatal(err)
	}

	// Swap ConfigPath to a symlink right before Step 7 config replacement.
	_, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:          dataDir,
		BackupDir:        extBackup,
		JobID:            "toctou-symlink",
		ConfigPath:       cfgPath,
		BackupConfigPath: backupCfg,
		BeforeConfigSwapHook: func() error {
			if err := os.Remove(cfgPath); err != nil {
				return err
			}
			return os.Symlink(outsideVictim, cfgPath)
		},
	})
	var restErr *RestoreError
	if !errors.As(err, &restErr) || restErr.RollbackFailed || !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected cleanly rolled-back RestoreError wrapping ErrUnsafePath, got %v", err)
	}
	got, err := os.ReadFile(outsideVictim)
	if err != nil || string(got) != victimBody {
		t.Fatalf("outside victim modified on TOCTOU symlink swap: got=%q err=%v", got, err)
	}
}

func TestRestoreOfflineValidPrivateConfigSwapExistingAndNewParent(t *testing.T) {
	ctx := context.Background()

	t.Run("existing_0600_config", func(t *testing.T) {
		parent, dataDir, extBackup, backupCfg := setupRestoreConfinementFixture(t)
		activeCfg := filepath.Join(parent, "config.toml")
		if err := os.WriteFile(activeCfg, []byte("config_version = 1\n# before\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(activeCfg, 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "valid-existing",
			ConfigPath:       activeCfg,
			BackupConfigPath: backupCfg,
		})
		if err != nil {
			t.Fatalf("RestoreOffline(existing 0600): %v", err)
		}
		if res.RollbackDir == "" {
			t.Fatalf("expected RollbackDir on success")
		}
		fi, err := os.Lstat(activeCfg)
		if err != nil {
			t.Fatalf("Lstat(activeCfg): %v", err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("unexpected activeCfg mode: %v", fi.Mode())
		}
		got, err := os.ReadFile(activeCfg)
		if err != nil || !strings.Contains(string(got), "# restored") {
			t.Fatalf("unexpected activeCfg body: %q err=%v", got, err)
		}
	})

	t.Run("new_config_in_missing_nested_parent", func(t *testing.T) {
		parent, dataDir, extBackup, backupCfg := setupRestoreConfinementFixture(t)
		newCfg := filepath.Join(parent, "cfg-new", "sub", "config.toml")

		if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "valid-new-parent",
			ConfigPath:       newCfg,
			BackupConfigPath: backupCfg,
		}); err != nil {
			t.Fatalf("RestoreOffline(new parent): %v", err)
		}
		for _, dir := range []string{filepath.Join(parent, "cfg-new"), filepath.Join(parent, "cfg-new", "sub")} {
			di, err := os.Lstat(dir)
			if err != nil || !di.IsDir() || di.Mode().Perm() != 0o700 {
				t.Fatalf("created parent %s must be 0700 dir: fi=%v err=%v", dir, di, err)
			}
		}
		fi, err := os.Lstat(newCfg)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("created config must be 0600 regular file: fi=%v err=%v", fi, err)
		}
		got, err := os.ReadFile(newCfg)
		if err != nil || !strings.Contains(string(got), "# restored") {
			t.Fatalf("unexpected newCfg body: %q err=%v", got, err)
		}
	})

	t.Run("new_nested_subdir_inside_data_dir", func(t *testing.T) {
		_, dataDir, extBackup, backupCfg := setupRestoreConfinementFixture(t)
		nestedCfg := filepath.Join(dataDir, "conf", "config.toml")

		if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
			DataDir:          dataDir,
			BackupDir:        extBackup,
			JobID:            "valid-nested-subdir",
			ConfigPath:       nestedCfg,
			BackupConfigPath: backupCfg,
		}); err != nil {
			t.Fatalf("RestoreOffline(nested subdir): %v", err)
		}
		fi, err := os.Lstat(nestedCfg)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("nested config must be 0600 regular file: fi=%v err=%v", fi, err)
		}
		got, err := os.ReadFile(nestedCfg)
		if err != nil || !strings.Contains(string(got), "# restored") {
			t.Fatalf("unexpected nestedCfg body: %q err=%v", got, err)
		}
	})
}

func TestReadBackupFileNoFollowRejectsSymlinksAndNonRegular(t *testing.T) {
	backupDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outsideFile, []byte(`{"secret":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join(backupDir, "runtime")
	if err := os.Mkdir(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	rootFD, err := security.OpenatNoEINTR(
		unix.AT_FDCWD, backupDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(rootFD)

	// 1. Valid regular file succeeds.
	snapPath := filepath.Join(backupDir, filepath.FromSlash(RuntimeSnapshotRelPath))
	if err := os.WriteFile(snapPath, []byte(`{"ok":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readBackupFileNoFollow(rootFD, RuntimeSnapshotRelPath)
	if err != nil || string(got) != `{"ok":1}` {
		t.Fatalf("readBackupFileNoFollow(valid) = %q, %v", got, err)
	}

	// 2. Symlinked leaf file fails with ErrUnsafePath.
	if err := os.Remove(snapPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, snapPath); err != nil {
		t.Fatal(err)
	}
	if _, err := readBackupFileNoFollow(rootFD, RuntimeSnapshotRelPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on symlinked runtime snapshot, got %v", err)
	}

	// 3. FIFO fails with ErrUnsafePath without blocking.
	if err := os.Remove(snapPath); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(snapPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBackupFileNoFollow(rootFD, RuntimeSnapshotRelPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on FIFO runtime snapshot, got %v", err)
	}

	// 4. Symlinked intermediate directory fails with ErrUnsafePath.
	if err := os.RemoveAll(runtimeDir); err != nil {
		t.Fatal(err)
	}
	outsideRuntime := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideRuntime, "hook-runtime-v1.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideRuntime, runtimeDir); err != nil {
		t.Fatal(err)
	}
	if _, err := readBackupFileNoFollow(rootFD, RuntimeSnapshotRelPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on symlinked runtime dir, got %v", err)
	}
}
