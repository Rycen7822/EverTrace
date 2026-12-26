//go:build linux

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mustAgePath(t *testing.T, p string, age time.Duration) {
	t.Helper()
	ts := time.Now().Add(-age)
	if err := os.Chtimes(p, ts, ts); err != nil {
		t.Fatalf("Chtimes(%q): %v", p, err)
	}
}

func mustExistLstat(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("expected %q to exist, got err=%v", p, err)
	}
}

func mustNotExistLstat(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %q to be removed, got err=%v", p, err)
	}
}

func TestCollectOrphanTempFiles_CleansStaleOrphansAndKeepsFresh(t *testing.T) {
	ctx := context.Background()
	dataDir := filepath.Join(t.TempDir(), "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	backupsDir := filepath.Join(dataDir, "backups")
	runtimeDir := filepath.Join(dataDir, "runtime")
	for _, d := range []string{backupsDir, runtimeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	staleFiles := []string{
		filepath.Join(dataDir, ".config-restore-001.tmp"),
		filepath.Join(dataDir, "scratch.tmp.1234"),
		filepath.Join(backupsDir, "partial.tmp"),
		filepath.Join(runtimeDir, ".runtime-snapshot-999-0.tmp"),
		filepath.Join(runtimeDir, "usage.tmp.part1"),
	}
	for _, f := range staleFiles {
		if err := os.WriteFile(f, []byte("orphan-payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		mustAgePath(t, f, 10*time.Minute)
	}

	staleDirs := []string{
		filepath.Join(backupsDir, ".backup-stage-001"),
		filepath.Join(backupsDir, ".staging-002"),
		filepath.Join(backupsDir, ".restore-003"),
		filepath.Join(backupsDir, "backup-004.tmp"),
	}
	for _, d := range staleDirs {
		nested := filepath.Join(d, "sub")
		if err := os.MkdirAll(nested, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nested, "partial.bin"), []byte("12345678"), 0o600); err != nil {
			t.Fatal(err)
		}
		mustAgePath(t, nested, 10*time.Minute)
		mustAgePath(t, d, 10*time.Minute)
	}

	freshFileRoot := filepath.Join(dataDir, "fresh.tmp")
	freshFileRuntime := filepath.Join(runtimeDir, ".runtime-snapshot-fresh.tmp")
	freshStageDir := filepath.Join(backupsDir, ".backup-stage-fresh")
	if err := os.WriteFile(freshFileRoot, []byte("fresh"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(freshFileRuntime, []byte("fresh-rt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(freshStageDir, 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := CollectOrphanTempFiles(ctx, dataDir, 5*time.Minute)
	if err != nil {
		t.Fatalf("CollectOrphanTempFiles: %v", err)
	}
	if res.RemovedFiles != len(staleFiles)+len(staleDirs) {
		t.Fatalf("RemovedFiles=%d, want %d", res.RemovedFiles, len(staleFiles)+len(staleDirs))
	}
	if res.RemovedDirs != len(staleDirs)*2 {
		t.Fatalf("RemovedDirs=%d, want %d", res.RemovedDirs, len(staleDirs)*2)
	}
	wantBytes := int64(len(staleFiles)*len("orphan-payload") + len(staleDirs)*len("12345678"))
	if res.FreedBytes != wantBytes {
		t.Fatalf("FreedBytes=%d, want %d", res.FreedBytes, wantBytes)
	}
	if res.Skipped < 3 {
		t.Fatalf("Skipped=%d, want >= 3", res.Skipped)
	}

	for _, f := range staleFiles {
		mustNotExistLstat(t, f)
	}
	for _, d := range staleDirs {
		mustNotExistLstat(t, d)
	}
	mustExistLstat(t, freshFileRoot)
	mustExistLstat(t, freshFileRuntime)
	mustExistLstat(t, freshStageDir)
	mustExistLstat(t, s.DBPath())
}

func TestCollectOrphanTempFiles_ProtectsCriticalFilesValidBackupsAndSymlinks(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")
	outsideDir := filepath.Join(parent, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "victim.txt")
	if err := os.WriteFile(outsideFile, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideSubDir := filepath.Join(outsideDir, "victim-dir")
	if err := os.MkdirAll(outsideSubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideSubFile := filepath.Join(outsideSubDir, "inside.txt")
	if err := os.WriteFile(outsideSubFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	runtimeDir := filepath.Join(dataDir, "runtime")
	keysDir := filepath.Join(dataDir, "keys")
	for _, d := range []string{runtimeDir, keysDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	configPath := filepath.Join(dataDir, "config.toml")
	runtimeSnap := filepath.Join(dataDir, filepath.FromSlash(RuntimeSnapshotRelPath))
	keyFile := filepath.Join(keysDir, "active.key")
	keyTmp := filepath.Join(keysDir, "orphan.tmp")
	for _, tc := range []struct {
		p    string
		body string
	}{
		{configPath, "version = 1\n"},
		{runtimeSnap, `{"recall_cues":[]}`},
		{keyFile, "secret-key"},
		{keyTmp, "key-staging"},
	} {
		if err := os.WriteFile(tc.p, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(tc.p, 0o600); err != nil {
			t.Fatal(err)
		}
		mustAgePath(t, tc.p, time.Hour)
	}

	var availOverride uint64 = 1024 * 1024 * 1024
	bkRes, err := s.QuiesceForBackup(ctx, BackupOptions{
		JobID:                  "bk-valid-protected",
		SpaceReserveBytes:      1024,
		AvailableSpaceOverride: &availOverride,
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	mustAgePath(t, bkRes.BackupDir, time.Hour)

	backupsDir := filepath.Join(dataDir, "backups")
	stageWithManifest := filepath.Join(backupsDir, ".backup-stage-has-manifest")
	if err := os.MkdirAll(stageWithManifest, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestInStage := filepath.Join(stageWithManifest, BackupManifestFileName)
	if err := os.WriteFile(manifestInStage, []byte(`{"manifest_version":4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mustAgePath(t, manifestInStage, time.Hour)
	mustAgePath(t, stageWithManifest, time.Hour)

	linkRootTmp := filepath.Join(dataDir, "evil-link.tmp")
	linkRuntimeTmp := filepath.Join(runtimeDir, "evil-rt.tmp.1")
	linkStageDir := filepath.Join(backupsDir, ".backup-stage-symlink")
	if err := os.Symlink(outsideFile, linkRootTmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, linkRuntimeTmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSubDir, linkStageDir); err != nil {
		t.Fatal(err)
	}

	stageWithNestedLink := filepath.Join(backupsDir, ".backup-stage-nested-link")
	if err := os.MkdirAll(stageWithNestedLink, 0o700); err != nil {
		t.Fatal(err)
	}
	nestedKeep := filepath.Join(stageWithNestedLink, "keep.dat")
	if err := os.WriteFile(nestedKeep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	nestedLink := filepath.Join(stageWithNestedLink, "escape")
	if err := os.Symlink(outsideSubDir, nestedLink); err != nil {
		t.Fatal(err)
	}
	mustAgePath(t, stageWithNestedLink, time.Hour)

	fifoTmp := filepath.Join(dataDir, "pipe.tmp")
	if err := unix.Mkfifo(fifoTmp, 0o600); err != nil {
		t.Fatal(err)
	}
	mustAgePath(t, fifoTmp, time.Hour)

	legitOrphan := filepath.Join(dataDir, "legit-orphan.tmp")
	if err := os.WriteFile(legitOrphan, []byte("clean-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustAgePath(t, legitOrphan, time.Hour)

	res, err := CollectOrphanTempFiles(ctx, dataDir, 5*time.Minute)
	if err != nil {
		t.Fatalf("CollectOrphanTempFiles: %v", err)
	}
	if res.RemovedFiles != 1 || res.RemovedDirs != 0 {
		t.Fatalf("unexpected gc result: %+v", res)
	}
	if res.Skipped < 5 {
		t.Fatalf("expected skipped >= 5, got %d", res.Skipped)
	}

	mustNotExistLstat(t, legitOrphan)
	for _, protected := range []string{
		s.DBPath(),
		configPath,
		runtimeSnap,
		keyFile,
		keyTmp,
		bkRes.BackupDir,
		filepath.Join(bkRes.BackupDir, BackupManifestFileName),
		stageWithManifest,
		manifestInStage,
		linkRootTmp,
		linkRuntimeTmp,
		linkStageDir,
		stageWithNestedLink,
		nestedKeep,
		nestedLink,
		fifoTmp,
		outsideFile,
		outsideSubFile,
	} {
		mustExistLstat(t, protected)
	}

	if _, err := VerifyBackup(bkRes.BackupDir, VerifyBackupOptions{}); err != nil {
		t.Fatalf("valid backup damaged after GC: %v", err)
	}
}

func TestCollectOrphanTempFiles_FailsClosedOnUnsafePathsAndSymlinkRoots(t *testing.T) {
	parent := t.TempDir()
	realDir := filepath.Join(parent, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(parent, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideTmp := filepath.Join(outsideDir, "victim.tmp")
	if err := os.WriteFile(outsideTmp, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustAgePath(t, outsideTmp, time.Hour)

	if _, err := CollectOrphanTempFiles(context.Background(), realDir, -time.Second); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("negative minAge err=%v, want ErrInvalidInput", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CollectOrphanTempFiles(canceledCtx, realDir, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err=%v, want context.Canceled", err)
	}

	for _, bad := range []string{"", "/", "relative/dir", parent + "/sub/../real"} {
		if _, err := CollectOrphanTempFiles(context.Background(), bad, 0); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("bad path %q err=%v, want ErrUnsafePath", bad, err)
		}
	}

	rootLink := filepath.Join(parent, "data-link")
	if err := os.Symlink(outsideDir, rootLink); err != nil {
		t.Fatal(err)
	}
	if _, err := CollectOrphanTempFiles(context.Background(), rootLink, 0); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink root err=%v, want ErrUnsafePath", err)
	}
	mustExistLstat(t, outsideTmp)

	if err := os.Symlink(outsideDir, filepath.Join(realDir, "backups")); err != nil {
		t.Fatal(err)
	}
	if _, err := CollectOrphanTempFiles(context.Background(), realDir, 0); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink backups subdir err=%v, want ErrUnsafePath", err)
	}
	mustExistLstat(t, outsideTmp)

	worldDir := filepath.Join(parent, "world-writable")
	if err := os.MkdirAll(worldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldDir, 0o777); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(worldDir, 0o700)
	if _, err := CollectOrphanTempFiles(context.Background(), worldDir, 0); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("world-writable root err=%v, want ErrUnsafePath", err)
	}
}
