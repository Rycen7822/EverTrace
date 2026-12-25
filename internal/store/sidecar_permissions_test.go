package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"evertrace/internal/sqliteutil"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

func assertSidecarsMode0600(t *testing.T, dbPath, phase string) {
	t.Helper()
	for _, suf := range []string{"-wal", "-shm"} {
		p := dbPath + suf
		fi, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			t.Fatalf("%s: lstat %s: %v", phase, suf, err)
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("%s: sidecar %s mode=%#o exposes group/other bits", phase, suf, perm)
		}
	}
}

func TestQuiesceForBackupExternalROReaderDoesNotPoisonStore(t *testing.T) {
	t.Run("external_0644_sidecars_during_quiesce_reopen", func(t *testing.T) {
		s := openTestStore(t)
		ctx := context.Background()
		if err := s.WithWriteTx(ctx, func(tx *Tx) error {
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID: "doc:quiesce-ro-1", RowVariant: "object", InstructionAuthority: "none", Text: "seed",
			})
			return err
		}); err != nil {
			t.Fatalf("seed write: %v", err)
		}

		injected := false
		_, err := s.QuiesceForBackup(ctx, BackupOptions{
			JobID:             "ext-ro-0644",
			SpaceReserveBytes: 1,
			BeforeCopyFileHook: func(relPath string) {
				if injected {
					return
				}
				injected = true
				// Simulate an external SQLite RO process recreating 0644 -wal/-shm
				// while s.writer is closed during QuiesceForBackup.
				ext, openErr := sqlite3.OpenFlags(s.DBPath(), sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
				if openErr == nil {
					_, _ = querySingleInt64(ext, `SELECT COUNT(*) FROM store_meta`)
					_ = ext.Close()
				}
				for _, suf := range []string{"-wal", "-shm"} {
					p := s.DBPath() + suf
					if _, statErr := os.Lstat(p); statErr == nil {
						_ = os.Chmod(p, 0o644)
					}
				}
			},
		})
		if err != nil && !errors.Is(err, ErrBackupWALBusy) {
			t.Fatalf("QuiesceForBackup failed unexpectedly: %v", err)
		}
		if !injected {
			t.Fatalf("expected BeforeCopyFileHook to execute")
		}
		if s.Poisoned() {
			t.Fatalf("live Store was poisoned by external 0644 sidecars during QuiesceForBackup")
		}
		assertSidecarsMode0600(t, s.DBPath(), "after QuiesceForBackup reopen")

		if err := s.WithWriteTx(ctx, func(tx *Tx) error {
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID: "doc:quiesce-ro-2", RowVariant: "object", InstructionAuthority: "none", Text: "post-quiesce",
			})
			return err
		}); err != nil {
			t.Fatalf("WithWriteTx after QuiesceForBackup: %v", err)
		}
		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			cnt, qErr := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_docs`)
			if qErr != nil {
				return qErr
			}
			if cnt != 2 {
				return fmt.Errorf("search_docs count=%d want 2", cnt)
			}
			return nil
		}); err != nil {
			t.Fatalf("WithReadTx after QuiesceForBackup: %v", err)
		}
	})

	t.Run("concurrent_sqliteutil_ro_readers_and_quiesce", func(t *testing.T) {
		s := openTestStore(t)
		ctx := context.Background()
		if err := s.WithWriteTx(ctx, func(tx *Tx) error {
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID: "doc:conc-1", RowVariant: "object", InstructionAuthority: "none", Text: "concurrent seed",
			})
			return err
		}); err != nil {
			t.Fatalf("seed write: %v", err)
		}

		pool, err := sqliteutil.OpenPooledRO(s.DBPath(), 2, 2000)
		if err != nil {
			t.Fatalf("OpenPooledRO: %v", err)
		}
		defer pool.Close()

		stop := make(chan struct{})
		errCh := make(chan error, 16)
		var wg sync.WaitGroup

		// Goroutine 1: repeated sqliteutil.OpenReadOnlyNoFollow + SELECT.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, openErr := sqliteutil.OpenReadOnlyNoFollow(s.DBPath(), 2000)
				if openErr != nil {
					errCh <- fmt.Errorf("OpenReadOnlyNoFollow: %w", openErr)
					return
				}
				_, qErr := sqliteutil.QuerySingleInt64(c, `SELECT COUNT(*) FROM search_docs`)
				_ = c.Close()
				if qErr != nil {
					errCh <- fmt.Errorf("RO direct query: %w", qErr)
					return
				}
			}
		}()

		// Goroutine 2: repeated sqliteutil.PooledRO.WithConn + SELECT.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				qErr := pool.WithConn(ctx, func(conn *sqlite3.Conn) error {
					_, e := sqliteutil.QuerySingleInt64(conn, `SELECT COUNT(*) FROM search_docs`)
					return e
				})
				if qErr != nil {
					errCh <- fmt.Errorf("PooledRO query: %w", qErr)
					return
				}
			}
		}()

		for i := range 6 {
			_, qErr := s.QuiesceForBackup(ctx, BackupOptions{
				JobID:             fmt.Sprintf("conc-ro-%d", i),
				SpaceReserveBytes: 1,
			})
			if qErr != nil && !errors.Is(qErr, ErrBackupWALBusy) {
				close(stop)
				wg.Wait()
				t.Fatalf("QuiesceForBackup iter %d failed: %v", i, qErr)
			}
			if s.Poisoned() {
				close(stop)
				wg.Wait()
				t.Fatalf("Store poisoned on QuiesceForBackup iter %d", i)
			}
		}

		close(stop)
		wg.Wait()
		close(errCh)
		for rErr := range errCh {
			t.Fatalf("concurrent external RO error: %v", rErr)
		}

		assertSidecarsMode0600(t, s.DBPath(), "after concurrent QuiesceForBackup")
		if err := s.WithWriteTx(ctx, func(tx *Tx) error {
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID: "doc:conc-after", RowVariant: "object", InstructionAuthority: "none", Text: "healthy",
			})
			return err
		}); err != nil {
			t.Fatalf("WithWriteTx after concurrent quiesce: %v", err)
		}
	})

	t.Run("defer_never_swallows_reopen_poison_error", func(t *testing.T) {
		s := openTestStore(t)
		ctx := context.Background()
		if err := os.MkdirAll(filepath.Join(s.DataDir(), "runtime"), 0o700); err != nil {
			t.Fatalf("mkdir runtime: %v", err)
		}
		snapPath := filepath.Join(s.DataDir(), RuntimeSnapshotRelPath)
		if err := os.WriteFile(snapPath, []byte("snap-v1"), 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}

		res, err := s.QuiesceForBackup(ctx, BackupOptions{
			JobID:             "poison-not-swallowed",
			SpaceReserveBytes: 1,
			BeforeCopyFileHook: func(relPath string) {
				if relPath != RuntimeSnapshotRelPath {
					return
				}
				// Trigger a non-nil backup error (ErrConflict via TOCTOU mutation) AND
				// inject a world-writable 0666 -wal so writer reopen fails and poisons s.
				_ = os.WriteFile(snapPath, []byte("snap-v2-mutated"), 0o600)
				walPath := s.DBPath() + "-wal"
				_ = os.WriteFile(walPath, []byte("bad"), 0o600)
				_ = os.Chmod(walPath, 0o666)
			},
		})
		if res != nil {
			t.Fatalf("expected nil BackupResult when writer reopen poisoned Store")
		}
		if !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("expected ErrStoreCorrupt (not swallowed behind backup err), got %v", err)
		}
		if errors.Is(err, ErrConflict) {
			t.Fatalf("poison error must not match non-fatal ErrConflict: %v", err)
		}
		if !s.Poisoned() {
			t.Fatalf("expected Store.Poisoned() == true after failed writer reopen")
		}
	})
}

func TestOpenWriterTightensSafeSidecarsAndRejectsWritableOrSymlinkSidecars(t *testing.T) {
	ctx := context.Background()
	dataDir := filepath.Join(t.TempDir(), "data")

	s, err := OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("initial OpenWriter: %v", err)
	}
	dbPath := s.DBPath()
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "doc:restart-1", RowVariant: "object", InstructionAuthority: "none", Text: "restart seed",
		})
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed write: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("clean Close: %v", err)
	}

	// 1. External raw RO reader recreates 0644 -wal/-shm after clean Close():
	//    OpenWriter MUST succeed and tighten sidecars back to 0600.
	ext, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("raw ext RO open: %v", err)
	}
	if _, err := querySingleInt64(ext, `SELECT COUNT(*) FROM store_meta`); err != nil {
		_ = ext.Close()
		t.Fatalf("raw ext RO query: %v", err)
	}
	_ = ext.Close()
	for _, suf := range []string{"-wal", "-shm"} {
		p := dbPath + suf
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("expected raw ext RO to materialize %s: %v", suf, err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatalf("chmod 0644 %s: %v", suf, err)
		}
	}

	s2, err := OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("OpenWriter after 0644 external RO sidecars failed: %v", err)
	}
	assertSidecarsMode0600(t, dbPath, "after OpenWriter tightened 0644 sidecars")
	if err := s2.WithWriteTx(ctx, func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "doc:restart-2", RowVariant: "object", InstructionAuthority: "none", Text: "after reopen",
		})
		return err
	}); err != nil {
		_ = s2.Close()
		t.Fatalf("WithWriteTx after reopen: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close s2: %v", err)
	}

	// 2. External sqliteutil.OpenReadOnlyNoFollow after clean Close() leaves 0600 sidecars
	//    and OpenWriter reopens cleanly.
	ro, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 2000)
	if err != nil {
		t.Fatalf("sqliteutil.OpenReadOnlyNoFollow: %v", err)
	}
	if _, err := sqliteutil.QuerySingleInt64(ro, `SELECT COUNT(*) FROM search_docs`); err != nil {
		_ = ro.Close()
		t.Fatalf("sqliteutil query: %v", err)
	}
	_ = ro.Close()
	assertSidecarsMode0600(t, dbPath, "after sqliteutil RO close")

	s3, err := OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("OpenWriter after sqliteutil RO close: %v", err)
	}
	if err := s3.Close(); err != nil {
		t.Fatalf("Close s3: %v", err)
	}

	// 3. Group/world-writable sidecars (0664, 0666, 0620, 0602) MUST STILL be rejected
	//    with ErrUnsafePath and never silently chmodded to 0600.
	for _, suf := range []string{"-wal", "-shm"} {
		p := dbPath + suf
		for _, mode := range []os.FileMode{0o664, 0o666, 0o620, 0o602} {
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatalf("write %s: %v", suf, err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatalf("chmod %#o %s: %v", mode, suf, err)
			}
			if bad, err := OpenWriter(dataDir); !errors.Is(err, ErrUnsafePath) {
				if bad != nil {
					_ = bad.Close()
				}
				t.Fatalf("expected ErrUnsafePath for %s mode %#o, got %v", suf, mode, err)
			}
			fi, err := os.Lstat(p)
			if err != nil || fi.Mode().Perm() != mode {
				t.Fatalf("writable sidecar %s mode %#o must not be mutated: err=%v got=%#o", suf, mode, err, fi.Mode().Perm())
			}
			_ = os.Remove(p)
		}
	}

	// 4. Symlink sidecars and FIFO sidecar MUST be rejected with ErrUnsafePath (non-blocking!).
	dummyTarget := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(dummyTarget, nil, 0o600); err != nil {
		t.Fatalf("write dummy target: %v", err)
	}
	for _, suf := range []string{"-wal", "-shm"} {
		p := dbPath + suf
		if err := os.Symlink(dummyTarget, p); err != nil {
			t.Fatalf("symlink %s: %v", suf, err)
		}
		if bad, err := OpenWriter(dataDir); !errors.Is(err, ErrUnsafePath) {
			if bad != nil {
				_ = bad.Close()
			}
			t.Fatalf("expected ErrUnsafePath for symlink %s, got %v", suf, err)
		}
		_ = os.Remove(p)
	}

	fifoWAL := dbPath + "-wal"
	if err := unix.Mkfifo(fifoWAL, 0o600); err != nil {
		t.Fatalf("mkfifo -wal: %v", err)
	}
	if bad, err := OpenWriter(dataDir); !errors.Is(err, ErrUnsafePath) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatalf("expected ErrUnsafePath for FIFO -wal, got %v", err)
	}
	_ = os.Remove(fifoWAL)

	// 5. Main DB file (evertrace.sqlite) STILL strictly rejects 0644 with ErrUnsafePath.
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatalf("chmod 0644 db: %v", err)
	}
	if bad, err := OpenWriter(dataDir); !errors.Is(err, ErrUnsafePath) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatalf("expected ErrUnsafePath for 0644 main DB file, got %v", err)
	}
	_ = os.Chmod(dbPath, 0o600)
}
