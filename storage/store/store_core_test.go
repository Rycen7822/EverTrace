package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

func TestStoreSingleWriterPragmasSchemaAndForkLock(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	for _, check := range []struct {
		p    string
		want os.FileMode
	}{
		{s.DataDir(), 0o700},
		{filepath.Join(s.DataDir(), "store"), 0o700},
	} {
		fi, err := os.Lstat(check.p)
		if err != nil || fi.Mode().Perm() != check.want {
			t.Fatalf("path %s mode=%#o want=%#o err=%v", check.p, fi.Mode().Perm(), check.want, err)
		}
	}

	mustWriteTx(t, s, func(tx *Tx) error {
		if tx.Seq() != 1 {
			t.Fatalf("first tx seq=%d want 1", tx.Seq())
		}
		return seedRepo(tx, "repo:01950000-0000-7000-8000-000000000001", "/workspace/repo", 2, false, false)
	})

	mustWriteTx(t, s, func(tx *Tx) error {
		checks := []struct {
			pragma string
			want   int64
		}{
			{`PRAGMA application_id`, ApplicationID},
			{`PRAGMA user_version`, UserVersion},
			{`PRAGMA synchronous`, 2},
			{`PRAGMA foreign_keys`, 1},
			{`PRAGMA busy_timeout`, WriterBusyTimeoutMs},
			{`PRAGMA cache_size`, WriterCacheSizeKiB},
			{`PRAGMA mmap_size`, 0},
			{`PRAGMA wal_autocheckpoint`, WALAutoCheckpointPages},
			{`PRAGMA journal_size_limit`, JournalSizeLimitBytes},
		}
		for _, c := range checks {
			got, err := queryPragmaInt64(tx.Conn(), c.pragma)
			if err != nil || got != c.want {
				t.Fatalf("%s = (%d, %v), want %d", c.pragma, got, err, c.want)
			}
		}
		if jm, err := queryPragmaText(tx.Conn(), `PRAGMA journal_mode`); err != nil || jm != "wal" {
			t.Fatalf("journal_mode=%q err=%v", jm, err)
		}
		regCnt, err := querySingleInt64(tx.Conn(), `
			SELECT COUNT(*) FROM sqlite_master
			WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'search_fts%'`)
		if err != nil || regCnt != int64(len(expectedRegularTables)) {
			t.Fatalf("regular user table count = (%d, %v), want %d", regCnt, err, len(expectedRegularTables))
		}
		idxCnt, err := querySingleInt64(tx.Conn(), `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL`)
		if err != nil || idxCnt != 51 {
			t.Fatalf("explicit secondary index count = (%d, %v), want 51", idxCnt, err)
		}
		return nil
	})

	if s2, err := Open(dataDir); !errors.Is(err, ErrWriterAlreadyRunning) {
		if s2 != nil {
			_ = s2.Close()
		}
		t.Fatalf("expected ErrWriterAlreadyRunning for second writer, got %v", err)
	}

	dupFD, err := unix.Dup(s.lock.fd)
	if err != nil {
		t.Fatalf("dup lock fd: %v", err)
	}
	fakeChildLock := &SiblingWriterLock{
		dataDir: s.lock.dataDir, lockPath: s.lock.lockPath, fd: dupFD, ownerPID: os.Getpid() + 123456,
	}
	if err := fakeChildLock.Close(); err != nil {
		t.Fatalf("fakeChildLock.Close: %v", err)
	}
	probeFD, err := unix.Open(s.lock.LockPath(), unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open probe lock fd: %v", err)
	}
	defer unix.Close(probeFD)
	if err := unix.Flock(probeFD, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("expected parent flock still held after child Close(), got %v", err)
	}
}

func TestStoreConcurrentReadersCancelAndOnlineBackup(t *testing.T) {
	s := openTestStore(t)
	mustWriteTx(t, s, func(tx *Tx) error {
		for i := range 20 {
			if err := seedTask(tx, fmt.Sprintf("rev-task-%02d", i), fmt.Sprintf("task:%02d", i), fmt.Sprintf("goal %d", i), `{}`); err != nil {
				return err
			}
		}
		return nil
	})

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for r := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range 25 {
				err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
					cnt, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks WHERE is_current = 1`)
					if err != nil {
						return err
					}
					if cnt < 20 {
						return fmt.Errorf("reader %d saw count %d < 20", id, cnt)
					}
					return nil
				})
				if err != nil {
					errCh <- err
					return
				}
			}
		}(r)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 15 {
			if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
				return seedTask(tx, fmt.Sprintf("rev-concurrent-%02d", i), fmt.Sprintf("task:conc-%02d", i), "concurrent", `{}`)
			}); err != nil {
				errCh <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent rw error: %v", err)
	}

	slowCtx, slowCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer slowCancel()
	slowStarted := make(chan struct{})
	slowDone := make(chan error, 1)
	go func() {
		slowDone <- s.WithReadTx(slowCtx, func(rx *ReadTx) error {
			close(slowStarted)
			stmt, _, err := rx.Conn().Prepare(`WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT sum(x) FROM cnt`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for stmt.Step() {
			}
			return stmt.Err()
		})
	}()
	<-slowStarted

	bakRes, err := s.CreateBackup(context.Background(), BackupOptions{JobID: "after-slow-cancel"})
	if err != nil || bakRes.BackupDir == "" {
		t.Fatalf("CreateBackup during slow reader: res=%+v err=%v", bakRes, err)
	}
	slowErr := <-slowDone
	if !errors.Is(slowErr, sqlite3.INTERRUPT) && !errors.Is(slowErr, context.DeadlineExceeded) {
		t.Fatalf("expected slow reader interrupt/deadline, got %v", slowErr)
	}
}

func TestStoreTxRollbackAtomicity(t *testing.T) {
	s := openTestStore(t)
	sentinel := errors.New("abort tx")
	err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		if _, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "doc-rollback", RowVariant: "object", InstructionAuthority: "none", Text: "should not commit",
		}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel err, got %v", err)
	}
	mustReadTx(t, s, func(rx *ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil || meta.SeqCounter != 0 {
			t.Fatalf("rolled-back tx leaked seq_counter: meta=%+v err=%v", meta, err)
		}
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs != 0 || fts != 0 {
			t.Fatalf("unexpected post-rollback FTS state docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	})
}

func TestStoreCrossProcessWriterExclusion(t *testing.T) {
	if target := os.Getenv("EVERTRACE_TEST_SECOND_WRITER_DIR"); target != "" {
		s, err := Open(target)
		if err != nil {
			if errors.Is(err, ErrWriterAlreadyRunning) {
				os.Exit(42)
			}
			fmt.Fprintf(os.Stderr, "unexpected err: %v\n", err)
			os.Exit(2)
		}
		_ = s.Close()
		os.Exit(0)
	}
	s := openTestStore(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestStoreCrossProcessWriterExclusion$")
	cmd.Env = append(os.Environ(), "EVERTRACE_TEST_SECOND_WRITER_DIR="+s.DataDir())
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
		t.Fatalf("expected child process exit code 42 (ErrWriterAlreadyRunning), got err=%v out=%q", err, string(out))
	}
}
