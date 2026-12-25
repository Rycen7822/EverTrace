package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

func openTestStore(t *testing.T, opts ...Option) *Store {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dataDir, opts...)
	if err != nil {
		t.Fatalf("Open(%q): %v", dataDir, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreSingleWriterDataVersionPermsAndForkLock(t *testing.T) {
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	// 1. Verify exact private permissions: lock=0600, dataDir=0700, store/=0700, sqlite/-wal/-shm=0600.
	assertMode := func(p string, want os.FileMode) {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("lstat %s: %v", p, err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Fatalf("path %s mode=%#o want=%#o", p, got, want)
		}
	}
	assertMode(s.LockPath(), 0o600)
	assertMode(s.DataDir(), 0o700)
	assertMode(filepath.Join(s.DataDir(), "store"), 0o700)
	assertMode(s.DBPath(), 0o600)

	// Perform a write tx to materialize -wal/-shm and verify they inherit 0600.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		if tx.Seq() != 1 {
			t.Fatalf("first tx seq=%d want 1", tx.Seq())
		}
		return tx.UpsertRepository(Repository{
			RepositoryID:       "repo:01950000-0000-7000-8000-000000000001",
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        "/workspace/repo",
			RecordedAtUS:       1000,
			PayloadJSON:        `{}`,
		})
	}); err != nil {
		t.Fatalf("first write tx: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		p := s.DBPath() + suffix
		if fi, err := os.Lstat(p); err == nil {
			if got := fi.Mode().Perm(); got&0o077 != 0 {
				t.Fatalf("sidecar %s mode=%#o exposes group/other bits", p, got)
			}
		}
	}

	// 2. Verify PRAGMAs and exact schema counts (45 regular tables + search_fts + 97 explicit indexes).
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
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
			if err != nil {
				return err
			}
			if got != c.want {
				t.Fatalf("%s = %d, want %d", c.pragma, got, c.want)
			}
		}
		jm, err := queryPragmaText(tx.Conn(), `PRAGMA journal_mode`)
		if err != nil || jm != "wal" {
			t.Fatalf("journal_mode=%q err=%v", jm, err)
		}

		// Verify 45 regular user tables (excluding sqlite_* and search_fts*).
		regCnt, err := querySingleInt64(tx.Conn(), `
			SELECT COUNT(*) FROM sqlite_master
			WHERE type = 'table'
			  AND name NOT LIKE 'sqlite_%'
			  AND name NOT LIKE 'search_fts%'
		`)
		if err != nil {
			return err
		}
		if regCnt != 45 {
			t.Fatalf("regular user table count = %d, want 45", regCnt)
		}
		idxCnt, err := querySingleInt64(tx.Conn(), `
			SELECT COUNT(*) FROM sqlite_master
			WHERE type = 'index' AND sql IS NOT NULL
		`)
		if err != nil {
			return err
		}
		if idxCnt != 97 {
			t.Fatalf("explicit secondary index count = %d, want 97", idxCnt)
		}
		return nil
	}); err != nil {
		t.Fatalf("pragma/schema verify: %v", err)
	}

	// 3. Second writer Open() must immediately fail with ErrWriterAlreadyRunning.
	if s2, err := Open(dataDir); !errors.Is(err, ErrWriterAlreadyRunning) {
		if s2 != nil {
			_ = s2.Close()
		}
		t.Fatalf("expected ErrWriterAlreadyRunning for second writer, got %v", err)
	}

	// 4. Fork-child ownerPID guard: closing a duplicated fd whose ownerPID != os.Getpid()
	//    MUST NOT call flock(LOCK_UN), leaving the parent's exclusive lock intact!
	dupFD, err := unix.Dup(s.lock.fd)
	if err != nil {
		t.Fatalf("dup lock fd: %v", err)
	}
	fakeChildLock := &SiblingWriterLock{
		dataDir:  s.lock.dataDir,
		lockPath: s.lock.lockPath,
		fd:       dupFD,
		parentFD: -1,
		ownerPID: os.Getpid() + 123456, // simulates forked child PID mismatch
	}
	if err := fakeChildLock.Close(); err != nil {
		t.Fatalf("fakeChildLock.Close: %v", err)
	}
	// Probe from a fresh open file description: parent's lock MUST still block!
	probeFD, err := unix.Open(s.LockPath(), unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open probe lock fd: %v", err)
	}
	defer unix.Close(probeFD)
	if err := unix.Flock(probeFD, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("expected parent flock still held after child Close(), got %v", err)
	}

	// 5. External SQLite write poisons writer via PRAGMA data_version -> ErrStoreCorrupt.
	extConn, err := sqlite3.OpenFlags(s.DBPath(), sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open external writer conn: %v", err)
	}
	if err := extConn.Exec(`PRAGMA busy_timeout = 2000; UPDATE store_meta SET last_vitality_sweep_at_us = 999 WHERE id = 1;`); err != nil {
		extConn.Close()
		t.Fatalf("external write failed: %v", err)
	}
	_ = extConn.Close()

	err = s.WithWriteTx(context.Background(), func(tx *Tx) error { return nil })
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("expected ErrStoreCorrupt after external write, got %v", err)
	}
	if !s.Poisoned() {
		t.Fatalf("expected store.Poisoned() == true after external write")
	}
	// Subsequent write must remain poisoned fail-closed.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error { return nil }); !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("expected poisoned store to stay ErrStoreCorrupt, got %v", err)
	}
}

func TestStoreRejectsSymlinksAndBadPermissions(t *testing.T) {
	// 1. Symlinked data_dir rejected.
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symData := filepath.Join(base, "symdata")
	if err := os.Symlink(realDir, symData); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(symData); !errors.Is(err, ErrUnsafePath) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected ErrUnsafePath for symlinked data_dir, got %v", err)
	}

	// 2. Symlinked evertrace.sqlite rejected (OPEN_NOFOLLOW + Fstatat).
	dataDir2 := filepath.Join(base, "data2")
	if err := os.MkdirAll(filepath.Join(dataDir2, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	realDB := filepath.Join(base, "other.sqlite")
	if err := os.WriteFile(realDB, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDB, filepath.Join(dataDir2, "store", "evertrace.sqlite")); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dataDir2); !errors.Is(err, ErrUnsafePath) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected ErrUnsafePath for symlinked db file, got %v", err)
	}

	// 3. Group-readable 0640 DB rejected.
	dataDir3 := filepath.Join(base, "data3")
	if err := os.MkdirAll(filepath.Join(dataDir3, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	badDB := filepath.Join(dataDir3, "store", "evertrace.sqlite")
	if err := os.WriteFile(badDB, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badDB, 0o640); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dataDir3); !errors.Is(err, ErrUnsafePath) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected ErrUnsafePath for 0640 db file, got %v", err)
	}
}

func TestStoreConcurrentReadersCancelAndPinnedLease(t *testing.T) {
	s := openTestStore(t)

	// Seed baseline rows.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		for i := range 20 {
			if err := tx.UpsertTask(Task{
				RevisionID:    fmt.Sprintf("rev-task-%02d", i),
				TaskID:        fmt.Sprintf("task:%02d", i),
				IsCurrent:     true,
				Lifecycle:     "active",
				CanonicalGoal: fmt.Sprintf("goal %d", i),
				CreatedAtUS:   int64(i + 1),
				OccurredAtUS:  int64(i + 1),
				IngestedAtUS:  int64(i + 1),
				PayloadJSON:   `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed tasks: %v", err)
	}

	// 1. 4 concurrent readers + 1 concurrent writer under -race.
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
			err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
				return tx.UpsertTask(Task{
					RevisionID:    fmt.Sprintf("rev-concurrent-%02d", i),
					TaskID:        fmt.Sprintf("task:conc-%02d", i),
					IsCurrent:     true,
					Lifecycle:     "active",
					CanonicalGoal: "concurrent",
					CreatedAtUS:   100 + int64(i),
					OccurredAtUS:  100 + int64(i),
					IngestedAtUS:  100 + int64(i),
					PayloadJSON:   `{}`,
				})
			})
			if err != nil {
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

	// 2. Slow reader cancelled via context unblocks QuiesceForBackup promptly!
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

	quiesceStart := time.Now()
	bakRes, err := s.QuiesceForBackup(context.Background(), BackupOptions{JobID: "after-slow-cancel"})
	if err != nil {
		t.Fatalf("QuiesceForBackup after slow reader cancel: %v", err)
	}
	if time.Since(quiesceStart) > 3*time.Second {
		t.Fatalf("QuiesceForBackup waited too long: %v", time.Since(quiesceStart))
	}
	if bakRes.BackupDir == "" {
		t.Fatalf("expected published backup dir")
	}
	slowErr := <-slowDone
	if !errors.Is(slowErr, sqlite3.INTERRUPT) && !errors.Is(slowErr, context.DeadlineExceeded) {
		t.Fatalf("expected slow reader interrupt/deadline, got %v", slowErr)
	}

	// 3. Pinned read leases hold fence.RLock() without consuming pool tokens:
	//    2 pinned leases + 4 concurrent pooled reads must all succeed without starvation!
	lease1, err := s.AcquirePinnedReadLease(context.Background())
	if err != nil {
		t.Fatalf("AcquirePinnedReadLease 1: %v", err)
	}
	lease2, err := s.AcquirePinnedReadLease(context.Background())
	if err != nil {
		lease1.Release()
		t.Fatalf("AcquirePinnedReadLease 2: %v", err)
	}

	var pwg sync.WaitGroup
	for range 4 {
		pwg.Add(1)
		go func() {
			defer pwg.Done()
			if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
				_, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks`)
				return err
			}); err != nil {
				t.Errorf("pooled read while pinned leases held: %v", err)
			}
		}()
	}
	pwg.Wait()

	rx1, restore1, err := lease1.ReadTx(context.Background())
	if err != nil {
		t.Fatalf("lease1.ReadTx: %v", err)
	}
	cnt, err := querySingleInt64(rx1.Conn(), `SELECT COUNT(*) FROM tasks`)
	restore1()
	if err != nil || cnt < 20 {
		t.Fatalf("pinned lease read failed: cnt=%d err=%v", cnt, err)
	}
	if err := lease1.Release(); err != nil {
		t.Fatalf("release lease1: %v", err)
	}
	if err := lease2.Release(); err != nil {
		t.Fatalf("release lease2: %v", err)
	}
}

func TestStoreTxRollbackAtomicity(t *testing.T) {
	s := openTestStore(t)

	sentinel := errors.New("abort tx")
	err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		if _, err := tx.UpsertSearchDoc(SearchDoc{
			DocID:                "doc-rollback",
			RowVariant:           "object",
			InstructionAuthority: "none",
			Text:                 "should not commit",
		}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel err, got %v", err)
	}

	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		if meta.SeqCounter != 0 {
			t.Fatalf("rolled-back tx leaked seq_counter=%d", meta.SeqCounter)
		}
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs != 0 || fts != 0 {
			t.Fatalf("unexpected post-rollback FTS state docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read after rollback: %v", err)
	}
}

func TestStoreCrossProcessWriterExclusionAndPinnedQuiesceBarrier(t *testing.T) {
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

	// Spawn a real second OS process trying to Open(s.DataDir()) -> must exit 42 (ErrWriterAlreadyRunning)!
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestStoreCrossProcessWriterExclusionAndPinnedQuiesceBarrier$")
	cmd.Env = append(os.Environ(), "EVERTRACE_TEST_SECOND_WRITER_DIR="+s.DataDir())
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
		t.Fatalf("expected child process exit code 42 (ErrWriterAlreadyRunning), got err=%v out=%q", err, string(out))
	}

	// Verify QuiesceForBackup waits for a held PinnedReadLease before proceeding.
	lease, err := s.AcquirePinnedReadLease(context.Background())
	if err != nil {
		t.Fatalf("AcquirePinnedReadLease: %v", err)
	}
	quiesceDone := make(chan error, 1)
	go func() {
		_, err := s.QuiesceForBackup(context.Background(), BackupOptions{JobID: "pinned-wait"})
		quiesceDone <- err
	}()
	select {
	case err := <-quiesceDone:
		_ = lease.Release()
		t.Fatalf("QuiesceForBackup completed prematurely while pinned lease held: %v", err)
	case <-time.After(60 * time.Millisecond):
		// Correctly blocked on fence.Lock()!
	}
	if err := lease.Release(); err != nil {
		t.Fatalf("lease.Release: %v", err)
	}
	select {
	case err := <-quiesceDone:
		if err != nil {
			t.Fatalf("QuiesceForBackup failed after lease release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("QuiesceForBackup timed out after pinned lease release")
	}
	_ = strings.TrimSpace("")
}
