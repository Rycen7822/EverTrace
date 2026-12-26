package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
)

func createWALTestDB(t *testing.T, dir string) (string, *sqlite3.Conn) {
	t.Helper()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	dbPath := filepath.Join(dir, "test.sqlite")
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("create db: %v", err)
	}
	_ = f.Close()

	w, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	if err := w.Exec(`
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = FULL;
		CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);
		INSERT INTO items(id, val) VALUES (1, 'alpha');
	`); err != nil {
		w.Close()
		t.Fatalf("seed db: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		p := dbPath + suffix
		if _, err := os.Lstat(p); err == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
	return dbPath, w
}

func TestOpenReadOnlyAndCheckRegularPrivateDB(t *testing.T) {
	dbDir := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath, writer := createWALTestDB(t, dbDir)
	defer writer.Close()

	if err := CheckRegularPrivateDB(filepath.Join(dbDir, "missing.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
	if err := CheckRegularPrivateDB(dbPath); err != nil {
		t.Fatalf("CheckRegularPrivateDB: %v", err)
	}

	ro, err := OpenReadOnly(dbPath, 100)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()

	val, err := QueryOne(ro, `SELECT val FROM items WHERE id = 1`, func(s *sqlite3.Stmt) (string, error) {
		return s.ColumnText(0), nil
	})
	if err != nil || val != "alpha" {
		t.Fatalf("QueryOne = (%q, %v), want alpha", val, err)
	}
	if err := ro.Exec(`INSERT INTO items(id, val) VALUES (2, 'bad')`); err == nil {
		t.Fatalf("expected readonly connection to reject INSERT")
	}

	linkDB := filepath.Join(dbDir, "link.sqlite")
	if err := os.Symlink(dbPath, linkDB); err != nil {
		t.Fatalf("symlink db: %v", err)
	}
	if c, err := OpenReadOnly(linkDB, 100); !errors.Is(err, ErrUnsafePath) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("expected ErrUnsafePath on symlink DB, got %v", err)
	}

	if err := os.Chmod(dbPath, 0o620); err != nil {
		t.Fatalf("chmod 0620: %v", err)
	}
	if c, err := OpenReadOnly(dbPath, 100); !errors.Is(err, ErrUnsafePath) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("expected ErrUnsafePath on 0620 DB, got %v", err)
	}
	_ = os.Chmod(dbPath, 0o600)
}

func TestPooledROEpochPinningInterruptAndRace(t *testing.T) {
	dbDir := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath, writer := createWALTestDB(t, dbDir)
	defer writer.Close()

	var epoch atomic.Uint64
	pool, err := NewPooledRO(dbPath, ROPoolConfig{
		Capacity:      4,
		BusyTimeoutMs: 200,
		Epoch:         epoch.Load,
		PinReadTx:     true,
		SkipPathCheck: true,
	})
	if err != nil {
		t.Fatalf("NewPooledRO: %v", err)
	}
	defer pool.Close()

	queryCount := func() (int64, error) {
		var n int64
		err := pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
			var qErr error
			n, qErr = QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`)
			return qErr
		})
		return n, err
	}

	if n, err := queryCount(); err != nil || n != 1 {
		t.Fatalf("initial count=(%d, %v), want 1", n, err)
	}
	if err := writer.Exec(`INSERT INTO items(id, val) VALUES (2, 'beta')`); err != nil {
		t.Fatalf("insert beta: %v", err)
	}
	epoch.Add(1)
	if n, err := queryCount(); err != nil || n != 2 {
		t.Fatalf("post-write count=(%d, %v), want 2", n, err)
	}

	// Interrupted read discards connection cleanly without breaking subsequent reads.
	cctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	intErr := pool.WithConn(cctx, func(conn *sqlite3.Conn) error {
		return ForEach(conn, `WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT sum(x) FROM c`, func(*sqlite3.Stmt) error {
			return nil
		})
	})
	if !errors.Is(intErr, context.DeadlineExceeded) && !errors.Is(intErr, sqlite3.INTERRUPT) {
		t.Fatalf("expected deadline/interrupt, got %v", intErr)
	}
	if n, err := queryCount(); err != nil || n != 2 {
		t.Fatalf("post-interrupt count=(%d, %v), want 2", n, err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				n, err := queryCount()
				if err != nil || n < 2 {
					errCh <- fmt.Errorf("concurrent count=(%d, %v)", n, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestMultiPoolLRUAndEvict(t *testing.T) {
	base := t.TempDir()
	mp := NewMultiPool(2, 100)
	defer mp.Close()

	var paths [3]string
	for i := range 3 {
		d := filepath.Join(base, fmt.Sprintf("db%d", i))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		p, w := createWALTestDB(t, d)
		defer w.Close()
		paths[i] = p
	}

	p0, err := mp.Get(paths[0])
	if err != nil {
		t.Fatalf("Get 0: %v", err)
	}
	if _, err := mp.Get(paths[1]); err != nil {
		t.Fatalf("Get 1: %v", err)
	}
	if _, err := mp.Get(paths[2]); err != nil {
		t.Fatalf("Get 2: %v", err)
	}
	// p0 was evicted and closed.
	if err := p0.WithConn(context.Background(), func(*sqlite3.Conn) error { return nil }); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("expected ErrPoolClosed on evicted pool, got %v", err)
	}
	mp.Evict(paths[1])
	if err := mp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := mp.Get(paths[2]); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("expected ErrPoolClosed after MultiPool.Close, got %v", err)
	}
}
