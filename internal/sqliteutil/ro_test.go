package sqliteutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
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

func TestOpenReadOnlyNoFollowAndWALSHMStamp(t *testing.T) {
	base := t.TempDir()
	dbDir := filepath.Join(base, "app")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath, writer := createWALTestDB(t, dbDir)
	defer writer.Close()

	// 1. WALSHMStamp captures DB and sidecars, returns os.ErrNotExist for missing DB.
	if _, err := WALSHMStamp(filepath.Join(dbDir, "missing.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
	stamp, err := WALSHMStamp(dbPath)
	if err != nil {
		t.Fatalf("WALSHMStamp: %v", err)
	}
	if stamp.DB.Ino == 0 || !stamp.HasWAL || !stamp.HasSHM {
		t.Fatalf("expected DB+WAL+SHM stamps, got %+v", stamp)
	}

	// 2. OpenReadOnlyNoFollow opens read-only with PRAGMA query_only = ON.
	ro, err := OpenReadOnlyNoFollow(dbPath, 100)
	if err != nil {
		t.Fatalf("OpenReadOnlyNoFollow: %v", err)
	}
	defer ro.Close()

	stmt, _, err := ro.Prepare(`SELECT val FROM items WHERE id = 1`)
	if err != nil {
		t.Fatalf("prepare select: %v", err)
	}
	if !stmt.Step() || stmt.ColumnText(0) != "alpha" {
		stmt.Close()
		t.Fatalf("unexpected row")
	}
	stmt.Close()

	if err := ro.Exec(`INSERT INTO items(id, val) VALUES (2, 'bad')`); err == nil {
		t.Fatalf("expected query_only / readonly connection to reject INSERT")
	}

	// 3. Reject symlink DB, symlink -wal, unsafe permissions (mode&0o022 != 0), unsafe parent dir.
	linkDB := filepath.Join(dbDir, "link.sqlite")
	if err := os.Symlink(dbPath, linkDB); err != nil {
		t.Fatalf("symlink db: %v", err)
	}
	if c, err := OpenReadOnlyNoFollow(linkDB, 100); err == nil {
		c.Close()
		t.Fatalf("expected symlink DB to be rejected")
	} else if !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on symlink DB, got %v", err)
	}

	if err := os.Chmod(dbPath, 0o620); err != nil {
		t.Fatalf("chmod 0620: %v", err)
	}
	if c, err := OpenReadOnlyNoFollow(dbPath, 100); err == nil {
		c.Close()
		t.Fatalf("expected 0620 DB to be rejected")
	} else if !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on 0620 DB, got %v", err)
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatalf("restore chmod 0600: %v", err)
	}

	walPath := dbPath + "-wal"
	if err := os.Chmod(walPath, 0o660); err != nil {
		t.Fatalf("chmod wal 0660: %v", err)
	}
	if _, err := WALSHMStamp(dbPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on 0660 -wal, got %v", err)
	}
	if err := os.Chmod(walPath, 0o600); err != nil {
		t.Fatalf("restore wal 0600: %v", err)
	}

	if err := os.Chmod(dbDir, 0o770); err != nil {
		t.Fatalf("chmod dir 0770: %v", err)
	}
	if _, err := WALSHMStamp(dbPath); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on 0770 parent dir, got %v", err)
	}
	if err := os.Chmod(dbDir, 0o700); err != nil {
		t.Fatalf("restore dir 0700: %v", err)
	}
}

func TestPooledROInvalidationInterruptAndRace(t *testing.T) {
	base := t.TempDir()
	dbDir := filepath.Join(base, "app")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath, writer := createWALTestDB(t, dbDir)
	defer writer.Close()

	pool, err := OpenPooledRO(dbPath, 4, 100)
	if err != nil {
		t.Fatalf("OpenPooledRO: %v", err)
	}
	defer pool.Close()

	queryCount := func() (int64, error) {
		var count int64
		err := pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
			stmt, _, err := conn.Prepare(`SELECT COUNT(*) FROM items`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if !stmt.Step() {
				return stmt.Err()
			}
			count = stmt.ColumnInt64(0)
			return nil
		})
		return count, err
	}

	if n, err := queryCount(); err != nil || n != 1 {
		t.Fatalf("initial count=%d err=%v, want 1", n, err)
	}

	// Writer appends to WAL -> pooled reader sees new row.
	if err := writer.Exec(`INSERT INTO items(id, val) VALUES (2, 'beta')`); err != nil {
		t.Fatalf("insert beta: %v", err)
	}
	if n, err := queryCount(); err != nil || n != 2 {
		t.Fatalf("post-WAL-append count=%d err=%v, want 2", n, err)
	}

	// Writer checkpoints (TRUNCATE) and inserts row 3 -> pooled reader invalidates cleanly.
	if _, _, err := writer.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	if err := writer.Exec(`INSERT INTO items(id, val) VALUES (3, 'gamma')`); err != nil {
		t.Fatalf("insert gamma: %v", err)
	}
	if n, err := queryCount(); err != nil || n != 3 {
		t.Fatalf("post-checkpoint count=%d err=%v, want 3", n, err)
	}

	// Context timeout interrupts runaway query via SetInterrupt.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	err = pool.WithConn(ctx, func(conn *sqlite3.Conn) error {
		stmt, _, err := conn.Prepare(`WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT sum(x) FROM cnt`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for stmt.Step() {
		}
		return stmt.Err()
	})
	if !errors.Is(err, sqlite3.INTERRUPT) {
		t.Fatalf("expected sqlite3.INTERRUPT, got %v", err)
	}

	// Unsafe permission change evicts pool and fails closed; fixing permissions recovers.
	if err := os.Chmod(dbPath, 0o620); err != nil {
		t.Fatalf("chmod 0620: %v", err)
	}
	if _, err := queryCount(); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on 0620 DB, got %v", err)
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatalf("restore 0600: %v", err)
	}

	// Concurrent reads under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if n, err := queryCount(); err != nil || n != 3 {
				t.Errorf("concurrent queryCount=%d err=%v", n, err)
			}
		}()
	}
	wg.Wait()
}
