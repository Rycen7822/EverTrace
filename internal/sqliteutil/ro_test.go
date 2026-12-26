package sqliteutil

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/internal/security"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
	"golang.org/x/sys/unix"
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

func assertWALTruncatesCleanly(t *testing.T, writer *sqlite3.Conn, dbPath string) {
	t.Helper()
	nLog, nCkpt, err := writer.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE)
	if err != nil || nLog != 0 || nCkpt != 0 {
		t.Fatalf("expected unblocked CHECKPOINT_TRUNCATE (nLog=0,nCkpt=0), got nLog=%d nCkpt=%d err=%v",
			nLog, nCkpt, err)
	}
	if st, err := os.Stat(dbPath + "-wal"); err == nil && st.Size() != 0 {
		t.Fatalf("expected -wal truncated to 0 bytes after checkpoint, got %d", st.Size())
	}
}

func TestPooledROWithConnRollsBackLeakedTxOnError(t *testing.T) {
	base := t.TempDir()
	dbDir := filepath.Join(base, "app")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath, writer := createWALTestDB(t, dbDir)
	defer writer.Close()

	pool, err := OpenPooledRO(dbPath, 1, 100)
	if err != nil {
		t.Fatalf("OpenPooledRO: %v", err)
	}
	defer pool.Close()

	sentinel := errors.New("callback failed mid-tx")

	// 1. Callback opens BEGIN DEFERRED, queries, and returns error without ROLLBACK.
	//    The rolled-back connection returned to the idle pool must be in autocommit mode.
	var firstConn *sqlite3.Conn
	err = pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
		firstConn = conn
		if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
			return err
		}
		if _, err := QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`); err != nil {
			return err
		}
		if conn.GetAutocommit() {
			t.Fatalf("expected active read tx inside callback")
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}

	pool.mu.Lock()
	idleLen := len(pool.idle)
	var idleConn *sqlite3.Conn
	if idleLen > 0 {
		idleConn = pool.idle[0].conn
	}
	pool.mu.Unlock()
	if idleLen != 1 || idleConn != firstConn {
		t.Fatalf("expected rolled-back conn returned to idle pool, idleLen=%d same=%v",
			idleLen, idleConn == firstConn)
	}
	if !idleConn.GetAutocommit() {
		t.Fatalf("expected idle pooled conn to have GetAutocommit() == true")
	}

	err = pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
		if !conn.GetAutocommit() {
			t.Fatalf("expected GetAutocommit() == true on next WithConn")
		}
		if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
			return err
		}
		return conn.Exec(`ROLLBACK`)
	})
	if err != nil {
		t.Fatalf("subsequent WithConn after leaked tx: %v", err)
	}

	// 2. Writer appends while callback holds an open read tx and returns error without ROLLBACK.
	//    ROLLBACK in WithConn defer must immediately release the pinned WAL read mark.
	err = pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
		if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
			return err
		}
		if n, err := QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`); err != nil || n != 1 {
			t.Fatalf("snapshot count=%d err=%v, want 1", n, err)
		}
		if err := writer.Exec(`INSERT INTO items(id, val) VALUES (2, 'beta')`); err != nil {
			t.Fatalf("writer insert during read tx: %v", err)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}

	assertWALTruncatesCleanly(t, writer, dbPath)

	var seen int64
	err = pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
		if !conn.GetAutocommit() {
			t.Fatalf("expected GetAutocommit() == true after WAL-pinned error tx")
		}
		var qErr error
		seen, qErr = QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`)
		return qErr
	})
	if err != nil || seen != 2 {
		t.Fatalf("post-checkpoint count=%d err=%v, want 2", seen, err)
	}
}

func TestPooledROWithConnPanicAndCancelMidTxDiscardConn(t *testing.T) {
	base := t.TempDir()
	dbDir := filepath.Join(base, "app")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath, writer := createWALTestDB(t, dbDir)
	defer writer.Close()

	pool, err := OpenPooledRO(dbPath, 1, 100)
	if err != nil {
		t.Fatalf("OpenPooledRO: %v", err)
	}
	defer pool.Close()

	runPanickingTx := func(label string, insertSQL string, leakStmt bool) *sqlite3.Conn {
		t.Helper()
		var panickedConn *sqlite3.Conn
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_ = pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
				panickedConn = conn
				if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
					t.Fatalf("%s: begin: %v", label, err)
				}
				stmt, _, err := conn.Prepare(`SELECT val FROM items`)
				if err != nil {
					t.Fatalf("%s: prepare: %v", label, err)
				}
				if !leakStmt {
					defer stmt.Close()
				}
				if !stmt.Step() {
					t.Fatalf("%s: step: %v", label, stmt.Err())
				}
				if err := writer.Exec(insertSQL); err != nil {
					t.Fatalf("%s: writer insert: %v", label, err)
				}
				panic(label)
			})
		}()
		if recovered != label {
			t.Fatalf("%s: expected panic %q, got %v", label, label, recovered)
		}
		return panickedConn
	}

	// 1. Panic mid-tx with closed statement -> rolled back, discarded, pool healthy.
	panicked1 := runPanickingTx("panic-mid-tx", `INSERT INTO items(id, val) VALUES (2, 'beta')`, false)
	pool.mu.Lock()
	idleCount := len(pool.idle)
	pool.mu.Unlock()
	if idleCount != 0 {
		t.Fatalf("expected panicked connection to be discarded, got %d idle", idleCount)
	}
	assertWALTruncatesCleanly(t, writer, dbPath)

	checkCtx, checkCancel := context.WithTimeout(context.Background(), time.Second)
	defer checkCancel()
	var afterPanic1 *sqlite3.Conn
	var count int64
	err = pool.WithConn(checkCtx, func(conn *sqlite3.Conn) error {
		afterPanic1 = conn
		if !conn.GetAutocommit() {
			t.Fatalf("expected clean autocommit connection after panic")
		}
		var qErr error
		count, qErr = QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`)
		return qErr
	})
	if err != nil || count != 2 || afterPanic1 == panicked1 {
		t.Fatalf("after panic 1: count=%d err=%v sameConn=%v", count, err, afterPanic1 == panicked1)
	}

	// 2. Panic mid-tx with an unfinalized active statement -> statement finalized,
	//    tx rolled back, connection closed, WAL mark released, pool usable.
	panicked2 := runPanickingTx("panic-leaked-stmt", `INSERT INTO items(id, val) VALUES (3, 'gamma')`, true)
	pool.mu.Lock()
	idleCount = len(pool.idle)
	pool.mu.Unlock()
	if idleCount != 0 {
		t.Fatalf("expected panicked+leaked-stmt conn discarded, got %d idle", idleCount)
	}
	assertWALTruncatesCleanly(t, writer, dbPath)

	var afterPanic2 *sqlite3.Conn
	err = pool.WithConn(checkCtx, func(conn *sqlite3.Conn) error {
		afterPanic2 = conn
		if !conn.GetAutocommit() {
			t.Fatalf("expected clean autocommit connection after leaked-stmt panic")
		}
		var qErr error
		count, qErr = QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`)
		return qErr
	})
	if err != nil || count != 3 || afterPanic2 == panicked2 {
		t.Fatalf("after panic 2: count=%d err=%v sameConn=%v", count, err, afterPanic2 == panicked2)
	}

	// 3. Cancelled context mid-tx -> interrupt cleared before ROLLBACK, conn discarded.
	cctx, ccancel := context.WithCancel(context.Background())
	var cancelledConn *sqlite3.Conn
	err = pool.WithConn(cctx, func(conn *sqlite3.Conn) error {
		cancelledConn = conn
		if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
			return err
		}
		if _, err := QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`); err != nil {
			return err
		}
		if err := writer.Exec(`INSERT INTO items(id, val) VALUES (4, 'delta')`); err != nil {
			return err
		}
		ccancel()
		return nil
	})
	if err != nil {
		t.Fatalf("cancelled-mid-tx WithConn returned unexpected err: %v", err)
	}
	pool.mu.Lock()
	idleCount = len(pool.idle)
	pool.mu.Unlock()
	if idleCount != 0 {
		t.Fatalf("expected cancelled-ctx connection to be discarded, got %d idle", idleCount)
	}
	assertWALTruncatesCleanly(t, writer, dbPath)

	var afterCancel *sqlite3.Conn
	err = pool.WithConn(checkCtx, func(conn *sqlite3.Conn) error {
		afterCancel = conn
		if !conn.GetAutocommit() {
			t.Fatalf("expected clean autocommit connection after cancelled tx")
		}
		var qErr error
		count, qErr = QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`)
		return qErr
	})
	if err != nil || count != 4 || afterCancel == cancelledConn {
		t.Fatalf("after cancel: count=%d err=%v sameConn=%v", count, err, afterCancel == cancelledConn)
	}
}

func TestOpenReadOnlyNoFollowRespectsBusyTimeoutUnderExclusiveLock(t *testing.T) {
	// Match production daemon where store registers fts5 globally via AutoExtension.
	sqlite3.AutoExtension(fts5.Register)

	base := t.TempDir()
	dbDir := filepath.Join(base, "private")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath, writer := createWALTestDB(t, dbDir)
	if err := writer.Close(); err != nil {
		t.Fatalf("close initial writer: %v", err)
	}

	// Hold an exclusive lock on the WAL DB for 80ms via another connection.
	holder, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open lock holder: %v", err)
	}
	if err := holder.Exec(`PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; INSERT INTO items(id, val) VALUES (2, 'locked');`); err != nil {
		_ = holder.Close()
		t.Fatalf("acquire exclusive lock: %v", err)
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(dbPath + suf); err == nil {
			_ = os.Chmod(dbPath+suf, 0o600)
		}
	}

	releaseDone := make(chan error, 1)
	go func() {
		time.Sleep(80 * time.Millisecond)
		rbErr := holder.Exec(`ROLLBACK;`)
		clErr := holder.Close()
		if rbErr != nil {
			releaseDone <- rbErr
			return
		}
		releaseDone <- clErr
	}()

	start := time.Now()
	ro, err := OpenReadOnlyNoFollow(dbPath, 2000)
	elapsed := time.Since(start)
	if err != nil {
		<-releaseDone
		t.Fatalf("OpenReadOnlyNoFollow(2000) failed under 80ms exclusive lock after %v: %v", elapsed, err)
	}
	defer ro.Close()

	if relErr := <-releaseDone; relErr != nil {
		t.Fatalf("release exclusive lock: %v", relErr)
	}

	bt, err := QuerySingleInt64(ro, `PRAGMA busy_timeout`)
	if err != nil || bt != 2000 {
		t.Fatalf("PRAGMA busy_timeout=%d err=%v, want 2000", bt, err)
	}
	qo, err := QuerySingleInt64(ro, `PRAGMA query_only`)
	if err != nil || qo != 1 {
		t.Fatalf("PRAGMA query_only=%d err=%v, want 1", qo, err)
	}
	cnt, err := QuerySingleInt64(ro, `SELECT COUNT(*) FROM items`)
	if err != nil || cnt != 1 {
		t.Fatalf("SELECT COUNT(*) = %d err=%v, want 1", cnt, err)
	}
}

func TestOpenReadOnlyNoFollowAndPooledROTightenPrivateSidecars(t *testing.T) {
	assertSidecarsPrivate := func(t *testing.T, dbPath, phase string) {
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
	assertSidecarsAbsent := func(t *testing.T, dbPath, phase string) {
		t.Helper()
		for _, suf := range []string{"-wal", "-shm"} {
			if _, err := os.Lstat(dbPath + suf); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: expected %s absent, got err=%v", phase, suf, err)
			}
		}
	}

	// 1. Inside euid-owned 0700 dir, OpenReadOnlyNoFollow after unlinked sidecars
	//    tightens any recreated -wal/-shm to 0600 and never leaves 0644 behind.
	base := t.TempDir()
	privDir := filepath.Join(base, "priv")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatalf("mkdir priv: %v", err)
	}
	dbPath, writer := createWALTestDB(t, privDir)
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer 1: %v", err)
	}
	assertSidecarsAbsent(t, dbPath, "after clean writer close 1")

	ro, err := OpenReadOnlyNoFollow(dbPath, 2000)
	if err != nil {
		t.Fatalf("OpenReadOnlyNoFollow: %v", err)
	}
	assertSidecarsPrivate(t, dbPath, "after OpenReadOnlyNoFollow")
	if cnt, err := QuerySingleInt64(ro, `SELECT COUNT(*) FROM items`); err != nil || cnt != 1 {
		_ = ro.Close()
		t.Fatalf("ro select count=%d err=%v, want 1", cnt, err)
	}
	assertSidecarsPrivate(t, dbPath, "after OpenReadOnlyNoFollow query")
	if err := ro.Close(); err != nil {
		t.Fatalf("ro close: %v", err)
	}
	assertSidecarsPrivate(t, dbPath, "after OpenReadOnlyNoFollow close")

	// 2. PooledRO on the same 0700 dir after clean writer unlink also never leaves 0644 sidecars.
	w2, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("reopen writer: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatalf("close writer 2: %v", err)
	}
	assertSidecarsAbsent(t, dbPath, "after clean writer close 2")

	pool, err := OpenPooledRO(dbPath, 2, 2000)
	if err != nil {
		t.Fatalf("OpenPooledRO: %v", err)
	}
	var count int64
	if err := pool.WithConn(context.Background(), func(conn *sqlite3.Conn) error {
		var qErr error
		count, qErr = QuerySingleInt64(conn, `SELECT COUNT(*) FROM items`)
		return qErr
	}); err != nil || count != 1 {
		_ = pool.Close()
		t.Fatalf("PooledRO WithConn count=%d err=%v, want 1", count, err)
	}
	assertSidecarsPrivate(t, dbPath, "after PooledRO WithConn")
	if err := pool.Close(); err != nil {
		t.Fatalf("pool close: %v", err)
	}
	assertSidecarsPrivate(t, dbPath, "after PooledRO close")

	// 3. Inside 0700 dir, group/world-writable sidecars (0664/0666) MUST still be
	//    rejected with ErrUnsafePath and never silently chmodded to 0600.
	walPath := dbPath + "-wal"
	if err := os.Chmod(walPath, 0o664); err != nil {
		t.Fatalf("chmod 0664 wal: %v", err)
	}
	if c, err := OpenReadOnlyNoFollow(dbPath, 2000); !errors.Is(err, ErrUnsafePath) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("expected ErrUnsafePath for 0664 -wal, got %v", err)
	}
	if fi, err := os.Lstat(walPath); err != nil || fi.Mode().Perm() != 0o664 {
		t.Fatalf("0664 -wal must remain untouched on ErrUnsafePath: err=%v mode=%v", err, fi.Mode().Perm())
	}
	_ = os.Chmod(walPath, 0o600)

	// 4. Non-0700 (0755) parent dir MUST NOT have its sidecars mutated.
	sharedDir := filepath.Join(base, "shared")
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		t.Fatalf("mkdir shared: %v", err)
	}
	sharedDB, sw := createWALTestDB(t, sharedDir)
	defer sw.Close()
	if err := os.Chmod(sharedDir, 0o755); err != nil {
		t.Fatalf("chmod shared dir 0755: %v", err)
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if err := os.Chmod(sharedDB+suf, 0o644); err != nil {
			t.Fatalf("chmod shared %s 0644: %v", suf, err)
		}
	}
	roShared, err := OpenReadOnlyNoFollow(sharedDB, 2000)
	if err != nil {
		t.Fatalf("OpenReadOnlyNoFollow on 0755 dir: %v", err)
	}
	_ = roShared.Close()
	for _, suf := range []string{"-wal", "-shm"} {
		fi, err := os.Lstat(sharedDB + suf)
		if err != nil {
			t.Fatalf("lstat shared %s: %v", suf, err)
		}
		if perm := fi.Mode().Perm(); perm != 0o644 {
			t.Fatalf("expected non-0700 dir sidecar %s to keep mode 0644, got %#o", suf, perm)
		}
	}
}

func TestTightenPrivateSidecars0600AtAndMultiPoolLRU(t *testing.T) {
	base := t.TempDir()
	privDir := filepath.Join(base, "priv")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	walPath := filepath.Join(privDir, "store.sqlite-wal")
	shmPath := filepath.Join(privDir, "store.sqlite-shm")
	if err := os.WriteFile(walPath, []byte("w"), 0o640); err != nil {
		t.Fatalf("write wal: %v", err)
	}
	if err := os.WriteFile(shmPath, []byte("s"), 0o644); err != nil {
		t.Fatalf("write shm: %v", err)
	}
	_ = os.Chmod(walPath, 0o640)
	_ = os.Chmod(shmPath, 0o644)

	dirFD, _, err := security.OpenNoSymlinkDir(privDir)
	if err != nil {
		t.Fatalf("OpenNoSymlinkDir: %v", err)
	}
	defer unix.Close(dirFD)

	if err := TightenPrivateSidecars0600At(dirFD, "store.sqlite"); err != nil {
		t.Fatalf("TightenPrivateSidecars0600At: %v", err)
	}
	for _, p := range []string{walPath, shmPath} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got err=%v perm=%#o", p, err, fi.Mode().Perm())
		}
	}

	// mode&0o022 != 0 MUST be rejected before chmod, leaving original bits intact.
	_ = os.Chmod(walPath, 0o660)
	if err := TightenPrivateSidecars0600At(dirFD, "store.sqlite"); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on 0660 sidecar, got %v", err)
	}
	if fi, err := os.Lstat(walPath); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("0660 sidecar was mutated: err=%v perm=%#o", err, fi.Mode().Perm())
	}

	// Bounded LRU MultiPool (cap=2): touching db1 makes db2 LRU, so db3 evicts db2.
	dbDirs := make([]string, 3)
	dbPaths := make([]string, 3)
	for i := range 3 {
		dbDirs[i] = filepath.Join(base, fmt.Sprintf("db%d", i))
		if err := os.MkdirAll(dbDirs[i], 0o700); err != nil {
			t.Fatalf("mkdir db%d: %v", i, err)
		}
		p, w := createWALTestDB(t, dbDirs[i])
		defer w.Close()
		dbPaths[i] = p
	}

	mp := NewMultiPool(2, 100)
	defer mp.Close()

	p0, err := mp.Get(dbPaths[0])
	if err != nil {
		t.Fatalf("Get(db0): %v", err)
	}
	p1, err := mp.Get(dbPaths[1])
	if err != nil {
		t.Fatalf("Get(db1): %v", err)
	}
	// Touch db0 -> db1 becomes LRU.
	p0Again, err := mp.Get(dbPaths[0])
	if err != nil || p0Again != p0 {
		t.Fatalf("Get(db0) hit failed: same=%v err=%v", p0Again == p0, err)
	}
	// Insert db2 -> evicts and closes p1, retains p0.
	p2, err := mp.Get(dbPaths[2])
	if err != nil {
		t.Fatalf("Get(db2): %v", err)
	}
	if err := p1.WithConn(context.Background(), func(*sqlite3.Conn) error { return nil }); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("expected evicted LRU pool p1 to be closed, got %v", err)
	}
	var cnt int64
	if err := p0.WithConn(context.Background(), func(c *sqlite3.Conn) error {
		var qErr error
		cnt, qErr = QuerySingleInt64(c, `SELECT COUNT(*) FROM items`)
		return qErr
	}); err != nil || cnt != 1 {
		t.Fatalf("MRU p0 should remain usable: cnt=%d err=%v", cnt, err)
	}
	mp.Evict(dbPaths[2])
	if err := p2.WithConn(context.Background(), func(*sqlite3.Conn) error { return nil }); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("expected Evict(db2) to close p2, got %v", err)
	}
	if err := mp.Close(); err != nil {
		t.Fatalf("MultiPool.Close: %v", err)
	}
	if _, err := mp.Get(dbPaths[0]); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("expected ErrPoolClosed after Close, got %v", err)
	}
}
