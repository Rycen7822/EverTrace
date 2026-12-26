package smoke_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
	"golang.org/x/sys/unix"
)

func createPrivateDBFile(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("create db file %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close db file %s: %v", path, err)
	}
}

func TestSQLiteFTS5CJK(t *testing.T) {
	conn, err := sqlite3.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory db: %v", err)
	}
	defer conn.Close()

	if err := fts5.Register(conn); err != nil {
		t.Fatalf("register fts5 extension: %v", err)
	}
	if err := conn.Exec(`CREATE VIRTUAL TABLE search_fts USING fts5(text_fts, tokenize='unicode61');`); err != nil {
		t.Fatalf("create fts5 table: %v", err)
	}

	docs := []struct {
		id   int64
		text string
	}{
		{1, "中 文 中文 记 忆 记忆 检 索 检索 memory recall engine"},
		{2, "开 发 开发 纪 律 纪律 pure go static binary"},
	}
	for _, d := range docs {
		stmt, _, err := conn.Prepare(`INSERT INTO search_fts(rowid, text_fts) VALUES (?, ?)`)
		if err != nil {
			t.Fatalf("prepare insert: %v", err)
		}
		stmt.BindInt64(1, d.id)
		stmt.BindText(2, d.text)
		if err := stmt.Exec(); err != nil {
			stmt.Close()
			t.Fatalf("insert doc %d: %v", d.id, err)
		}
		stmt.Close()
	}

	stmt, _, err := conn.Prepare(`SELECT rowid, bm25(search_fts) FROM search_fts WHERE search_fts MATCH ? ORDER BY bm25(search_fts) ASC`)
	if err != nil {
		t.Fatalf("prepare query: %v", err)
	}
	defer stmt.Close()
	stmt.BindText(1, "记忆 检索")

	var gotIDs []int64
	for stmt.Step() {
		id := stmt.ColumnInt64(0)
		score := stmt.ColumnFloat(1)
		if math.IsNaN(score) || math.IsInf(score, 0) {
			t.Fatalf("non-finite bm25 score: %v", score)
		}
		gotIDs = append(gotIDs, id)
	}
	if err := stmt.Err(); err != nil {
		t.Fatalf("fts5 query err: %v", err)
	}
	if len(gotIDs) != 1 || gotIDs[0] != 1 {
		t.Fatalf("expected [1], got %v", gotIDs)
	}
}

func TestSQLiteWALFullAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "evertrace.sqlite")
	createPrivateDBFile(t, dbPath)

	writer, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	defer writer.Close()

	if err := writer.Exec(`
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = FULL;
		PRAGMA foreign_keys = ON;
		PRAGMA busy_timeout = 0;
	`); err != nil {
		t.Fatalf("configure pragmas: %v", err)
	}

	// Verify journal_mode == wal
	stmt, _, err := writer.Prepare(`PRAGMA journal_mode;`)
	if err != nil {
		t.Fatalf("prepare journal_mode: %v", err)
	}
	if !stmt.Step() {
		stmt.Close()
		t.Fatalf("journal_mode returned no rows")
	}
	if mode := strings.ToLower(stmt.ColumnText(0)); mode != "wal" {
		stmt.Close()
		t.Fatalf("expected journal_mode=wal, got %q", mode)
	}
	stmt.Close()

	// Verify synchronous == FULL (2)
	stmt, _, err = writer.Prepare(`PRAGMA synchronous;`)
	if err != nil {
		t.Fatalf("prepare synchronous: %v", err)
	}
	if !stmt.Step() {
		stmt.Close()
		t.Fatalf("synchronous returned no rows")
	}
	if syncVal := stmt.ColumnInt64(0); syncVal != 2 {
		stmt.Close()
		t.Fatalf("expected synchronous=2 (FULL), got %d", syncVal)
	}
	stmt.Close()

	if err := writer.Exec(`
		CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);
		BEGIN IMMEDIATE;
		INSERT INTO items(id, val) VALUES (1, 'alpha'), (2, 'beta');
		COMMIT;
	`); err != nil {
		t.Fatalf("seed rows: %v", err)
	}

	// Concurrent read-only connection sees committed data while writer holds an open write txn.
	reader, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	if err := reader.Exec(`PRAGMA query_only = ON; PRAGMA busy_timeout = 2000;`); err != nil {
		reader.Close()
		t.Fatalf("reader pragmas: %v", err)
	}

	if err := writer.Exec(`BEGIN IMMEDIATE; INSERT INTO items(id, val) VALUES (3, 'gamma');`); err != nil {
		reader.Close()
		t.Fatalf("begin concurrent write: %v", err)
	}

	rStmt, _, err := reader.Prepare(`SELECT COUNT(*) FROM items`)
	if err != nil {
		reader.Close()
		t.Fatalf("reader prepare: %v", err)
	}
	if !rStmt.Step() || rStmt.ColumnInt64(0) != 2 {
		got := int64(-1)
		if rStmt.ColumnCount() > 0 {
			got = rStmt.ColumnInt64(0)
		}
		rStmt.Close()
		reader.Close()
		t.Fatalf("expected reader snapshot count=2 during uncommitted write, got %d", got)
	}
	rStmt.Close()

	if err := writer.Exec(`COMMIT;`); err != nil {
		reader.Close()
		t.Fatalf("commit concurrent write: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close reader: %v", err)
	}

	// Quiesced TRUNCATE checkpoint via both WALCheckpoint API and PRAGMA must report busy == 0.
	if _, _, err := writer.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		t.Fatalf("WALCheckpoint(TRUNCATE): %v", err)
	}
	cStmt, _, err := writer.Prepare(`PRAGMA wal_checkpoint(TRUNCATE);`)
	if err != nil {
		t.Fatalf("prepare wal_checkpoint: %v", err)
	}
	defer cStmt.Close()
	if !cStmt.Step() {
		t.Fatalf("wal_checkpoint returned no row")
	}
	if busy := cStmt.ColumnInt64(0); busy != 0 {
		t.Fatalf("expected wal_checkpoint busy=0, got %d", busy)
	}
}

func TestSQLiteOpenNoFollowRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.sqlite")
	linkPath := filepath.Join(dir, "link.sqlite")
	createPrivateDBFile(t, realPath)

	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	if conn, err := sqlite3.OpenFlags(linkPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW); err == nil {
		conn.Close()
		t.Fatalf("expected OPEN_READONLY|OPEN_NOFOLLOW to reject symlink")
	}
	if conn, err := sqlite3.OpenFlags(linkPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW); err == nil {
		conn.Close()
		t.Fatalf("expected OPEN_READWRITE|OPEN_NOFOLLOW to reject symlink")
	}
}

func TestSQLiteInterruptProgressHandler(t *testing.T) {
	conn, err := sqlite3.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory db: %v", err)
	}
	defer conn.Close()

	// ncruces/go-sqlite3 v0.39 wires sqlite3_progress_handler(handle, 1000) to Conn.SetInterrupt(ctx).
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	oldCtx := conn.SetInterrupt(ctx)
	defer conn.SetInterrupt(oldCtx)

	start := time.Now()
	stmt, _, err := conn.Prepare(`WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT sum(x) FROM cnt`)
	if err != nil {
		t.Fatalf("prepare recursive cte: %v", err)
	}
	defer stmt.Close()

	for stmt.Step() {
	}
	err = stmt.Err()
	elapsed := time.Since(start)
	if !errors.Is(err, sqlite3.INTERRUPT) {
		t.Fatalf("expected sqlite3.INTERRUPT from progress handler, got %v (elapsed %v)", err, elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("interrupt took too long: %v", elapsed)
	}

	// Resetting interrupt restores normal query execution on the same connection.
	conn.SetInterrupt(context.Background())
	okStmt, _, err := conn.Prepare(`SELECT 42`)
	if err != nil {
		t.Fatalf("prepare post-interrupt query: %v", err)
	}
	defer okStmt.Close()
	if !okStmt.Step() || okStmt.ColumnInt64(0) != 42 {
		t.Fatalf("expected 42 after resetting interrupt")
	}
}

func TestSQLiteImmutableNoSidecars(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.sqlite")
	bakPath := filepath.Join(dir, "backup.sqlite")
	createPrivateDBFile(t, srcPath)

	w, err := sqlite3.OpenFlags(srcPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	if err := w.Exec(`
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = FULL;
		CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
		INSERT INTO kv(k, v) VALUES ('hello', 'world');
	`); err != nil {
		w.Close()
		t.Fatalf("populate src: %v", err)
	}
	if _, _, err := w.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		w.Close()
		t.Fatalf("checkpoint src: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close src: %v", err)
	}

	raw, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read src: %v", err)
	}
	if err := os.WriteFile(bakPath, raw, 0o600); err != nil {
		t.Fatalf("write backup: %v", err)
	}

	uri := (&url.URL{Scheme: "file", Path: bakPath, RawQuery: "immutable=1"}).String()
	ro, err := sqlite3.OpenFlags(uri, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open immutable backup: %v", err)
	}
	stmt, _, err := ro.Prepare(`SELECT v FROM kv WHERE k = 'hello'`)
	if err != nil {
		ro.Close()
		t.Fatalf("prepare immutable select: %v", err)
	}
	if !stmt.Step() || stmt.ColumnText(0) != "world" {
		stmt.Close()
		ro.Close()
		t.Fatalf("unexpected immutable backup query result")
	}
	stmt.Close()

	if err := ro.Exec(`INSERT INTO kv(k, v) VALUES ('bad', 'write')`); err == nil {
		ro.Close()
		t.Fatalf("expected write to immutable DB to fail")
	}
	if err := ro.Close(); err != nil {
		t.Fatalf("close immutable backup: %v", err)
	}

	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(bakPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("immutable open created unexpected sidecar %s%s (err=%v)", bakPath, suffix, err)
		}
	}
}

func TestTOMLStrictAndUnstableSpans(t *testing.T) {
	type cfg struct {
		ConfigVersion int `toml:"config_version"`
		LLM           struct {
			DailyCallBudget uint32 `toml:"daily_call_budget"`
		} `toml:"llm"`
	}

	valid := []byte("config_version = 1\n\n[llm]\ndaily_call_budget = 4294967295\n")
	var got cfg
	dec := toml.NewDecoder(bytes.NewReader(valid))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("decode valid toml: %v", err)
	}
	if got.ConfigVersion != 1 || got.LLM.DailyCallBudget != math.MaxUint32 {
		t.Fatalf("unexpected decoded config: %+v", got)
	}

	invalid := []byte("config_version = 1\nunknown_field = true\n")
	var bad cfg
	dec2 := toml.NewDecoder(bytes.NewReader(invalid))
	dec2.DisallowUnknownFields()
	if err := dec2.Decode(&bad); err == nil {
		t.Fatalf("expected DisallowUnknownFields to reject unknown_field")
	}

	var p unstable.Parser
	p.KeepComments = true
	p.Reset(valid)
	var seenKeys []string
	for p.NextExpression() {
		expr := p.Expression()
		switch expr.Kind {
		case unstable.KeyValue, unstable.Table:
			it := expr.Key()
			if !it.Next() {
				t.Fatalf("expected key node for %s", expr.Kind)
			}
			kNode := it.Node()
			r := p.Range(kNode.Data)
			if r.Length == 0 || string(valid[r.Offset:r.Offset+r.Length]) != string(kNode.Data) {
				t.Fatalf("invalid byte span for key %q: range=%+v", kNode.Data, r)
			}
			seenKeys = append(seenKeys, string(kNode.Data))
		}
	}
	if err := p.Error(); err != nil {
		t.Fatalf("unstable parser error: %v", err)
	}
	if len(seenKeys) != 3 || seenKeys[0] != "config_version" || seenKeys[1] != "llm" || seenKeys[2] != "daily_call_budget" {
		t.Fatalf("unexpected parsed TOML keys: %v", seenKeys)
	}
}

func TestZstdRawDictionary(t *testing.T) {
	rawDict := []byte(
		`{"schema_version":1,"kind":"atom_revision","epistemic":"supported","scope":"repository","evidence_refs":[`,
	)
	payload := []byte(
		`{"schema_version":1,"kind":"atom_revision","epistemic":"supported",` +
			`"scope":"repository","evidence_refs":["obs:abc"],"text":"中文记忆"}`,
	)

	enc, err := zstd.NewWriter(nil, zstd.WithEncoderDictRaw(0, rawDict))
	if err != nil {
		t.Fatalf("new zstd dict encoder: %v", err)
	}
	defer enc.Close()

	compressed := enc.EncodeAll(payload, nil)

	dec, err := zstd.NewReader(nil, zstd.WithDecoderDictRaw(0, rawDict))
	if err != nil {
		t.Fatalf("new zstd dict decoder: %v", err)
	}
	defer dec.Close()

	plain, err := dec.DecodeAll(compressed, nil)
	if err != nil {
		t.Fatalf("decode with raw dict: %v", err)
	}
	if !bytes.Equal(plain, payload) {
		t.Fatalf("zstd raw dict round-trip mismatch: got %q", plain)
	}
}

func TestUUIDv7Monotonic(t *testing.T) {
	var prev string
	for i := range 64 {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatalf("uuid.NewV7[%d]: %v", i, err)
		}
		if id.Version() != 7 {
			t.Fatalf("expected version 7, got %d", id.Version())
		}
		if id.Variant() != uuid.RFC4122 {
			t.Fatalf("expected RFC4122 variant, got %v", id.Variant())
		}
		s := id.String()
		if len(s) != 36 || s != strings.ToLower(s) {
			t.Fatalf("unexpected uuid format: %q", s)
		}
		if prev != "" && s <= prev {
			t.Fatalf("uuid v7 not strictly monotonic: %q <= %q", s, prev)
		}
		prev = s
	}
}

func TestUnixConfinementSyscalls(t *testing.T) {
	dir := t.TempDir()
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open dirfd: %v", err)
	}
	defer unix.Close(dirFD)

	filePath := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(filePath, []byte("evertrace"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := os.Symlink(filePath, filepath.Join(dir, "sym.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// Openat + O_NOFOLLOW rejects symlink with ELOOP.
	if fd, err := unix.Openat(dirFD, "sym.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
		unix.Close(fd)
		t.Fatalf("expected ELOOP on symlink")
	} else if !errors.Is(err, unix.ELOOP) {
		t.Fatalf("expected ELOOP, got %v", err)
	}

	// Openat + Fstat + Fstatat + Pread identity stability.
	fd, err := unix.Openat(dirFD, "a.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("openat a.txt: %v", err)
	}
	defer unix.Close(fd)

	var stFD, stAt unix.Stat_t
	if err := unix.Fstat(fd, &stFD); err != nil {
		t.Fatalf("fstat: %v", err)
	}
	if err := unix.Fstatat(dirFD, "a.txt", &stAt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatalf("fstatat: %v", err)
	}
	if stFD.Dev != stAt.Dev || stFD.Ino != stAt.Ino || stFD.Uid != uint32(os.Getuid()) {
		t.Fatalf("stat identity mismatch: fd=(%d,%d,%d) at=(%d,%d,%d)",
			stFD.Dev, stFD.Ino, stFD.Uid, stAt.Dev, stAt.Ino, stAt.Uid)
	}
	buf := make([]byte, 9)
	n, err := unix.Pread(fd, buf, 0)
	if err != nil || string(buf[:n]) != "evertrace" {
		t.Fatalf("pread failed: n=%d buf=%q err=%v", n, buf[:n], err)
	}

	// Renameat2(RENAME_NOREPLACE) succeeds on new target and returns EEXIST on existing target.
	if err := os.WriteFile(filepath.Join(dir, "dst.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatalf("write dst.txt: %v", err)
	}
	if err := unix.Renameat2(dirFD, "a.txt", dirFD, "dst.txt", unix.RENAME_NOREPLACE); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("expected EEXIST from RENAME_NOREPLACE, got %v", err)
	}
	if err := unix.Renameat2(dirFD, "a.txt", dirFD, "moved.txt", unix.RENAME_NOREPLACE); err != nil {
		t.Fatalf("renameat2 RENAME_NOREPLACE to fresh name: %v", err)
	}

	// Flock mutual exclusion across two independent open file descriptions.
	lockPath := filepath.Join(dir, "writer.lock")
	fd1, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatalf("open lock fd1: %v", err)
	}
	defer unix.Close(fd1)
	fd2, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatalf("open lock fd2: %v", err)
	}
	defer unix.Close(fd2)

	if err := unix.Flock(fd1, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("flock fd1: %v", err)
	}
	if err := unix.Flock(fd2, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("expected EWOULDBLOCK on second flock, got %v", err)
	}

	// Unix-domain socket SO_PEERCRED.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	ucred, err := unix.GetsockoptUcred(fds[0], unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		t.Fatalf("SO_PEERCRED: %v", err)
	}
	if int(ucred.Pid) != os.Getpid() || int(ucred.Uid) != os.Getuid() {
		t.Fatalf("unexpected SO_PEERCRED: pid=%d uid=%d", ucred.Pid, ucred.Uid)
	}
}
