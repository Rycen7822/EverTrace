package sqlite

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ncruces/go-sqlite3"
)

func TestPlaceholders(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{{-1, ""}, {0, ""}, {1, "?"}, {3, "?,?,?"}} {
		if got := Placeholders(tc.n); got != tc.want {
			t.Fatalf("Placeholders(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

func TestBindScanExecAndGenericQueries(t *testing.T) {
	conn, err := sqlite3.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory db: %v", err)
	}
	defer conn.Close()

	if err := Exec(conn, `CREATE TABLE rows_t (id INTEGER PRIMARY KEY, txt TEXT, num INTEGER, flag INTEGER, raw BLOB, score REAL NOT NULL)`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	s, n64, bTrue, blob := "hello", int64(42), true, []byte{0xDE, 0xAD, 0xBE, 0xEF}
	const ins = `INSERT INTO rows_t (id, txt, num, flag, raw, score) VALUES (?, ?, ?, ?, ?, ?)`
	for i, args := range [][]any{
		{1, &s, &n64, &bTrue, blob, 1.5},
		{2, (*string)(nil), (*int64)(nil), (*bool)(nil), ([]byte)(nil), 2.5},
		{3, "third", int64(99), false, nil, 3.5},
	} {
		if err := Exec(conn, ins, args...); err != nil {
			t.Fatalf("insert row %d: %v", i+1, err)
		}
	}
	if err := Exec(conn, `SELECT ?`, struct{}{}); !errors.Is(err, ErrUnsupportedArg) {
		t.Fatalf("expected ErrUnsupportedArg, got %v", err)
	}

	if cnt, err := QuerySingleInt64(conn, `SELECT COUNT(*) FROM rows_t`); err != nil || cnt != 3 {
		t.Fatalf("QuerySingleInt64 count=(%d, %v), want 3", cnt, err)
	}
	if _, err := QuerySingleInt64(conn, `SELECT id FROM rows_t WHERE id = ?`, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	type rec struct {
		id   int64
		txt  *string
		num  *int64
		flag *bool
		raw  []byte
	}
	scanRec := func(stmt *sqlite3.Stmt) (rec, error) {
		return rec{stmt.ColumnInt64(0), ScanNullText(stmt, 1), ScanNullInt64(stmt, 2), ScanNullBool(stmt, 3), ScanNullBlob(stmt, 4)}, nil
	}

	r1, err := QueryOne(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id = ?`, scanRec, 1)
	if err != nil || r1.txt == nil || *r1.txt != "hello" || r1.num == nil || *r1.num != 42 ||
		r1.flag == nil || !*r1.flag || !bytes.Equal(r1.raw, blob) {
		t.Fatalf("row 1 = (%+v, %v)", r1, err)
	}
	r2, err := QueryOne(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id = ?`, scanRec, 2)
	if err != nil || r2.txt != nil || r2.num != nil || r2.flag != nil || r2.raw != nil {
		t.Fatalf("row 2 = (%+v, %v)", r2, err)
	}
	if _, err := QueryOne(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id = ?`, scanRec, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from QueryOne, got %v", err)
	}

	if all, err := QueryAll(conn, `SELECT id, txt, num, flag, raw FROM rows_t ORDER BY id ASC`, scanRec); err != nil || len(all) != 3 {
		t.Fatalf("QueryAll: len=%d err=%v", len(all), err)
	}
	if page, more, err := QueryPage(conn, `SELECT id, txt, num, flag, raw FROM rows_t ORDER BY id ASC LIMIT ?`, 2, scanRec, 3); err != nil || len(page) != 2 || !more || page[0].id != 1 || page[1].id != 2 {
		t.Fatalf("QueryPage(2): len=%d more=%v err=%v", len(page), more, err)
	}
	if page, more, err := QueryPage(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id >= ? ORDER BY id ASC LIMIT ?`, 2, scanRec, 2, 3); err != nil || len(page) != 2 || more {
		t.Fatalf("QueryPage(end): len=%d more=%v err=%v", len(page), more, err)
	}

	stopErr := errors.New("stop early")
	seen := 0
	if err := ForEach(conn, `SELECT id FROM rows_t ORDER BY id ASC`, func(*sqlite3.Stmt) error { seen++; return stopErr }); !errors.Is(err, stopErr) || seen != 1 {
		t.Fatalf("ForEach stop: seen=%d err=%v", seen, err)
	}
}
