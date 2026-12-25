package sqliteutil

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ncruces/go-sqlite3"
)

func TestPlaceholders(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{
		{-1, ""},
		{0, ""},
		{1, "?"},
		{3, "?,?,?"},
	}
	for _, tc := range cases {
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

	if err := Exec(conn, `
		CREATE TABLE rows_t (
			id INTEGER PRIMARY KEY,
			txt TEXT,
			num INTEGER,
			flag INTEGER,
			raw BLOB,
			score REAL NOT NULL
		)
	`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	s := "hello"
	n64 := int64(42)
	bTrue := true
	blob := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	if err := Exec(conn,
		`INSERT INTO rows_t (id, txt, num, flag, raw, score) VALUES (?, ?, ?, ?, ?, ?)`,
		1, &s, &n64, &bTrue, blob, 1.5,
	); err != nil {
		t.Fatalf("insert row 1: %v", err)
	}
	if err := Exec(conn,
		`INSERT INTO rows_t (id, txt, num, flag, raw, score) VALUES (?, ?, ?, ?, ?, ?)`,
		2, (*string)(nil), (*int64)(nil), (*bool)(nil), ([]byte)(nil), 2.5,
	); err != nil {
		t.Fatalf("insert row 2: %v", err)
	}
	if err := Exec(conn,
		`INSERT INTO rows_t (id, txt, num, flag, raw, score) VALUES (?, ?, ?, ?, ?, ?)`,
		3, "third", int64(99), false, nil, 3.5,
	); err != nil {
		t.Fatalf("insert row 3: %v", err)
	}

	// Unsupported argument type returns ErrUnsupportedArg.
	if err := Exec(conn, `SELECT ?`, struct{}{}); !errors.Is(err, ErrUnsupportedArg) {
		t.Fatalf("expected ErrUnsupportedArg, got %v", err)
	}

	// QuerySingleInt64 found and not-found.
	cnt, err := QuerySingleInt64(conn, `SELECT COUNT(*) FROM rows_t`)
	if err != nil || cnt != 3 {
		t.Fatalf("QuerySingleInt64 count=(%d, %v), want (3, nil)", cnt, err)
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
		return rec{
			id:   stmt.ColumnInt64(0),
			txt:  ScanNullText(stmt, 1),
			num:  ScanNullInt64(stmt, 2),
			flag: ScanNullBool(stmt, 3),
			raw:  ScanNullBlob(stmt, 4),
		}, nil
	}

	r1, err := QueryOne(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id = ?`, scanRec, 1)
	if err != nil {
		t.Fatalf("QueryOne row 1: %v", err)
	}
	if r1.txt == nil || *r1.txt != "hello" || r1.num == nil || *r1.num != 42 ||
		r1.flag == nil || !*r1.flag || !bytes.Equal(r1.raw, blob) {
		t.Fatalf("unexpected row 1: %+v", r1)
	}

	r2, err := QueryOne(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id = ?`, scanRec, 2)
	if err != nil {
		t.Fatalf("QueryOne row 2: %v", err)
	}
	if r2.txt != nil || r2.num != nil || r2.flag != nil || r2.raw != nil {
		t.Fatalf("expected all-nil optionals on row 2, got %+v", r2)
	}

	if _, err := QueryOne(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id = ?`, scanRec, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from QueryOne, got %v", err)
	}

	// QueryAll + QueryPage.
	all, err := QueryAll(conn, `SELECT id, txt, num, flag, raw FROM rows_t ORDER BY id ASC`, scanRec)
	if err != nil || len(all) != 3 {
		t.Fatalf("QueryAll: len=%d err=%v", len(all), err)
	}

	page, hasMore, err := QueryPage(conn, `SELECT id, txt, num, flag, raw FROM rows_t ORDER BY id ASC LIMIT ?`, 2, scanRec, 3)
	if err != nil || len(page) != 2 || !hasMore || page[0].id != 1 || page[1].id != 2 {
		t.Fatalf("QueryPage(2): len=%d hasMore=%v err=%v", len(page), hasMore, err)
	}
	pageEnd, hasMoreEnd, err := QueryPage(conn, `SELECT id, txt, num, flag, raw FROM rows_t WHERE id >= ? ORDER BY id ASC LIMIT ?`, 2, scanRec, 2, 3)
	if err != nil || len(pageEnd) != 2 || hasMoreEnd {
		t.Fatalf("QueryPage(end): len=%d hasMore=%v err=%v", len(pageEnd), hasMoreEnd, err)
	}

	// ForEach early error propagation.
	stopErr := errors.New("stop early")
	seen := 0
	err = ForEach(conn, `SELECT id FROM rows_t ORDER BY id ASC`, func(stmt *sqlite3.Stmt) error {
		seen++
		return stopErr
	})
	if !errors.Is(err, stopErr) || seen != 1 {
		t.Fatalf("ForEach stop: seen=%d err=%v", seen, err)
	}
}
