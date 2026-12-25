package sqliteutil

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

var (
	// ErrNotFound is returned by single-row query helpers when no row matches.
	ErrNotFound = errors.New("sqliteutil: row not found")
	// ErrUnsupportedArg is returned by BindArgs for unsupported Go parameter types.
	ErrUnsupportedArg = errors.New("sqliteutil: unsupported bind argument type")
)

// Placeholders returns n comma-separated SQLite positional placeholders ("?,?,...").
func Placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n*2 - 1)
	b.WriteByte('?')
	for i := 1; i < n; i++ {
		b.WriteString(",?")
	}
	return b.String()
}

// Nullable & boolean 1-based positional bind helpers.
func BindNullText(s *sqlite3.Stmt, i int, v *string) {
	if v == nil {
		s.BindNull(i)
	} else {
		s.BindText(i, *v)
	}
}
func BindNullInt64(s *sqlite3.Stmt, i int, v *int64) {
	if v == nil {
		s.BindNull(i)
	} else {
		s.BindInt64(i, *v)
	}
}
func BindNullBlob(s *sqlite3.Stmt, i int, v []byte) {
	if v == nil {
		s.BindNull(i)
	} else {
		s.BindBlob(i, v)
	}
}
func BindBool(s *sqlite3.Stmt, i int, v bool) {
	if v {
		s.BindInt64(i, 1)
	} else {
		s.BindInt64(i, 0)
	}
}
func BindNullBool(s *sqlite3.Stmt, i int, v *bool) {
	if v == nil {
		s.BindNull(i)
	} else {
		BindBool(s, i, *v)
	}
}

// BindArgs binds positional arguments (1-based) to stmt.
func BindArgs(stmt *sqlite3.Stmt, args ...any) error {
	for i, a := range args {
		idx := i + 1
		switch v := a.(type) {
		case nil:
			stmt.BindNull(idx)
		case string:
			stmt.BindText(idx, v)
		case *string:
			BindNullText(stmt, idx, v)
		case int:
			stmt.BindInt64(idx, int64(v))
		case int64:
			stmt.BindInt64(idx, v)
		case *int64:
			BindNullInt64(stmt, idx, v)
		case float64:
			stmt.BindFloat(idx, v)
		case bool:
			BindBool(stmt, idx, v)
		case *bool:
			BindNullBool(stmt, idx, v)
		case []byte:
			BindNullBlob(stmt, idx, v)
		default:
			return fmt.Errorf("%w: %T at arg %d", ErrUnsupportedArg, a, idx)
		}
	}
	return nil
}

// Nullable & boolean 0-based column scan helpers.
func ScanNullText(s *sqlite3.Stmt, col int) *string {
	if s.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := s.ColumnText(col)
	return &v
}
func ScanNullInt64(s *sqlite3.Stmt, col int) *int64 {
	if s.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := s.ColumnInt64(col)
	return &v
}
func ScanNullBool(s *sqlite3.Stmt, col int) *bool {
	if s.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := s.ColumnInt64(col) != 0
	return &v
}
func ScanNullBlob(s *sqlite3.Stmt, col int) []byte {
	if s.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	return s.ColumnBlob(col, nil)
}
func ScanBool(s *sqlite3.Stmt, col int) bool { return s.ColumnInt64(col) != 0 }

func prepareBound(conn *sqlite3.Conn, query string, args ...any) (*sqlite3.Stmt, error) {
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	if err := BindArgs(stmt, args...); err != nil {
		stmt.Close()
		return nil, err
	}
	return stmt, nil
}

// Exec prepares query, binds args, and executes it to completion.
func Exec(conn *sqlite3.Conn, query string, args ...any) error {
	stmt, err := prepareBound(conn, query, args...)
	if err != nil {
		return err
	}
	defer stmt.Close()
	return stmt.Exec()
}

// QuerySingleInt64 executes query and scans column 0 of the first row as int64.
func QuerySingleInt64(conn *sqlite3.Conn, query string, args ...any) (int64, error) {
	return QueryOne(conn, query, func(stmt *sqlite3.Stmt) (int64, error) {
		return stmt.ColumnInt64(0), nil
	}, args...)
}

// QueryOne executes query and scans the first row, returning ErrNotFound when empty.
func QueryOne[T any](conn *sqlite3.Conn, query string, scan func(*sqlite3.Stmt) (T, error), args ...any) (T, error) {
	var zero T
	stmt, err := prepareBound(conn, query, args...)
	if err != nil {
		return zero, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return zero, err
		}
		return zero, ErrNotFound
	}
	return scan(stmt)
}

// ForEach prepares query, binds args, and invokes fn for every returned row.
func ForEach(conn *sqlite3.Conn, query string, fn func(*sqlite3.Stmt) error, args ...any) error {
	stmt, err := prepareBound(conn, query, args...)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for stmt.Step() {
		if err := fn(stmt); err != nil {
			return err
		}
	}
	return stmt.Err()
}

// QueryAll executes query and scans every returned row using scan.
func QueryAll[T any](conn *sqlite3.Conn, query string, scan func(*sqlite3.Stmt) (T, error), args ...any) ([]T, error) {
	out := make([]T, 0)
	err := ForEach(conn, query, func(stmt *sqlite3.Stmt) error {
		item, err := scan(stmt)
		if err != nil {
			return err
		}
		out = append(out, item)
		return nil
	}, args...)
	return out, err
}

// QueryPage executes a `LIMIT (limit+1)` query, returning at most limit scanned
// items and hasMore=true when an extra row was present.
func QueryPage[T any](conn *sqlite3.Conn, query string, limit int, scan func(*sqlite3.Stmt) (T, error), args ...any) ([]T, bool, error) {
	out := make([]T, 0)
	hasMore := false
	err := ForEach(conn, query, func(stmt *sqlite3.Stmt) error {
		if limit > 0 && len(out) >= limit {
			hasMore = true
			return nil
		}
		item, err := scan(stmt)
		if err != nil {
			return err
		}
		out = append(out, item)
		return nil
	}, args...)
	return out, hasMore, err
}
