package store

import (
	"fmt"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

func placeholders(n int) string {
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

func bindNullText(stmt *sqlite3.Stmt, idx int, v *string) {
	if v == nil {
		stmt.BindNull(idx)
		return
	}
	stmt.BindText(idx, *v)
}

func bindNullInt64(stmt *sqlite3.Stmt, idx int, v *int64) {
	if v == nil {
		stmt.BindNull(idx)
		return
	}
	stmt.BindInt64(idx, *v)
}

func bindNullBlob(stmt *sqlite3.Stmt, idx int, v []byte) {
	if v == nil {
		stmt.BindNull(idx)
		return
	}
	stmt.BindBlob(idx, v)
}

func bindBool(stmt *sqlite3.Stmt, idx int, v bool) {
	if v {
		stmt.BindInt64(idx, 1)
	} else {
		stmt.BindInt64(idx, 0)
	}
}

func bindNullBool(stmt *sqlite3.Stmt, idx int, v *bool) {
	if v == nil {
		stmt.BindNull(idx)
		return
	}
	bindBool(stmt, idx, *v)
}

func scanNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	s := stmt.ColumnText(col)
	return &s
}

func scanNullInt64(stmt *sqlite3.Stmt, col int) *int64 {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col)
	return &v
}

func scanNullBool(stmt *sqlite3.Stmt, col int) *bool {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	b := stmt.ColumnInt64(col) != 0
	return &b
}

func scanNullBlob(stmt *sqlite3.Stmt, col int) []byte {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	return stmt.ColumnBlob(col, nil)
}

func scanBool(stmt *sqlite3.Stmt, col int) bool {
	return stmt.ColumnInt64(col) != 0
}

func bindAnyArgs(stmt *sqlite3.Stmt, args []any) error {
	for i, a := range args {
		idx := i + 1
		switch v := a.(type) {
		case nil:
			stmt.BindNull(idx)
		case string:
			stmt.BindText(idx, v)
		case *string:
			bindNullText(stmt, idx, v)
		case int:
			stmt.BindInt64(idx, int64(v))
		case int64:
			stmt.BindInt64(idx, v)
		case *int64:
			bindNullInt64(stmt, idx, v)
		case float64:
			stmt.BindFloat(idx, v)
		case bool:
			bindBool(stmt, idx, v)
		case *bool:
			bindNullBool(stmt, idx, v)
		case []byte:
			bindNullBlob(stmt, idx, v)
		default:
			return fmt.Errorf("%w: unsupported bind type %T at arg %d", ErrInvalidInput, a, idx)
		}
	}
	return nil
}

func querySingleInt64(conn *sqlite3.Conn, q string, args ...any) (int64, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return 0, fmt.Errorf("store: prepare int64 query: %w", err)
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return 0, err
	}
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, ErrNotFound
	}
	return stmt.ColumnInt64(0), nil
}

func execSQL(conn *sqlite3.Conn, q string, args ...any) error {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return fmt.Errorf("store: prepare exec: %w", err)
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return err
	}
	if err := stmt.Exec(); err != nil {
		return fmt.Errorf("store: exec: %w", err)
	}
	return nil
}

func scanSearchDoc(stmt *sqlite3.Stmt, off int) SearchDoc {
	return SearchDoc{
		DocID:                 stmt.ColumnText(off + 0),
		RowVariant:            stmt.ColumnText(off + 1),
		CandidateID:           scanNullText(stmt, off+2),
		SourceRef:             scanNullText(stmt, off+3),
		SourceKind:            scanNullText(stmt, off+4),
		ObjectKind:            scanNullText(stmt, off+5),
		Currentness:           scanNullText(stmt, off+6),
		Lifecycle:             scanNullText(stmt, off+7),
		Epistemic:             scanNullText(stmt, off+8),
		Authority:             scanNullText(stmt, off+9),
		InstructionAuthority:  stmt.ColumnText(off + 10),
		SourceRole:            scanNullText(stmt, off+11),
		ContentTrust:          scanNullText(stmt, off+12),
		CaptureCompleteness:   scanNullText(stmt, off+13),
		TaskID:                scanNullText(stmt, off+14),
		RepositoryID:          scanNullText(stmt, off+15),
		WorktreeID:            scanNullText(stmt, off+16),
		EventTimeUS:           stmt.ColumnInt64(off + 17),
		RecordedAtUS:          stmt.ColumnInt64(off + 18),
		SourceSequence:        stmt.ColumnInt64(off + 19),
		TimeDomain:            stmt.ColumnText(off + 20),
		RetrievalCompleteness: stmt.ColumnText(off + 21),
		SuppressionRefHash:    scanNullText(stmt, off+22),
		Text:                  stmt.ColumnText(off + 23),
		UpdatedSeq:            stmt.ColumnInt64(off + 24),
	}
}

func strPtr(s string) *string { return &s }
func int64Ptr(v int64) *int64 { return &v }
func boolPtr(v bool) *bool    { return &v }
