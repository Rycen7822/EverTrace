package store

import (
	"errors"
	"fmt"

	"evertrace/internal/sqliteutil"
	"github.com/ncruces/go-sqlite3"
)

func placeholders(n int) string                      { return sqliteutil.Placeholders(n) }
func bindNullText(s *sqlite3.Stmt, i int, v *string) { sqliteutil.BindNullText(s, i, v) }
func scanNullText(s *sqlite3.Stmt, c int) *string    { return sqliteutil.ScanNullText(s, c) }
func scanNullInt64(s *sqlite3.Stmt, c int) *int64    { return sqliteutil.ScanNullInt64(s, c) }
func scanNullBool(s *sqlite3.Stmt, c int) *bool      { return sqliteutil.ScanNullBool(s, c) }
func scanNullBlob(s *sqlite3.Stmt, c int) []byte     { return sqliteutil.ScanNullBlob(s, c) }
func scanBool(s *sqlite3.Stmt, c int) bool           { return sqliteutil.ScanBool(s, c) }

func mapSQLiteErr(err error) error {
	if errors.Is(err, sqliteutil.ErrNotFound) {
		return ErrNotFound
	}
	if errors.Is(err, sqliteutil.ErrUnsupportedArg) {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return err
}

func bindAnyArgs(stmt *sqlite3.Stmt, args []any) error {
	if err := sqliteutil.BindArgs(stmt, args...); err != nil {
		return mapSQLiteErr(err)
	}
	return nil
}

func querySingleInt64(conn *sqlite3.Conn, q string, args ...any) (int64, error) {
	v, err := sqliteutil.QuerySingleInt64(conn, q, args...)
	if err != nil {
		if errors.Is(err, sqliteutil.ErrNotFound) {
			return 0, ErrNotFound
		}
		if errors.Is(err, sqliteutil.ErrUnsupportedArg) {
			return 0, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return 0, fmt.Errorf("store: query int64: %w", err)
	}
	return v, nil
}

func execSQL(conn *sqlite3.Conn, q string, args ...any) error {
	if err := sqliteutil.Exec(conn, q, args...); err != nil {
		if errors.Is(err, sqliteutil.ErrUnsupportedArg) {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return fmt.Errorf("store: exec: %w", err)
	}
	return nil
}

func queryOne[T any](conn *sqlite3.Conn, q string, scan func(*sqlite3.Stmt) (T, error), args ...any) (T, error) {
	v, err := sqliteutil.QueryOne(conn, q, scan, args...)
	if err != nil {
		var zero T
		return zero, mapSQLiteErr(err)
	}
	return v, nil
}

func queryAll[T any](conn *sqlite3.Conn, q string, scan func(*sqlite3.Stmt) (T, error), args ...any) ([]T, error) {
	out, err := sqliteutil.QueryAll(conn, q, scan, args...)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func queryPage[T any](
	conn *sqlite3.Conn,
	q string,
	limit int,
	scan func(*sqlite3.Stmt) (T, error),
	args ...any,
) ([]T, bool, error) {
	out, hasMore, err := sqliteutil.QueryPage(conn, q, limit, scan, args...)
	if err != nil {
		return nil, false, mapSQLiteErr(err)
	}
	return out, hasMore, nil
}

func forEachRow(conn *sqlite3.Conn, q string, fn func(*sqlite3.Stmt) error, args ...any) error {
	if err := sqliteutil.ForEach(conn, q, fn, args...); err != nil {
		return mapSQLiteErr(err)
	}
	return nil
}

// ScanSearchDoc scans the 25 standard columns of a search_docs row starting at off.
func ScanSearchDoc(stmt *sqlite3.Stmt, off int) SearchDoc {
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

func scanSearchDoc(stmt *sqlite3.Stmt, off int) SearchDoc { return ScanSearchDoc(stmt, off) }
