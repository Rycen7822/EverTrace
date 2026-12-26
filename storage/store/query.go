package store

import (
	"errors"
	"fmt"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

func mapSQLiteErr(err error) error {
	if errors.Is(err, sqlite.ErrNotFound) {
		return ErrNotFound
	}
	if errors.Is(err, sqlite.ErrUnsupportedArg) {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return err
}

func querySingleInt64(conn *sqlite3.Conn, q string, args ...any) (int64, error) {
	v, err := sqlite.QuerySingleInt64(conn, q, args...)
	if err != nil {
		return 0, mapSQLiteErr(err)
	}
	return v, nil
}

func execSQL(conn *sqlite3.Conn, q string, args ...any) error {
	return mapSQLiteErr(sqlite.Exec(conn, q, args...))
}

func queryOne[T any](conn *sqlite3.Conn, q string, scan func(*sqlite3.Stmt) (T, error), args ...any) (T, error) {
	v, err := sqlite.QueryOne(conn, q, scan, args...)
	if err != nil {
		var zero T
		return zero, mapSQLiteErr(err)
	}
	return v, nil
}

func queryAll[T any](conn *sqlite3.Conn, q string, scan func(*sqlite3.Stmt) (T, error), args ...any) ([]T, error) {
	out, err := sqlite.QueryAll(conn, q, scan, args...)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	return out, nil
}

func queryPage[T any](conn *sqlite3.Conn, q string, limit int, scan func(*sqlite3.Stmt) (T, error), args ...any) ([]T, bool, error) {
	out, hasMore, err := sqlite.QueryPage(conn, q, limit, scan, args...)
	if err != nil {
		return nil, false, mapSQLiteErr(err)
	}
	return out, hasMore, nil
}

func forEachRow(conn *sqlite3.Conn, q string, fn func(*sqlite3.Stmt) error, args ...any) error {
	return mapSQLiteErr(sqlite.ForEach(conn, q, fn, args...))
}
