package adapter

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

func ProbeTableColumns(conn *sqlite3.Conn, table string) map[string]bool {
	cols := make(map[string]bool)
	stmt, _, err := conn.Prepare("PRAGMA table_info(" + table + ")")
	if err != nil {
		return cols
	}
	defer stmt.Close()
	for stmt.Step() {
		cols[stmt.ColumnText(1)] = true
	}
	return cols
}

func QueryStringIDBatch(
	conn *sqlite3.Conn,
	ids []string,
	batchSize int,
	buildSQL func(placeholders string) string,
	onRow func(*sqlite3.Stmt),
) error {
	if len(ids) == 0 {
		return nil
	}
	if batchSize <= 0 {
		batchSize = 200
	}
	for start := 0; start < len(ids); start += batchSize {
		chunk := ids[start:min(start+batchSize, len(ids))]
		var ph strings.Builder
		for i := range chunk {
			if i > 0 {
				ph.WriteByte(',')
			}
			ph.WriteByte('?')
			ph.WriteString(strconv.Itoa(i + 1))
		}
		stmt, _, err := conn.Prepare(buildSQL(ph.String()))
		if err != nil {
			return fmt.Errorf("prepare batch query: %w", err)
		}
		for i, id := range chunk {
			if err := stmt.BindText(i+1, id); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		for stmt.Step() {
			onRow(stmt)
		}
		if err := stmt.Err(); err != nil {
			_ = stmt.Close()
			return err
		}
		if err := stmt.Close(); err != nil {
			return err
		}
	}
	return nil
}
