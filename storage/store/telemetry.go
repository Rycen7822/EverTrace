package store

import (
	"strings"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

type ProcedureUsageSummary struct {
	PublicationState *string
}

func LoadProcedureUsageSummaries(r Reader, revIDs []string) (map[string]*ProcedureUsageSummary, error) {
	out := make(map[string]*ProcedureUsageSummary)
	unique := dedupSortedNonEmpty(revIDs)
	if r == nil || r.Conn() == nil || len(unique) == 0 {
		return out, nil
	}
	conn := r.Conn()
	for _, revID := range unique {
		out[revID] = &ProcedureUsageSummary{}
	}

	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT revision_id, publication_state FROM procedures WHERE revision_id IN (` +
			placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			revID := stmt.ColumnText(0)
			if ps := strings.TrimSpace(stmt.ColumnText(1)); ps != "" {
				out[revID].PublicationState = &ps
			}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}

	var missingPub []string
	for _, revID := range unique {
		if out[revID].PublicationState == nil {
			missingPub = append(missingPub, revID)
		}
	}
	for start := 0; start < len(missingPub); start += scopeBatchSize {
		chunk := missingPub[start:min(start+scopeBatchSize, len(missingPub))]
		q := `SELECT procedure_revision_id, to_state FROM procedure_state_events
			WHERE procedure_revision_id IN (` + placeholders(len(chunk)) + `) AND is_current = 1
			ORDER BY updated_seq DESC`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			revID := stmt.ColumnText(0)
			if out[revID].PublicationState != nil {
				return nil
			}
			if ps := strings.TrimSpace(stmt.ColumnText(1)); ps != "" {
				out[revID].PublicationState = &ps
			}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}

	return out, nil
}
