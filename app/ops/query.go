package ops

import (
	"errors"
	"math"
	"unicode"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

func govForEachRow(conn *sqlite3.Conn, query string, fn func(*sqlite3.Stmt) error, args ...any) error {
	return sqlite.ForEach(conn, query, fn, args...)
}

func govQueryRow[T any](conn *sqlite3.Conn, query string, scan func(*sqlite3.Stmt) (T, error), args ...any) (T, error) {
	v, err := sqlite.QueryOne(conn, query, scan, args...)
	if errors.Is(err, sqlite.ErrNotFound) {
		var zero T
		return zero, store.ErrNotFound
	}
	return v, err
}

func govQueryAll[T any](conn *sqlite3.Conn, query string, scan func(*sqlite3.Stmt) (T, error), args ...any) ([]T, error) {
	return sqlite.QueryAll(conn, query, scan, args...)
}

func govExists(conn *sqlite3.Conn, query string, args ...any) (bool, error) {
	_, err := sqlite.QueryOne(conn, query, func(*sqlite3.Stmt) (struct{}, error) { return struct{}{}, nil }, args...)
	if errors.Is(err, sqlite.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func opsQuerySingleInt64(conn *sqlite3.Conn, query string, args ...any) (int64, error) {
	v, err := sqlite.QuerySingleInt64(conn, query, args...)
	if errors.Is(err, sqlite.ErrNotFound) {
		return 0, nil
	}
	return v, err
}

func opsQueryStrings(conn *sqlite3.Conn, query string, args ...any) ([]string, error) {
	return sqlite.QueryAll(conn, query, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, args...)
}

func govNullText(stmt *sqlite3.Stmt, col int) *string  { return sqlite.ScanNullText(stmt, col) }
func govNullInt64(stmt *sqlite3.Stmt, col int) *int64 { return sqlite.ScanNullInt64(stmt, col) }

func govAppendAnyArgs[T any](dst []any, vals []T) []any {
	for _, v := range vals {
		dst = append(dst, v)
	}
	return dst
}

func opsPtr[T any](v T) *T { return &v }

func opsUint64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

func opsNewUUIDv7() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", model.NewError(model.ErrorInternal, "uuid v7 generation failed")
	}
	return u.String(), nil
}

func govHasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func opsValidWireRef(s string) bool {
	return len(s) > 0 && len(s) <= opsMaxWireRefBytes && !govHasControlRune(s)
}

func govIsLowerHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func govSaturatingAddU64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

type govTombstoneSets struct {
	deletedTargets map[string]struct{}
	purgedRepos    map[string]struct{}
	suppressedSet  map[string]struct{}
	suppressedList []string
}

func govLoadTombstoneSets(rx *store.ReadTx) (*govTombstoneSets, error) {
	dels, err := rx.ListObjectDeletions()
	if err != nil {
		return nil, err
	}
	purges, err := rx.ListScopePurges()
	if err != nil {
		return nil, err
	}
	supps, err := rx.ListSuppressionHashes()
	if err != nil {
		return nil, err
	}
	out := &govTombstoneSets{
		deletedTargets: make(map[string]struct{}, len(dels)),
		purgedRepos:    make(map[string]struct{}, len(purges)),
		suppressedSet:  make(map[string]struct{}, len(supps)),
		suppressedList: make([]string, 0, len(supps)),
	}
	for _, d := range dels {
		out.deletedTargets[d.TargetKind+":"+d.TargetID] = struct{}{}
	}
	for _, p := range purges {
		out.purgedRepos[p.RepositoryID] = struct{}{}
	}
	for _, sh := range supps {
		out.suppressedList = append(out.suppressedList, sh.RefHash)
		out.suppressedSet[sh.RefHash] = struct{}{}
	}
	return out, nil
}

func revIsObjectDeleted(r store.Reader, targetKind, targetID string) (bool, error) {
	return store.IsObjectDeleted(r, targetKind, targetID)
}

func revHasFailedJob(r store.Reader) (bool, error) {
	return govExists(r.Conn(), `SELECT 1 FROM jobs WHERE state = 'failed' LIMIT 1`)
}

func revResolveWorktreeRepos(r store.Reader, wtID string) ([]string, error) {
	if r == nil || wtID == "" {
		return nil, nil
	}
	m, err := store.ResolveWorktreeReposBatch(r.Context(), r, []string{wtID})
	if err != nil {
		return nil, err
	}
	return m[wtID], nil
}

type opsAuditGetter interface {
	GetGovernanceAuditByRequestID(requestID string) (*store.GovernanceAuditEvent, error)
}

func revFindAuditByRequestID(r store.Reader, requestID string) (*store.GovernanceAuditEvent, error) {
	g, ok := r.(opsAuditGetter)
	if !ok {
		return nil, store.ErrNotFound
	}
	return g.GetGovernanceAuditByRequestID(requestID)
}

func revRecordAudit(
	tx *store.Tx,
	requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (string, bool, error) {
	u, err := opsNewUUIDv7()
	if err != nil {
		return "", false, err
	}
	auditID := "audit:" + u
	var payloadJSON string
	if s, ok := payload.(string); ok {
		payloadJSON = s
	} else {
		raw, err := codec.MarshalCanonical(payload)
		if err != nil {
			return "", false, err
		}
		payloadJSON = string(raw)
	}
	replayed, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
		AuditID:      auditID,
		RequestID:    requestID,
		Actor:        actor,
		Action:       action,
		TargetKind:   targetKind,
		TargetID:     targetID,
		ReviewDigest: reviewDigest,
		OccurredAtUS: occurredAtUS,
		UpdatedSeq:   tx.Seq(),
		PayloadJSON:  payloadJSON,
	})
	if err != nil {
		return "", false, err
	}
	if replayed {
		if existing, err := revFindAuditByRequestID(tx, requestID); err == nil && existing != nil {
			return existing.AuditID, true, nil
		}
	}
	return auditID, replayed, nil
}
