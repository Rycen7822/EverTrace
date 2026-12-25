package governance

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

// --- Generic SQLite Query / Bind / Scan Helpers ---

func opsBindArgs(stmt *sqlite3.Stmt, args []any) error {
	for i, arg := range args {
		idx := i + 1
		switch v := arg.(type) {
		case nil:
			stmt.BindNull(idx)
		case string:
			stmt.BindText(idx, v)
		case *string:
			if v == nil {
				stmt.BindNull(idx)
			} else {
				stmt.BindText(idx, *v)
			}
		case int:
			stmt.BindInt64(idx, int64(v))
		case int64:
			stmt.BindInt64(idx, v)
		case uint64:
			stmt.BindInt64(idx, int64(v))
		case bool:
			if v {
				stmt.BindInt64(idx, 1)
			} else {
				stmt.BindInt64(idx, 0)
			}
		case []byte:
			stmt.BindBlob(idx, v)
		default:
			return fmt.Errorf("governance: unsupported SQL bind type %T", arg)
		}
	}
	return nil
}

func opsPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n*2 - 1)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('?')
	}
	return b.String()
}

func opsExecSQL(conn *sqlite3.Conn, query string, args ...any) error {
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if err := opsBindArgs(stmt, args); err != nil {
		return err
	}
	return stmt.Exec()
}

func govForEachRow(conn *sqlite3.Conn, query string, fn func(*sqlite3.Stmt) error, args ...any) error {
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if err := opsBindArgs(stmt, args); err != nil {
		return err
	}
	for stmt.Step() {
		if err := fn(stmt); err != nil {
			return err
		}
	}
	return stmt.Err()
}

func govQueryRow[T any](conn *sqlite3.Conn, query string, scan func(*sqlite3.Stmt) (T, error), args ...any) (T, error) {
	var zero T
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return zero, err
	}
	defer stmt.Close()
	if err := opsBindArgs(stmt, args); err != nil {
		return zero, err
	}
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return zero, err
		}
		return zero, store.ErrNotFound
	}
	return scan(stmt)
}

func govQueryAll[T any](conn *sqlite3.Conn, query string, scan func(*sqlite3.Stmt) (T, error), args ...any) ([]T, error) {
	out := make([]T, 0)
	err := govForEachRow(conn, query, func(stmt *sqlite3.Stmt) error {
		v, err := scan(stmt)
		if err != nil {
			return err
		}
		out = append(out, v)
		return nil
	}, args...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func govExists(conn *sqlite3.Conn, query string, args ...any) (bool, error) {
	_, err := govQueryRow(conn, query, func(*sqlite3.Stmt) (struct{}, error) { return struct{}{}, nil }, args...)
	if err == store.ErrNotFound {
		return false, nil
	}
	return err == nil, err
}

func opsQuerySingleInt64(conn *sqlite3.Conn, query string, args ...any) (int64, error) {
	v, err := govQueryRow(conn, query, func(stmt *sqlite3.Stmt) (int64, error) {
		return stmt.ColumnInt64(0), nil
	}, args...)
	if err == store.ErrNotFound {
		return 0, nil
	}
	return v, err
}

func opsQueryStrings(conn *sqlite3.Conn, query string, args ...any) ([]string, error) {
	return govQueryAll(conn, query, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, args...)
}

func govNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnText(col)
	return &v
}

func govNullInt64(stmt *sqlite3.Stmt, col int) *int64 {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col)
	return &v
}

func govDecodeStrict[T any](raw, label string) (T, error) {
	var out T
	if err := codec.UnmarshalStrict([]byte(raw), &out); err != nil {
		return out, fmt.Errorf("%w: decode %s: %v", store.ErrStoreCorrupt, label, err)
	}
	return out, nil
}

func govAppendAnyArgs[T any](dst []any, vals []T) []any {
	for _, v := range vals {
		dst = append(dst, v)
	}
	return dst
}

// --- Shared Pointer, Slice, Validation, and Numeric Helpers ---

func opsPtr[T any](v T) *T { return &v }

func revStrPtr(s string) *string { return &s }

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

func revNewAuditID() (string, error) {
	u, err := opsNewUUIDv7()
	if err != nil {
		return "", err
	}
	return "audit:" + u, nil
}

func govOptEqual[T comparable](a, b *T) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}

func govSortUnique[T ~string](vals []T, dropEmpty bool) codec.NonNilSlice[T] {
	if len(vals) == 0 {
		return codec.NonNilSlice[T]{}
	}
	cp := make([]T, 0, len(vals))
	for _, v := range vals {
		if !dropEmpty || v != "" {
			cp = append(cp, v)
		}
	}
	slices.Sort(cp)
	cp = slices.Compact(cp)
	return codec.NonNilSlice[T](cp)
}

func revNormalizeStrings(vals []string) codec.NonNilSlice[string] {
	return govSortUnique(vals, true)
}

func revNormalizeRevisions(vals []model.RevisionID) codec.NonNilSlice[model.RevisionID] {
	return govSortUnique(vals, false)
}

func revNormalizeObservations(vals []model.SourceObservationID) codec.NonNilSlice[model.SourceObservationID] {
	return govSortUnique(vals, false)
}

func revStrictlySorted[T ~string](vals []T) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1] >= vals[i] {
			return false
		}
	}
	return true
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

// --- Shared Store Read/Audit/Tombstone/Procedure Helpers ---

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

func revGetFrontier(r store.Reader) (uint64, error) {
	v, err := govQueryRow(r.Conn(), `SELECT seq_counter FROM store_meta WHERE id = 1`, func(stmt *sqlite3.Stmt) (int64, error) {
		return stmt.ColumnInt64(0), nil
	})
	if err != nil {
		return 0, err
	}
	if v < 0 {
		return 0, store.ErrStoreCorrupt
	}
	return uint64(v), nil
}

func revIsRepoPurged(r store.Reader, repoID model.RepositoryID) (bool, error) {
	return govExists(r.Conn(), `SELECT 1 FROM scope_purges WHERE repository_id = ? LIMIT 1`, repoID.String())
}

func revGetRepoFlags(r store.Reader, repoID model.RepositoryID) (userDisabled, trustRevoked, found bool, err error) {
	type flags struct {
		disabled, revoked bool
	}
	f, err := govQueryRow(r.Conn(), `SELECT user_disabled, trust_revoked FROM repositories WHERE repository_id = ?`, func(stmt *sqlite3.Stmt) (flags, error) {
		return flags{disabled: stmt.ColumnInt64(0) != 0, revoked: stmt.ColumnInt64(1) != 0}, nil
	}, repoID.String())
	if err == store.ErrNotFound {
		return false, false, false, nil
	}
	if err != nil {
		return false, false, false, err
	}
	return f.disabled, f.revoked, true, nil
}

func revIsObjectDeleted(r store.Reader, targetKind, targetID string) (bool, error) {
	return govExists(r.Conn(), `SELECT 1 FROM object_deletions WHERE target_kind = ? AND target_id = ? LIMIT 1`, targetKind, targetID)
}

func revHasFailedJob(r store.Reader) (bool, error) {
	return govExists(r.Conn(), `SELECT 1 FROM jobs WHERE state = 'failed' LIMIT 1`)
}

func revFindAuditByRequestID(r store.Reader, requestID string) (*store.GovernanceAuditEvent, error) {
	ev, err := govQueryRow(r.Conn(), `
		SELECT audit_id, request_id, actor, action, target_kind, target_id,
		       review_digest, occurred_at_us, updated_seq, payload_json
		FROM governance_audit_events
		WHERE request_id = ?
	`, func(stmt *sqlite3.Stmt) (store.GovernanceAuditEvent, error) {
		return store.GovernanceAuditEvent{
			AuditID:      stmt.ColumnText(0),
			RequestID:    stmt.ColumnText(1),
			Actor:        stmt.ColumnText(2),
			Action:       stmt.ColumnText(3),
			TargetKind:   stmt.ColumnText(4),
			TargetID:     stmt.ColumnText(5),
			ReviewDigest: govNullText(stmt, 6),
			OccurredAtUS: stmt.ColumnInt64(7),
			UpdatedSeq:   stmt.ColumnInt64(8),
			PayloadJSON:  stmt.ColumnText(9),
		}, nil
	}, requestID)
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func govInsertAuditEvent(
	tx *store.Tx,
	auditID, requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (bool, error) {
	var payloadJSON string
	if s, ok := payload.(string); ok {
		payloadJSON = s
	} else {
		raw, err := codec.MarshalCanonical(payload)
		if err != nil {
			return false, err
		}
		payloadJSON = string(raw)
	}
	return tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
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
}

func revRecordAudit(
	tx *store.Tx,
	requestID, actor, action, targetKind, targetID string,
	reviewDigest *string,
	occurredAtUS int64,
	payload any,
) (string, bool, error) {
	auditID, err := revNewAuditID()
	if err != nil {
		return "", false, err
	}
	replayed, err := govInsertAuditEvent(tx, auditID, requestID, actor, action, targetKind, targetID, reviewDigest, occurredAtUS, payload)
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

func revFindSearchDocIDsByRevision(r store.Reader, revID string) ([]string, error) {
	if revID == "" {
		return nil, nil
	}
	return opsQueryStrings(r.Conn(), `
		SELECT doc_id
		FROM search_docs
		WHERE doc_id = ? OR candidate_id = ?
		ORDER BY doc_id ASC
	`, revID, revID)
}

func revMarkParentSearchDocHistorical(tx *store.Tx, parentRevID *model.RevisionID) error {
	if parentRevID == nil {
		return nil
	}
	docIDs, err := revFindSearchDocIDsByRevision(tx, parentRevID.String())
	if err != nil {
		return err
	}
	for _, docID := range docIDs {
		prevDoc, err := tx.GetSearchDoc(docID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return err
		}
		hist := "historical"
		prevDoc.Currentness = &hist
		prevDoc.UpdatedSeq = tx.Seq()
		if _, err := tx.UpsertSearchDoc(*prevDoc); err != nil {
			return err
		}
	}
	return nil
}

func revUpsertRevisionSearchDoc(tx *store.Tx, doc store.SearchDoc) error {
	revID := doc.DocID
	if revID == "" && doc.CandidateID != nil {
		revID = *doc.CandidateID
	}
	docIDs, err := revFindSearchDocIDsByRevision(tx, revID)
	if err != nil {
		return err
	}
	if len(docIDs) == 0 {
		if doc.UpdatedSeq == 0 {
			doc.UpdatedSeq = tx.Seq()
		}
		_, err := tx.UpsertSearchDoc(doc)
		return err
	}
	for _, existingID := range docIDs {
		existing, err := tx.GetSearchDoc(existingID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return err
		}
		updated := doc
		updated.DocID = existing.DocID
		if updated.SourceKind == nil {
			updated.SourceKind = existing.SourceKind
		}
		if updated.SuppressionRefHash == nil {
			updated.SuppressionRefHash = existing.SuppressionRefHash
		}
		if updated.SourceRole == nil {
			updated.SourceRole = existing.SourceRole
		}
		if updated.ContentTrust == nil {
			updated.ContentTrust = existing.ContentTrust
		}
		if updated.CaptureCompleteness == nil {
			updated.CaptureCompleteness = existing.CaptureCompleteness
		}
		if updated.SourceSequence == 0 {
			updated.SourceSequence = existing.SourceSequence
		}
		if existing.Text != "" && strings.HasPrefix(existing.DocID, "search:object:") {
			updated.Text = existing.Text
		}
		updated.UpdatedSeq = tx.Seq()
		if _, err := tx.UpsertSearchDoc(updated); err != nil {
			return err
		}
	}
	return nil
}

func revTransitionProcedureTx(
	tx *store.Tx,
	pr model.ProcedureRevision,
	fromState *model.ProcedurePublicationState,
	toState model.ProcedurePublicationState,
	reason model.ProcedureStateReason,
	resumeState *model.ProcedurePublicationState,
	supportState *string,
	evidenceRefs []string,
	atUS int64,
) (model.RevisionID, error) {
	if err := revUpsertProcedureModel(tx, pr, toState, supportState); err != nil {
		return "", err
	}
	stateEvID := model.NewRevisionID()
	ev := model.ProcedureStateEvent{
		StateEventID:        stateEvID,
		ProcedureRevisionID: pr.RevisionID,
		FromState:           fromState,
		ToState:             toState,
		Reason:              reason,
		ResumeState:         resumeState,
		EvidenceRefs:        revNormalizeStrings(evidenceRefs),
		CreatedAtUS:         atUS,
	}
	if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
		return "", err
	}
	return stateEvID, nil
}
