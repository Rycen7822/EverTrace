package governance

import (
	"errors"
	"fmt"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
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

func opsQueryStrings(conn *sqlite3.Conn, query string, args ...any) ([]string, error) {
	return sqlite.QueryAll(conn, query, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, args...)
}

func govNullText(stmt *sqlite3.Stmt, col int) *string { return sqlite.ScanNullText(stmt, col) }

func govDecodeStrict[T any](raw, label string) (T, error) {
	var out T
	if err := codec.UnmarshalStrict([]byte(raw), &out); err != nil {
		return out, fmt.Errorf("%w: decode %s: %v", store.ErrStoreCorrupt, label, err)
	}
	return out, nil
}

func opsPtr[T any](v T) *T { return &v }

func govOptEqual[T comparable](a, b *T) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}

func govSortUnique[T ~string](vals []T) codec.NonNilSlice[T] {
	if len(vals) == 0 {
		return codec.NonNilSlice[T]{}
	}
	cp := slices.Clone(vals)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	return codec.NonNilSlice[T](cp)
}

func revNormalizeStrings(vals []string) codec.NonNilSlice[string] {
	return codec.NonNilSlice[string](codec.DedupSortedStrings(vals))
}

func revNormalizeRevisions(vals []model.RevisionID) codec.NonNilSlice[model.RevisionID] {
	return govSortUnique(vals)
}

func revNormalizeObservations(vals []model.SourceObservationID) codec.NonNilSlice[model.SourceObservationID] {
	return govSortUnique(vals)
}

func revStrictlySorted[T ~string](vals []T) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1] >= vals[i] {
			return false
		}
	}
	return true
}

func revGetFrontier(r store.Reader) (uint64, error) { return store.GetFrontier(r) }

func revIsObjectDeleted(r store.Reader, targetKind, targetID string) (bool, error) {
	return store.IsObjectDeleted(r, targetKind, targetID)
}

func revHasFailedJob(r store.Reader) (bool, error) { return store.HasFailedJob(r) }

type govStoreGetter interface {
	GetAtomByRef(revOrID string) (*store.Atom, error)
	GetCurrentAtom(atomID string) (*store.Atom, error)
	GetProcedureByRef(revOrID string) (*store.Procedure, error)
	GetCurrentProcedure(procedureID string) (*store.Procedure, error)
	GetProposalByRef(revOrID string) (*store.Proposal, error)
	GetCoreMembershipByRef(revOrID string) (*store.CoreMembership, error)
	GetCurrentWorktree(worktreeID string) (*store.Worktree, error)
	GetCurrentTask(taskID string) (*store.Task, error)
	GetGovernanceAuditByRequestID(requestID string) (*store.GovernanceAuditEvent, error)
}

var (
	_ govStoreGetter = (*store.ReadTx)(nil)
	_ govStoreGetter = (*store.Tx)(nil)
)

func govStoreReader(r store.Reader) (govStoreGetter, bool) {
	if r == nil {
		return nil, false
	}
	g, ok := r.(govStoreGetter)
	return g, ok
}

func revFindAuditByRequestID(r store.Reader, requestID string) (*store.GovernanceAuditEvent, error) {
	g, ok := govStoreReader(r)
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
	return tx.RecordGovernanceAudit(requestID, actor, action, targetKind, targetID, reviewDigest, occurredAtUS, payload)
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
