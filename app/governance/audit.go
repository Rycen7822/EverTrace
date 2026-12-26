package governance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type noopRollback[T any] struct{ val T }

func (e *noopRollback[T]) Error() string { return "governance: noop rollback" }

func ptr[T any](v T) *T { return &v }

func govDecodeStrict[T any](raw, label string) (T, error) {
	var out T
	if err := codec.UnmarshalStrict([]byte(raw), &out); err != nil {
		return out, fmt.Errorf("%w: decode %s: %v", store.ErrStoreCorrupt, label, err)
	}
	return out, nil
}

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

func revAuthoringRequestDigest(v any) (string, error) {
	raw, err := codec.MarshalCanonical(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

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
