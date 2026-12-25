package recall

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"evertrace/internal/hostwire"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

var (
	ErrInvalidInput         = errors.New("recall: invalid input")
	ErrStore                = errors.New("recall: store state unavailable or ambiguous")
	ErrStoreCorrupt         = errors.New("recall: store corrupt")
	ErrStateAdvanceExceeded = errors.New("recall: state advance limit exceeded")
	ErrCueNotPublished      = errors.New("recall: cue not present in published runtime snapshot")
	ErrCueExpired           = errors.New("recall: cue expired")
	ErrConflict             = errors.New("recall: conflict")
)

// TriggerEntry pairs a compiled FutureCueContract with its Atom scope.
type TriggerEntry struct {
	Contract model.FutureCueContract
	Scope    model.Scope
}

// CandidateCondition holds Kleene 3-valued evaluation results for a single contract.
type CandidateCondition struct {
	FutureCueContractID [32]byte
	MatchTruth          model.ConstraintTruth
	SuppressTruth       model.ConstraintTruth
	ResolveTruth        model.ConstraintTruth
}

// SourceReadabilityChecker verifies whether a global FutureCueContract's source atom
// is currently active, support-valid, and within its ValidityInterval.
type SourceReadabilityChecker interface {
	IsGlobalAtomReadable(ctx context.Context, r *store.ReadTx, revID model.RevisionID, nowUS int64) bool
}

// DefaultSourceReadabilityChecker queries SQLite `atoms` directly.
type DefaultSourceReadabilityChecker struct{}

func (DefaultSourceReadabilityChecker) IsGlobalAtomReadable(_ context.Context, r *store.ReadTx, revID model.RevisionID, nowUS int64) bool {
	if r == nil {
		return false
	}
	stmt, _, err := r.Conn().Prepare(`
		SELECT is_current, lifecycle_status, support_state, payload_json
		FROM atoms WHERE revision_id = ?
	`)
	if err != nil {
		return false
	}
	defer stmt.Close()
	stmt.BindText(1, revID.String())
	if !stmt.Step() {
		return false
	}
	isCurrent := stmt.ColumnInt64(0) != 0
	lifecycle := stmt.ColumnText(1)
	if !isCurrent || lifecycle != string(model.AtomLifecycleActive) {
		return false
	}
	if stmt.ColumnType(2) == sqlite3.NULL || stmt.ColumnText(2) != "valid" {
		return false
	}
	var atom model.Atom
	if err := json.Unmarshal([]byte(stmt.ColumnText(3)), &atom); err != nil {
		return false
	}
	return atom.ValidityInterval.Contains(nowUS)
}

// BlockedRepoChecker checks which repositories are disabled, trust-revoked, or purged.
type BlockedRepoChecker interface {
	BlockedRepositories(ctx context.Context, r *store.ReadTx, repoIDs []model.RepositoryID) (map[model.RepositoryID]struct{}, error)
}

// DefaultBlockedRepoChecker inspects SQLite `repositories` and `scope_purges`.
type DefaultBlockedRepoChecker struct{}

func (DefaultBlockedRepoChecker) BlockedRepositories(_ context.Context, r *store.ReadTx, repoIDs []model.RepositoryID) (map[model.RepositoryID]struct{}, error) {
	blocked := make(map[model.RepositoryID]struct{})
	if r == nil || len(repoIDs) == 0 {
		return blocked, nil
	}
	stmt, _, err := r.Conn().Prepare(`
		SELECT r.user_disabled, r.trust_revoked,
		       EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = r.repository_id)
		FROM repositories r WHERE r.repository_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	purgeStmt, _, err := r.Conn().Prepare(`SELECT 1 FROM scope_purges WHERE repository_id = ? LIMIT 1`)
	if err != nil {
		return nil, err
	}
	defer purgeStmt.Close()

	for _, id := range repoIDs {
		stmt.Reset()
		stmt.BindText(1, id.String())
		if stmt.Step() {
			if stmt.ColumnInt64(0) != 0 || stmt.ColumnInt64(1) != 0 || stmt.ColumnInt64(2) != 0 {
				blocked[id] = struct{}{}
			}
			continue
		}
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		purgeStmt.Reset()
		purgeStmt.BindText(1, id.String())
		if purgeStmt.Step() {
			blocked[id] = struct{}{}
		}
		if err := purgeStmt.Err(); err != nil {
			return nil, err
		}
	}
	return blocked, nil
}

// TriggerIndex is an inverted ConstraintField index over active recall_triggers contracts.
// Evaluating a checkpoint only touches contracts referencing fields present in the checkpoint state.
type TriggerIndex struct {
	Frontier        int64
	Entries         []TriggerEntry
	fieldEntries    map[model.ConstraintField][]int
	contractEntries map[[32]byte]int
}

// NewTriggerIndex validates, sorts, and builds an inverted ConstraintField index over entries.
func NewTriggerIndex(frontier int64, entries []TriggerEntry) (*TriggerIndex, error) {
	byID := make(map[[32]byte]TriggerEntry, len(entries))
	seenSources := make(map[model.RevisionID]struct{}, len(entries))

	for _, e := range entries {
		if _, ok := e.Contract.Validate(); !ok {
			return nil, ErrStoreCorrupt
		}
		if err := e.Scope.Validate(); err != nil {
			return nil, ErrStoreCorrupt
		}
		if (e.Scope.Kind == model.ScopeGlobal) != (e.Contract.GlobalSupportDependencyGen != nil) {
			return nil, ErrStoreCorrupt
		}
		if existing, dup := byID[e.Contract.FutureCueContractID]; dup {
			if existing.Scope != e.Scope || existing.Contract.SourceRevisionID != e.Contract.SourceRevisionID {
				return nil, ErrStoreCorrupt
			}
			continue
		}
		if _, dupSrc := seenSources[e.Contract.SourceRevisionID]; dupSrc {
			return nil, ErrStoreCorrupt
		}
		seenSources[e.Contract.SourceRevisionID] = struct{}{}
		byID[e.Contract.FutureCueContractID] = e
	}

	sorted := make([]TriggerEntry, 0, len(byID))
	for _, e := range byID {
		sorted = append(sorted, e)
	}
	slices.SortFunc(sorted, func(a, b TriggerEntry) int {
		return bytes.Compare(a.Contract.FutureCueContractID[:], b.Contract.FutureCueContractID[:])
	})

	fieldEntries := buildFieldEntries(sorted)
	contractEntries := make(map[[32]byte]int, len(sorted))
	for i, e := range sorted {
		contractEntries[e.Contract.FutureCueContractID] = i
	}
	return &TriggerIndex{
		Frontier:        frontier,
		Entries:         sorted,
		fieldEntries:    fieldEntries,
		contractEntries: contractEntries,
	}, nil
}

// LoadTriggerIndex loads and validates all rows from SQLite `recall_triggers`
// into an inverted ConstraintField TriggerIndex.
func LoadTriggerIndex(r *store.ReadTx) (*TriggerIndex, error) {
	if r == nil {
		return nil, ErrInvalidInput
	}
	frontier, err := readStoreFrontier(r)
	if err != nil {
		return nil, err
	}
	stmt, _, err := r.Conn().Prepare(`
		SELECT contract_id, source_revision_id, repository_id, worktree_id, task_id,
		       support_state, source_watermark, payload_json
		FROM recall_triggers
		ORDER BY contract_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()

	var entries []TriggerEntry
	for stmt.Step() {
		contractIDHex := stmt.ColumnText(0)
		sourceRevStr := stmt.ColumnText(1)
		repoID := scanNullText(stmt, 2)
		wtID := scanNullText(stmt, 3)
		taskID := scanNullText(stmt, 4)
		supportState := scanNullText(stmt, 5)
		payloadJSON := stmt.ColumnText(7)

		var contract model.FutureCueContract
		if err := json.Unmarshal([]byte(payloadJSON), &contract); err != nil {
			return nil, ErrStoreCorrupt
		}
		if hex.EncodeToString(contract.FutureCueContractID[:]) != contractIDHex ||
			contract.SourceRevisionID.String() != sourceRevStr {
			return nil, ErrStoreCorrupt
		}
		scope, err := decodeTriggerScope(taskID, repoID, wtID, supportState)
		if err != nil {
			return nil, err
		}
		entries = append(entries, TriggerEntry{
			Contract: contract,
			Scope:    scope,
		})
	}
	if err := stmt.Err(); err != nil {
		return nil, err
	}
	return NewTriggerIndex(frontier, entries)
}

func decodeTriggerScope(taskID, repoID, wtID, supportState *string) (model.Scope, error) {
	switch {
	case taskID != nil && repoID == nil && wtID == nil:
		id, err := model.ParseTaskID(*taskID)
		if err != nil {
			return model.Scope{}, ErrStoreCorrupt
		}
		return model.TaskScope(id), nil
	case taskID == nil && repoID != nil && wtID != nil:
		rID, err := model.ParseRepositoryID(*repoID)
		if err != nil {
			return model.Scope{}, ErrStoreCorrupt
		}
		wID, err := model.ParseWorktreeID(*wtID)
		if err != nil {
			return model.Scope{}, ErrStoreCorrupt
		}
		return model.WorktreeScope(rID, wID), nil
	case taskID == nil && repoID != nil && wtID == nil:
		rID, err := model.ParseRepositoryID(*repoID)
		if err != nil {
			return model.Scope{}, ErrStoreCorrupt
		}
		return model.RepositoryScope(rID), nil
	case taskID == nil && repoID == nil && wtID == nil && supportState != nil && *supportState == "valid":
		return model.GlobalScope(), nil
	default:
		return model.Scope{}, ErrStoreCorrupt
	}
}

// Entry looks up a TriggerEntry by its 32-byte contract ID in O(1).
func (idx *TriggerIndex) Entry(contractID [32]byte) (*TriggerEntry, bool) {
	if idx == nil {
		return nil, false
	}
	pos, ok := idx.contractEntries[contractID]
	if !ok {
		return nil, false
	}
	return &idx.Entries[pos], true
}

// Evaluate uses the inverted field index to evaluate ONLY contracts referencing fields
// present in current or previous, returning results in deterministic contract order.
func (idx *TriggerIndex) Evaluate(current model.ConstraintState, previous *model.ConstraintState) []CandidateCondition {
	if idx == nil || current.Validate() != nil || (previous != nil && previous.Validate() != nil) {
		return nil
	}
	seen := make(map[int]struct{})
	addField := func(f model.ConstraintField) {
		for _, pos := range idx.fieldEntries[f] {
			seen[pos] = struct{}{}
		}
	}
	for _, b := range current.Bindings {
		addField(b.Field)
	}
	if previous != nil {
		for _, b := range previous.Bindings {
			addField(b.Field)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	positions := make([]int, 0, len(seen))
	for pos := range seen {
		positions = append(positions, pos)
	}
	slices.Sort(positions)

	out := make([]CandidateCondition, 0, len(positions))
	for _, pos := range positions {
		entry := idx.Entries[pos]
		out = append(out, CandidateCondition{
			FutureCueContractID: entry.Contract.FutureCueContractID,
			MatchTruth:          entry.Contract.EvaluateMatch(current, previous),
			SuppressTruth:       entry.Contract.EvaluateSuppress(current, previous),
			ResolveTruth:        entry.Contract.EvaluateResolve(current, previous),
		})
	}
	return out
}

// SourceCurrentlyReadable checks whether an entry's backing source atom is readable.
// Local scopes always return true; Global scopes verify active + support_state="valid" + validity.
func (e TriggerEntry) SourceCurrentlyReadable(ctx context.Context, r *store.ReadTx, checker SourceReadabilityChecker, nowUS int64) bool {
	if e.Scope.Kind != model.ScopeGlobal {
		return true
	}
	if checker == nil {
		checker = DefaultSourceReadabilityChecker{}
	}
	return checker.IsGlobalAtomReadable(ctx, r, e.Contract.SourceRevisionID, nowUS)
}

// SourcesCurrentlyReadable checks readability for all matched contracts on a RecallNeed.
func (idx *TriggerIndex) SourcesCurrentlyReadable(ctx context.Context, r *store.ReadTx, need model.RecallNeed, checker SourceReadabilityChecker, nowUS int64) bool {
	for _, contractID := range need.MatchedContractIDs {
		entry, ok := idx.Entry(contractID)
		if !ok {
			return false
		}
		if !entry.SourceCurrentlyReadable(ctx, r, checker, nowUS) {
			return false
		}
	}
	return true
}

func buildFieldEntries(entries []TriggerEntry) map[model.ConstraintField][]int {
	res := make(map[model.ConstraintField][]int)
	for i, e := range entries {
		fieldSet := make(map[model.ConstraintField]struct{})
		collectFields(e.Contract.MatchExpr, fieldSet)
		collectFields(e.Contract.SuppressExpr, fieldSet)
		collectFields(e.Contract.ResolveExpr, fieldSet)
		for f := range fieldSet {
			res[f] = append(res[f], i)
		}
	}
	return res
}

// ReferencedFields returns the deduplicated sorted fields referenced by expr.
func ReferencedFields(expr model.ConstraintExpr) []model.ConstraintField {
	set := make(map[model.ConstraintField]struct{})
	collectFields(expr, set)
	out := make([]model.ConstraintField, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b model.ConstraintField) int {
		return cmp.Compare(string(a), string(b))
	})
	return out
}

func collectFields(expr model.ConstraintExpr, out map[model.ConstraintField]struct{}) {
	switch expr.Op {
	case model.OpAll, model.OpAny:
		for _, t := range expr.Terms {
			collectFields(t, out)
		}
	case model.OpNot:
		if expr.Term != nil {
			collectFields(*expr.Term, out)
		}
	case model.OpEq, model.OpIn, model.OpExists, model.OpChanged, model.OpTransitioned:
		if expr.Field.Valid() {
			out[expr.Field] = struct{}{}
		}
	}
}

// ToHostwireCue converts a model.RecallCueSnapshot to hostwire.RecallCueSnapshot
// preserving exact ETC1 checksum bytes.
func ToHostwireCue(c model.RecallCueSnapshot) hostwire.RecallCueSnapshot {
	return hostwire.RecallCueSnapshot{
		SessionID:             c.SessionID,
		ExecutionLaneID:       c.ExecutionLaneID.String(),
		HostLaneKey:           c.HostLaneKey,
		AdapterManifestID:     c.AdapterManifestID,
		RuntimeGeneration:     c.RuntimeGeneration,
		RecallNeedHash:        hostwire.Digest32(c.RecallNeedHash),
		PresentationAttemptID: c.PresentationAttemptID.String(),
		ExpiresAtUs:           c.ExpiresAtUS,
		Checksum:              hostwire.Digest32(c.Checksum),
	}
}

// FromHostwireCue converts and validates a hostwire.RecallCueSnapshot into model.RecallCueSnapshot.
func FromHostwireCue(c hostwire.RecallCueSnapshot) (model.RecallCueSnapshot, error) {
	laneID, err := model.ParseExecutionLaneID(c.ExecutionLaneID)
	if err != nil {
		return model.RecallCueSnapshot{}, ErrInvalidInput
	}
	attID, err := model.ParsePresentationAttemptID(c.PresentationAttemptID)
	if err != nil {
		return model.RecallCueSnapshot{}, ErrInvalidInput
	}
	out := model.RecallCueSnapshot{
		SessionID:             c.SessionID,
		ExecutionLaneID:       laneID,
		HostLaneKey:           c.HostLaneKey,
		AdapterManifestID:     c.AdapterManifestID,
		RuntimeGeneration:     c.RuntimeGeneration,
		RecallNeedHash:        [32]byte(c.RecallNeedHash),
		PresentationAttemptID: attID,
		ExpiresAtUS:           c.ExpiresAtUs,
		Checksum:              [32]byte(c.Checksum),
	}
	if err := out.Validate(); err != nil {
		return model.RecallCueSnapshot{}, ErrInvalidInput
	}
	return out, nil
}

func scanNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnText(col)
	return &v
}

func readStoreFrontier(r *store.ReadTx) (int64, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT seq_counter FROM store_meta WHERE id = 1`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, ErrStoreCorrupt
	}
	return stmt.ColumnInt64(0), nil
}
