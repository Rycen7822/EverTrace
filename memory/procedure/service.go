package procedure

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync/atomic"

	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

const (
	MaxUntrackedDeliveries = 2
	procQueryBatchSize     = 64
)

var ErrInvalidInput = errors.New("procedure: invalid input")

type SearchIntent string

const (
	IntentStageAssistance SearchIntent = "stage_assistance"
	IntentHistoryLookup   SearchIntent = "history_lookup"
	IntentFailureRecovery SearchIntent = "failure_recovery"
	IntentRuleLookup      SearchIntent = "rule_lookup"
)

type RouteContext struct {
	Intent       SearchIntent
	TaskID       *model.TaskID
	RepositoryID *model.RepositoryID
	WorktreeID   *model.WorktreeID
}

type UntrackedMatchRequest struct {
	Context            RouteContext
	CandidateRevisions []string
}

type Option func(*Service)

func WithIncludeProbationary(include bool) Option {
	return func(s *Service) { s.includeProb.Store(include) }
}

type Service struct {
	store       *store.Store
	includeProb atomic.Bool
}

func NewService(st *store.Store, opts ...Option) *Service {
	s := &Service{store: st}
	s.includeProb.Store(true)
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *Service) UpdateLiveConfig(includeProbationary bool) {
	if s != nil {
		s.includeProb.Store(includeProbationary)
	}
}

func (s *Service) LiveIncludeProbationary() bool {
	return s != nil && s.includeProb.Load()
}

func (s *Service) MatchUntracked(ctx context.Context, req UntrackedMatchRequest) ([]model.ProcedureRevision, error) {
	if req.Context.Intent == IntentHistoryLookup || len(req.CandidateRevisions) == 0 {
		return nil, nil
	}
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	type procRow struct {
		pub     model.ProcedurePublicationState
		support *string
		rev     model.ProcedureRevision
	}
	rows := make(map[string]procRow, len(req.CandidateRevisions))
	unique := make([]string, 0, len(req.CandidateRevisions))
	for _, id := range req.CandidateRevisions {
		if id != "" && !slices.Contains(unique, id) {
			unique = append(unique, id)
		}
	}
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for start := 0; start < len(unique); start += procQueryBatchSize {
			chunk := unique[start:min(start+procQueryBatchSize, len(unique))]
			args := make([]any, len(chunk))
			for i, id := range chunk {
				args[i] = id
			}
			q := `SELECT revision_id, publication_state, support_state, payload_json FROM procedures ` +
				`WHERE is_current = 1 AND revision_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(rx.Conn(), q, func(stmt *sqlite3.Stmt) error {
				var rev model.ProcedureRevision
				if err := json.Unmarshal([]byte(stmt.ColumnText(3)), &rev); err != nil {
					return store.ErrStoreCorrupt
				}
				rows[stmt.ColumnText(0)] = procRow{
					pub:     model.ProcedurePublicationState(stmt.ColumnText(1)),
					support: sqlite.ScanNullText(stmt, 2),
					rev:     rev,
				}
				return nil
			}, args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	includeProb := s.LiveIncludeProbationary()
	baseline := model.ConstraintState{
		Bindings: []model.ConstraintBinding{{Field: model.FieldRevisionActive, Value: model.BoolValue(true)}},
	}
	type ranked struct {
		stability int
		lexRank   int
		rev       model.ProcedureRevision
	}
	matched := make([]ranked, 0, len(req.CandidateRevisions))
	for rank, revStr := range req.CandidateRevisions {
		row, ok := rows[revStr]
		if !ok {
			continue
		}
		if row.pub != model.ProcedureActiveStable && (!includeProb || row.pub != model.ProcedureActiveProbationary) {
			continue
		}
		if !scopeMatches(row.rev.Draft.Scope, req.Context) {
			continue
		}
		if row.rev.Draft.Scope.Kind == model.ScopeGlobal && (row.support == nil || *row.support != "valid") {
			continue
		}
		if row.rev.Draft.ApplicabilityExpr.Evaluate(baseline, nil) == model.TruthFalse ||
			row.rev.Draft.AvoidExpr.Evaluate(baseline, nil) == model.TruthTrue ||
			row.rev.Draft.CompletionExpr.Evaluate(baseline, nil) == model.TruthTrue {
			continue
		}
		matched = append(matched, ranked{stability: pubRank(row.pub), lexRank: rank, rev: row.rev})
	}
	slices.SortFunc(matched, func(a, b ranked) int {
		if c := cmp.Compare(a.stability, b.stability); c != 0 {
			return c
		}
		if c := cmp.Compare(a.lexRank, b.lexRank); c != 0 {
			return c
		}
		return cmp.Compare(a.rev.ProcedureID, b.rev.ProcedureID)
	})
	if len(matched) > MaxUntrackedDeliveries {
		matched = matched[:MaxUntrackedDeliveries]
	}
	out := make([]model.ProcedureRevision, len(matched))
	for i, m := range matched {
		out[i] = m.rev
	}
	return out, nil
}

func (s *Service) BridgeFromDigestsTx(
	rx *store.ReadTx,
	authRevs, digestRefs map[string]struct{},
	limit int,
) ([]string, error) {
	if s == nil || rx == nil || limit <= 0 || len(authRevs) == 0 || len(digestRefs) == 0 {
		return nil, nil
	}
	type hit struct {
		overlap   int
		stability int
		revID     string
	}
	var hits []hit
	revIDs := slices.Sorted(maps.Keys(authRevs))
	for start := 0; start < len(revIDs); start += procQueryBatchSize {
		chunk := revIDs[start:min(start+procQueryBatchSize, len(revIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT revision_id, publication_state, payload_json FROM procedures ` +
			`WHERE revision_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(rx.Conn(), q, func(stmt *sqlite3.Stmt) error {
			pub := model.ProcedurePublicationState(stmt.ColumnText(1))
			if pub != model.ProcedureActiveProbationary && pub != model.ProcedureActiveStable {
				return nil
			}
			var rev model.ProcedureRevision
			if json.Unmarshal([]byte(stmt.ColumnText(2)), &rev) != nil {
				return nil
			}
			overlap := 0
			for _, r := range rev.Draft.EvidenceRefs {
				if _, ok := digestRefs[r]; ok {
					overlap++
				}
			}
			if overlap > 0 {
				hits = append(hits, hit{overlap: overlap, stability: pubRank(pub), revID: rev.RevisionID.String()})
			}
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(hits, func(a, b hit) int {
		if c := cmp.Compare(b.overlap, a.overlap); c != 0 {
			return c
		}
		if c := cmp.Compare(a.stability, b.stability); c != 0 {
			return c
		}
		return cmp.Compare(a.revID, b.revID)
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.revID
	}
	return out, nil
}

func CompactProcedureCard(card *ipc.McpItem) bool {
	if card == nil || card.Text == nil {
		return false
	}
	raw := *card.Text
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return false
	}
	if already, ok := parsed["compacted"].(bool); ok && already {
		return false
	}
	compact := make(map[string]any, 10)
	for _, key := range []string{
		"title", "description", "kind", "updated_at", "when",
		"decision", "reason", "guardrail_only", "usage_tracked",
	} {
		if v, exists := parsed[key]; exists {
			compact[key] = v
		}
	}
	if len(compact) == 0 {
		return false
	}
	compact["compacted"] = true
	encoded, err := json.Marshal(compact)
	if err != nil || len(encoded) >= len(raw) {
		return false
	}
	s := string(encoded)
	card.Text = &s
	return true
}

func SyncProcedureSearchDocTx(
	tx *store.Tx,
	rev model.ProcedureRevision,
	pubState model.ProcedurePublicationState,
	isCurrent bool,
	occurredAtUS int64,
) error {
	if tx == nil {
		return ErrInvalidInput
	}
	if isCurrent && rev.ParentRevisionID != nil {
		if err := tx.MarkParentSearchDocsHistorical(rev.ParentRevisionID.String()); err != nil {
			return err
		}
	}
	revID, procID := rev.RevisionID.String(), rev.ProcedureID.String()
	objKind, cur, lifecycle := "procedure_revision", "historical", "active"
	if isCurrent {
		cur = "current"
	}
	switch pubState {
	case model.ProcedureSuperseded, model.ProcedureRolledBack, model.ProcedureSuspended:
		lifecycle = "terminal"
	}
	var repoID, wtID *string
	if rev.Draft.Scope.RepositoryID != "" {
		v := rev.Draft.Scope.RepositoryID.String()
		repoID = &v
	}
	if rev.Draft.Scope.WorktreeID != "" {
		v := rev.Draft.Scope.WorktreeID.String()
		wtID = &v
	}
	ts := rev.CreatedAtUS
	if occurredAtUS > 0 {
		ts = occurredAtUS
	}
	parts := append([]string{rev.Draft.Title, rev.Draft.Summary}, rev.Draft.Actions.Stages...)
	parts = append(parts, rev.Draft.When.Goals...)
	return tx.UpsertRevisionSearchDoc(store.SearchDoc{
		DocID: revID, RowVariant: "object", CandidateID: &revID, SourceRef: &procID,
		ObjectKind: &objKind, Currentness: &cur, Lifecycle: &lifecycle,
		InstructionAuthority: string(model.InstructionAuthorityNone),
		RepositoryID:         repoID, WorktreeID: wtID,
		EventTimeUS: ts, RecordedAtUS: ts, TimeDomain: "recorded",
		RetrievalCompleteness: "complete", Text: strings.Join(parts, "\n"), UpdatedSeq: tx.Seq(),
	})
}

func pubRank(p model.ProcedurePublicationState) int {
	if p == model.ProcedureActiveStable {
		return 0
	}
	return 1
}

func scopeMatches(scope model.Scope, ctx RouteContext) bool {
	switch scope.Kind {
	case model.ScopeGlobal:
		return true
	case model.ScopeRepository:
		return ctx.RepositoryID != nil && *ctx.RepositoryID == scope.RepositoryID
	case model.ScopeWorktree:
		return ctx.RepositoryID != nil && *ctx.RepositoryID == scope.RepositoryID &&
			ctx.WorktreeID != nil && *ctx.WorktreeID == scope.WorktreeID
	default:
		return false
	}
}
