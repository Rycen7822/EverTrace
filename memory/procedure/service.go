package procedure

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

const (
	MaxUntrackedDeliveries      = 2
	MaxDigestBridgeDirectRefs   = 12
	ReasonScopeMatchedUntracked = "scope_matched_untracked"
	procQueryBatchSize          = 64
)

var (
	ErrInvalidInput = errors.New("procedure: invalid input")
	ErrStoreCorrupt = errors.New("procedure: store corrupt")
)

type SearchIntent string

const (
	IntentStageAssistance SearchIntent = "stage_assistance"
	IntentHistoryLookup   SearchIntent = "history_lookup"
	IntentFailureRecovery SearchIntent = "failure_recovery"
	IntentRuleLookup      SearchIntent = "rule_lookup"
)

type GlobalSupportState string

const (
	GlobalSupportValid               GlobalSupportState = "valid"
	GlobalSupportRevalidationPending GlobalSupportState = "revalidation_pending"
	GlobalSupportInsufficient        GlobalSupportState = "insufficient"
	GlobalSupportInvalidated         GlobalSupportState = "invalidated"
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

type UntrackedCandidate struct {
	Revision      model.ProcedureRevision
	Publication   model.ProcedurePublicationState
	GlobalSupport *GlobalSupportState
	LexicalRank   uint32
}

type BridgeCandidate struct {
	Revision    model.ProcedureRevision
	Publication model.ProcedurePublicationState
}

type Option func(*Service)

func WithClock(fn func() int64) Option {
	return func(s *Service) {
		if fn != nil {
			s.clock = fn
		}
	}
}

func WithIncludeProbationary(include bool) Option {
	return func(s *Service) {
		s.includeProbationary = include
	}
}

type Service struct {
	store               *store.Store
	clock               func() int64
	includeProbationary bool
	liveIncludeProb     atomic.Pointer[bool]
}

func NewService(st *store.Store, opts ...Option) *Service {
	s := &Service{
		store:               st,
		clock:               func() int64 { return time.Now().UnixMicro() },
		includeProbationary: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *Service) UpdateLiveConfig(includeProbationary bool) {
	if s == nil {
		return
	}
	v := includeProbationary
	s.liveIncludeProb.Store(&v)
}

func (s *Service) LiveIncludeProbationary() bool {
	if s == nil {
		return false
	}
	if p := s.liveIncludeProb.Load(); p != nil {
		return *p
	}
	return s.includeProbationary
}

func (s *Service) MatchUntracked(ctx context.Context, req UntrackedMatchRequest) ([]model.ProcedureRevision, error) {
	if req.Context.Intent == IntentHistoryLookup || len(req.CandidateRevisions) == 0 {
		return nil, nil
	}
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	var out []model.ProcedureRevision
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		procs, err := loadCurrentProceduresByRevIDs(rx, req.CandidateRevisions)
		if err != nil {
			return err
		}
		includeProbationary := s.LiveIncludeProbationary()
		cands := make([]UntrackedCandidate, 0, len(req.CandidateRevisions))
		for rank, revStr := range req.CandidateRevisions {
			row, ok := procs[revStr]
			if !ok {
				continue
			}
			pub := model.ProcedurePublicationState(row.PublicationState)
			if !includeProbationary && pub == model.ProcedureActiveProbationary {
				continue
			}
			var rev model.ProcedureRevision
			if err := json.Unmarshal([]byte(row.PayloadJSON), &rev); err != nil {
				return ErrStoreCorrupt
			}
			var gs *GlobalSupportState
			if row.SupportState != nil {
				v := GlobalSupportState(*row.SupportState)
				gs = &v
			}
			cands = append(cands, UntrackedCandidate{
				Revision:      rev,
				Publication:   pub,
				GlobalSupport: gs,
				LexicalRank:   uint32(rank),
			})
		}
		out = MatchUntrackedCandidates(req.Context, cands)
		return nil
	})
	return out, err
}

func MatchUntrackedCandidates(ctx RouteContext, candidates []UntrackedCandidate) []model.ProcedureRevision {
	if ctx.Intent == IntentHistoryLookup || len(candidates) == 0 {
		return nil
	}
	baseline := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
		},
	}
	type ranked struct {
		stability int
		lexRank   uint32
		rev       model.ProcedureRevision
	}
	matched := make([]ranked, 0, len(candidates))
	for _, cand := range candidates {
		if cand.Publication != model.ProcedureActiveProbationary && cand.Publication != model.ProcedureActiveStable {
			continue
		}
		if !scopeMatches(cand.Revision.Draft.Scope, ctx) {
			continue
		}
		if cand.Revision.Draft.Scope.Kind == model.ScopeGlobal {
			if cand.GlobalSupport == nil || *cand.GlobalSupport != GlobalSupportValid {
				continue
			}
		}
		app := cand.Revision.Draft.ApplicabilityExpr.Evaluate(baseline, nil)
		avoid := cand.Revision.Draft.AvoidExpr.Evaluate(baseline, nil)
		done := cand.Revision.Draft.CompletionExpr.Evaluate(baseline, nil)
		if app == model.TruthFalse || avoid == model.TruthTrue || done == model.TruthTrue {
			continue
		}
		matched = append(matched, ranked{
			stability: pubRank(cand.Publication),
			lexRank:   cand.LexicalRank,
			rev:       cand.Revision,
		})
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
	return out
}

func BridgeFromDigests(candidates []BridgeCandidate, authRevs, digestRefs map[string]struct{}, limit int) []string {
	if limit <= 0 || len(authRevs) == 0 || len(digestRefs) == 0 {
		return nil
	}
	type hit struct {
		overlap   int
		stability int
		revID     string
	}
	hits := make([]hit, 0)
	for _, cand := range candidates {
		revStr := cand.Revision.RevisionID.String()
		if _, authorized := authRevs[revStr]; !authorized {
			continue
		}
		if cand.Publication != model.ProcedureActiveProbationary && cand.Publication != model.ProcedureActiveStable {
			continue
		}
		overlap := 0
		for _, r := range cand.Revision.Draft.EvidenceRefs {
			if _, ok := digestRefs[r]; ok {
				overlap++
			}
		}
		if overlap > 0 {
			hits = append(hits, hit{
				overlap:   overlap,
				stability: pubRank(cand.Publication),
				revID:     revStr,
			})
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
	return out
}

func (s *Service) BridgeFromDigestsTx(
	rx *store.ReadTx,
	authRevs, digestRefs map[string]struct{},
	limit int,
) ([]string, error) {
	if s == nil || rx == nil || limit <= 0 || len(authRevs) == 0 || len(digestRefs) == 0 {
		return nil, nil
	}
	revIDs := slices.Sorted(maps.Keys(authRevs))
	cands := make([]BridgeCandidate, 0, len(revIDs))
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
			var rev model.ProcedureRevision
			if json.Unmarshal([]byte(stmt.ColumnText(2)), &rev) != nil {
				return nil
			}
			cands = append(cands, BridgeCandidate{Revision: rev, Publication: pub})
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	return BridgeFromDigests(cands, authRevs, digestRefs, limit), nil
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

func loadCurrentProceduresByRevIDs(r *store.ReadTx, revIDs []string) (map[string]store.Procedure, error) {
	out := make(map[string]store.Procedure, len(revIDs))
	if len(revIDs) == 0 {
		return out, nil
	}
	unique := make([]string, 0, len(revIDs))
	seen := make(map[string]struct{}, len(revIDs))
	for _, id := range revIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	for start := 0; start < len(unique); start += procQueryBatchSize {
		chunk := unique[start:min(start+procQueryBatchSize, len(unique))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id, ` +
			`publication_state, support_state, title, summary, ` +
			`created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json ` +
			`FROM procedures WHERE is_current = 1 AND revision_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			row := store.Procedure{
				RevisionID:       stmt.ColumnText(0),
				ProcedureID:      stmt.ColumnText(1),
				IsCurrent:        stmt.ColumnInt64(2) != 0,
				ScopeKind:        stmt.ColumnText(3),
				RepositoryID:     sqlite.ScanNullText(stmt, 4),
				WorktreeID:       sqlite.ScanNullText(stmt, 5),
				PublicationState: stmt.ColumnText(6),
				SupportState:     sqlite.ScanNullText(stmt, 7),
				Title:            stmt.ColumnText(8),
				Summary:          stmt.ColumnText(9),
				CreatedAtUS:      stmt.ColumnInt64(10),
				OccurredAtUS:     stmt.ColumnInt64(11),
				IngestedAtUS:     stmt.ColumnInt64(12),
				UpdatedSeq:       stmt.ColumnInt64(13),
				PayloadJSON:      stmt.ColumnText(14),
			}
			out[row.RevisionID] = row
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}
