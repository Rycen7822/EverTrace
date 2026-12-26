package mcp

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"evertrace/app/governance"
	"evertrace/core/model"
	"evertrace/hosts/repo"
	"evertrace/memory/forgetting"
	"evertrace/memory/procedure"
	"evertrace/memory/search"
	"evertrace/storage/store"
)

type serviceClock struct {
	fn func() time.Time
}

func (c serviceClock) Now() time.Time {
	if c.fn != nil {
		return c.fn()
	}
	return time.Now()
}

func (c serviceClock) NowUS() int64 {
	return c.Now().UnixMicro()
}

type liveReadAuthorizer struct {
	store     *store.Store
	authority *repo.ReadAuthority
	clock     func() time.Time
	base      search.DefaultReadAuthorizer

	mu             sync.Mutex
	pendingRevokes map[model.RepositoryID]struct{}
}

var (
	_ search.ReadAuthorizer          = (*liveReadAuthorizer)(nil)
	_ governance.ReviewAccessChecker = (*liveReadAuthorizer)(nil)
)

func newLiveReadAuthorizer(st *store.Store, authority *repo.ReadAuthority, clock func() time.Time) *liveReadAuthorizer {
	if authority == nil {
		authority = repo.NewUnavailableAuthority()
	}
	if clock == nil {
		clock = time.Now
	}
	a := &liveReadAuthorizer{
		store:          st,
		authority:      authority,
		clock:          clock,
		pendingRevokes: make(map[model.RepositoryID]struct{}),
	}
	a.base = search.DefaultReadAuthorizer{
		LiveTrustEval: authority.EvaluateTrust,
		OnUntrusted:   a.recordPendingRevoke,
	}
	return a
}

func (a *liveReadAuthorizer) recordPendingRevoke(rid model.RepositoryID) {
	a.mu.Lock()
	a.pendingRevokes[rid] = struct{}{}
	a.mu.Unlock()
}

func (a *liveReadAuthorizer) FlushPendingRevocations(ctx context.Context) error {
	if a == nil || a.store == nil {
		return nil
	}
	a.mu.Lock()
	if len(a.pendingRevokes) == 0 {
		a.mu.Unlock()
		return nil
	}
	ids := slices.Sorted(maps.Keys(a.pendingRevokes))
	clear(a.pendingRevokes)
	a.mu.Unlock()

	nowUS := a.clock().UnixMicro()
	return a.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, rid := range ids {
			if _, err := tx.MarkRepositoryTrustRevoked(rid.String(), nowUS); err != nil {
				return err
			}
		}
		return nil
	})
}

func (a *liveReadAuthorizer) CheckRepositoryTrusted(ctx context.Context, repoID model.RepositoryID) (bool, error) {
	if a == nil || a.store == nil {
		return false, nil
	}
	var blocked map[model.RepositoryID]struct{}
	err := a.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var bErr error
		blocked, bErr = a.BlockedRepositories(ctx, rx, []model.RepositoryID{repoID})
		return bErr
	})
	flushErr := a.FlushPendingRevocations(ctx)
	if err != nil {
		return false, err
	}
	if flushErr != nil {
		return false, flushErr
	}
	_, isBlocked := blocked[repoID]
	return !isBlocked, nil
}

func (a *liveReadAuthorizer) BlockedRepositories(
	ctx context.Context,
	rx *store.ReadTx,
	repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	return a.base.BlockedRepositories(ctx, rx, repoIDs)
}

func (a *liveReadAuthorizer) AuthorizeCandidates(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	candidates []search.SearchCandidate,
) ([]search.SearchCandidate, map[string]struct{}, error) {
	return a.base.AuthorizeCandidates(ctx, rx, repoCtx, candidates)
}

func (a *liveReadAuthorizer) AuthorizeObject(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	objectKind, objectID, revisionID string,
	docRepoID *string,
) (bool, error) {
	return a.base.AuthorizeObject(ctx, rx, repoCtx, objectKind, objectID, revisionID, docRepoID)
}

func (a *liveReadAuthorizer) CanAccessRepositoryInTx(ctx context.Context, r store.Reader, repoID model.RepositoryID) (bool, error) {
	if a == nil {
		return false, nil
	}
	rx := storeReadTxFromReader(r)
	if rx == nil {
		return false, nil
	}
	blocked, err := a.BlockedRepositories(ctx, rx, []model.RepositoryID{repoID})
	if err != nil {
		return false, err
	}
	_, isBlocked := blocked[repoID]
	return !isBlocked, nil
}

func (a *liveReadAuthorizer) CanAccessScopeInTx(ctx context.Context, r store.Reader, scope model.Scope) (bool, error) {
	if scope.RepositoryID == "" && scope.WorktreeID == "" && scope.TaskID == "" {
		return true, nil
	}
	if a == nil {
		return false, nil
	}
	rx := storeReadTxFromReader(r)
	if rx == nil {
		return false, nil
	}
	var repoStrs, wtStrs, taskStrs []string
	if scope.RepositoryID != "" {
		repoStrs = []string{scope.RepositoryID.String()}
	}
	if scope.WorktreeID != "" {
		wtStrs = []string{scope.WorktreeID.String()}
	}
	if scope.TaskID != "" {
		taskStrs = []string{scope.TaskID.String()}
	}
	closure, err := search.ResolveScopeClosure(ctx, rx, repoStrs, wtStrs, taskStrs)
	if err != nil {
		return false, err
	}
	if closure.InvalidRepo {
		return false, nil
	}
	if len(closure.AllRepos) == 0 {
		return true, nil
	}
	blocked, err := a.BlockedRepositories(ctx, rx, slices.Sorted(maps.Keys(closure.AllRepos)))
	if err != nil {
		return false, err
	}
	return len(blocked) == 0, nil
}

func storeReadTxFromReader(r store.Reader) *store.ReadTx {
	switch v := r.(type) {
	case *store.ReadTx:
		return v
	case *store.Tx:
		if v != nil {
			return v.ReadTx
		}
	}
	return nil
}

type procedureRouterAdapter struct {
	store               *store.Store
	procSvc             *procedure.Service
	auth                search.ReadAuthorizer
	includeProbationary bool
	fallbackWorktreeID  *model.WorktreeID
	clock               func() time.Time
}

var _ search.ProcedureRouter = (*procedureRouterAdapter)(nil)

func (p *procedureRouterAdapter) BridgeFromDigests(
	_ context.Context,
	rx *store.ReadTx,
	authRevs map[string]struct{},
	digestRefs map[string]struct{},
	limit int,
) ([]string, error) {
	if p == nil || p.procSvc == nil {
		return nil, nil
	}
	return p.procSvc.BridgeFromDigestsTx(rx, authRevs, digestRefs, limit)
}

func (p *procedureRouterAdapter) MatchUntracked(
	ctx context.Context,
	req search.UntrackedMatchRequest,
) ([]model.ProcedureRevision, error) {
	if p == nil || p.procSvc == nil {
		return nil, nil
	}
	wtID := req.WorktreeID
	if wtID == nil {
		wtID = p.fallbackWorktreeID
	}
	return p.procSvc.MatchUntracked(ctx, procedure.UntrackedMatchRequest{
		Context: procedure.RouteContext{
			Intent:       mapSearchIntent(req.Intent),
			RepositoryID: req.RepositoryID,
			WorktreeID:   wtID,
		},
		CandidateRevisions: req.CandidateRevisions,
	})
}

func mapSearchIntent(intent search.SearchIntent) procedure.SearchIntent {
	switch intent {
	case search.IntentHistoryLookup:
		return procedure.IntentHistoryLookup
	case search.IntentFailureRecovery:
		return procedure.IntentFailureRecovery
	case search.IntentNormativeCheck:
		return procedure.IntentRuleLookup
	default:
		return procedure.IntentStageAssistance
	}
}

type vitalityAdapter struct {
	engine *forgetting.Engine
}

var (
	_ search.VitalityOverlay  = (*vitalityAdapter)(nil)
	_ search.VitalityRecorder = (*vitalityAdapter)(nil)
)

func (v *vitalityAdapter) OverlaySnapshot() search.VitalityOverlaySnapshot {
	if v == nil || v.engine == nil {
		return search.VitalityOverlaySnapshot{}
	}
	snap := v.engine.OverlaySnapshot()
	return search.VitalityOverlaySnapshot{
		DormantIDs: snap.DormantIDs,
		FadeBps:    snap.FadeBps,
	}
}

func (v *vitalityAdapter) RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error {
	if v == nil || v.engine == nil {
		return nil
	}
	return v.engine.RecordWeakHits(ctx, kind, ids, nowUS)
}

func (v *vitalityAdapter) RecordStrongUse(ctx context.Context, kind, id string, wakeDormant bool, nowUS int64) error {
	if v == nil || v.engine == nil {
		return nil
	}
	return v.engine.RecordStrongUse(ctx, kind, id, wakeDormant, nowUS)
}
