package mcpsvc

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/recall"
	"evertrace/internal/repo"
	"evertrace/internal/search"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// serviceClock bridges func() time.Time to search.Clock.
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

// ============================================================================
// Live Host Trust + Sticky Revocation Read Authorizer
// ============================================================================

// liveReadAuthorizer enforces durable repository read gates (scope_purges,
// user_disabled, trust_revoked), live 3-stage host trust via *repo.ReadAuthority,
// object_deletions, and suppression_hashes. Any repository observed as
// model.TrustUntrusted is queued for sticky trust_revoked persistence via
// FlushPendingRevocations (outside any enclosing read/write transaction).
type liveReadAuthorizer struct {
	store     *store.Store
	authority *repo.ReadAuthority
	clock     func() time.Time

	mu             sync.Mutex
	pendingRevokes map[model.RepositoryID]struct{}
}

var (
	_ search.ReadAuthorizer            = (*liveReadAuthorizer)(nil)
	_ recall.BlockedRepoChecker        = (*liveReadAuthorizer)(nil)
	_ governance.ReviewAccessChecker   = (*liveReadAuthorizer)(nil)
	_ governance.TxReviewAccessChecker = (*liveReadAuthorizer)(nil)
)

func newLiveReadAuthorizer(st *store.Store, authority *repo.ReadAuthority, clock func() time.Time) *liveReadAuthorizer {
	if authority == nil {
		authority = repo.NewUnavailableAuthority()
	}
	if clock == nil {
		clock = time.Now
	}
	return &liveReadAuthorizer{
		store:          st,
		authority:      authority,
		clock:          clock,
		pendingRevokes: make(map[model.RepositoryID]struct{}),
	}
}

func (a *liveReadAuthorizer) recordPendingRevoke(rid model.RepositoryID) {
	a.mu.Lock()
	a.pendingRevokes[rid] = struct{}{}
	a.mu.Unlock()
}

// FlushPendingRevocations durably marks every newly observed TrustUntrusted
// repository as trust_revoked=true in SQLite. Must be called outside any active tx.
func (a *liveReadAuthorizer) FlushPendingRevocations(ctx context.Context) error {
	if a == nil || a.store == nil {
		return nil
	}
	a.mu.Lock()
	if len(a.pendingRevokes) == 0 {
		a.mu.Unlock()
		return nil
	}
	ids := make([]model.RepositoryID, 0, len(a.pendingRevokes))
	for rid := range a.pendingRevokes {
		ids = append(ids, rid)
	}
	clear(a.pendingRevokes)
	a.mu.Unlock()

	slices.Sort(ids)
	nowUS := a.clock().UnixMicro()
	return a.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, rid := range ids {
			purged, err := isRepoPurgedSQL(tx.Conn(), rid.String())
			if err != nil {
				return err
			}
			if purged {
				continue
			}
			row, err := tx.GetRepository(rid.String())
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				return err
			}
			if row.TrustRevoked {
				continue
			}
			prevRev := row.RepositoryRevision
			row.TrustRevoked = true
			row.PredecessorRevision = &prevRev
			row.RepositoryRevision = prevRev + 1
			row.RecordedAtUS = nowUS
			row.UpdatedSeq = 0
			if row.PayloadJSON != "" {
				var parsed map[string]any
				if json.Unmarshal([]byte(row.PayloadJSON), &parsed) == nil {
					parsed["trust_revoked"] = true
					parsed["repository_revision"] = row.RepositoryRevision
					if updatedJSON, err := json.Marshal(parsed); err == nil {
						row.PayloadJSON = string(updatedJSON)
					}
				}
			}
			if err := tx.UpsertRepository(*row); err != nil {
				return err
			}
		}
		return nil
	})
}

// CheckRepositoryTrusted evaluates live trust + durable gates for repoID and
// flushes any newly observed sticky trust_revoked transition immediately.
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

// BlockedRepositories implements search.ReadAuthorizer and recall.BlockedRepoChecker.
func (a *liveReadAuthorizer) BlockedRepositories(
	ctx context.Context,
	rx *store.ReadTx,
	repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	blocked := make(map[model.RepositoryID]struct{})
	if len(repoIDs) == 0 {
		return blocked, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, search.ErrDeadlineExhausted
	}
	if rx == nil {
		return nil, search.ErrStore
	}

	seen := make(map[model.RepositoryID]struct{}, len(repoIDs))
	for _, rid := range repoIDs {
		if ctx != nil && ctx.Err() != nil {
			return nil, search.ErrDeadlineExhausted
		}
		if _, dup := seen[rid]; dup {
			continue
		}
		seen[rid] = struct{}{}

		purged, err := isRepoPurgedSQL(rx.Conn(), rid.String())
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				return nil, search.ErrDeadlineExhausted
			}
			return nil, err
		}
		if purged {
			blocked[rid] = struct{}{}
			continue
		}

		repoRow, err := rx.GetRepository(rid.String())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				blocked[rid] = struct{}{}
				continue
			}
			if ctx != nil && ctx.Err() != nil {
				return nil, search.ErrDeadlineExhausted
			}
			return nil, err
		}
		if repoRow.UserDisabled || repoRow.TrustRevoked {
			blocked[rid] = struct{}{}
			continue
		}

		trust := a.authority.EvaluateTrust(ctx, repoRow.CurrentPath)
		if trust != model.TrustTrusted {
			blocked[rid] = struct{}{}
			if trust == model.TrustUntrusted {
				a.recordPendingRevoke(rid)
			}
		}
	}
	return blocked, nil
}

// AuthorizeCandidates implements search.ReadAuthorizer.
func (a *liveReadAuthorizer) AuthorizeCandidates(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	candidates []search.SearchCandidate,
) ([]search.SearchCandidate, map[string]struct{}, error) {
	if len(candidates) == 0 {
		return []search.SearchCandidate{}, map[string]struct{}{}, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, search.ErrDeadlineExhausted
	}

	closures, err := search.ResolveCandidateClosures(ctx, rx, candidates)
	if err != nil {
		return nil, nil, err
	}

	repoSet := make(map[model.RepositoryID]struct{}, len(candidates)+1)
	if repoCtx != nil {
		repoSet[*repoCtx] = struct{}{}
	}
	for _, cl := range closures {
		for rid := range cl.AllRepos {
			repoSet[rid] = struct{}{}
		}
	}
	blockedRepos, err := a.BlockedRepositories(ctx, rx, sortedLiveRepoIDs(repoSet))
	if err != nil {
		return nil, nil, err
	}

	suppressedHashes := map[string]struct{}{}
	if rx != nil {
		if snap, sErr := search.LoadCurrentSuppression(rx); sErr == nil && snap.Available {
			suppressedHashes = snap.RefHashes
		}
	}

	authorized := make([]search.SearchCandidate, 0, len(candidates))
	blockedIDs := make(map[string]struct{})

	for i, c := range candidates {
		if ctx != nil && ctx.Err() != nil {
			return nil, nil, search.ErrDeadlineExhausted
		}
		if !search.ClosureAllowed(closures[i], repoCtx, blockedRepos) {
			blockedIDs[c.CandidateID] = struct{}{}
			continue
		}
		if c.SuppressionRefHash != "" {
			if _, sup := suppressedHashes[c.SuppressionRefHash]; sup {
				blockedIDs[c.CandidateID] = struct{}{}
				continue
			}
		}
		if rx != nil && isObjectDeletedSQL(rx.Conn(), c.ObjectKind, c.SourceRef) {
			blockedIDs[c.CandidateID] = struct{}{}
			continue
		}
		authorized = append(authorized, c)
	}
	return authorized, blockedIDs, nil
}

// AuthorizeObject implements search.ReadAuthorizer.
func (a *liveReadAuthorizer) AuthorizeObject(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	objectKind, objectID, revisionID string,
	docRepoID *string,
) (bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, search.ErrDeadlineExhausted
	}
	closure, err := search.ResolveObjectClosure(ctx, rx, objectKind, objectID, revisionID, docRepoID)
	if err != nil {
		return false, err
	}
	if closure.InvalidRepo {
		return false, nil
	}
	repoSet := make(map[model.RepositoryID]struct{}, len(closure.AllRepos)+1)
	if repoCtx != nil {
		repoSet[*repoCtx] = struct{}{}
	}
	for rid := range closure.AllRepos {
		repoSet[rid] = struct{}{}
	}
	blocked, err := a.BlockedRepositories(ctx, rx, sortedLiveRepoIDs(repoSet))
	if err != nil {
		return false, err
	}
	if !search.ClosureAllowed(closure, repoCtx, blocked) {
		return false, nil
	}
	if rx != nil && isObjectDeletedSQL(rx.Conn(), objectKind, objectID) {
		return false, nil
	}
	return true, nil
}

// CanAccessRepository implements governance.ReviewAccessChecker for callers
// outside an active store transaction. Callers holding *store.ReadTx or
// *store.Tx MUST use CanAccessRepositoryInTx to avoid nested WithReadTx /
// fence-writerMu lock-order deadlocks.
func (a *liveReadAuthorizer) CanAccessRepository(ctx context.Context, repoID model.RepositoryID) (bool, error) {
	if a == nil || a.store == nil {
		return false, nil
	}
	var blocked map[model.RepositoryID]struct{}
	err := a.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var bErr error
		blocked, bErr = a.BlockedRepositories(ctx, rx, []model.RepositoryID{repoID})
		return bErr
	})
	if err != nil {
		return false, err
	}
	_, isBlocked := blocked[repoID]
	return !isBlocked, nil
}

// CanAccessScope implements governance.ReviewAccessChecker for callers outside
// an active store transaction.
func (a *liveReadAuthorizer) CanAccessScope(ctx context.Context, scope model.Scope) (bool, error) {
	if scope.RepositoryID == "" && scope.WorktreeID == "" && scope.TaskID == "" {
		return true, nil
	}
	if a == nil || a.store == nil {
		return false, nil
	}
	var allowed bool
	err := a.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var cErr error
		allowed, cErr = a.CanAccessScopeInTx(ctx, rx, scope)
		return cErr
	})
	return allowed, err
}

// CanAccessRepositoryInTx implements governance.TxReviewAccessChecker by
// querying the caller's already-open *store.ReadTx or *store.Tx directly with
// ZERO nested WithReadTx (no fence.RLock, no readerSem permit acquisition).
func (a *liveReadAuthorizer) CanAccessRepositoryInTx(ctx context.Context, r store.Reader, repoID model.RepositoryID) (bool, error) {
	if a == nil {
		return false, nil
	}
	rx := storeReadTxFromReader(r)
	if rx == nil {
		return a.CanAccessRepository(ctx, repoID)
	}
	blocked, err := a.BlockedRepositories(ctx, rx, []model.RepositoryID{repoID})
	if err != nil {
		return false, err
	}
	_, isBlocked := blocked[repoID]
	return !isBlocked, nil
}

// CanAccessScopeInTx implements governance.TxReviewAccessChecker without
// opening a nested read transaction.
func (a *liveReadAuthorizer) CanAccessScopeInTx(ctx context.Context, r store.Reader, scope model.Scope) (bool, error) {
	if scope.RepositoryID == "" && scope.WorktreeID == "" && scope.TaskID == "" {
		return true, nil
	}
	if a == nil {
		return false, nil
	}
	rx := storeReadTxFromReader(r)
	if rx == nil {
		return a.CanAccessScope(ctx, scope)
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
	blocked, err := a.BlockedRepositories(ctx, rx, sortedLiveRepoIDs(closure.AllRepos))
	if err != nil {
		return false, err
	}
	return len(blocked) == 0, nil
}

func sortedLiveRepoIDs(m map[model.RepositoryID]struct{}) []model.RepositoryID {
	if len(m) == 0 {
		return nil
	}
	out := make([]model.RepositoryID, 0, len(m))
	for rid := range m {
		out = append(out, rid)
	}
	slices.Sort(out)
	return out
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

func isRepoPurgedSQL(conn *sqlite3.Conn, repoID string) (bool, error) {
	stmt, _, err := conn.Prepare(`SELECT 1 FROM scope_purges WHERE repository_id = ? LIMIT 1`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, repoID)
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func isObjectDeletedSQL(conn *sqlite3.Conn, objectKind, objectID string) bool {
	if objectID == "" {
		return false
	}
	targetKind := objectKind
	switch objectKind {
	case "atom_revision":
		targetKind = "atom"
	case "procedure_revision":
		targetKind = "procedure"
	}
	stmt, _, err := conn.Prepare(`SELECT 1 FROM object_deletions WHERE target_kind = ? AND target_id = ? LIMIT 1`)
	if err != nil {
		return false
	}
	defer stmt.Close()
	stmt.BindText(1, targetKind)
	stmt.BindText(2, objectID)
	return stmt.Step()
}

// ============================================================================
// ProcedureRouter Adapter (search.ProcedureRouter -> internal/procedure.Service)
// ============================================================================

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
	ctx context.Context,
	rx *store.ReadTx,
	authRevs map[string]struct{},
	digestRefs map[string]struct{},
	limit int,
) ([]string, error) {
	if p == nil || rx == nil || limit <= 0 || len(digestRefs) == 0 {
		return nil, nil
	}
	// Fail closed when caller supplies an explicit empty authorization set.
	if authRevs != nil && len(authRevs) == 0 {
		return nil, nil
	}
	pubClause := `p.publication_state = 'active_stable'`
	if p.includeProbationary {
		pubClause = `p.publication_state IN ('active_stable', 'active_probationary')`
	}
	q := `SELECT p.revision_id, p.procedure_id, p.repository_id, p.worktree_id, ` +
		`p.publication_state, p.payload_json
		FROM procedures p
		WHERE p.is_current = 1
		  AND ` + pubClause + `
		  AND NOT EXISTS (
			SELECT 1 FROM memory_vitality mv
			WHERE mv.object_kind = 'procedure' AND mv.object_id = p.procedure_id AND mv.state = 'dormant'
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM object_deletions od
			WHERE od.target_kind = 'procedure' AND od.target_id = p.procedure_id
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM suppression_hashes sh
			WHERE (sh.target_kind = 'procedure' AND sh.target_id = p.procedure_id)
			   OR sh.ref_hash = p.procedure_id
			   OR sh.ref_hash = p.revision_id
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM search_docs sd
			WHERE (sd.candidate_id = p.revision_id OR sd.source_ref = p.procedure_id)
			  AND sd.suppression_ref_hash IS NOT NULL
			  AND EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sd.suppression_ref_hash)
		  )`
	stmt, _, err := rx.Conn().Prepare(q)
	if err != nil {
		return nil, err
	}
	type rawProc struct {
		revID  string
		procID string
		repoID *string
		wtID   *string
		pub    model.ProcedurePublicationState
		rev    model.ProcedureRevision
	}
	var rows []rawProc
	for stmt.Step() {
		revID := stmt.ColumnText(0)
		if authRevs != nil {
			if _, ok := authRevs[revID]; !ok {
				continue
			}
		}
		procID := stmt.ColumnText(1)
		var repoPtr, wtPtr *string
		if stmt.ColumnType(2) != sqlite3.NULL {
			s := stmt.ColumnText(2)
			repoPtr = &s
		}
		if stmt.ColumnType(3) != sqlite3.NULL {
			s := stmt.ColumnText(3)
			wtPtr = &s
		}
		pub := model.ProcedurePublicationState(stmt.ColumnText(4))
		var rev model.ProcedureRevision
		if jErr := json.Unmarshal([]byte(stmt.ColumnText(5)), &rev); jErr != nil {
			continue
		}
		rows = append(rows, rawProc{
			revID: revID, procID: procID, repoID: repoPtr, wtID: wtPtr, pub: pub, rev: rev,
		})
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}
	if len(rows) == 0 {
		return nil, nil
	}

	var fallbackRepo *model.RepositoryID
	if p.fallbackWorktreeID != nil {
		if wt, wErr := rx.GetCurrentWorktree(p.fallbackWorktreeID.String()); wErr == nil {
			if rid, pErr := model.ParseRepositoryID(wt.RepositoryID); pErr == nil {
				fallbackRepo = &rid
			}
		}
	}

	effectiveAuth := make(map[string]struct{}, len(rows))
	cands := make([]procedure.BridgeCandidate, 0, len(rows))
	for _, r := range rows {
		effectiveRepo := r.repoID
		if effectiveRepo == nil && r.wtID != nil && *r.wtID != "" {
			wt, wErr := rx.GetCurrentWorktree(*r.wtID)
			if wErr != nil {
				continue
			}
			if wt.RepositoryID != "" {
				ridStr := wt.RepositoryID
				effectiveRepo = &ridStr
			}
		}
		if p.auth != nil {
			ok, aErr := p.auth.AuthorizeObject(
				ctx, rx, fallbackRepo, "procedure_revision", r.procID, r.revID, effectiveRepo,
			)
			if aErr != nil {
				return nil, aErr
			}
			if !ok {
				continue
			}
		}
		effectiveAuth[r.revID] = struct{}{}
		cands = append(cands, procedure.BridgeCandidate{
			Revision:    r.rev,
			Publication: r.pub,
		})
	}
	return procedure.BridgeFromDigests(cands, effectiveAuth, digestRefs, limit), nil
}

func (p *procedureRouterAdapter) RouteTracked(
	ctx context.Context,
	req search.TrackedRouteRequest,
) ([]search.RoutedProcedureItem, error) {
	if p == nil || p.procSvc == nil || p.store == nil || req.Anchor.WorkstreamID == nil || req.Anchor.EpisodeRevisionID == nil {
		return nil, nil
	}

	var (
		constraints  model.ConstraintState
		prevConstr   *model.ConstraintState
		activeAtt    *procedure.AttemptRecord
		scenarioGood bool
	)
	if err := p.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		c, prev, att, ok, err := loadRouteConstraints(rx, *req.Anchor.EpisodeRevisionID, *req.Anchor.WorkstreamID)
		if err != nil {
			return err
		}
		constraints = c
		prevConstr = prev
		activeAtt = att
		scenarioGood = ok
		return nil
	}); err != nil {
		return nil, err
	}

	reqID := model.RequestID(req.RequestID)
	if reqID.Validate() != nil {
		reqID = model.NewRequestID()
	}

	routeRes, err := p.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID: reqID,
		Context: procedure.RouteContext{
			Intent:       mapSearchIntent(req.Intent),
			TaskID:       req.Anchor.TaskID,
			RepositoryID: req.Anchor.RepositoryID,
			WorktreeID:   req.Anchor.WorktreeID,
		},
		WorkstreamID:        *req.Anchor.WorkstreamID,
		EpisodeRevisionID:   *req.Anchor.EpisodeRevisionID,
		CandidateRevisions:  req.CandidateRevisions,
		Constraints:         constraints,
		PreviousConstraints: prevConstr,
		ScenarioFresh:       scenarioGood,
		ActiveAttempt:       activeAtt,
		RecordUsage:         true,
		NowUS:               req.NowUS,
	})
	if err != nil {
		return nil, err
	}
	if len(routeRes.Items) == 0 {
		return nil, nil
	}

	// Load full procedure revisions for presentation metadata (title, description, kind, when, updated_at).
	revMap := make(map[model.RevisionID]model.ProcedureRevision, len(routeRes.Items))
	_ = p.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM procedures WHERE revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, item := range routeRes.Items {
			stmt.Reset()
			stmt.BindText(1, item.RevisionID.String())
			if stmt.Step() {
				var rev model.ProcedureRevision
				if json.Unmarshal([]byte(stmt.ColumnText(0)), &rev) == nil {
					revMap[item.RevisionID] = rev
				}
			}
		}
		return stmt.Err()
	})

	out := make([]search.RoutedProcedureItem, 0, len(routeRes.Items))
	for _, item := range routeRes.Items {
		decision := "DEFER"
		if item.Decision == procedure.DecisionApply {
			decision = "APPLY"
		}
		var draftPtr *model.ProcedureDraft
		var updatedAtUS int64
		if rev, ok := revMap[item.RevisionID]; ok {
			d := rev.Draft
			draftPtr = &d
			updatedAtUS = rev.CreatedAtUS
		}
		out = append(out, search.RoutedProcedureItem{
			ProcedureID:   item.ProcedureID,
			RevisionID:    item.RevisionID,
			Decision:      decision,
			Reason:        item.Reason,
			GuardrailOnly: item.Mode == procedure.GuidanceGuardrailOnly,
			UsageTracked:  true,
			Draft:         draftPtr,
			UpdatedAtUS:   updatedAtUS,
			Avoid:         item.Avoid,
			Excludes:      item.Excludes,
			Pitfalls:      item.Pitfalls,
			Actions:       item.Actions,
			Done:          item.Done,
		})
	}
	return out, nil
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

func loadRouteConstraints(
	rx *store.ReadTx,
	epRevID model.RevisionID,
	wsID model.WorkstreamID,
) (current model.ConstraintState, previous *model.ConstraintState, attempt *procedure.AttemptRecord, fresh bool, err error) {
	cps, err := rx.ListWorkCheckpointsByEpisode(epRevID.String(), 64)
	if err != nil {
		return model.ConstraintState{}, nil, nil, false, err
	}
	type cpItem struct {
		cp  procedure.WorkCheckpointRecord
		seq int64
	}
	var parsed []cpItem
	for _, row := range cps {
		var cp procedure.WorkCheckpointRecord
		if json.Unmarshal([]byte(row.PayloadJSON), &cp) == nil {
			parsed = append(parsed, cpItem{cp: cp, seq: row.UpdatedSeq})
		}
	}
	if len(parsed) > 0 {
		slices.SortFunc(parsed, func(a, b cpItem) int {
			if c := cmp.Compare(a.cp.SourceWatermark, b.cp.SourceWatermark); c != 0 {
				return c
			}
			return cmp.Compare(a.seq, b.seq)
		})
		latest := parsed[len(parsed)-1].cp
		if len(latest.ActiveAttemptIDs) == 1 {
			attempt = loadAttemptRecord(rx, latest.ActiveAttemptIDs[0], wsID)
		}
		current = checkpointToConstraintState(latest, attempt)
		if len(parsed) >= 2 {
			prev := checkpointToConstraintState(parsed[len(parsed)-2].cp, nil)
			previous = &prev
		}
		return current, previous, attempt, true, nil
	}

	// Fallback: derive baseline constraint state from the open work_episode's phase_contract.
	stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM work_episodes WHERE revision_id = ? AND is_current = 1`)
	if err != nil {
		return model.ConstraintState{}, nil, nil, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, epRevID.String())
	if !stmt.Step() {
		return model.ConstraintState{}, nil, nil, false, stmt.Err()
	}
	var ep model.WorkEpisode
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ep); err != nil {
		return model.ConstraintState{}, nil, nil, false, nil
	}
	bindings := []model.ConstraintBinding{
		{Field: model.FieldPhaseKind, Value: model.TextValue(string(ep.PhaseContract.PhaseKind))},
		{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
		{Field: model.FieldPhase, Value: model.TextValue(ep.PhaseContract.PhaseLabel)},
	}
	return model.ConstraintState{Bindings: bindings}, nil, nil, ep.LifecycleStatus == model.EpisodeOpen, nil
}

func loadAttemptRecord(rx *store.ReadTx, attID model.AttemptID, wsID model.WorkstreamID) *procedure.AttemptRecord {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT payload_json FROM work_attempts
		WHERE attempt_id = ? AND workstream_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil
	}
	defer stmt.Close()
	stmt.BindText(1, attID.String())
	stmt.BindText(2, wsID.String())
	if !stmt.Step() {
		return nil
	}
	var att procedure.AttemptRecord
	if json.Unmarshal([]byte(stmt.ColumnText(0)), &att) != nil {
		return nil
	}
	return &att
}

func checkpointToConstraintState(cp procedure.WorkCheckpointRecord, att *procedure.AttemptRecord) model.ConstraintState {
	bindings := []model.ConstraintBinding{
		{Field: model.FieldPhaseKind, Value: model.TextValue(string(cp.PhaseContract.PhaseKind))},
		{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
		{Field: model.FieldVerifierState, Value: model.TextValue(string(cp.VerifierState))},
		{Field: model.FieldPhase, Value: model.TextValue(cp.PhaseContract.PhaseLabel)},
	}
	if att != nil && att.FailureSignature != nil {
		bindings = append(bindings, model.ConstraintBinding{
			Field: model.FieldFailureSignature,
			Value: model.TextValue(*att.FailureSignature),
		})
	}
	return model.ConstraintState{Bindings: bindings}
}

// ============================================================================
// RecallNeedValidator Adapter (search.RecallNeedValidator -> internal/recall)
// ============================================================================

type recallValidatorAdapter struct {
	sourceReadable recall.SourceReadabilityChecker
}

var _ search.RecallNeedValidator = (*recallValidatorAdapter)(nil)

func (v *recallValidatorAdapter) RevalidateForDelivery(
	ctx context.Context,
	r *store.ReadTx,
	need model.RecallNeed,
	nowUS int64,
) (search.RecallValidationOutcome, error) {
	checker := v.sourceReadable
	if checker == nil {
		checker = recall.DefaultSourceReadabilityChecker{}
	}
	val, err := recall.RevalidateNeedForDelivery(ctx, r, need, checker, nowUS)
	if err != nil {
		return search.RecallValidationOutcome{}, err
	}
	switch val.Kind {
	case recall.ValidityValid:
		return search.RecallValidationOutcome{Kind: search.RecallValid}, nil
	case recall.ValidityTerminal:
		return search.RecallValidationOutcome{
			Kind:          search.RecallTerminal,
			TerminalState: val.TerminalState,
		}, nil
	default:
		return search.RecallValidationOutcome{Kind: search.RecallUnavailable}, nil
	}
}

// ============================================================================
// Vitality Adapter (*forgetting.Engine -> search.VitalityOverlay & Recorder)
// ============================================================================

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
