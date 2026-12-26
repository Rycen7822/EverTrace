package mcp

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"

	"evertrace/app/governance"
	"evertrace/core/model"
	"evertrace/hosts/repo"
	"evertrace/memory/forgetting"
	"evertrace/memory/procedure"
	"evertrace/memory/recall"
	"evertrace/memory/search"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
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
	_ recall.BlockedRepoChecker      = (*liveReadAuthorizer)(nil)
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
	if p == nil || rx == nil || limit <= 0 || len(digestRefs) == 0 || len(authRevs) == 0 {
		return nil, nil
	}

	const bridgeBatchSize = 64
	revIDs := slices.Sorted(maps.Keys(authRevs))
	cands := make([]procedure.BridgeCandidate, 0, len(revIDs))
	for start := 0; start < len(revIDs); start += bridgeBatchSize {
		chunk := revIDs[start:min(start+bridgeBatchSize, len(revIDs))]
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
			cands = append(cands, procedure.BridgeCandidate{
				Revision:    rev,
				Publication: pub,
			})
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	return procedure.BridgeFromDigests(cands, authRevs, digestRefs, limit), nil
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

type recallServiceAdapter struct {
	sourceReadable recall.SourceReadabilityChecker
	blockedChecker recall.BlockedRepoChecker
}

var (
	_ search.RecallNeedValidator = (*recallServiceAdapter)(nil)
	_ search.RecallLedgerWriter  = (*recallServiceAdapter)(nil)
)

func (v *recallServiceAdapter) RevalidateForDelivery(
	ctx context.Context,
	r *store.ReadTx,
	need model.RecallNeed,
	nowUS int64,
) (search.RecallValidationOutcome, error) {
	checker := v.sourceReadable
	if checker == nil {
		checker = recall.DefaultSourceReadabilityChecker{}
	}
	val, err := recall.RevalidateNeedForDeliveryWithChecker(ctx, r, need, checker, v.blockedChecker, nowUS)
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

func (v *recallServiceAdapter) RecordAgentResponse(
	ctx context.Context,
	st *store.Store,
	needID model.RecallNeedID,
	resp model.RecallAgentResponse,
	requestID string,
	nowUS int64,
	checkScopeBlocked func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed) (bool, error),
	revalidate func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (search.RecallValidationOutcome, error),
) (model.RecallNeed, search.RecallAgentResponseOutcome, error) {
	updated, out, err := recall.RecordAgentResponse(
		ctx, st, needID, resp, requestID, nowUS,
		recall.LedgerTransitionOpts{
			ScopeBlocked: checkScopeBlocked,
			Revalidate:   wrapRecallRevalidate(revalidate),
		},
	)
	return updated, mapRecallAgentResponseOutcome(out), err
}

func (v *recallServiceAdapter) TransitionNeedTerminal(
	ctx context.Context,
	st *store.Store,
	needID model.RecallNeedID,
	terminalState model.RecallObligationState,
	nowUS int64,
	revalidate func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (search.RecallValidationOutcome, error),
) error {
	return recall.TransitionNeedTerminal(
		ctx, st, needID, terminalState, nowUS, wrapRecallRevalidate(revalidate),
	)
}

func wrapRecallRevalidate(
	fn func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (search.RecallValidationOutcome, error),
) func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (recall.NeedValidity, error) {
	if fn == nil {
		return nil
	}
	return func(ctx context.Context, rx *store.ReadTx, live model.RecallNeed, nowUS int64) (recall.NeedValidity, error) {
		out, err := fn(ctx, rx, live, nowUS)
		if err != nil {
			return recall.NeedValidity{}, err
		}
		switch out.Kind {
		case search.RecallValid:
			return recall.NeedValidity{Kind: recall.ValidityValid}, nil
		case search.RecallTerminal:
			return recall.NeedValidity{
				Kind:          recall.ValidityTerminal,
				TerminalState: out.TerminalState,
			}, nil
		default:
			return recall.NeedValidity{Kind: recall.ValidityUnavailable}, nil
		}
	}
}

func mapRecallAgentResponseOutcome(out recall.AgentResponseOutcome) search.RecallAgentResponseOutcome {
	switch out {
	case recall.ResponseCommitted:
		return search.RecallUpdateCommitted
	case recall.ResponseAlreadyReturned:
		return search.RecallUpdateAlreadyReturned
	case recall.ResponseNotClaimable:
		return search.RecallUpdateNotClaimable
	case recall.ResponseUnavailable:
		return search.RecallUpdateUnavailable
	case recall.ResponseRepoRestricted:
		return search.RecallUpdateRepoRestricted
	default:
		return search.RecallUpdateNotClaimable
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
