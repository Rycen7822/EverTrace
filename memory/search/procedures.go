package search

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func (s *Service) routeOrMatchProcedures(
	ctx context.Context,
	deadline time.Time,
	frontier int64,
	anchor QueryAnchor,
	scopedRepo *model.RepositoryID,
	scopeBoundary *ScopeBoundary,
	intent SearchIntent,
	scopeLabel string,
	cfg config.Config,
	procRevSet map[string]struct{},
	procRevToID map[string]string,
	digestBridgeRefs map[string]struct{},
	vitalitySnap VitalityOverlaySnapshot,
	suppression SuppressionSnapshot,
	auth ReadAuthorizer,
) ([]ServiceItem, map[string]struct{}, VitalityOverlaySnapshot, SuppressionSnapshot) {
	omitted := make(map[string]struct{})
	callCtx, cancel := contextWithClockDeadline(ctx, deadline, s.clock())
	defer cancel()

	var (
		procScope procScopeContext
		ex        exclusionChecker
	)
	rxErr := s.Store.WithReadTx(callCtx, func(rx *store.ReadTx) error {
		freshSupp, freshVit, lErr := loadSuppressionAndVitality(rx, nil)
		if lErr != nil {
			return lErr
		}
		delIDs, supIDs, dErr := loadDeletedAndSuppressedProcIDs(rx.Conn())
		if dErr != nil {
			return dErr
		}
		vitalitySnap, suppression = freshVit, freshSupp
		ex = exclusionChecker{
			vitality:          freshVit,
			suppression:       freshSupp,
			deletedProcIDs:    delIDs,
			suppressedProcIDs: supIDs,
		}

		sc, scErr := resolveProcScopeContext(callCtx, rx, anchor, scopedRepo, scopeBoundary)
		if scErr != nil {
			return scErr
		}
		procScope = sc

		for revID := range procRevSet {
			knownProcID := procRevToID[revID]
			if ex.isProcedureExcluded(rx, knownProcID, revID, false) {
				delete(procRevSet, revID)
				continue
			}
			pRow, lookupErr := rx.GetProcedureByRef(revID)
			if lookupErr == nil {
				if !pRow.IsCurrent || ex.isProcedureExcluded(rx, pRow.ProcedureID, revID, true) {
					delete(procRevSet, revID)
					continue
				}
				effRepo, okRepo := resolveProcedureRowEffectiveRepo(rx, pRow.RepositoryID, pRow.WorktreeID)
				if !okRepo || !procRowMatchesScope(pRow.ScopeKind, effRepo, pRow.WorktreeID, procScope) {
					delete(procRevSet, revID)
				}
			} else if errors.Is(lookupErr, store.ErrNotFound) {
				if isObjectSuppressedInDB(rx.Conn(), "procedure", knownProcID, revID) {
					delete(procRevSet, revID)
				}
			} else {
				delete(procRevSet, revID)
			}
		}

		if len(digestBridgeRefs) > 0 && len(procRevSet) < 2 {
			for digID := range digestBridgeRefs {
				if !strings.HasPrefix(digID, "sdig:") {
					continue
				}
				if d, err := rx.GetSemanticDigestByID(digID); err == nil {
					var parsed model.SemanticDigest
					if json.Unmarshal([]byte(d.PayloadJSON), &parsed) == nil {
						n := min(len(parsed.SelectedDirectRefs), 12)
						for i := 0; i < n; i++ {
							digestBridgeRefs[parsed.SelectedDirectRefs[i]] = struct{}{}
						}
					}
				}
			}
			room := 2 - len(procRevSet)
			if room <= 0 {
				return nil
			}
			authRevs, aErr := loadAuthorizedBridgeProcedureRevs(
				callCtx, rx, anchor, scopedRepo, scopeBoundary,
				cfg.Procedure.IncludeProbationary, vitalitySnap, suppression, auth,
			)
			if aErr != nil {
				return nil
			}
			bridged, bErr := s.ProcedureRouter.BridgeFromDigests(
				callCtx, rx, authRevs, digestBridgeRefs, room,
			)
			if bErr != nil {
				return nil
			}
			for _, revID := range bridged {
				if _, ok := authRevs[revID]; ok {
					procRevSet[revID] = struct{}{}
				}
			}
		}
		return nil
	})
	if rxErr != nil {
		return nil, omitted, vitalitySnap, suppression
	}

	if len(procRevSet) == 0 {
		return nil, omitted, vitalitySnap, suppression
	}
	revList := sortedSetKeys(procRevSet)
	for _, id := range revList {
		omitted[id] = struct{}{}
	}

	var items []ServiceItem
	matched, err := s.ProcedureRouter.MatchUntracked(callCtx, UntrackedMatchRequest{
		Frontier:            frontier,
		RepositoryID:        procScope.effRepo,
		WorktreeID:          procScope.effWt,
		Intent:              intent,
		CandidateRevisions:  revList,
		IncludeProbationary: cfg.Procedure.IncludeProbationary,
	})
	if err != nil {
		return nil, omitted, vitalitySnap, suppression
	}
	if len(matched) > 2 {
		matched = matched[:2]
	}
	for _, rev := range matched {
		pidStr := rev.ProcedureID.String()
		revStr := rev.RevisionID.String()
		if _, ok := procRevSet[revStr]; !ok ||
			ex.isProcedureExcluded(nil, pidStr, revStr, false) ||
			!procedureDraftMatchesScope(&rev.Draft, procScope) {
			delete(omitted, revStr)
			continue
		}
		text, mErr := FormatDraftProcedurePresentation(rev.Draft, rev.CreatedAtUS, "scope_matched_untracked")
		if mErr != nil {
			continue
		}
		delete(omitted, revStr)
		items = append(items, ServiceItem{
			Partition:            PartitionProcedure,
			Kind:                 "procedure_revision",
			ObjectRef:            pidStr,
			ObjectRevisionRef:    revStr,
			Scope:                scopeLabel,
			Applicability:        "apply",
			Authority:            "none",
			ContentTrust:         model.ContentTrustUntrustedSourceContent,
			InstructionAuthority: model.InstructionAuthorityNone,
			Text:                 RedactOutputText(text, s.DeviceKey),
		})
	}
	return items, omitted, vitalitySnap, suppression
}

func hasInSet(m map[string]struct{}, key string) bool {
	if len(m) == 0 || key == "" {
		return false
	}
	_, ok := m[key]
	return ok
}

type procScopeContext struct {
	scopeBoundary *ScopeBoundary
	effRepo       *model.RepositoryID
	effWt         *model.WorktreeID
	anchor        QueryAnchor
	taskRepos     map[model.RepositoryID]struct{}
	taskWts       map[model.WorktreeID]struct{}
	taskInvalid   bool
}

func resolveProcScopeContext(
	ctx context.Context,
	rx *store.ReadTx,
	anchor QueryAnchor,
	scopedRepo *model.RepositoryID,
	scopeBoundary *ScopeBoundary,
) (procScopeContext, error) {
	effRepo := scopedRepo
	if effRepo == nil {
		effRepo = anchor.RepositoryID
	}
	sc := procScopeContext{
		scopeBoundary: scopeBoundary,
		effRepo:       effRepo,
		anchor:        anchor,
	}
	if scopeBoundary == nil {
		sc.effWt = anchor.WorktreeID
		return sc, nil
	}
	switch scopeBoundary.Kind {
	case ScopeBoundaryRepository:
		r := scopeBoundary.RepositoryID
		sc.effRepo = &r
		sc.effWt = nil
	case ScopeBoundaryWorktree:
		w := scopeBoundary.WorktreeID
		sc.effWt = &w
		if sc.effRepo == nil && rx != nil {
			if cl, err := ResolveScopeClosure(ctx, rx, nil, []string{w.String()}, nil); err == nil && !cl.InvalidRepo && len(cl.DirectRepos) == 1 {
				for r := range cl.DirectRepos {
					rc := r
					sc.effRepo = &rc
				}
			}
		}
	case ScopeBoundaryTask:
		if rx != nil {
			cl, err := ResolveScopeClosure(ctx, rx, nil, nil, []string{scopeBoundary.TaskID.String()})
			if err != nil {
				return procScopeContext{}, err
			}
			sc.taskRepos = cl.AllRepos
			sc.taskWts = cl.Worktrees
			sc.taskInvalid = cl.InvalidRepo
			if sc.effRepo == nil && len(sc.taskRepos) == 1 {
				for r := range sc.taskRepos {
					rc := r
					sc.effRepo = &rc
				}
			}
		}
		if anchor.WorktreeID != nil {
			if len(sc.taskWts) == 0 {
				sc.effWt = anchor.WorktreeID
			} else if _, ok := sc.taskWts[*anchor.WorktreeID]; ok {
				sc.effWt = anchor.WorktreeID
			}
		}
		if sc.effWt == nil && len(sc.taskWts) == 1 {
			for w := range sc.taskWts {
				wc := w
				sc.effWt = &wc
			}
		}
	default:
		sc.effRepo = nil
		sc.effWt = nil
	}
	return sc, nil
}

func resolveProcedureRowEffectiveRepo(rx *store.ReadTx, repoID, wtID *string) (*string, bool) {
	if repoID != nil && *repoID != "" {
		return repoID, true
	}
	if wtID != nil && *wtID != "" {
		if rx == nil {
			return nil, false
		}
		wt, err := rx.GetCurrentWorktree(*wtID)
		if err != nil {
			return nil, false
		}
		if wt.RepositoryID != "" {
			ridStr := wt.RepositoryID
			return &ridStr, true
		}
	}
	return nil, true
}

func procRowMatchesScope(
	scopeKind string,
	effectiveRepo *string,
	wtID *string,
	sc procScopeContext,
) bool {
	var (
		rowRepo model.RepositoryID
		hasRepo bool
		rowWt   model.WorktreeID
		hasWt   bool
	)
	if effectiveRepo != nil && *effectiveRepo != "" {
		rid, err := model.ParseRepositoryID(*effectiveRepo)
		if err != nil {
			return false
		}
		rowRepo = rid
		hasRepo = true
	}
	if wtID != nil && *wtID != "" {
		wid, err := model.ParseWorktreeID(*wtID)
		if err != nil {
			return false
		}
		rowWt = wid
		hasWt = true
	}
	if scopeKind == string(model.ScopeRepository) && !hasRepo {
		return false
	}
	if scopeKind == string(model.ScopeWorktree) && (!hasWt || !hasRepo) {
		return false
	}
	isGlobal := (scopeKind == string(model.ScopeGlobal) || scopeKind == "") && !hasRepo && !hasWt
	if scopeKind == string(model.ScopeGlobal) && (hasRepo || hasWt) {
		return false
	}

	if sc.scopeBoundary != nil {
		switch sc.scopeBoundary.Kind {
		case ScopeBoundaryRepository:
			if isGlobal {
				return true
			}
			return hasRepo && rowRepo == sc.scopeBoundary.RepositoryID
		case ScopeBoundaryWorktree:
			if isGlobal {
				return true
			}
			if hasWt && rowWt != sc.scopeBoundary.WorktreeID {
				return false
			}
			if scopeKind == string(model.ScopeWorktree) &&
				(!hasWt || rowWt != sc.scopeBoundary.WorktreeID) {
				return false
			}
			if hasRepo {
				return sc.effRepo != nil && rowRepo == *sc.effRepo
			}
			return hasWt && rowWt == sc.scopeBoundary.WorktreeID
		case ScopeBoundaryTask:
			if sc.taskInvalid {
				return false
			}
			if isGlobal {
				return true
			}
			if !hasRepo && !hasWt {
				return false
			}
			if hasRepo {
				if sc.effRepo != nil && rowRepo != *sc.effRepo {
					return false
				}
				if len(sc.taskRepos) > 0 {
					if _, ok := sc.taskRepos[rowRepo]; !ok {
						return false
					}
				} else if sc.effRepo == nil {
					return false
				}
			}
			if hasWt {
				if sc.anchor.WorktreeID != nil && sc.anchor.TaskID == nil &&
					rowWt != *sc.anchor.WorktreeID {
					return false
				}
				if len(sc.taskWts) > 0 {
					if _, ok := sc.taskWts[rowWt]; !ok {
						return false
					}
				} else if sc.anchor.WorktreeID == nil || rowWt != *sc.anchor.WorktreeID {
					return false
				}
			}
			return true
		default:
			return false
		}
	}

	if isGlobal {
		return true
	}
	if sc.anchor.WorktreeID != nil && sc.anchor.TaskID == nil {
		if hasWt && rowWt != *sc.anchor.WorktreeID {
			return false
		}
	}
	if sc.effRepo != nil {
		return hasRepo && rowRepo == *sc.effRepo
	}
	if sc.anchor.WorkstreamID == nil && sc.anchor.EpisodeRevisionID == nil &&
		sc.anchor.TaskID == nil && sc.anchor.WorktreeID == nil {
		return false
	}
	return true
}

func procedureDraftMatchesScope(draft *model.ProcedureDraft, sc procScopeContext) bool {
	if draft == nil || draft.Scope.Kind == "" {
		return true
	}
	switch draft.Scope.Kind {
	case model.ScopeGlobal:
		return procRowMatchesScope(string(model.ScopeGlobal), nil, nil, sc)
	case model.ScopeRepository:
		r := draft.Scope.RepositoryID.String()
		return procRowMatchesScope(string(model.ScopeRepository), &r, nil, sc)
	case model.ScopeWorktree:
		r := draft.Scope.RepositoryID.String()
		w := draft.Scope.WorktreeID.String()
		return procRowMatchesScope(string(model.ScopeWorktree), &r, &w, sc)
	default:
		return false
	}
}

func loadAuthorizedBridgeProcedureRevs(
	ctx context.Context,
	rx *store.ReadTx,
	anchor QueryAnchor,
	scopedRepo *model.RepositoryID,
	scopeBoundary *ScopeBoundary,
	includeProbationary bool,
	vitalitySnap VitalityOverlaySnapshot,
	suppression SuppressionSnapshot,
	auth ReadAuthorizer,
) (map[string]struct{}, error) {
	allowed := make(map[string]struct{})
	if rx == nil {
		return allowed, nil
	}
	procScope, scErr := resolveProcScopeContext(ctx, rx, anchor, scopedRepo, scopeBoundary)
	if scErr != nil {
		return nil, scErr
	}
	pubClause := `p.publication_state = 'active_stable'`
	if includeProbationary {
		pubClause = `p.publication_state IN ('active_stable', 'active_probationary')`
	}
	q := `SELECT p.revision_id, p.procedure_id, p.scope_kind, p.repository_id, p.worktree_id
		FROM procedures p
		WHERE p.is_current = 1
		  AND ` + pubClause + `
		  AND p.vitality_state <> 'dormant'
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
	type procRow struct {
		revID, procID, scopeKind string
		repoID, wtID             *string
	}
	rows, err := sqlite.QueryAll(rx.Conn(), q, func(stmt *sqlite3.Stmt) (procRow, error) {
		return procRow{
			revID:     stmt.ColumnText(0),
			procID:    stmt.ColumnText(1),
			scopeKind: stmt.ColumnText(2),
			repoID:    sqlite.ScanNullText(stmt, 3),
			wtID:      sqlite.ScanNullText(stmt, 4),
		}, nil
	})
	if err != nil {
		return nil, err
	}

	ex := exclusionChecker{vitality: vitalitySnap, suppression: suppression}
	for _, r := range rows {
		if ex.isProcedureExcluded(nil, r.procID, r.revID, false) {
			continue
		}
		effectiveRepo, okRepo := resolveProcedureRowEffectiveRepo(rx, r.repoID, r.wtID)
		if !okRepo {
			continue
		}
		if !procRowMatchesScope(r.scopeKind, effectiveRepo, r.wtID, procScope) {
			continue
		}
		if auth != nil {
			ok, aErr := auth.AuthorizeObject(
				ctx, rx, procScope.effRepo, "procedure_revision", r.procID, r.revID, effectiveRepo,
			)
			if aErr != nil || !ok {
				continue
			}
		}
		allowed[r.revID] = struct{}{}
	}
	return allowed, nil
}

type scopeResolveMode struct {
	strictWorktree    bool
	mapDeadlineToFlag bool
}

type normalizedScopeResult struct {
	scopedRepo      *model.RepositoryID
	anchorTaskRepos map[model.RepositoryID]struct{}
	scopeUnresolved bool
	repoBlocked     bool
	authTimedOut    bool
}

type searchScopeCheck struct {
	scopedRepo      *model.RepositoryID
	scopeUnresolved bool
	scopeRejected   bool
	repoBlocked     bool
	authTimedOut    bool
}

func resolveWorktreeOwner(
	ctx context.Context,
	rx *store.ReadTx,
	wtID model.WorktreeID,
	strictActive bool,
	mapDeadlineToFlag bool,
) (repoID model.RepositoryID, unresolved, blocked, timedOut, found bool, err error) {
	wtStr := wtID.String()
	wt, wErr := rx.GetCurrentWorktree(wtStr)
	if wErr != nil {
		if !errors.Is(wErr, store.ErrNotFound) {
			return "", false, false, false, false, wErr
		}
		if strictActive {
			return "", true, false, false, false, nil
		}
		cl, cErr := ResolveScopeClosure(ctx, rx, nil, []string{wtStr}, nil)
		if cErr != nil {
			if mapDeadlineToFlag && errors.Is(cErr, ErrDeadlineExhausted) {
				return "", false, false, true, false, nil
			}
			return "", false, false, false, false, cErr
		}
		if cl.InvalidRepo {
			return "", false, true, false, false, nil
		}
		if len(cl.DirectRepos) == 1 {
			for rid := range cl.DirectRepos {
				return rid, false, false, false, true, nil
			}
		}
		return "", false, false, false, false, nil
	}
	if strictActive && wt.Lifecycle != "" && wt.Lifecycle != "active" {
		return "", true, false, false, false, nil
	}
	if rid, pErr := model.ParseRepositoryID(wt.RepositoryID); pErr == nil {
		return rid, false, false, false, true, nil
	}
	if strictActive {
		return "", true, false, false, false, nil
	}
	return "", false, wt.RepositoryID != "", false, false, nil
}

func checkReposGate(
	ctx context.Context,
	rx *store.ReadTx,
	auth ReadAuthorizer,
	repoIDs []model.RepositoryID,
	mapDeadlineToFlag bool,
) (blocked, timedOut bool, err error) {
	if len(repoIDs) == 0 || auth == nil {
		return false, false, nil
	}
	blk, bErr := auth.BlockedRepositories(ctx, rx, repoIDs)
	if bErr != nil {
		if mapDeadlineToFlag && errors.Is(bErr, ErrDeadlineExhausted) {
			return false, true, nil
		}
		return false, false, bErr
	}
	return len(blk) > 0, false, nil
}

func resolveNormalizedScope(
	ctx context.Context,
	rx *store.ReadTx,
	anchor *QueryAnchor,
	auth ReadAuthorizer,
	mode scopeResolveMode,
) (normalizedScopeResult, error) {
	if anchor.RepositoryID == nil && anchor.WorktreeID != nil {
		rid, unres, blk, timedOut, found, wErr := resolveWorktreeOwner(
			ctx, rx, *anchor.WorktreeID, mode.strictWorktree, mode.mapDeadlineToFlag,
		)
		if wErr != nil {
			return normalizedScopeResult{}, wErr
		}
		if unres || blk || timedOut {
			return normalizedScopeResult{scopeUnresolved: unres, repoBlocked: blk, authTimedOut: timedOut}, nil
		}
		if found {
			anchor.RepositoryID = &rid
		}
	}

	if anchor.RepositoryID != nil {
		blk, timedOut, bErr := checkReposGate(ctx, rx, auth, []model.RepositoryID{*anchor.RepositoryID}, mode.mapDeadlineToFlag)
		if bErr != nil || blk || timedOut {
			return normalizedScopeResult{repoBlocked: blk, authTimedOut: timedOut}, bErr
		}
	}

	res := normalizedScopeResult{scopedRepo: anchor.RepositoryID}
	if anchor.TaskID == nil {
		return res, nil
	}

	cl, tErr := ResolveScopeClosure(ctx, rx, nil, nil, []string{anchor.TaskID.String()})
	if tErr != nil {
		if mode.mapDeadlineToFlag && errors.Is(tErr, ErrDeadlineExhausted) {
			return normalizedScopeResult{authTimedOut: true}, nil
		}
		return normalizedScopeResult{}, tErr
	}
	if cl.InvalidRepo {
		return normalizedScopeResult{repoBlocked: true}, nil
	}
	res.anchorTaskRepos = cl.AllRepos
	if len(cl.AllRepos) > 0 {
		repoList := sortedRepoIDKeys(cl.AllRepos)
		blk, timedOut, bErr := checkReposGate(ctx, rx, auth, repoList, mode.mapDeadlineToFlag)
		if bErr != nil || blk || timedOut {
			return normalizedScopeResult{repoBlocked: blk, authTimedOut: timedOut}, bErr
		}
		if anchor.RepositoryID != nil {
			if _, ok := cl.AllRepos[*anchor.RepositoryID]; !ok {
				return normalizedScopeResult{repoBlocked: true}, nil
			}
		} else if len(repoList) == 1 {
			r := repoList[0]
			res.scopedRepo = &r
		}
	}
	return res, nil
}

func resolveAndValidateSearchScope(
	ctx context.Context,
	rx *store.ReadTx,
	wsSpec WorkspaceSpec,
	anchor *QueryAnchor,
	filterScope *ScopeBoundary,
	auth ReadAuthorizer,
) (searchScopeCheck, error) {
	base, err := resolveNormalizedScope(ctx, rx, anchor, auth, scopeResolveMode{
		strictWorktree:    wsSpec.Kind == WorkspaceWorktree,
		mapDeadlineToFlag: true,
	})
	if err != nil {
		return searchScopeCheck{}, err
	}
	if base.scopeUnresolved || base.repoBlocked || base.authTimedOut {
		return searchScopeCheck{
			scopeUnresolved: base.scopeUnresolved,
			repoBlocked:     base.repoBlocked,
			authTimedOut:    base.authTimedOut,
		}, nil
	}
	scopedRepo := base.scopedRepo
	anchorTaskRepos := base.anchorTaskRepos
	if filterScope == nil {
		return searchScopeCheck{scopedRepo: scopedRepo}, nil
	}

	checkRepoContainment := func(targetRepo model.RepositoryID) bool {
		if anchor.RepositoryID != nil && *anchor.RepositoryID != targetRepo {
			return false
		}
		if len(anchorTaskRepos) > 0 {
			if _, ok := anchorTaskRepos[targetRepo]; !ok {
				return false
			}
		}
		return true
	}

	switch filterScope.Kind {
	case ScopeBoundaryRepository:
		fRepo := filterScope.RepositoryID
		if !checkRepoContainment(fRepo) || (anchor.WorktreeID != nil && anchor.TaskID == nil) {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		if anchor.RepositoryID == nil {
			blk, timedOut, bErr := checkReposGate(ctx, rx, auth, []model.RepositoryID{fRepo}, true)
			if bErr != nil || blk || timedOut {
				return searchScopeCheck{repoBlocked: blk, authTimedOut: timedOut}, bErr
			}
		}
		scopedRepo = &fRepo

	case ScopeBoundaryWorktree:
		fWt := filterScope.WorktreeID
		if anchor.WorktreeID != nil && anchor.TaskID == nil && *anchor.WorktreeID != fWt {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		wtRepoID, unres, blk, timedOut, found, wErr := resolveWorktreeOwner(ctx, rx, fWt, true, true)
		if wErr != nil {
			return searchScopeCheck{}, wErr
		}
		if timedOut {
			return searchScopeCheck{authTimedOut: true}, nil
		}
		if unres || blk || !found {
			if anchor.WorktreeID != nil && *anchor.WorktreeID == fWt {
				if _, err := rx.GetCurrentWorktree(fWt.String()); errors.Is(err, store.ErrNotFound) {
					return searchScopeCheck{scopedRepo: scopedRepo}, nil
				}
			}
			return searchScopeCheck{scopeRejected: true}, nil
		}
		if !checkRepoContainment(wtRepoID) {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		if anchor.RepositoryID == nil {
			blk, timedOut, bErr := checkReposGate(ctx, rx, auth, []model.RepositoryID{wtRepoID}, true)
			if bErr != nil || blk || timedOut {
				return searchScopeCheck{repoBlocked: blk, authTimedOut: timedOut}, bErr
			}
		}
		scopedRepo = &wtRepoID

	case ScopeBoundaryTask:
		fTask := filterScope.TaskID
		if anchor.TaskID != nil && *anchor.TaskID != fTask {
			return searchScopeCheck{scopeRejected: true}, nil
		}
		cl, tErr := ResolveScopeClosure(ctx, rx, nil, nil, []string{fTask.String()})
		if tErr != nil {
			if errors.Is(tErr, ErrDeadlineExhausted) {
				return searchScopeCheck{authTimedOut: true}, nil
			}
			return searchScopeCheck{}, tErr
		}
		if cl.InvalidRepo {
			return searchScopeCheck{repoBlocked: true}, nil
		}
		if anchor.TaskID == nil {
			if anchor.RepositoryID != nil {
				if _, ok := cl.AllRepos[*anchor.RepositoryID]; !ok {
					return searchScopeCheck{scopeRejected: true}, nil
				}
			}
			if anchor.WorktreeID != nil {
				if _, ok := cl.Worktrees[*anchor.WorktreeID]; !ok {
					return searchScopeCheck{scopeRejected: true}, nil
				}
			}
		}
		if len(cl.AllRepos) > 0 {
			repoList := sortedRepoIDKeys(cl.AllRepos)
			blk, timedOut, bErr := checkReposGate(ctx, rx, auth, repoList, true)
			if bErr != nil || blk || timedOut {
				return searchScopeCheck{repoBlocked: blk, authTimedOut: timedOut}, bErr
			}
			if scopedRepo == nil && len(repoList) == 1 {
				r := repoList[0]
				scopedRepo = &r
			}
		}

	default:
		return searchScopeCheck{scopeRejected: true}, nil
	}
	return searchScopeCheck{scopedRepo: scopedRepo}, nil
}
