package importer

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
)

type pendingFreshKey struct {
	kind          adapter.HostKind
	sessionID     string
	canonicalPath string
}

type PendingFreshSession struct {
	Cwd              string
	HasParentSession bool
	RegisteredAt     time.Time
}

type rootCatalogCursorKey struct {
	kind     adapter.HostKind
	rootPath string
}

type CatalogService struct {
	deps *Dependencies

	opMu         sync.Mutex
	pendingMu    sync.Mutex
	pending      map[pendingFreshKey]PendingFreshSession
	rootsAfter   map[rootCatalogCursorKey]string
	liveAfter    string
	missingAfter string
	wsCache      *WorkspaceLocationCache
	wsGen        uint64

	WalkPageLimit int
}

var _ CatalogSyncer = (*CatalogService)(nil)

func NewCatalogService(deps *Dependencies) *CatalogService {
	return &CatalogService{
		deps:          deps,
		pending:       make(map[pendingFreshKey]PendingFreshSession),
		rootsAfter:    make(map[rootCatalogCursorKey]string),
		wsCache:       NewWorkspaceLocationCache(MaxWorkspaceLocationCache),
		WalkPageLimit: 256,
	}
}

func (c *CatalogService) PendingFreshCount() int {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	c.pruneExpiredPendingLocked(c.deps.now())
	return len(c.pending)
}

func (c *CatalogService) LookupPendingFresh(kind adapter.HostKind, sessionID, canonicalPath string) (PendingFreshSession, bool) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	c.pruneExpiredPendingLocked(c.deps.now())
	ent, ok := c.pending[pendingFreshKey{kind: kind, sessionID: sessionID, canonicalPath: canonicalPath}]
	return ent, ok
}

func (c *CatalogService) pruneExpiredPendingLocked(now time.Time) {
	for k, ent := range c.pending {
		if now.Sub(ent.RegisteredAt) >= PendingFreshTTL {
			delete(c.pending, k)
		}
	}
}

func (c *CatalogService) registerPendingFresh(kind adapter.HostKind, sessionID, canonicalPath, cwd string, hasParent bool) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	now := c.deps.now()
	c.pruneExpiredPendingLocked(now)

	key := pendingFreshKey{kind: kind, sessionID: sessionID, canonicalPath: canonicalPath}
	stickyParent := hasParent
	if prev, ok := c.pending[key]; ok {
		stickyParent = prev.HasParentSession || hasParent
		if cwd == "" {
			cwd = prev.Cwd
		}
	} else {
		evictOldestIfFull(c.pending, MaxPendingFreshSessions, key, func(v PendingFreshSession) time.Time {
			return v.RegisteredAt
		})
	}
	c.pending[key] = PendingFreshSession{
		Cwd:              cwd,
		HasParentSession: stickyParent,
		RegisteredAt:     now,
	}
}

func (c *CatalogService) consumePendingFresh(kind adapter.HostKind, sessionID, canonicalPath string) (PendingFreshSession, bool) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	c.pruneExpiredPendingLocked(c.deps.now())
	key := pendingFreshKey{kind: kind, sessionID: sessionID, canonicalPath: canonicalPath}
	ent, ok := c.pending[key]
	if ok {
		delete(c.pending, key)
	}
	return ent, ok
}

func (c *CatalogService) ObserveSource(ctx context.Context, req ObserveSourceReq) (ObserveSourceResult, error) {
	if c == nil || c.deps == nil || c.deps.Store == nil {
		return ObserveSourceResult{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hostAdapter := c.deps.adapterForKind(req.HostKind)
	if hostAdapter == nil || req.TranscriptPath == "" {
		return ObserveSourceResult{}, ErrInvalidCommand
	}

	loc, err := hostAdapter.CanonicalizeTranscript(req.TranscriptPath)
	if err != nil {
		return ObserveSourceResult{}, ErrUnsupported
	}
	if req.SessionID != "" && req.SessionID != loc.SessionID {
		return ObserveSourceResult{}, ErrInvalidCommand
	}
	canonicalAbs := filepath.Join(loc.RootDir, loc.RelPath)

	c.opMu.Lock()
	defer c.opMu.Unlock()

	if !c.isRootDeclaredReady(req.HostKind, loc.RootDir) {
		return ObserveSourceResult{}, ErrUnavailable
	}

	root, err := security.OpenExternalSource(loc.RootDir)
	if err != nil {
		return c.observePendingFresh(req, loc.SessionID, canonicalAbs)
	}
	defer root.Close()

	fileID, err := root.ProbeRegularFile(ctx, loc.RelPath)
	if err != nil {
		return ObserveSourceResult{}, mapConfinedErr(err)
	}
	if fileID == nil {
		return c.observePendingFresh(req, loc.SessionID, canonicalAbs)
	}

	stickyParent := req.HasParentSession
	fallbackCwd := req.Cwd
	if pend, ok := c.consumePendingFresh(req.HostKind, loc.SessionID, canonicalAbs); ok {
		stickyParent = stickyParent || pend.HasParentSession
		if fallbackCwd == "" {
			fallbackCwd = pend.Cwd
		}
	}

	cand, err := hostAdapter.ReadHeader(root, loc.RootDir, loc.RelPath, *fileID)
	if err != nil {
		return ObserveSourceResult{}, mapReadHeaderErr(err)
	}
	batch := []adapter.SessionCandidate{cand}
	hostAdapter.EnrichBatch(ctx, loc.RootDir, batch)
	cand = batch[0]

	if cand.WorkspaceHint == "" && fallbackCwd != "" {
		cand.WorkspaceHint = fallbackCwd
	}
	if stickyParent {
		cand.HasParentSession = true
		if req.HostKind == adapter.HostAgy {
			cand.IsSubagent = true
		}
	}

	sourceKey := candidateSourceKey(cand)
	var (
		oldSess *store.Session
		oldWM   *store.SourceWatermark
		view    *repo.RepositoryCurrentView
	)
	if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		oldSess, err = getSessionOpt(rx, sourceKey)
		if err != nil {
			return err
		}
		if oldSess != nil {
			if oldWM, err = loadWatermarkForSession(rx.Conn(), *oldSess); err != nil {
				return err
			}
		}
		view, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		return ObserveSourceResult{}, err
	}

	var oldMeta *SessionMetadataBlob
	if oldSess != nil {
		ReconcileSourceRevision(*oldSess, &cand)
		m := decodeSessionMetadata(oldSess.MetadataJSON)
		oldMeta = &m
		if !oldSess.SourceMissing && oldSess.SourceFingerprint == cand.Fingerprint && oldMeta.ProspectiveOrigin == nil &&
			(oldSess.IsSubagent || oldSess.BodyState == BodyStateBlockedUntrusted || isSessionRevoked(*oldSess)) {
			return ObserveSourceResult{
				Status:          ObserveShortCircuit,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				WorkspaceKind:   oldSess.WorkspaceResolutionKind,
				BodyState:       oldSess.BodyState,
			}, nil
		}
	}

	passiveResult := func(status ObserveStatus, bodyState, reason string, disc *workspaceDiscoveryResult) (ObserveSourceResult, error) {
		saved, err := c.persistPassiveSession(ctx, cand, oldSess, oldMeta, loc.RootDir, bodyState, reason, view, disc)
		if err != nil {
			return ObserveSourceResult{}, err
		}
		wsKind := ""
		if disc != nil {
			wsKind = disc.Kind
		}
		return ObserveSourceResult{
			Status:          status,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			WorkspaceKind:   wsKind,
			BodyState:       saved,
		}, nil
	}

	if req.HostKind == adapter.HostAgy && !cand.IsSubagent {
		checkErr := c.ensureAGYRootSession(ctx, hostAdapter, loc.RootDir, cand.SessionID)
		if errors.Is(checkErr, ErrStaleFrontier) {
			cand.IsSubagent = true
			cand.HasParentSession = true
			res, err := passiveResult(ObserveRejected, BodyStateNotImported, "agy_subagent", nil)
			if err != nil {
				return ObserveSourceResult{}, err
			}
			return res, ErrStaleFrontier
		} else if checkErr != nil {
			return ObserveSourceResult{}, checkErr
		}
	}

	if cand.IsSubagent {
		return passiveResult(ObservePassive, BodyStateNotImported, "subagent_suppressed", nil)
	}
	if oldSess != nil && isSessionRevoked(*oldSess) {
		return passiveResult(ObservePassive, BodyStateBlockedUnapproved, "revoked", nil)
	}

	pol := c.deps.livePolicy()
	if !pol.AutoTrackActive || !pol.AllowsOptionalWorkspacePathWithHome(strPtr(cand.WorkspaceHint), c.deps.HomeDir) {
		return passiveResult(ObservePassive, BodyStateNotImported, "policy_excluded", nil)
	}

	var result ObserveSourceResult
	retryErr := retryOnStaleRepoView(ctx, func(attempt int) error {
		if attempt > 0 {
			if err := c.reloadRepoView(ctx, view); err != nil {
				return err
			}
		}

		c.wsGen++
		disc, err := discoverWorkspace(ctx, c.deps, view, cand.WorkspaceHint, sourceKey, c.wsCache, c.wsGen)
		if err != nil {
			return err
		}
		if disc.Untrusted {
			if disc.RevokeRepoID != nil {
				nowUS := c.deps.nowUS()
				if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
					_, err := tx.MarkRepositoryTrustRevoked(*disc.RevokeRepoID, nowUS)
					return err
				}); err == nil {
					markRepoTrustRevokedInView(view, *disc.RevokeRepoID, nowUS)
				}
			}
			result, err = passiveResult(ObservePassive, BodyStateBlockedUntrusted, "untrusted", &disc)
			return err
		}
		if disc.Kind == WorkspaceResolutionUnavailable || disc.Kind == WorkspaceResolutionAmbiguous {
			result, err = passiveResult(ObservePassive, BodyStateBlockedScopeUnresolved, "scope_unresolved", &disc)
			return err
		}

		recheckID, err := root.ProbeRegularFile(ctx, loc.RelPath)
		if err != nil || recheckID == nil || !recheckID.SameFile(*fileID) {
			return ErrChanged
		}
		if err := root.Revalidate(); err != nil {
			return ErrChanged
		}

		hasComplete, err := hasCompleteAppendedRecord(ctx, root, loc.RelPath, *recheckID, oldWM, hostAdapter.TailScanCap())
		if err != nil {
			hasComplete = false
		}

		nowUS := c.deps.nowUS()
		becamePassive := false
		rmwRes, txErr := c.writeSessionRMW(ctx, sessionWriteOpt{
			sourceKey:        sourceKey,
			cand:             cand,
			oldSess:          oldSess,
			oldMeta:          oldMeta,
			rootDir:          loc.RootDir,
			view:             view,
			disc:             &disc,
			persistDiscovery: true,
			nowUS:            nowUS,
		}, func(st *sessionRMWState) (bool, error) {
			if st.disc.Untrusted ||
				st.disc.Kind == WorkspaceResolutionUnavailable ||
				st.disc.Kind == WorkspaceResolutionAmbiguous {
				becamePassive = true
				if !st.revoked {
					if st.disc.Untrusted {
						st.sess.BodyState = BodyStateBlockedUntrusted
						st.meta.BodyStateReason = "untrusted"
					} else {
						st.sess.BodyState = BodyStateBlockedScopeUnresolved
						st.meta.BodyStateReason = "scope_unresolved"
					}
				}
				return false, nil
			}
			if st.revoked {
				becamePassive = true
				return false, nil
			}
			if err := checkReposNotPurgedTx(st.tx, nil, st.meta.RepositoryReadRestrictions); err != nil {
				return false, err
			}
			if st.meta.ProspectiveOrigin == nil {
				st.meta.ProspectiveOrigin = &ProspectiveOrigin{
					SnapshotRef: clonePtr(st.disc.SnapshotID),
					ObservedEnd: 0,
					RecordStart: int64Ptr(0),
					Closed:      false,
				}
				st.sess.ProspectiveRepositoryID = clonePtr(st.disc.RepositoryID)
				st.sess.ProspectiveWorktreeID = clonePtr(st.disc.WorktreeID)
			}
			st.sess.ProspectiveOriginClosed = boolPtr(st.meta.ProspectiveOrigin.Closed)

			if st.live == nil {
				if hasComplete {
					st.sess.BodyState = BodyStateQueued
					st.meta.BodyStateReason = "auto_track_observed"
					return true, nil
				}
				st.sess.BodyState = BodyStateNotImported
				st.meta.BodyStateReason = "auto_track_awaiting_newline"
				return false, nil
			}
			if st.revRotated {
				st.sess.BodyState = BodyStateSourceReplaced
				st.meta.BodyStateReason = "source_revision_rotated"
				return false, nil
			}
			if st.live.WorkspaceResolutionKind == WorkspaceResolutionAmbiguous && st.meta.ProspectiveOrigin.Closed {
				st.sess.WorkspaceResolutionKind = WorkspaceResolutionAmbiguous
				st.sess.ResolvedRepositoryID = nil
				st.sess.ResolvedWorktreeID = nil
				return false, nil
			}
			if st.sess.IsSubagent ||
				st.live.BodyState == BodyStateSourceReplaced ||
				(st.meta.ProspectiveOrigin.Closed && !isSessionApproved(st.sess)) ||
				!hasComplete {
				return false, nil
			}
			return checkShouldQueueGrowthTx(st.tx, &st.sess, *st.live, &st.meta, recheckID.Size, "auto_track_observed")
		})
		if txErr != nil {
			return txErr
		}
		if becamePassive {
			result = ObserveSourceResult{
				Status:          ObservePassive,
				SourceKey:       rmwRes.sess.SourceKey,
				ObservedPassive: true,
				WorkspaceKind:   rmwRes.sess.WorkspaceResolutionKind,
				BodyState:       rmwRes.sess.BodyState,
			}
			return nil
		}
		result = ObserveSourceResult{
			Status:        ObserveTracked,
			SourceKey:     rmwRes.sess.SourceKey,
			Queued:        rmwRes.queued,
			WorkspaceKind: rmwRes.sess.WorkspaceResolutionKind,
			BodyState:     rmwRes.sess.BodyState,
		}
		return nil
	})
	if retryErr != nil {
		return ObserveSourceResult{}, retryErr
	}
	return result, nil
}

func (c *CatalogService) ensureAGYRootSession(
	ctx context.Context,
	hostAdapter adapter.HostAdapter,
	brainRoot, sessionID string,
) error {
	deadline := time.Now().Add(500 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	verifier, ok := hostAdapter.(adapter.RootSessionVerifier)
	if !ok {
		return ErrUnavailable
	}
	for {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return ErrUnavailable
		}
		switch verifier.VerifyRootSession(ctx, brainRoot, sessionID) {
		case adapter.RootSessionRoot:
			return nil
		case adapter.RootSessionChild:
			return ErrStaleFrontier
		case adapter.RootSessionReadError:
			rem := time.Until(deadline)
			if rem <= 0 {
				return ErrUnavailable
			}
			timer := time.NewTimer(min(rem, AgyLockRetryInterval))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
}

func (c *CatalogService) observePendingFresh(
	req ObserveSourceReq,
	sessionID string,
	canonicalAbs string,
) (ObserveSourceResult, error) {
	if !req.AllowPending || !safePendingSessionAncestor(canonicalAbs) {
		return ObserveSourceResult{}, ErrUnavailable
	}
	pol := c.deps.livePolicy()
	if !pol.AutoTrackActive || !pol.AllowsOptionalWorkspacePathWithHome(strPtr(req.Cwd), c.deps.HomeDir) {
		return ObserveSourceResult{Status: ObservePassive, ObservedPassive: true}, nil
	}
	c.registerPendingFresh(req.HostKind, sessionID, canonicalAbs, req.Cwd, req.HasParentSession)
	return ObserveSourceResult{Status: ObservePendingFresh}, nil
}

func (c *CatalogService) persistPassiveSession(
	ctx context.Context,
	cand adapter.SessionCandidate,
	oldSess *store.Session,
	oldMeta *SessionMetadataBlob,
	rootDir string,
	bodyState string,
	reason string,
	view *repo.RepositoryCurrentView,
	disc *workspaceDiscoveryResult,
) (string, error) {
	wsKind := WorkspaceResolutionUnavailable
	var repoID, wtID *string
	var loc *repo.WorkspaceGitLocation
	if disc != nil {
		wsKind, repoID, wtID, loc = disc.Kind, disc.RepositoryID, disc.WorktreeID, disc.GitLocation
	} else if oldSess != nil {
		wsKind, repoID, wtID = oldSess.WorkspaceResolutionKind, oldSess.ResolvedRepositoryID, oldSess.ResolvedWorktreeID
	}
	var baseMeta SessionMetadataBlob
	_ = RetainReadRestrictions(&baseMeta, oldMeta, cand.WorkspaceHint, repoID, view, loc)

	res, err := c.writeSessionRMW(ctx, sessionWriteOpt{
		sourceKey:        candidateSourceKey(cand),
		cand:             cand,
		oldSess:          oldSess,
		oldMeta:          oldMeta,
		rootDir:          rootDir,
		fallbackKind:     wsKind,
		fallbackRepoID:   repoID,
		fallbackWTID:     wtID,
		inheritLiveScope: disc == nil,
		extraRestrict:    baseMeta.RepositoryReadRestrictions,
	}, func(st *sessionRMWState) (bool, error) {
		if st.live != nil && st.revoked {
			return false, nil
		}
		if st.live != nil && bodyState == BodyStateNotImported && st.live.BodyState != BodyStateNotImported {
			st.sess.BodyState = st.live.BodyState
			st.meta.BodyStateReason = st.liveMeta.BodyStateReason
			return false, nil
		}
		st.sess.BodyState = bodyState
		st.meta.BodyStateReason = reason
		return false, nil
	})
	if err != nil {
		return bodyState, err
	}
	return res.sess.BodyState, nil
}

type sessionWriteOpt struct {
	sourceKey        string
	cand             adapter.SessionCandidate
	oldSess          *store.Session
	oldMeta          *SessionMetadataBlob
	rootDir          string
	view             *repo.RepositoryCurrentView
	disc             *workspaceDiscoveryResult
	persistDiscovery bool
	fallbackKind     string
	fallbackRepoID   *string
	fallbackWTID     *string
	inheritLiveScope bool
	extraRestrict    []string
	nowUS            int64
}

type sessionRMWState struct {
	tx         *store.Tx
	live       *store.Session
	liveMeta   SessionMetadataBlob
	meta       SessionMetadataBlob
	sess       store.Session
	rec        liveFileReconcile
	disc       workspaceDiscoveryResult
	liveView   *repo.RepositoryCurrentView
	didRestore bool
	revoked    bool
	revRotated bool
}

type sessionRMWResult struct {
	sess     store.Session
	queued   bool
	restored bool
	liveView *repo.RepositoryCurrentView
	disc     workspaceDiscoveryResult
}

func (c *CatalogService) writeSessionRMW(
	ctx context.Context,
	opt sessionWriteOpt,
	decide func(st *sessionRMWState) (shouldQueue bool, err error),
) (sessionRMWResult, error) {
	var out sessionRMWResult
	err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		st := sessionRMWState{tx: tx}
		if opt.persistDiscovery && opt.disc != nil {
			st.disc = *opt.disc
			if st.disc.Untrusted && st.disc.RevokeRepoID != nil {
				if _, err := tx.MarkRepositoryTrustRevoked(*st.disc.RevokeRepoID, opt.nowUS); err != nil {
					return err
				}
			}
			liveView, err := persistDiscoveryResolutionTx(tx, &st.disc)
			if err != nil {
				return err
			}
			st.liveView = liveView
		}

		live, err := getLiveSessionTx(tx, opt.sourceKey)
		if err != nil {
			return err
		}
		st.live = live
		if live != nil {
			st.liveMeta = decodeSessionMetadata(live.MetadataJSON)
		}

		st.meta = newSessionMetaFromCand(opt.cand, opt.rootDir)
		var wsKind string
		var repoID, wtID *string
		if opt.persistDiscovery && opt.disc != nil {
			if opt.oldMeta != nil {
				st.meta.RepositoryReadRestrictions = append(st.meta.RepositoryReadRestrictions, opt.oldMeta.RepositoryReadRestrictions...)
			}
			if live != nil {
				st.meta.RepositoryReadRestrictions = mergeRepositoryReadRestrictions(
					st.meta.RepositoryReadRestrictions, st.liveMeta.RepositoryReadRestrictions,
				)
			}
			restrView := st.liveView
			if restrView == nil {
				restrView = opt.view
			}
			if err := RetainReadRestrictions(&st.meta, nil, opt.cand.WorkspaceHint, st.disc.RepositoryID, restrView, st.disc.GitLocation); err != nil {
				return err
			}
			wsKind, repoID, wtID = st.disc.Kind, st.disc.RepositoryID, st.disc.WorktreeID
		} else {
			st.meta.RepositoryReadRestrictions = append([]string(nil), opt.extraRestrict...)
			wsKind, repoID, wtID = opt.fallbackKind, opt.fallbackRepoID, opt.fallbackWTID
			if live != nil {
				st.meta.RepositoryReadRestrictions = mergeRepositoryReadRestrictions(
					st.meta.RepositoryReadRestrictions, st.liveMeta.RepositoryReadRestrictions,
				)
				if opt.inheritLiveScope {
					wsKind, repoID, wtID = live.WorkspaceResolutionKind, live.ResolvedRepositoryID, live.ResolvedWorktreeID
				}
			}
		}

		if live == nil {
			st.sess = buildSessionRow(opt.cand, nil, wsKind, repoID, wtID, st.meta, false)
		} else {
			st.didRestore = live.SourceMissing
			st.meta.ProspectiveOrigin = cloneProspectiveOrigin(st.liveMeta.ProspectiveOrigin)
			st.meta.BodyStateReason = st.liveMeta.BodyStateReason
			preserveNonRepo := opt.persistDiscovery || !opt.inheritLiveScope && wsKind == WorkspaceResolutionRepository
			st.sess, st.rec = reconcileExistingSession(live, opt.oldSess, opt.cand, wsKind, repoID, wtID, &st.meta, preserveNonRepo)
			st.revoked = isSessionRevoked(*live)
			st.revRotated = st.rec.revRotated && live.BodyState != BodyStateNotImported
			if st.revoked {
				freezeRevokedSession(&st.sess, *live, &st.meta)
			}
		}

		shouldQueue, err := decide(&st)
		if err != nil {
			return err
		}
		queued, err := commitSessionTx(tx, &st.sess, st.meta, shouldQueue, c.deps.liveConfigHash(), opt.nowUS)
		if err != nil {
			return err
		}
		out = sessionRMWResult{
			sess:     st.sess,
			queued:   queued,
			restored: st.didRestore,
			liveView: st.liveView,
			disc:     st.disc,
		}
		return nil
	})
	return out, err
}

func (c *CatalogService) reloadRepoView(ctx context.Context, dst *repo.RepositoryCurrentView) error {
	var fresh *repo.RepositoryCurrentView
	if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		fresh, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		return err
	}
	syncRepositoryView(dst, fresh)
	return nil
}
