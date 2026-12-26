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

type recoveryObservation struct {
	unique      *adapter.SessionCandidate
	conflicting bool
}

func (o *recoveryObservation) observe(cand adapter.SessionCandidate) {
	if o.conflicting {
		return
	}
	if o.unique == nil {
		cp := cand
		o.unique = &cp
		return
	}
	if o.unique.RelPath != cand.RelPath {
		o.unique = nil
		o.conflicting = true
	}
}

type rootCatalogCursorKey struct {
	kind     adapter.HostKind
	rootPath string
}

type rootCatalogCursor struct {
	after      string
	rootID     security.FileIdentity
	inRound    bool
	roundValid bool
	recovery   map[string]*recoveryObservation
}

func (c *rootCatalogCursor) beginRound(kind adapter.HostKind, existing map[string]store.Session, rootID security.FileIdentity) {
	if c.inRound && c.rootID.SameFile(rootID) {
		return
	}
	c.inRound = true
	c.roundValid = true
	c.rootID = rootID
	c.recovery = make(map[string]*recoveryObservation)
	for key, sess := range existing {
		sk, ok := hostKindForFormat(sess.SourceFormat)
		if !ok || sk != kind {
			continue
		}
		if sess.WorkspaceResolutionKind == WorkspaceResolutionUnavailable {
			c.recovery[key] = &recoveryObservation{}
		}
	}
}

func (c *rootCatalogCursor) invalidate() {
	c.roundValid = false
	c.recovery = nil
}

func (c *rootCatalogCursor) finishRound() {
	c.inRound = false
	c.after = ""
	c.roundValid = false
	c.recovery = nil
}

type CatalogService struct {
	deps *Dependencies

	opMu         sync.Mutex
	pendingMu    sync.Mutex
	pending      map[pendingFreshKey]PendingFreshSession
	rootsCursor  map[rootCatalogCursorKey]*rootCatalogCursor
	liveAfter    string
	missingAfter string
	tailProbes   *NewlineProbeCache
	wsCache      *WorkspaceLocationCache
	wsGen        uint64

	WalkPageLimit int
}

var _ CatalogSyncer = (*CatalogService)(nil)

func NewCatalogService(deps *Dependencies) *CatalogService {
	return &CatalogService{
		deps:          deps,
		pending:       make(map[pendingFreshKey]PendingFreshSession),
		rootsCursor:   make(map[rootCatalogCursorKey]*rootCatalogCursor),
		tailProbes:    NewNewlineProbeCache(MaxLiveTailProbes),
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

	sourceKey := cand.SourceInstanceID
	if sourceKey == "" {
		sourceKey = cand.SessionID
	}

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
			oldWM, err = loadWatermarkForSession(rx.Conn(), *oldSess)
			if err != nil {
				return err
			}
		}
		view, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		return ObserveSourceResult{}, err
	}

	if oldSess != nil {
		ReconcileSourceRevision(*oldSess, &cand)
	}

	if oldSess != nil && !oldSess.SourceMissing && oldSess.SourceFingerprint == cand.Fingerprint {
		oldMeta := decodeSessionMetadata(oldSess.MetadataJSON)
		isShortCircuitable := oldSess.IsSubagent ||
			oldSess.BodyState == BodyStateBlockedUntrusted ||
			(oldSess.AccessDecision != nil && *oldSess.AccessDecision == AccessDecisionRevoked)
		if oldMeta.ProspectiveOrigin == nil && isShortCircuitable {
			return ObserveSourceResult{
				Status:          ObserveShortCircuit,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				WorkspaceKind:   oldSess.WorkspaceResolutionKind,
				BodyState:       oldSess.BodyState,
			}, nil
		}
	}

	if req.HostKind == adapter.HostAgy && !cand.IsSubagent {
		checkErr := c.ensureAGYRootSession(ctx, hostAdapter, loc.RootDir, cand.SessionID)
		if errors.Is(checkErr, ErrStaleFrontier) {
			cand.IsSubagent = true
			cand.HasParentSession = true
			bodyState, err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateNotImported, "agy_subagent", view, nil)
			if err != nil {
				return ObserveSourceResult{}, err
			}
			return ObserveSourceResult{
				Status:          ObserveRejected,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				BodyState:       bodyState,
			}, ErrStaleFrontier
		} else if checkErr != nil {
			return ObserveSourceResult{}, checkErr
		}
	}

	if cand.IsSubagent {
		bodyState, err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateNotImported, "subagent_suppressed", view, nil)
		if err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			BodyState:       bodyState,
		}, nil
	}

	if oldSess != nil && oldSess.AccessDecision != nil && *oldSess.AccessDecision == AccessDecisionRevoked {
		bodyState, err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateBlockedUnapproved, "revoked", view, nil)
		if err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			BodyState:       bodyState,
		}, nil
	}

	pol := c.deps.livePolicy()
	var wsPtr *string
	if cand.WorkspaceHint != "" {
		wsPtr = &cand.WorkspaceHint
	}
	if !pol.AutoTrackActive || !pol.AllowsOptionalWorkspacePathWithHome(wsPtr, c.deps.HomeDir) {
		bodyState, err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateNotImported, "policy_excluded", view, nil)
		if err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			BodyState:       bodyState,
		}, nil
	}

	var oldMeta *SessionMetadataBlob
	if oldSess != nil {
		m := decodeSessionMetadata(oldSess.MetadataJSON)
		oldMeta = &m
	}

	var result ObserveSourceResult
	retryErr := retryOnStaleRepoView(ctx, func(attempt int) error {
		if attempt > 0 {
			if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
				var rerr error
				view, rerr = loadRepositoryCurrentView(rx.Conn())
				return rerr
			}); err != nil {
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
			bodyState, err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateBlockedUntrusted, "untrusted", view, &disc)
			if err != nil {
				return err
			}
			result = ObserveSourceResult{
				Status:          ObservePassive,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				WorkspaceKind:   disc.Kind,
				BodyState:       bodyState,
			}
			return nil
		}
		if disc.Kind == WorkspaceResolutionUnavailable || disc.Kind == WorkspaceResolutionAmbiguous {
			bodyState, err := c.persistPassiveSession(
				ctx, cand, oldSess, loc.RootDir, BodyStateBlockedScopeUnresolved, "scope_unresolved", view, &disc,
			)
			if err != nil {
				return err
			}
			result = ObserveSourceResult{
				Status:          ObservePassive,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				WorkspaceKind:   disc.Kind,
				BodyState:       bodyState,
			}
			return nil
		}

		recheckID, err := root.ProbeRegularFile(ctx, loc.RelPath)
		if err != nil || recheckID == nil || !recheckID.SameFile(*fileID) {
			return ErrChanged
		}
		if err := root.Revalidate(); err != nil {
			return ErrChanged
		}

		baseMeta := SessionMetadataBlob{
			ParserVersion:    SessionMetadataParserVersion,
			RootDir:          loc.RootDir,
			GitCommitHash:    cand.GitCommitHash,
			GitBranch:        cand.GitBranch,
			GitRepositoryURL: cand.GitRepositoryURL,
			ParentSession:    cand.ParentSession,
			HasParentSession: cand.HasParentSession,
			ProspectiveOrigin: &ProspectiveOrigin{
				SnapshotRef: disc.SnapshotID,
				ObservedEnd: 0,
				RecordStart: int64Ptr(0),
				Closed:      false,
			},
		}
		if oldMeta != nil && oldMeta.ProspectiveOrigin != nil {
			baseMeta.ProspectiveOrigin = cloneProspectiveOrigin(oldMeta.ProspectiveOrigin)
		}
		if err := RetainReadRestrictions(&baseMeta, oldMeta, cand.WorkspaceHint, disc.RepositoryID, view, disc.GitLocation); err != nil {
			return err
		}

		probeSess := buildSessionRow(cand, oldSess, disc.Kind, disc.RepositoryID, disc.WorktreeID, baseMeta, false)
		hasComplete, err := HasCompleteAppendedRecord(
			ctx, root, loc.RelPath, *recheckID, probeSess, baseMeta,
			oldWM, hostAdapter.TailScanCap(), c.tailProbes, c.deps.now(),
		)
		if err != nil {
			hasComplete = false
		}

		nowUS := c.deps.nowUS()
		becamePassive := false
		rmwRes, txErr := c.runSessionWriteRMW(ctx, sessionRMWParams{
			sourceKey:        sourceKey,
			cand:             cand,
			oldSess:          oldSess,
			oldMeta:          oldMeta,
			rootDir:          loc.RootDir,
			view:             view,
			disc:             &disc,
			persistDiscovery: true,
			preserveNonRepo:  true,
			revokedFallback:  "revoked",
			nowUS:            nowUS,
		}, func(st *sessionRMWState) (bool, error) {
			wsKind := st.disc.Kind
			if st.disc.Untrusted || wsKind == WorkspaceResolutionUnavailable || wsKind == WorkspaceResolutionAmbiguous {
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
			if err := checkRepoRestrictionsNotPurgedTx(st.tx, st.meta.RepositoryReadRestrictions); err != nil {
				return false, err
			}
			if st.meta.ProspectiveOrigin == nil {
				st.meta.ProspectiveOrigin = &ProspectiveOrigin{
					SnapshotRef: cloneStringPtr(st.disc.SnapshotID),
					ObservedEnd: 0,
					RecordStart: int64Ptr(0),
					Closed:      false,
				}
				st.sess.ProspectiveRepositoryID = cloneStringPtr(st.disc.RepositoryID)
				st.sess.ProspectiveWorktreeID = cloneStringPtr(st.disc.WorktreeID)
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
			sleepDur := AgyLockRetryInterval
			if rem < sleepDur {
				sleepDur = rem
			}
			timer := time.NewTimer(sleepDur)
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
	var wsPtr *string
	if req.Cwd != "" {
		wsPtr = &req.Cwd
	}
	if !pol.AutoTrackActive || !pol.AllowsOptionalWorkspacePathWithHome(wsPtr, c.deps.HomeDir) {
		return ObserveSourceResult{
			Status:          ObservePassive,
			ObservedPassive: true,
		}, nil
	}
	c.registerPendingFresh(req.HostKind, sessionID, canonicalAbs, req.Cwd, req.HasParentSession)
	return ObserveSourceResult{Status: ObservePendingFresh}, nil
}

func (c *CatalogService) persistPassiveSession(
	ctx context.Context,
	cand adapter.SessionCandidate,
	oldSess *store.Session,
	rootDir string,
	bodyState string,
	reason string,
	view *repo.RepositoryCurrentView,
	disc *workspaceDiscoveryResult,
) (string, error) {
	var oldMeta *SessionMetadataBlob
	if oldSess != nil {
		m := decodeSessionMetadata(oldSess.MetadataJSON)
		oldMeta = &m
	}
	wsKind := WorkspaceResolutionUnavailable
	var repoID, wtID *string
	var loc *repo.WorkspaceGitLocation
	if disc != nil {
		wsKind = disc.Kind
		repoID = disc.RepositoryID
		wtID = disc.WorktreeID
		loc = disc.GitLocation
	} else if oldSess != nil {
		wsKind = oldSess.WorkspaceResolutionKind
		repoID = oldSess.ResolvedRepositoryID
		wtID = oldSess.ResolvedWorktreeID
	}
	var baseMeta SessionMetadataBlob
	_ = RetainReadRestrictions(&baseMeta, oldMeta, cand.WorkspaceHint, repoID, view, loc)

	sourceKey := cand.SourceInstanceID
	if sourceKey == "" {
		sourceKey = cand.SessionID
	}

	res, err := c.runSessionWriteRMW(ctx, sessionRMWParams{
		sourceKey:         sourceKey,
		cand:              cand,
		oldSess:           oldSess,
		oldMeta:           oldMeta,
		rootDir:           rootDir,
		fallbackKind:      wsKind,
		fallbackRepoID:    repoID,
		fallbackWTID:      wtID,
		inheritLiveScope:  disc == nil,
		preserveNonRepo:   disc != nil,
		extraRestrictions: baseMeta.RepositoryReadRestrictions,
		revokedFallback:   "revoked",
	}, func(st *sessionRMWState) (bool, error) {
		if st.live == nil {
			st.sess.BodyState = bodyState
			st.meta.BodyStateReason = reason
			return false, nil
		}
		if st.revoked {
			return false, nil
		}
		if bodyState == BodyStateNotImported && st.live.BodyState != BodyStateNotImported {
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
