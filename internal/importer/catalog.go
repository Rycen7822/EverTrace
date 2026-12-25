package importer

import (
	"context"
	"errors"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type pendingFreshKey struct {
	kind          adapter.HostKind
	sessionID     string
	canonicalPath string
}

// PendingFreshSession tracks a host session whose SessionStart hook arrived
// before the JSONL file existed on disk (600s TTL, cap 64 LRU, sticky has_parent_session).
type PendingFreshSession struct {
	Cwd              string
	HasParentSession bool // sticky OR across repeated registrations!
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

// CatalogService implements CatalogSyncer with:
//   - hook-driven auto-tracking (Git & NonRepository) + PendingFreshSession (600s TTL, cap 64, sticky parent)
//   - cross-adapter subagent suppression (Codex header+DB, Pi cross-dir vs /fork, AGY DB + 15ms retry)
//   - cross-day duplicate collision & full error-free recovery rounds
//   - reversible source_missing deletion sync guarded by rootKindFullyReady (preserves L1/L2/L3 memories!)
//   - fast active polling (RefreshActive, cap 64 / 250ms, NewlineProbeCache)
type CatalogService struct {
	deps *Dependencies

	opMu        sync.Mutex // try-locked by Refresh/RefreshActive; locked by ObserveSource
	pendingMu   sync.Mutex
	pending     map[pendingFreshKey]PendingFreshSession
	rootsCursor map[rootCatalogCursorKey]*rootCatalogCursor
	liveAfter   string
	missingAfter string
	tailProbes  *NewlineProbeCache
	wsCache     *WorkspaceLocationCache
	wsGen       uint64
	agyPool     *agy.SummaryPool

	// WalkPageLimit bounds entries walked per root per Refresh tick (0 = default 256).
	WalkPageLimit int
}

var _ CatalogSyncer = (*CatalogService)(nil)

// NewCatalogService constructs a CatalogService backed by deps.
func NewCatalogService(deps *Dependencies) *CatalogService {
	return &CatalogService{
		deps:          deps,
		pending:       make(map[pendingFreshKey]PendingFreshSession),
		rootsCursor:   make(map[rootCatalogCursorKey]*rootCatalogCursor),
		tailProbes:    NewNewlineProbeCache(MaxLiveTailProbes),
		wsCache:       NewWorkspaceLocationCache(MaxWorkspaceLocationCache),
		agyPool:       agy.NewSummaryPool(agy.DefaultSummaryPoolCapacity),
		WalkPageLimit: 256,
	}
}

// Close releases pooled read-only SQLite handles owned by CatalogService.
func (c *CatalogService) Close() error {
	if c == nil || c.agyPool == nil {
		return nil
	}
	return c.agyPool.Close()
}

// PendingFreshCount returns the number of live (non-expired) pending fresh sessions.
func (c *CatalogService) PendingFreshCount() int {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	c.pruneExpiredPendingLocked(c.deps.now())
	return len(c.pending)
}

// LookupPendingFresh inspects a pending fresh entry (for diagnostics/tests).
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
	} else if len(c.pending) >= MaxPendingFreshSessions {
		var (
			oldestKey pendingFreshKey
			oldestAt  time.Time
			first     = true
		)
		for k, v := range c.pending {
			if first || v.RegisteredAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.RegisteredAt
				first = false
			}
		}
		if !first {
			delete(c.pending, oldestKey)
		}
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

// ObserveSource handles hook-driven live registration & auto-tracking of a host session.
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
		// If the root exists or ancestor chain is safe and transcript hasn't been created yet.
		if req.AllowPending && safePendingSessionAncestor(canonicalAbs) {
			c.registerPendingFresh(req.HostKind, loc.SessionID, canonicalAbs, req.Cwd, req.HasParentSession)
			return ObserveSourceResult{Status: ObservePendingFresh}, nil
		}
		return ObserveSourceResult{}, ErrUnavailable
	}
	defer root.Close()

	fileID, err := root.ProbeRegularFile(ctx, loc.RelPath)
	if err != nil {
		return ObserveSourceResult{}, mapConfinedErr(err)
	}
	if fileID == nil {
		if req.AllowPending && safePendingSessionAncestor(canonicalAbs) {
			c.registerPendingFresh(req.HostKind, loc.SessionID, canonicalAbs, req.Cwd, req.HasParentSession)
			return ObserveSourceResult{Status: ObservePendingFresh}, nil
		}
		return ObserveSourceResult{}, ErrUnavailable
	}

	// Merge any pending fresh state (sticky has_parent_session & fallback cwd).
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
		return ObserveSourceResult{}, ErrUnsupported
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

	// Load existing session & repository view for short-circuit / reconciliation.
	var (
		oldSess *store.Session
		oldWM   *store.SourceWatermark
		view    *repo.RepositoryCurrentView
	)
	if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		oldSess, err = loadSessionByKey(rx.Conn(), sourceKey)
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

	// Short-circuit repeated hooks on already passively observed excluded/untrusted/subagent sessions.
	if oldSess != nil && !oldSess.SourceMissing && oldSess.SourceFingerprint == cand.Fingerprint {
		oldMeta := decodeSessionMetadata(oldSess.MetadataJSON)
		if oldMeta.ProspectiveOrigin == nil && (oldSess.IsSubagent || oldSess.BodyState == BodyStateBlockedUntrusted || (oldSess.AccessDecision != nil && *oldSess.AccessDecision == AccessDecisionRevoked)) {
			return ObserveSourceResult{
				Status:          ObserveShortCircuit,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				WorkspaceKind:   oldSess.WorkspaceResolutionKind,
				BodyState:       oldSess.BodyState,
			}, nil
		}
	}

	// AGY subagent verification with 15ms retry on summary DB lock/read errors.
	if req.HostKind == adapter.HostAgy && !cand.IsSubagent {
		checkErr := c.ensureAGYRootSession(ctx, loc.RootDir, cand.SessionID)
		if errors.Is(checkErr, ErrStaleFrontier) {
			cand.IsSubagent = true
			cand.HasParentSession = true
			// Persist passive metadata and reject auto-tracking with ErrStaleFrontier.
			if err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateNotImported, "agy_subagent", view, nil); err != nil {
				return ObserveSourceResult{}, err
			}
			return ObserveSourceResult{
				Status:          ObserveRejected,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				BodyState:       BodyStateNotImported,
			}, ErrStaleFrontier
		} else if checkErr != nil {
			return ObserveSourceResult{}, checkErr
		}
	}

	// Subagent suppression across all 3 adapters (Codex header+DB, Pi cross-dir, AGY DB+hook).
	if cand.IsSubagent {
		if err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateNotImported, "subagent_suppressed", view, nil); err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			BodyState:       BodyStateNotImported,
		}, nil
	}

	// Revoked session stays passive (never re-auto-tracks without manual QueueImport).
	if oldSess != nil && oldSess.AccessDecision != nil && *oldSess.AccessDecision == AccessDecisionRevoked {
		if err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateBlockedUnapproved, "revoked", view, nil); err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			BodyState:       BodyStateBlockedUnapproved,
		}, nil
	}

	// Policy check: auto_track_active + include/exclude/opt_in_only.
	var wsPtr *string
	if cand.WorkspaceHint != "" {
		wsPtr = &cand.WorkspaceHint
	}
	if !c.deps.Policy.AutoTrackActive || !c.deps.Policy.AllowsOptionalWorkspacePathWithHome(wsPtr, c.deps.HomeDir) {
		if err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateNotImported, "policy_excluded", view, nil); err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			BodyState:       BodyStateNotImported,
		}, nil
	}

	// Discover workspace (NonRepository vs Git Repository) & evaluate 3-stage trust.
	c.wsGen++
	disc, err := discoverWorkspace(ctx, c.deps, view, cand.WorkspaceHint, sourceKey, c.wsCache, c.wsGen)
	if err != nil {
		return ObserveSourceResult{}, err
	}
	if disc.Untrusted {
		if disc.RevokeRepoID != nil {
			nowUS := c.deps.nowUS()
			if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
				return markRepoTrustRevokedTx(tx, *disc.RevokeRepoID, nowUS)
			}); err == nil {
				markRepoTrustRevokedInView(view, *disc.RevokeRepoID, nowUS)
			}
		}
		if err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateBlockedUntrusted, "untrusted", view, &disc); err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			WorkspaceKind:   disc.Kind,
			BodyState:       BodyStateBlockedUntrusted,
		}, nil
	}
	if disc.Kind == WorkspaceResolutionUnavailable || disc.Kind == WorkspaceResolutionAmbiguous {
		if err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateBlockedScopeUnresolved, "scope_unresolved", view, &disc); err != nil {
			return ObserveSourceResult{}, err
		}
		return ObserveSourceResult{
			Status:          ObservePassive,
			SourceKey:       sourceKey,
			ObservedPassive: true,
			WorkspaceKind:   disc.Kind,
			BodyState:       BodyStateBlockedScopeUnresolved,
		}, nil
	}

	// Post-probe file identity & root revalidation.
	recheckID, err := root.ProbeRegularFile(ctx, loc.RelPath)
	if err != nil || recheckID == nil || !recheckID.SameFile(*fileID) {
		return ObserveSourceResult{}, ErrChanged
	}
	if err := root.Revalidate(); err != nil {
		return ObserveSourceResult{}, ErrChanged
	}

	// Build active prospective session row (tracks from byte 0!).
	var oldMeta *SessionMetadataBlob
	if oldSess != nil {
		m := decodeSessionMetadata(oldSess.MetadataJSON)
		oldMeta = &m
	}
	meta := SessionMetadataBlob{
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
	if oldMeta != nil && oldMeta.ProspectiveOrigin != nil && !oldMeta.ProspectiveOrigin.Closed {
		meta.ProspectiveOrigin = oldMeta.ProspectiveOrigin
	}
	if err := RetainReadRestrictions(&meta, oldMeta, cand.WorkspaceHint, disc.RepositoryID, view, disc.GitLocation); err != nil {
		return ObserveSourceResult{}, err
	}

	sess := buildSessionRow(cand, oldSess, disc.Kind, disc.RepositoryID, disc.WorktreeID, meta, false)
	sess.ProspectiveRepositoryID = disc.RepositoryID
	sess.ProspectiveWorktreeID = disc.WorktreeID
	sess.ProspectiveOriginClosed = boolPtr(false)

	// Check whether complete newline-terminated bytes are already available to queue.
	hasComplete, err := HasCompleteAppendedRecord(ctx, root, loc.RelPath, *recheckID, sess, meta, oldWM, hostAdapter.TailScanCap(), c.tailProbes, c.deps.now())
	if err != nil {
		hasComplete = false
	}
	shouldQueue := hasComplete
	if shouldQueue {
		sess.BodyState = BodyStateQueued
		meta.BodyStateReason = "auto_track_observed"
	} else if oldSess == nil {
		sess.BodyState = BodyStateNotImported
		meta.BodyStateReason = "auto_track_awaiting_newline"
	}
	sess.MetadataJSON = encodeSessionMetadata(meta)

	nowUS := c.deps.nowUS()
	queued := false
	if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if disc.Resolution != nil {
			if err := persistRepositoryResolution(tx, *disc.Resolution); err != nil {
				return err
			}
		}
		if disc.RepositoryID != nil {
			purged, err := tx.IsRepositoryPurged(*disc.RepositoryID)
			if err != nil {
				return err
			}
			if purged {
				return ErrUnavailable
			}
		}
		sess.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(sess); err != nil {
			return err
		}
		if shouldQueue {
			q, err := enqueueSessionImportJob(tx, sess.SourceKey, sess.SourceRevision, sess.FileSize, c.deps.ConfigHash, nowUS)
			if err != nil {
				return err
			}
			queued = q
		}
		return nil
	}); err != nil {
		return ObserveSourceResult{}, err
	}

	return ObserveSourceResult{
		Status:        ObserveTracked,
		SourceKey:     sess.SourceKey,
		Queued:        queued,
		WorkspaceKind: sess.WorkspaceResolutionKind,
		BodyState:     sess.BodyState,
	}, nil
}

// ensureAGYRootSession polls AGY conversation_summaries.db retrying transient
// lock/read errors every 15ms until ctx deadline; rejects child sessions with
// ErrStaleFrontier (matching catalog.rs:3227-3259).
func (c *CatalogService) ensureAGYRootSession(ctx context.Context, brainRoot, sessionID string) error {
	deadline := time.Now().Add(500 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	checkFn := c.deps.AgyRootCheck
	if checkFn == nil {
		checkFn = func(ctx context.Context, br, sid string) AgyRootCheckOutcome {
			summaries, err := c.agyPool.FetchForBrainRoot(ctx, br, []string{sid})
			if err != nil {
				return AgyCheckReadError
			}
			if summaries == nil {
				return AgyCheckRoot
			}
			if sum, ok := summaries[sid]; ok && sum.HasParentSession() {
				return AgyCheckChild
			}
			return AgyCheckRoot
		}
	}

	for {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return ErrUnavailable
		}
		switch checkFn(ctx, brainRoot, sessionID) {
		case AgyCheckRoot:
			return nil
		case AgyCheckChild:
			return ErrStaleFrontier
		case AgyCheckReadError:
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

func (c *CatalogService) persistPassiveSession(
	ctx context.Context,
	cand adapter.SessionCandidate,
	oldSess *store.Session,
	rootDir string,
	bodyState string,
	reason string,
	view *repo.RepositoryCurrentView,
	disc *workspaceDiscoveryResult,
) error {
	var oldMeta *SessionMetadataBlob
	if oldSess != nil {
		m := decodeSessionMetadata(oldSess.MetadataJSON)
		oldMeta = &m
	}
	meta := SessionMetadataBlob{
		ParserVersion:    SessionMetadataParserVersion,
		RootDir:          rootDir,
		GitCommitHash:    cand.GitCommitHash,
		GitBranch:        cand.GitBranch,
		GitRepositoryURL: cand.GitRepositoryURL,
		ParentSession:    cand.ParentSession,
		HasParentSession: cand.HasParentSession,
		BodyStateReason:  reason,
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
	_ = RetainReadRestrictions(&meta, oldMeta, cand.WorkspaceHint, repoID, view, loc)

	sess := buildSessionRow(cand, oldSess, wsKind, repoID, wtID, meta, false)
	sess.BodyState = bodyState
	sess.MetadataJSON = encodeSessionMetadata(meta)

	return c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		sess.UpdatedSeq = tx.Seq()
		return tx.UpsertSession(sess)
	})
}

// Refresh performs a bounded catalog scan across all declared ready roots,
// handles cross-day duplicate collision & full-recovery rounds, re-evaluates
// BlockedUntrusted sessions (ADR-0001 #1), attaches retroactive .git read
// restrictions (T-28), and performs reversible source_missing deletion sync
// strictly guarded by rootKindFullyReady!
func (c *CatalogService) Refresh(ctx context.Context) (RefreshStats, error) {
	if c == nil || c.deps == nil || c.deps.Store == nil {
		return RefreshStats{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !c.opMu.TryLock() {
		return RefreshStats{Skipped: true}, nil
	}
	defer c.opMu.Unlock()

	var stats RefreshStats
	declaredRoots := c.declaredRoots()
	if len(declaredRoots) == 0 {
		stats.Exhausted = true
		return stats, nil
	}

	// Snapshot existing sessions, watermarks, and repository view.
	existing := make(map[string]store.Session)
	watermarks := make(map[string]*store.SourceWatermark)
	var view *repo.RepositoryCurrentView
	if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		list, err := listAllSessions(rx.Conn())
		if err != nil {
			return err
		}
		for _, s := range list {
			existing[s.SourceKey] = s
			wm, err := loadWatermarkForSession(rx.Conn(), s)
			if err != nil {
				return err
			}
			if wm != nil {
				watermarks[s.SourceKey] = wm
			}
		}
		view, err = loadRepositoryCurrentView(rx.Conn())
		return err
	}); err != nil {
		return stats, err
	}

	c.wsGen++
	seenKeys := make(map[string]struct{})
	openHealthyByKind := make(map[adapter.HostKind][]*security.ConfinedRoot)
	var openedRoots []*security.ConfinedRoot
	defer func() {
		for _, r := range openedRoots {
			_ = r.Close()
		}
	}()

	allExhausted := true
	walkLimit := c.WalkPageLimit
	if walkLimit <= 0 {
		walkLimit = 256
	}

	for _, decl := range declaredRoots {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		if decl.State != RootStateReady {
			continue
		}
		hostAdapter := c.deps.adapterForKind(decl.HostKind)
		if hostAdapter == nil {
			continue
		}

		root, err := security.OpenExternalSource(decl.RootPath)
		if err != nil {
			continue
		}
		openedRoots = append(openedRoots, root)

		if decl.ExpectedDev != 0 && decl.ExpectedIno != 0 {
			id := root.Identity()
			if id.Dev != decl.ExpectedDev || id.Ino != decl.ExpectedIno {
				continue
			}
		}

		curKey := rootCatalogCursorKey{kind: decl.HostKind, rootPath: decl.RootPath}
		cursor := c.rootsCursor[curKey]
		if cursor == nil {
			cursor = &rootCatalogCursor{}
			c.rootsCursor[curKey] = cursor
		}
		cursor.beginRound(decl.HostKind, existing, root.Identity())

		page, err := hostAdapter.WalkPage(root, decl.RootPath, cursor.after, walkLimit, adapter.WalkBudget{
			MaxEntries: 4096,
			MaxBytes:   16 * 1024 * 1024,
			Deadline:   time.Now().Add(2 * time.Second),
		})
		if err != nil {
			cursor.invalidate()
			allExhausted = false
			continue
		}
		if page.Unavailable {
			cursor.invalidate()
		} else {
			openHealthyByKind[decl.HostKind] = append(openHealthyByKind[decl.HostKind], root)
		}

		// Read headers (using unchanged-file header cache!).
		candidates := make([]adapter.SessionCandidate, 0, len(page.Entries))
		toEnrichIdx := make([]int, 0, len(page.Entries))
		for _, ent := range page.Entries {
			stats.Scanned++
			if cached, ok := reuseUnchangedSession(existing, hostAdapter.SourceFormat(), ent.RelPath, ent.FileID); ok {
				candidates = append(candidates, cached)
				continue
			}
			cand, err := hostAdapter.ReadHeader(root, decl.RootPath, ent.RelPath, ent.FileID)
			if err != nil {
				page.Unavailable = true
				cursor.invalidate()
				continue
			}
			toEnrichIdx = append(toEnrichIdx, len(candidates))
			candidates = append(candidates, cand)
		}
		if len(toEnrichIdx) > 0 {
			enrichBatch := make([]adapter.SessionCandidate, len(toEnrichIdx))
			for i, idx := range toEnrichIdx {
				enrichBatch[i] = candidates[idx]
			}
			hostAdapter.EnrichBatch(ctx, decl.RootPath, enrichBatch)
			for i, idx := range toEnrichIdx {
				candidates[idx] = enrichBatch[i]
			}
		}

		// Reconcile page: detect same-page and cross-day duplicate source_instance_id collisions.
		type reconciledEntry struct {
			cand        adapter.SessionCandidate
			unavailable bool
			recovered   bool
		}
		updates := make(map[string]*reconciledEntry, len(candidates))
		for _, cand := range candidates {
			key := cand.SourceInstanceID
			if key == "" {
				key = cand.SessionID
			}
			seenKeys[key] = struct{}{}

			if cursor.roundValid {
				if obs, tracked := cursor.recovery[key]; tracked {
					obs.observe(cand)
				}
			}

			if prev, dup := updates[key]; dup {
				if prev.cand.RelPath != cand.RelPath {
					prev.unavailable = true
					stats.Conflicts++
				}
				continue
			}

			unavail := false
			if old, exists := existing[key]; exists {
				if old.WorkspaceResolutionKind == WorkspaceResolutionUnavailable {
					unavail = true
				}
				if old.SourcePath != "" && old.SourcePath != cand.RelPath {
					// Check whether old path still exists on disk -> cross-day duplicate collision!
					probeID, probeErr := root.ProbeRegularFile(ctx, old.SourcePath)
					if probeErr != nil {
						unavail = true
						page.Unavailable = true
						cursor.invalidate()
						stats.Conflicts++
					} else if probeID != nil {
						unavail = true
						stats.Conflicts++
					}
				}
			}

			cp := cand
			updates[key] = &reconciledEntry{
				cand:        cp,
				unavailable: unavail,
			}
		}

		// Cross-day duplicate recovery: ONLY after a complete, error-free full-root round!
		if page.Exhausted && !page.Unavailable && cursor.roundValid {
			for key, obs := range cursor.recovery {
				if obs.conflicting || obs.unique == nil {
					continue
				}
				old, ok := existing[key]
				if !ok {
					continue
				}
				confirmedID, err := root.ProbeRegularFile(ctx, obs.unique.RelPath)
				if err != nil || confirmedID == nil {
					page.Unavailable = true
					break
				}
				confirmedCand, err := hostAdapter.ReadHeader(root, decl.RootPath, obs.unique.RelPath, *confirmedID)
				if err != nil || confirmedCand.SourceInstanceID != obs.unique.SourceInstanceID || confirmedCand.Fingerprint != obs.unique.Fingerprint {
					page.Unavailable = true
					break
				}
				if old.SourcePath != "" && old.SourcePath != obs.unique.RelPath {
					oldStillThere, err := root.ProbeRegularFile(ctx, old.SourcePath)
					if err != nil {
						page.Unavailable = true
						break
					}
					if oldStillThere != nil {
						continue
					}
				}
				batch := []adapter.SessionCandidate{confirmedCand}
				hostAdapter.EnrichBatch(ctx, decl.RootPath, batch)
				updates[key] = &reconciledEntry{
					cand:        batch[0],
					unavailable: false,
					recovered:   true,
				}
				stats.Recovered++
			}
		}

		if err := root.Revalidate(); err != nil {
			cursor.invalidate()
			allExhausted = false
			continue
		}

		// Advance or complete root cursor.
		if !page.Exhausted {
			cursor.after = page.NextCursor
			allExhausted = false
			if page.Unavailable {
				cursor.invalidate()
			}
		} else {
			cursor.finishRound()
		}

		// Persist reconciled updates for this root.
		orderedKeys := make([]string, 0, len(updates))
		for k := range updates {
			orderedKeys = append(orderedKeys, k)
		}
		sort.Strings(orderedKeys)

		for _, key := range orderedKeys {
			entry := updates[key]
			old, hasOld := existing[key]
			var oldPtr *store.Session
			if hasOld {
				cp := old
				oldPtr = &cp
			}
			updated, queued, restored, err := c.applyCatalogUpdate(ctx, root, decl.RootPath, hostAdapter, entry.cand, entry.unavailable, oldPtr, watermarks[key], view)
			if err != nil {
				continue
			}
			if updated != nil {
				existing[key] = *updated
				stats.Updated++
			}
			if queued {
				stats.Queued++
			}
			if restored {
				stats.RestoredMissing++
			}
		}
	}

	// Reversible source_missing deletion sync guarded strictly by rootKindFullyReady!
	markedMissing, err := c.collectMissingSourceEvents(ctx, declaredRoots, openHealthyByKind, existing, seenKeys)
	if err != nil {
		return stats, err
	}
	stats.MarkedMissing = markedMissing
	stats.Exhausted = allExhausted
	return stats, nil
}

func (c *CatalogService) applyCatalogUpdate(
	ctx context.Context,
	root *security.ConfinedRoot,
	rootPath string,
	hostAdapter adapter.HostAdapter,
	cand adapter.SessionCandidate,
	forceUnavailable bool,
	old *store.Session,
	wm *store.SourceWatermark,
	view *repo.RepositoryCurrentView,
) (*store.Session, bool, bool, error) {
	restored := old != nil && old.SourceMissing

	var oldMeta *SessionMetadataBlob
	if old != nil {
		m := decodeSessionMetadata(old.MetadataJSON)
		oldMeta = &m
		ReconcileSourceRevision(*old, &cand)
	}

	if forceUnavailable {
		meta := SessionMetadataBlob{
			ParserVersion:    SessionMetadataParserVersion,
			RootDir:          rootPath,
			ParentSession:    cand.ParentSession,
			HasParentSession: cand.HasParentSession,
			BodyStateReason:  "duplicate_conflict_unavailable",
		}
		if oldMeta != nil {
			meta.RepositoryReadRestrictions = append([]string(nil), oldMeta.RepositoryReadRestrictions...)
			meta.ProspectiveOrigin = oldMeta.ProspectiveOrigin
		}
		sess := buildSessionRow(cand, old, WorkspaceResolutionUnavailable, nil, nil, meta, false)
		sess.MetadataState = MetadataStatePartial
		sess.SourceMissing = false // unavailable_metadata resets source_missing = false!
		sess.MetadataJSON = encodeSessionMetadata(meta)
		if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			sess.UpdatedSeq = tx.Seq()
			return tx.UpsertSession(sess)
		}); err != nil {
			return nil, false, false, err
		}
		return &sess, false, restored, nil
	}

	// ADR-0001 #3: AGY same-revision workspace drift degrades Ambiguous, closes
	// prospective_origin, and retains old.WorkspaceHint!
	if old != nil &&
		cand.SourceFormat == "agy_transcript_jsonl_v1" &&
		cand.SourceRevision == old.SourceRevision &&
		old.WorkspaceHint != nil && *old.WorkspaceHint != "" &&
		cand.WorkspaceHint != "" &&
		cand.WorkspaceHint != *old.WorkspaceHint {

		meta := decodeSessionMetadata(old.MetadataJSON)
		meta.RootDir = rootPath
		if meta.ProspectiveOrigin != nil {
			meta.ProspectiveOrigin.Closed = true
		}
		meta.BodyStateReason = "agy_workspace_drift"
		cand.WorkspaceHint = *old.WorkspaceHint // retain old workspace_hint
		sess := buildSessionRow(cand, old, WorkspaceResolutionAmbiguous, nil, nil, meta, false)
		sess.ProspectiveOriginClosed = boolPtr(true)
		sess.MetadataJSON = encodeSessionMetadata(meta)
		if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			sess.UpdatedSeq = tx.Seq()
			return tx.UpsertSession(sess)
		}); err != nil {
			return nil, false, false, err
		}
		return &sess, false, restored, nil
	}

	// Carry forward AGY workspace hint if summary DB temporarily omitted it on same revision.
	if old != nil &&
		cand.SourceFormat == "agy_transcript_jsonl_v1" &&
		cand.SourceRevision == old.SourceRevision &&
		cand.WorkspaceHint == "" &&
		old.WorkspaceHint != nil && *old.WorkspaceHint != "" &&
		old.WorkspaceResolutionKind != WorkspaceResolutionUnavailable {
		cand.WorkspaceHint = *old.WorkspaceHint
	}

	sourceKey := cand.SourceInstanceID
	if sourceKey == "" {
		sourceKey = cand.SessionID
	}

	disc, err := discoverWorkspace(ctx, c.deps, view, cand.WorkspaceHint, sourceKey, c.wsCache, c.wsGen)
	if err != nil {
		return nil, false, false, err
	}

	meta := SessionMetadataBlob{
		ParserVersion:    SessionMetadataParserVersion,
		RootDir:          rootPath,
		GitCommitHash:    cand.GitCommitHash,
		GitBranch:        cand.GitBranch,
		GitRepositoryURL: cand.GitRepositoryURL,
		ParentSession:    cand.ParentSession,
		HasParentSession: cand.HasParentSession,
	}
	if oldMeta != nil {
		meta.ProspectiveOrigin = oldMeta.ProspectiveOrigin
	}
	if err := RetainReadRestrictions(&meta, oldMeta, cand.WorkspaceHint, disc.RepositoryID, view, disc.GitLocation); err != nil {
		return nil, false, false, err
	}

	// Preserve NonRepository resolved_repository_id=nil on retroactive .git while
	// keeping monotonic repository_read_restrictions (T-28).
	wsKind := disc.Kind
	repoID := disc.RepositoryID
	wtID := disc.WorktreeID
	if old != nil && old.WorkspaceResolutionKind == WorkspaceResolutionNonRepository && disc.Kind == WorkspaceResolutionRepository {
		wsKind = WorkspaceResolutionNonRepository
		repoID = nil
		wtID = nil
	}

	sess := buildSessionRow(cand, old, wsKind, repoID, wtID, meta, false)
	if old != nil && cand.SourceRevision != old.SourceRevision && old.BodyState != BodyStateNotImported {
		// Truncation or same-size stat change rotated source_revision -> SourceReplaced!
		sess.BodyState = BodyStateSourceReplaced
		meta.BodyStateReason = "source_revision_rotated"
	} else if disc.Untrusted {
		sess.BodyState = BodyStateBlockedUntrusted
		meta.BodyStateReason = "untrusted"
	} else if old != nil && old.BodyState == BodyStateBlockedUntrusted && !disc.Untrusted {
		// ADR-0001 #1: re-trusted repository recovers from BlockedUntrusted during full Refresh!
		sess.BodyState = BodyStateNotImported
		meta.BodyStateReason = "trust_restored"
	}

	// Determine whether growth should auto-queue an import job.
	shouldQueue := false
	isAgy := cand.SourceFormat == "agy_transcript_jsonl_v1"
	openProspective := meta.ProspectiveOrigin != nil && !meta.ProspectiveOrigin.Closed
	approved := sess.AccessDecision != nil && *sess.AccessDecision == AccessDecisionApproved
	revoked := sess.AccessDecision != nil && *sess.AccessDecision == AccessDecisionRevoked

	// AGY child append trap: imported AGY sessions WITHOUT an open prospective_origin
	// MUST NOT auto-queue on file growth!
	canAutoQueueGrowth := !cand.IsSubagent && !revoked && !disc.Untrusted &&
		sess.WorkspaceResolutionKind != WorkspaceResolutionUnavailable &&
		sess.WorkspaceResolutionKind != WorkspaceResolutionAmbiguous &&
		(openProspective || (approved && !isAgy))

	if canAutoQueueGrowth {
		hasNew, err := HasCompleteAppendedRecord(ctx, root, cand.RelPath, cand.FileID, sess, meta, wm, hostAdapter.TailScanCap(), c.tailProbes, c.deps.now())
		if err == nil && hasNew {
			shouldQueue = true
			sess.BodyState = BodyStateQueued
		}
	}

	sess.MetadataJSON = encodeSessionMetadata(meta)
	nowUS := c.deps.nowUS()
	queued := false

	if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if disc.Untrusted && disc.RevokeRepoID != nil {
			if err := markRepoTrustRevokedTx(tx, *disc.RevokeRepoID, nowUS); err != nil {
				return err
			}
		}
		if disc.Resolution != nil {
			if err := persistRepositoryResolution(tx, *disc.Resolution); err != nil {
				return err
			}
		}
		if repoID != nil {
			purged, err := tx.IsRepositoryPurged(*repoID)
			if err != nil {
				return err
			}
			if purged {
				return ErrUnavailable
			}
		}
		sess.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(sess); err != nil {
			return err
		}
		if shouldQueue {
			q, err := enqueueSessionImportJob(tx, sess.SourceKey, sess.SourceRevision, sess.FileSize, c.deps.ConfigHash, nowUS)
			if err != nil {
				return err
			}
			queued = q
		}
		return nil
	}); err != nil {
		return nil, false, false, err
	}

	if disc.Untrusted && disc.RevokeRepoID != nil {
		markRepoTrustRevokedInView(view, *disc.RevokeRepoID, nowUS)
	}
	if disc.Resolution != nil {
		applyResolutionToView(view, *disc.Resolution)
	}

	return &sess, queued, restored, nil
}

// RefreshActive fast-polls up to 64 active prospective sessions within 250ms,
// excluding source_missing and BlockedUntrusted (ADR-0001 #1), queuing complete
// appended records via NewlineProbeCache and propagating source_missing when
// rootKindFullyReady confirms deletion.
func (c *CatalogService) RefreshActive(ctx context.Context) (RefreshStats, error) {
	if c == nil || c.deps == nil || c.deps.Store == nil {
		return RefreshStats{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !c.opMu.TryLock() {
		return RefreshStats{Skipped: true}, nil
	}
	defer c.opMu.Unlock()

	var stats RefreshStats
	declaredRoots := c.declaredRoots()
	if len(declaredRoots) == 0 {
		stats.Exhausted = true
		return stats, nil
	}

	openByKind := make(map[adapter.HostKind][]*security.ConfinedRoot)
	readyKinds := make(map[adapter.HostKind]bool)
	var openedRoots []*security.ConfinedRoot
	defer func() {
		for _, r := range openedRoots {
			_ = r.Close()
		}
	}()

	for _, decl := range declaredRoots {
		if decl.State != RootStateReady {
			continue
		}
		root, err := security.OpenExternalSource(decl.RootPath)
		if err != nil {
			continue
		}
		if decl.ExpectedDev != 0 && decl.ExpectedIno != 0 {
			id := root.Identity()
			if id.Dev != decl.ExpectedDev || id.Ino != decl.ExpectedIno {
				_ = root.Close()
				continue
			}
		}
		openedRoots = append(openedRoots, root)
		openByKind[decl.HostKind] = append(openByKind[decl.HostKind], root)
		readyKinds[decl.HostKind] = true
	}

	var allSessions []store.Session
	watermarks := make(map[string]*store.SourceWatermark)
	if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		allSessions, err = listAllSessions(rx.Conn())
		if err != nil {
			return err
		}
		for _, s := range allSessions {
			wm, err := loadWatermarkForSession(rx.Conn(), s)
			if err != nil {
				return err
			}
			if wm != nil {
				watermarks[s.SourceKey] = wm
			}
		}
		return nil
	}); err != nil {
		return stats, err
	}

	// Filter eligible active prospective sessions (ordered by source_key ASC, round-robin via liveAfter).
	eligible := make([]store.Session, 0, len(allSessions))
	for _, s := range allSessions {
		meta := decodeSessionMetadata(s.MetadataJSON)
		if IsActiveProspectiveSession(s, meta, readyKinds) {
			eligible = append(eligible, s)
		}
	}
	if len(eligible) == 0 {
		stats.Exhausted = true
		return stats, nil
	}

	ordered := roundRobinSlice(eligible, c.liveAfter, func(s store.Session) string { return s.SourceKey })
	if len(ordered) > MaxActiveRefreshSessions {
		ordered = ordered[:MaxActiveRefreshSessions]
	}

	deadline := time.Now().Add(ActiveRefreshBudget)
	for _, sess := range ordered {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		if !time.Now().Before(deadline) {
			break
		}
		c.liveAfter = sess.SourceKey
		stats.Scanned++

		kind, ok := hostKindForFormat(sess.SourceFormat)
		if !ok {
			continue
		}
		hostAdapter := c.deps.adapterForKind(kind)
		if hostAdapter == nil {
			continue
		}
		roots := openByKind[kind]
		if len(roots) == 0 {
			continue
		}

		var (
			foundRoot *security.ConfinedRoot
			foundID   *security.FileIdentity
			probeErr  error
		)
		for _, r := range roots {
			id, err := r.ProbeRegularFile(ctx, sess.SourcePath)
			if err != nil {
				probeErr = err
				break
			}
			if id != nil {
				foundRoot = r
				foundID = id
				break
			}
		}
		if probeErr != nil {
			continue
		}

		if foundID == nil {
			// Active session file vanished: mark source_missing ONLY when rootKindFullyReady!
			if rootKindFullyReady(declaredRoots, kind, len(roots)) && sourceConfirmedMissing(ctx, roots, sess.SourcePath) {
				if err := c.markSessionSourceMissing(ctx, sess); err == nil {
					stats.MarkedMissing++
				}
			}
			continue
		}

		meta := decodeSessionMetadata(sess.MetadataJSON)
		cand := adapter.SessionCandidate{
			RelPath:        sess.SourcePath,
			FileID:         *foundID,
			Fingerprint:    sessionSourceFingerprint(*foundID),
			SourceRevision: sessionSourceRevision(*foundID),
		}
		ReconcileSourceRevision(sess, &cand)
		revRotated := cand.SourceRevision != sess.SourceRevision

		sess.FileSize = foundID.Size
		sess.FileMtimeUS = identityMtimeUS(*foundID)
		sess.SourceFingerprint = cand.Fingerprint
		sess.SourceRevision = cand.SourceRevision
		sess.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(sess.StartedAtUS, sess.EndedAtUS, sess.FileMtimeUS)

		if revRotated {
			sess.BodyState = BodyStateSourceReplaced
			meta.BodyStateReason = "source_revision_rotated"
			sess.Revision++
			sess.MetadataJSON = encodeSessionMetadata(meta)
			if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
				sess.UpdatedSeq = tx.Seq()
				return tx.UpsertSession(sess)
			}); err == nil {
				stats.Updated++
			}
			continue
		}

		hasComplete, err := HasCompleteAppendedRecord(ctx, foundRoot, sess.SourcePath, *foundID, sess, meta, watermarks[sess.SourceKey], hostAdapter.TailScanCap(), c.tailProbes, c.deps.now())
		if err != nil {
			continue
		}
		if hasComplete {
			sess.BodyState = BodyStateQueued
			sess.Revision++
			nowUS := c.deps.nowUS()
			if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
				sess.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(sess); err != nil {
					return err
				}
				q, err := enqueueSessionImportJob(tx, sess.SourceKey, sess.SourceRevision, sess.FileSize, c.deps.ConfigHash, nowUS)
				if err != nil {
					return err
				}
				if q {
					stats.Queued++
				}
				return nil
			}); err == nil {
				stats.Updated++
			}
		} else if sess.FileSize != foundID.Size {
			sess.Revision++
			if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
				sess.UpdatedSeq = tx.Seq()
				return tx.UpsertSession(sess)
			}); err == nil {
				stats.Updated++
			}
		}
	}

	stats.Exhausted = len(ordered) < MaxActiveRefreshSessions
	return stats, nil
}

// rootKindFullyReady enforces the anti-false-positive guard (catalog.rs:2299-2314):
// returns true ONLY if >= 1 root is declared for kind, EVERY declared root for
// kind is Ready, AND openHealthyCount == declared count!
func rootKindFullyReady(declared []CatalogRoot, kind adapter.HostKind, openHealthyCount int) bool {
	count := 0
	for _, r := range declared {
		if r.HostKind != kind {
			continue
		}
		if r.State != RootStateReady {
			return false
		}
		count++
	}
	return count > 0 && openHealthyCount == count
}

// sourceConfirmedMissing verifies every open root of that host kind confirms
// ProbeRegularFile == (nil, nil) (ENOENT) AND passes Revalidate() cleanly.
func sourceConfirmedMissing(ctx context.Context, roots []*security.ConfinedRoot, relPath string) bool {
	if len(roots) == 0 {
		return false
	}
	for _, r := range roots {
		id, err := r.ProbeRegularFile(ctx, relPath)
		if err != nil || id != nil {
			return false
		}
		if err := r.Revalidate(); err != nil {
			return false
		}
	}
	return true
}

func (c *CatalogService) collectMissingSourceEvents(
	ctx context.Context,
	declared []CatalogRoot,
	openHealthyByKind map[adapter.HostKind][]*security.ConfinedRoot,
	existing map[string]store.Session,
	seenKeys map[string]struct{},
) (int, error) {
	healthyKinds := make(map[adapter.HostKind][]*security.ConfinedRoot)
	for kind, roots := range openHealthyByKind {
		if rootKindFullyReady(declared, kind, len(roots)) {
			healthyKinds[kind] = roots
		}
	}
	if len(healthyKinds) == 0 {
		return 0, nil
	}

	candidates := make([]store.Session, 0)
	for key, sess := range existing {
		if sess.SourceMissing {
			continue
		}
		if _, seen := seenKeys[key]; seen {
			continue
		}
		kind, ok := hostKindForFormat(sess.SourceFormat)
		if !ok {
			continue
		}
		if _, ready := healthyKinds[kind]; !ready {
			continue
		}
		candidates = append(candidates, sess)
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].SourceKey < candidates[j].SourceKey
	})

	ordered := roundRobinSlice(candidates, c.missingAfter, func(s store.Session) string { return s.SourceKey })
	if len(ordered) > MaxMissingScanSessions {
		ordered = ordered[:MaxMissingScanSessions]
	}

	emitted := 0
	for _, sess := range ordered {
		if ctx.Err() != nil {
			return emitted, ctx.Err()
		}
		if emitted >= MaxMissingEmitPerRefresh {
			break
		}
		c.missingAfter = sess.SourceKey
		kind, _ := hostKindForFormat(sess.SourceFormat)
		roots := healthyKinds[kind]
		if sourceConfirmedMissing(ctx, roots, sess.SourcePath) {
			if err := c.markSessionSourceMissing(ctx, sess); err != nil {
				return emitted, err
			}
			emitted++
		}
	}
	return emitted, nil
}

// markSessionSourceMissing sets ONLY source_missing = true on the catalog row
// (reversible UI/catalog hiding). NEVER deletes source_records, episodes,
// digests, atoms, procedures, or search_docs!
func (c *CatalogService) markSessionSourceMissing(ctx context.Context, sess store.Session) error {
	sess.SourceMissing = true
	sess.Revision++
	return c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		sess.UpdatedSeq = tx.Seq()
		return tx.UpsertSession(sess)
	})
}

func (c *CatalogService) declaredRoots() []CatalogRoot {
	if c == nil || c.deps == nil || c.deps.RootsProvider == nil {
		return nil
	}
	return c.deps.RootsProvider()
}

func (c *CatalogService) isRootDeclaredReady(kind adapter.HostKind, rootPath string) bool {
	roots := c.declaredRoots()
	if len(roots) == 0 {
		return true
	}
	for _, r := range roots {
		if r.HostKind == kind && r.RootPath == rootPath {
			return r.State == RootStateReady
		}
	}
	return false
}

func reuseUnchangedSession(existing map[string]store.Session, sourceFormat, relPath string, id security.FileIdentity) (adapter.SessionCandidate, bool) {
	fp := sessionSourceFingerprint(id)
	mtimeUS := identityMtimeUS(id)
	for _, s := range existing {
		if s.SourceFormat == sourceFormat &&
			s.SourcePath == relPath &&
			s.FileSize == id.Size &&
			s.FileMtimeUS == mtimeUS &&
			s.SourceFingerprint == fp &&
			s.WorkspaceResolutionKind != WorkspaceResolutionUnavailable &&
			!s.SourceMissing {
			meta := decodeSessionMetadata(s.MetadataJSON)
			return adapter.SessionCandidate{
				SessionID:        s.SessionID,
				SourceInstanceID: derefStr(s.SourceInstanceID),
				SourceFormat:     s.SourceFormat,
				RelPath:          s.SourcePath,
				FileID:           id,
				Fingerprint:      s.SourceFingerprint,
				SourceRevision:   s.SourceRevision,
				WorkspaceHint:    derefStr(s.WorkspaceHint),
				Title:            derefStr(s.Title),
				ParentSession:    meta.ParentSession,
				GitCommitHash:    meta.GitCommitHash,
				GitBranch:        meta.GitBranch,
				GitRepositoryURL: meta.GitRepositoryURL,
				StartedAtUS:      s.StartedAtUS,
				EndedAtUS:        s.EndedAtUS,
				IsSubagent:       s.IsSubagent,
				HasParentSession: meta.HasParentSession,
			}, true
		}
	}
	return adapter.SessionCandidate{}, false
}

func buildSessionRow(
	cand adapter.SessionCandidate,
	old *store.Session,
	wsKind string,
	repoID *string,
	wtID *string,
	meta SessionMetadataBlob,
	sourceMissing bool,
) store.Session {
	sourceKey := cand.SourceInstanceID
	if sourceKey == "" {
		sourceKey = cand.SessionID
	}
	var rev int64 = 1
	bodyState := BodyStateNotImported
	var accessDec *string
	var prospRepo, prospWT *string
	var prospClosed *bool
	if old != nil {
		rev = old.Revision + 1
		bodyState = old.BodyState
		accessDec = old.AccessDecision
		prospRepo = old.ProspectiveRepositoryID
		prospWT = old.ProspectiveWorktreeID
		prospClosed = old.ProspectiveOriginClosed
	}
	if meta.ProspectiveOrigin != nil {
		prospClosed = boolPtr(meta.ProspectiveOrigin.Closed)
	}
	host := ""
	if k, ok := hostKindForFormat(cand.SourceFormat); ok {
		host = string(k)
	}
	mtimeUS := identityMtimeUS(cand.FileID)
	updatedAt := store.ComputeSessionUpdatedAtUS(cand.StartedAtUS, cand.EndedAtUS, mtimeUS)

	return store.Session{
		SourceKey:               sourceKey,
		SessionID:               cand.SessionID,
		SourceInstanceID:        strPtr(cand.SourceInstanceID),
		Revision:                rev,
		SourcePath:              cand.RelPath,
		SourceFormat:            cand.SourceFormat,
		SourceRevision:          cand.SourceRevision,
		SourceFingerprint:       cand.Fingerprint,
		Host:                    strPtr(host),
		Title:                   strPtr(cand.Title),
		IsSubagent:              cand.IsSubagent,
		SourceMissing:           sourceMissing,
		MetadataState:           MetadataStateIndexed,
		BodyState:               bodyState,
		AccessDecision:          accessDec,
		WorkspaceResolutionKind: wsKind,
		WorkspaceHint:           strPtr(cand.WorkspaceHint),
		ResolvedRepositoryID:    repoID,
		ResolvedWorktreeID:      wtID,
		ProspectiveRepositoryID: prospRepo,
		ProspectiveWorktreeID:   prospWT,
		ProspectiveOriginClosed: prospClosed,
		FileSize:                cand.FileID.Size,
		FileMtimeUS:             mtimeUS,
		StartedAtUS:             cand.StartedAtUS,
		EndedAtUS:               cand.EndedAtUS,
		UpdatedAtUS:             updatedAt,
		MetadataJSON:            encodeSessionMetadata(meta),
	}
}

func roundRobinSlice[T any](items []T, after string, keyFn func(T) string) []T {
	if after == "" || len(items) == 0 {
		return items
	}
	split := len(items)
	for i, item := range items {
		if keyFn(item) > after {
			split = i
			break
		}
	}
	if split == 0 || split == len(items) {
		return items
	}
	out := make([]T, 0, len(items))
	out = append(out, items[split:]...)
	out = append(out, items[:split]...)
	return out
}

func sessionSourceFingerprint(id security.FileIdentity) string {
	return agy.SessionSourceFingerprint(id)
}

func sessionSourceRevision(id security.FileIdentity) string {
	return agy.SessionSourceRevision(id)
}

func applyResolutionToView(view *repo.RepositoryCurrentView, res repo.RepositoryResolution) {
	if view == nil {
		return
	}
	if view.Repositories == nil {
		view.Repositories = make(map[model.RepositoryID]repo.RepositoryInstance)
	}
	if view.Worktrees == nil {
		view.Worktrees = make(map[model.WorktreeID]repo.WorktreeInstance)
	}
	if view.Snapshots == nil {
		view.Snapshots = make(map[model.WorktreeSnapshotID]repo.WorktreeSnapshot)
	}
	for _, r := range res.Repositories {
		view.Repositories[r.RepositoryID] = r
	}
	for _, w := range res.Worktrees {
		view.Worktrees[w.WorktreeInstanceID] = w
	}
	for _, s := range res.Snapshots {
		view.Snapshots[s.WorktreeSnapshotID] = s
	}
	view.Frontier++
}

func markRepoTrustRevokedInView(view *repo.RepositoryCurrentView, repoID string, recordedAtUS int64) {
	if view == nil || repoID == "" {
		return
	}
	id := model.RepositoryID(repoID)
	inst, ok := view.Repositories[id]
	if !ok {
		return
	}
	var capState repo.RepositoryCapabilityState
	if inst.CapabilityState != nil {
		capState = *inst.CapabilityState
	}
	capState.TrustRevoked = true
	inst.CapabilityState = &capState
	if recordedAtUS > 0 {
		inst.RecordedAtUs = recordedAtUS
	}
	view.Repositories[id] = inst
}
