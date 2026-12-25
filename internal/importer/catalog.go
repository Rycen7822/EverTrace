package importer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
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

	// Subagent suppression across all 3 adapters (Codex header+DB, Pi cross-dir, AGY DB+hook).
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

	// Revoked session stays passive (never re-auto-tracks without manual QueueImport).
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

	// Policy check: auto_track_active + include/exclude/opt_in_only.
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

	var (
		finalSess     store.Session
		queued        bool
		becamePassive bool
	)
	for attempt := 0; attempt < maxRepoViewRetries; attempt++ {
		if ctx.Err() != nil {
			return ObserveSourceResult{}, ctx.Err()
		}
		if attempt > 0 {
			if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
				var rerr error
				view, rerr = loadRepositoryCurrentView(rx.Conn())
				return rerr
			}); err != nil {
				return ObserveSourceResult{}, err
			}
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
			bodyState, err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateBlockedUntrusted, "untrusted", view, &disc)
			if err != nil {
				return ObserveSourceResult{}, err
			}
			return ObserveSourceResult{
				Status:          ObservePassive,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				WorkspaceKind:   disc.Kind,
				BodyState:       bodyState,
			}, nil
		}
		if disc.Kind == WorkspaceResolutionUnavailable || disc.Kind == WorkspaceResolutionAmbiguous {
			bodyState, err := c.persistPassiveSession(ctx, cand, oldSess, loc.RootDir, BodyStateBlockedScopeUnresolved, "scope_unresolved", view, &disc)
			if err != nil {
				return ObserveSourceResult{}, err
			}
			return ObserveSourceResult{
				Status:          ObservePassive,
				SourceKey:       sourceKey,
				ObservedPassive: true,
				WorkspaceKind:   disc.Kind,
				BodyState:       bodyState,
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

		// Build candidate metadata & check whether complete newline-terminated bytes are available.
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
			return ObserveSourceResult{}, err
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
		queued = false
		becamePassive = false
		txErr := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			localDisc := disc
			liveView, err := persistDiscoveryResolutionTx(tx, &localDisc)
			if err != nil {
				return err
			}

			// Re-read the live session inside the write tx so concurrent RevokeAccess,
			// QueueImport, or ImportWorker updates are never clobbered.
			live, err := getLiveSessionTx(tx, sourceKey)
			if err != nil {
				return err
			}

			meta := SessionMetadataBlob{
				ParserVersion:    SessionMetadataParserVersion,
				RootDir:          loc.RootDir,
				GitCommitHash:    cand.GitCommitHash,
				GitBranch:        cand.GitBranch,
				GitRepositoryURL: cand.GitRepositoryURL,
				ParentSession:    cand.ParentSession,
				HasParentSession: cand.HasParentSession,
			}
			var priorRestrictions []string
			if oldMeta != nil {
				priorRestrictions = append(priorRestrictions, oldMeta.RepositoryReadRestrictions...)
			}
			var liveMeta SessionMetadataBlob
			if live != nil {
				liveMeta = decodeSessionMetadata(live.MetadataJSON)
				priorRestrictions = mergeRepositoryReadRestrictions(priorRestrictions, liveMeta.RepositoryReadRestrictions)
			}
			meta.RepositoryReadRestrictions = priorRestrictions
			restrView := liveView
			if restrView == nil {
				restrView = view
			}
			if err := RetainReadRestrictions(&meta, nil, cand.WorkspaceHint, localDisc.RepositoryID, restrView, localDisc.GitLocation); err != nil {
				return err
			}

			wsKind := localDisc.Kind
			repoID := localDisc.RepositoryID
			wtID := localDisc.WorktreeID

			if localDisc.Untrusted || wsKind == WorkspaceResolutionUnavailable || wsKind == WorkspaceResolutionAmbiguous {
				passiveState := BodyStateBlockedScopeUnresolved
				passiveReason := "scope_unresolved"
				if localDisc.Untrusted {
					passiveState = BodyStateBlockedUntrusted
					passiveReason = "untrusted"
				}
				if live == nil {
					sess := buildSessionRow(cand, nil, wsKind, repoID, wtID, meta, false)
					sess.BodyState = passiveState
					meta.BodyStateReason = passiveReason
					sess.MetadataJSON = encodeSessionMetadata(meta)
					sess.UpdatedSeq = tx.Seq()
					if err := tx.UpsertSession(sess); err != nil {
						return err
					}
					becamePassive = true
					queued = false
					finalSess = sess
					return nil
				}
				if live.WorkspaceResolutionKind == WorkspaceResolutionNonRepository && wsKind == WorkspaceResolutionRepository {
					wsKind = WorkspaceResolutionNonRepository
					repoID = nil
					wtID = nil
				}
				rec := reconcileCandWithLive(oldSess, *live, cand)
				meta.ProspectiveOrigin = cloneProspectiveOrigin(liveMeta.ProspectiveOrigin)
				sess := buildSessionRow(cand, live, wsKind, repoID, wtID, meta, false)
				applyLiveFileReconcile(&sess, rec)
				sess.IsSubagent = live.IsSubagent || cand.IsSubagent
				sess.AccessDecision = cloneStringPtr(live.AccessDecision)
				if isSessionRevoked(*live) {
					if meta.ProspectiveOrigin != nil {
						meta.ProspectiveOrigin.Closed = true
						sess.ProspectiveOriginClosed = boolPtr(true)
					}
					sess.BodyState = normalizeRevokedBodyState(live.BodyState)
					meta.BodyStateReason = liveMeta.BodyStateReason
					if meta.BodyStateReason == "" {
						meta.BodyStateReason = "revoked"
					}
				} else {
					sess.BodyState = passiveState
					meta.BodyStateReason = passiveReason
				}
				sess.MetadataJSON = encodeSessionMetadata(meta)
				sess.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(sess); err != nil {
					return err
				}
				becamePassive = true
				queued = false
				finalSess = sess
				return nil
			}

			if live == nil {
				for _, rid := range meta.RepositoryReadRestrictions {
					if purged, err := tx.IsRepositoryPurged(rid); err != nil {
						return err
					} else if purged {
						return ErrUnavailable
					}
				}
				meta.ProspectiveOrigin = &ProspectiveOrigin{
					SnapshotRef: cloneStringPtr(localDisc.SnapshotID),
					ObservedEnd: 0,
					RecordStart: int64Ptr(0),
					Closed:      false,
				}
				sess := buildSessionRow(cand, nil, wsKind, repoID, wtID, meta, false)
				sess.ProspectiveRepositoryID = cloneStringPtr(localDisc.RepositoryID)
				sess.ProspectiveWorktreeID = cloneStringPtr(localDisc.WorktreeID)
				sess.ProspectiveOriginClosed = boolPtr(false)
				shouldQueue := hasComplete
				if shouldQueue {
					sess.BodyState = BodyStateQueued
					meta.BodyStateReason = "auto_track_observed"
				} else {
					sess.BodyState = BodyStateNotImported
					meta.BodyStateReason = "auto_track_awaiting_newline"
				}
				sess.MetadataJSON = encodeSessionMetadata(meta)
				sess.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(sess); err != nil {
					return err
				}
				if shouldQueue {
					q, err := enqueueSessionImportJob(
						tx, sess.SourceKey, sess.SourceRevision, sess.FileSize, c.deps.liveConfigHash(), nowUS,
					)
					if err != nil {
						return err
					}
					queued = q
				}
				finalSess = sess
				return nil
			}

			if live.WorkspaceResolutionKind == WorkspaceResolutionNonRepository && wsKind == WorkspaceResolutionRepository {
				wsKind = WorkspaceResolutionNonRepository
				repoID = nil
				wtID = nil
			}
			rec := reconcileCandWithLive(oldSess, *live, cand)

			// If the session was concurrently revoked, stay strictly passive:
			// never clear access_decision, never reopen prospective_origin,
			// never resurrect body_state, and never enqueue session_import_v1.
			if isSessionRevoked(*live) {
				meta.ProspectiveOrigin = cloneProspectiveOrigin(liveMeta.ProspectiveOrigin)
				if meta.ProspectiveOrigin != nil {
					meta.ProspectiveOrigin.Closed = true
				}
				meta.BodyStateReason = liveMeta.BodyStateReason
				if meta.BodyStateReason == "" {
					meta.BodyStateReason = "revoked"
				}
				sess := buildSessionRow(cand, live, wsKind, repoID, wtID, meta, false)
				applyLiveFileReconcile(&sess, rec)
				sess.IsSubagent = live.IsSubagent || cand.IsSubagent
				sess.AccessDecision = cloneStringPtr(live.AccessDecision)
				sess.BodyState = normalizeRevokedBodyState(live.BodyState)
				if meta.ProspectiveOrigin != nil {
					sess.ProspectiveOriginClosed = boolPtr(true)
				}
				sess.MetadataJSON = encodeSessionMetadata(meta)
				sess.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(sess); err != nil {
					return err
				}
				becamePassive = true
				queued = false
				finalSess = sess
				return nil
			}

			// Check purged status for any monotonically retained read restrictions as well.
			for _, rid := range meta.RepositoryReadRestrictions {
				if purged, err := tx.IsRepositoryPurged(rid); err != nil {
					return err
				} else if purged {
					return ErrUnavailable
				}
			}

			// Preserve live prospective_origin (including Closed state) or open a new one if absent.
			if liveMeta.ProspectiveOrigin != nil {
				meta.ProspectiveOrigin = cloneProspectiveOrigin(liveMeta.ProspectiveOrigin)
			} else {
				meta.ProspectiveOrigin = &ProspectiveOrigin{
					SnapshotRef: cloneStringPtr(localDisc.SnapshotID),
					ObservedEnd: 0,
					RecordStart: int64Ptr(0),
					Closed:      false,
				}
			}

			sess := buildSessionRow(cand, live, wsKind, repoID, wtID, meta, false)
			applyLiveFileReconcile(&sess, rec)
			sess.IsSubagent = live.IsSubagent || cand.IsSubagent
			sess.AccessDecision = cloneStringPtr(live.AccessDecision)
			if liveMeta.ProspectiveOrigin == nil {
				sess.ProspectiveRepositoryID = cloneStringPtr(localDisc.RepositoryID)
				sess.ProspectiveWorktreeID = cloneStringPtr(localDisc.WorktreeID)
			}
			if meta.ProspectiveOrigin != nil {
				sess.ProspectiveOriginClosed = boolPtr(meta.ProspectiveOrigin.Closed)
			}

			meta.BodyStateReason = liveMeta.BodyStateReason
			shouldQueue := hasComplete
			if rec.revRotated && live.BodyState != BodyStateNotImported {
				sess.BodyState = BodyStateSourceReplaced
				meta.BodyStateReason = "source_revision_rotated"
				shouldQueue = false
			} else if live.WorkspaceResolutionKind == WorkspaceResolutionAmbiguous && meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.Closed {
				sess.WorkspaceResolutionKind = WorkspaceResolutionAmbiguous
				sess.ResolvedRepositoryID = nil
				sess.ResolvedWorktreeID = nil
				shouldQueue = false
			} else if sess.IsSubagent || live.BodyState == BodyStateSourceReplaced {
				shouldQueue = false
			} else if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.Closed && !isSessionApproved(sess) {
				shouldQueue = false
			} else if shouldQueue {
				liveWM, err := loadWatermarkForSession(tx.Conn(), sess)
				if err != nil {
					return err
				}
				if isDurablyImportedThrough(meta, liveWM, recheckID.Size) {
					shouldQueue = false
				} else if live.BodyState != BodyStateImporting {
					sess.BodyState = BodyStateQueued
					meta.BodyStateReason = "auto_track_observed"
				}
			}

			sess.MetadataJSON = encodeSessionMetadata(meta)
			sess.UpdatedSeq = tx.Seq()
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
			if shouldQueue {
				q, err := enqueueSessionImportJob(
					tx, sess.SourceKey, sess.SourceRevision, sess.FileSize, c.deps.liveConfigHash(), nowUS,
				)
				if err != nil {
					return err
				}
				queued = q
			}
			finalSess = sess
			return nil
		})
		if errors.Is(txErr, errRepoViewStale) {
			continue
		}
		if txErr != nil {
			return ObserveSourceResult{}, txErr
		}
		if becamePassive {
			return ObserveSourceResult{
				Status:          ObservePassive,
				SourceKey:       finalSess.SourceKey,
				ObservedPassive: true,
				WorkspaceKind:   finalSess.WorkspaceResolutionKind,
				BodyState:       finalSess.BodyState,
			}, nil
		}
		return ObserveSourceResult{
			Status:        ObserveTracked,
			SourceKey:     finalSess.SourceKey,
			Queued:        queued,
			WorkspaceKind: finalSess.WorkspaceResolutionKind,
			BodyState:     finalSess.BodyState,
		}, nil
	}

	return ObserveSourceResult{}, ErrUnavailable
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
	baseMeta := SessionMetadataBlob{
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
	_ = RetainReadRestrictions(&baseMeta, oldMeta, cand.WorkspaceHint, repoID, view, loc)

	sourceKey := cand.SourceInstanceID
	if sourceKey == "" {
		sourceKey = cand.SessionID
	}

	finalBodyState := bodyState
	err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := getLiveSessionTx(tx, sourceKey)
		if err != nil {
			return err
		}

		meta := baseMeta
		meta.RepositoryReadRestrictions = append([]string(nil), baseMeta.RepositoryReadRestrictions...)
		curKind := wsKind
		curRepoID := repoID
		curWTID := wtID

		if live == nil {
			sess := buildSessionRow(cand, nil, curKind, curRepoID, curWTID, meta, false)
			sess.BodyState = bodyState
			sess.MetadataJSON = encodeSessionMetadata(meta)
			sess.UpdatedSeq = tx.Seq()
			finalBodyState = sess.BodyState
			return tx.UpsertSession(sess)
		}

		liveMeta := decodeSessionMetadata(live.MetadataJSON)
		meta.ProspectiveOrigin = cloneProspectiveOrigin(liveMeta.ProspectiveOrigin)
		meta.RepositoryReadRestrictions = mergeRepositoryReadRestrictions(meta.RepositoryReadRestrictions, liveMeta.RepositoryReadRestrictions)
		if disc == nil {
			curKind = live.WorkspaceResolutionKind
			curRepoID = live.ResolvedRepositoryID
			curWTID = live.ResolvedWorktreeID
		} else if live.WorkspaceResolutionKind == WorkspaceResolutionNonRepository && curKind == WorkspaceResolutionRepository {
			curKind = WorkspaceResolutionNonRepository
			curRepoID = nil
			curWTID = nil
		}

		rec := reconcileCandWithLive(oldSess, *live, cand)
		sess := buildSessionRow(cand, live, curKind, curRepoID, curWTID, meta, false)
		applyLiveFileReconcile(&sess, rec)
		sess.IsSubagent = live.IsSubagent || cand.IsSubagent
		sess.AccessDecision = cloneStringPtr(live.AccessDecision)

		if isSessionRevoked(*live) {
			sess.BodyState = normalizeRevokedBodyState(live.BodyState)
			if meta.ProspectiveOrigin != nil {
				meta.ProspectiveOrigin.Closed = true
				sess.ProspectiveOriginClosed = boolPtr(true)
			}
			if liveMeta.BodyStateReason != "" {
				meta.BodyStateReason = liveMeta.BodyStateReason
			} else {
				meta.BodyStateReason = "revoked"
			}
		} else if bodyState == BodyStateNotImported && live.BodyState != BodyStateNotImported {
			sess.BodyState = live.BodyState
			meta.BodyStateReason = liveMeta.BodyStateReason
		} else {
			sess.BodyState = bodyState
			meta.BodyStateReason = reason
		}

		sess.MetadataJSON = encodeSessionMetadata(meta)
		sess.UpdatedSeq = tx.Seq()
		finalBodyState = sess.BodyState
		return tx.UpsertSession(sess)
	})
	return finalBodyState, err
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
	var oldMeta *SessionMetadataBlob
	if old != nil {
		m := decodeSessionMetadata(old.MetadataJSON)
		oldMeta = &m
		ReconcileSourceRevision(*old, &cand)
	}

	sourceKey := cand.SourceInstanceID
	if sourceKey == "" {
		sourceKey = cand.SessionID
	}

	if forceUnavailable {
		var (
			finalSess store.Session
			didRestore bool
		)
		if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			live, err := getLiveSessionTx(tx, sourceKey)
			if err != nil {
				return err
			}
			meta := SessionMetadataBlob{
				ParserVersion:    SessionMetadataParserVersion,
				RootDir:          rootPath,
				ParentSession:    cand.ParentSession,
				HasParentSession: cand.HasParentSession,
				BodyStateReason:  "duplicate_conflict_unavailable",
			}
			if live != nil {
				didRestore = live.SourceMissing
				liveMeta := decodeSessionMetadata(live.MetadataJSON)
				meta.RepositoryReadRestrictions = append([]string(nil), liveMeta.RepositoryReadRestrictions...)
				meta.ProspectiveOrigin = cloneProspectiveOrigin(liveMeta.ProspectiveOrigin)
				if isSessionRevoked(*live) && meta.ProspectiveOrigin != nil {
					meta.ProspectiveOrigin.Closed = true
				}
				rec := reconcileCandWithLive(old, *live, cand)
				sess := buildSessionRow(cand, live, WorkspaceResolutionUnavailable, nil, nil, meta, false)
				applyLiveFileReconcile(&sess, rec)
				sess.IsSubagent = live.IsSubagent || cand.IsSubagent
				sess.AccessDecision = cloneStringPtr(live.AccessDecision)
				if isSessionRevoked(*live) {
					sess.BodyState = normalizeRevokedBodyState(live.BodyState)
				}
				sess.MetadataState = MetadataStatePartial
				sess.SourceMissing = false // unavailable_metadata resets source_missing = false!
				sess.MetadataJSON = encodeSessionMetadata(meta)
				sess.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(sess); err != nil {
					return err
				}
				finalSess = sess
				return nil
			}
			if oldMeta != nil {
				meta.RepositoryReadRestrictions = append([]string(nil), oldMeta.RepositoryReadRestrictions...)
				meta.ProspectiveOrigin = cloneProspectiveOrigin(oldMeta.ProspectiveOrigin)
			}
			sess := buildSessionRow(cand, nil, WorkspaceResolutionUnavailable, nil, nil, meta, false)
			sess.MetadataState = MetadataStatePartial
			sess.SourceMissing = false // unavailable_metadata resets source_missing = false!
			sess.MetadataJSON = encodeSessionMetadata(meta)
			sess.UpdatedSeq = tx.Seq()
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
			finalSess = sess
			return nil
		}); err != nil {
			return nil, false, false, err
		}
		return &finalSess, false, didRestore, nil
	}

	// ADR-0001 #3: AGY same-revision workspace drift degrades Ambiguous, closes
	// prospective_origin, and retains old.WorkspaceHint!
	if old != nil &&
		cand.SourceFormat == "agy_transcript_jsonl_v1" &&
		cand.SourceRevision == old.SourceRevision &&
		old.WorkspaceHint != nil && *old.WorkspaceHint != "" &&
		cand.WorkspaceHint != "" &&
		cand.WorkspaceHint != *old.WorkspaceHint {

		var (
			finalSess  *store.Session
			didRestore bool
		)
		if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			live, err := getLiveSessionTx(tx, sourceKey)
			if err != nil || live == nil {
				return err
			}
			didRestore = live.SourceMissing
			meta := decodeSessionMetadata(live.MetadataJSON)
			meta.RootDir = rootPath
			if meta.ProspectiveOrigin != nil {
				meta.ProspectiveOrigin.Closed = true
			}
			meta.BodyStateReason = "agy_workspace_drift"
			driftCand := cand
			if live.WorkspaceHint != nil && *live.WorkspaceHint != "" {
				driftCand.WorkspaceHint = *live.WorkspaceHint // retain live/old workspace_hint
			} else {
				driftCand.WorkspaceHint = *old.WorkspaceHint
			}
			rec := reconcileCandWithLive(old, *live, driftCand)
			sess := buildSessionRow(driftCand, live, WorkspaceResolutionAmbiguous, nil, nil, meta, false)
			applyLiveFileReconcile(&sess, rec)
			sess.IsSubagent = live.IsSubagent || driftCand.IsSubagent
			sess.AccessDecision = cloneStringPtr(live.AccessDecision)
			if isSessionRevoked(*live) {
				sess.BodyState = normalizeRevokedBodyState(live.BodyState)
			}
			sess.ProspectiveOriginClosed = boolPtr(true)
			sess.MetadataJSON = encodeSessionMetadata(meta)
			sess.UpdatedSeq = tx.Seq()
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
			cp := sess
			finalSess = &cp
			return nil
		}); err != nil {
			return nil, false, false, err
		}
		return finalSess, false, didRestore, nil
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

	for attempt := 0; attempt < maxRepoViewRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, false, false, ctx.Err()
		}
		if attempt > 0 {
			var freshView *repo.RepositoryCurrentView
			if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
				var rerr error
				freshView, rerr = loadRepositoryCurrentView(rx.Conn())
				return rerr
			}); err != nil {
				return nil, false, false, err
			}
			syncRepositoryView(view, freshView)
			c.wsGen++
		}

		disc, err := discoverWorkspace(ctx, c.deps, view, cand.WorkspaceHint, sourceKey, c.wsCache, c.wsGen)
		if err != nil {
			return nil, false, false, err
		}

		baseMeta := SessionMetadataBlob{
			ParserVersion:    SessionMetadataParserVersion,
			RootDir:          rootPath,
			GitCommitHash:    cand.GitCommitHash,
			GitBranch:        cand.GitBranch,
			GitRepositoryURL: cand.GitRepositoryURL,
			ParentSession:    cand.ParentSession,
			HasParentSession: cand.HasParentSession,
		}
		if oldMeta != nil {
			baseMeta.ProspectiveOrigin = cloneProspectiveOrigin(oldMeta.ProspectiveOrigin)
		}
		if err := RetainReadRestrictions(&baseMeta, oldMeta, cand.WorkspaceHint, disc.RepositoryID, view, disc.GitLocation); err != nil {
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

		probeSess := buildSessionRow(cand, old, wsKind, repoID, wtID, baseMeta, false)

		// Probe file tail for growth outside the write transaction; re-validate
		// against the live session + live watermark inside WithWriteTx!
		hasAppendedRecord := false
		isAgy := cand.SourceFormat == "agy_transcript_jsonl_v1"
		openProspective := baseMeta.ProspectiveOrigin != nil && !baseMeta.ProspectiveOrigin.Closed
		approved := probeSess.AccessDecision != nil && *probeSess.AccessDecision == AccessDecisionApproved
		revoked := probeSess.AccessDecision != nil && *probeSess.AccessDecision == AccessDecisionRevoked

		// AGY child append trap: imported AGY sessions WITHOUT an open prospective_origin
		// MUST NOT auto-queue on file growth!
		canAutoQueueGrowth := !cand.IsSubagent && !revoked && !disc.Untrusted &&
			probeSess.WorkspaceResolutionKind != WorkspaceResolutionUnavailable &&
			probeSess.WorkspaceResolutionKind != WorkspaceResolutionAmbiguous &&
			(openProspective || (approved && !isAgy))

		if canAutoQueueGrowth {
			hasNew, err := HasCompleteAppendedRecord(
				ctx, root, cand.RelPath, cand.FileID, probeSess, baseMeta,
				wm, hostAdapter.TailScanCap(), c.tailProbes, c.deps.now(),
			)
			if err == nil && hasNew {
				hasAppendedRecord = true
			}
		}

		nowUS := c.deps.nowUS()
		var (
			finalSess         store.Session
			queued            bool
			didRestore        bool
			committedLiveView *repo.RepositoryCurrentView
			committedDisc     workspaceDiscoveryResult
		)

		txErr := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			localDisc := disc
			if localDisc.Untrusted && localDisc.RevokeRepoID != nil {
				if err := markRepoTrustRevokedTx(tx, *localDisc.RevokeRepoID, nowUS); err != nil {
					return err
				}
			}
			liveView, err := persistDiscoveryResolutionTx(tx, &localDisc)
			if err != nil {
				return err
			}

			// Re-read the live session row inside the write tx before upserting or
			// enqueuing so concurrent Admin.RevokeAccess / QueueImport / ImportWorker
			// transitions are never clobbered!
			live, err := getLiveSessionTx(tx, sourceKey)
			if err != nil {
				return err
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
			var priorRestrictions []string
			if oldMeta != nil {
				priorRestrictions = append(priorRestrictions, oldMeta.RepositoryReadRestrictions...)
			}
			var liveMeta SessionMetadataBlob
			if live != nil {
				liveMeta = decodeSessionMetadata(live.MetadataJSON)
				priorRestrictions = mergeRepositoryReadRestrictions(priorRestrictions, liveMeta.RepositoryReadRestrictions)
			}
			meta.RepositoryReadRestrictions = priorRestrictions
			restrView := liveView
			if restrView == nil {
				restrView = view
			}
			if err := RetainReadRestrictions(&meta, nil, cand.WorkspaceHint, localDisc.RepositoryID, restrView, localDisc.GitLocation); err != nil {
				return err
			}

			if old != nil && live == nil {
				// Session existed before Refresh started and was concurrently deleted
				// (e.g. repository purge); verify restrictions aren't purged before recreating.
				for _, rid := range meta.RepositoryReadRestrictions {
					if purged, err := tx.IsRepositoryPurged(rid); err != nil {
						return err
					} else if purged {
						return ErrUnavailable
					}
				}
			}

			curKind := localDisc.Kind
			curRepoID := localDisc.RepositoryID
			curWTID := localDisc.WorktreeID

			if live == nil {
				if curRepoID != nil {
					if purged, err := tx.IsRepositoryPurged(*curRepoID); err != nil {
						return err
					} else if purged {
						return ErrUnavailable
					}
				}
				sess := buildSessionRow(cand, nil, curKind, curRepoID, curWTID, meta, false)
				if localDisc.Untrusted {
					sess.BodyState = BodyStateBlockedUntrusted
					meta.BodyStateReason = "untrusted"
				}
				sess.MetadataJSON = encodeSessionMetadata(meta)
				sess.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(sess); err != nil {
					return err
				}
				finalSess = sess
				didRestore = false
				queued = false
				committedLiveView = liveView
				committedDisc = localDisc
				return nil
			}

			didRestore = live.SourceMissing
			meta.ProspectiveOrigin = cloneProspectiveOrigin(liveMeta.ProspectiveOrigin)
			meta.BodyStateReason = liveMeta.BodyStateReason

			if live.WorkspaceResolutionKind == WorkspaceResolutionNonRepository && curKind == WorkspaceResolutionRepository {
				curKind = WorkspaceResolutionNonRepository
				curRepoID = nil
				curWTID = nil
			}
			if curRepoID != nil {
				purged, err := tx.IsRepositoryPurged(*curRepoID)
				if err != nil {
					return err
				}
				if purged {
					return ErrUnavailable
				}
			}

			rec := reconcileCandWithLive(old, *live, cand)
			sess := buildSessionRow(cand, live, curKind, curRepoID, curWTID, meta, false)
			applyLiveFileReconcile(&sess, rec)
			sess.IsSubagent = live.IsSubagent || cand.IsSubagent
			sess.AccessDecision = cloneStringPtr(live.AccessDecision)

			liveRevoked := isSessionRevoked(*live)
			liveApproved := isSessionApproved(*live)
			liveOpenProspective := meta.ProspectiveOrigin != nil && !meta.ProspectiveOrigin.Closed
			shouldQueue := false

			if liveRevoked {
				// Revoked session MUST NEVER have access_decision cleared,
				// prospective_origin reopened, body_state resurrected to queued,
				// or session_import_v1 enqueued!
				if meta.ProspectiveOrigin != nil {
					meta.ProspectiveOrigin.Closed = true
					sess.ProspectiveOriginClosed = boolPtr(true)
				}
				sess.BodyState = normalizeRevokedBodyState(live.BodyState)
				if meta.BodyStateReason == "" {
					meta.BodyStateReason = "revoked"
				}
			} else {
				if rec.revRotated && live.BodyState != BodyStateNotImported {
					// Truncation or same-size stat change rotated source_revision -> SourceReplaced!
					sess.BodyState = BodyStateSourceReplaced
					meta.BodyStateReason = "source_revision_rotated"
				} else if localDisc.Untrusted {
					sess.BodyState = BodyStateBlockedUntrusted
					meta.BodyStateReason = "untrusted"
				} else if live.BodyState == BodyStateBlockedUntrusted && !localDisc.Untrusted {
					// ADR-0001 #1: re-trusted repository recovers from BlockedUntrusted during full Refresh!
					sess.BodyState = BodyStateNotImported
					meta.BodyStateReason = "trust_restored"
				}

				policyAllowsWS := c.deps.livePolicy().AllowsOptionalWorkspacePathWithHome(
					strPtr(derefStr(sess.WorkspaceHint)),
					c.deps.HomeDir,
				)
				canAutoQueueLive := !sess.IsSubagent && !liveRevoked && !localDisc.Untrusted &&
					policyAllowsWS &&
					sess.BodyState != BodyStateSourceReplaced &&
					sess.WorkspaceResolutionKind != WorkspaceResolutionUnavailable &&
					sess.WorkspaceResolutionKind != WorkspaceResolutionAmbiguous &&
					(liveOpenProspective || (liveApproved && !isAgy))

				if canAutoQueueLive && hasAppendedRecord {
					liveWM, err := loadWatermarkForSession(tx.Conn(), sess)
					if err != nil {
						return err
					}
					if !isDurablyImportedThrough(meta, liveWM, cand.FileID.Size) {
						shouldQueue = true
						if live.BodyState != BodyStateImporting {
							sess.BodyState = BodyStateQueued
						}
					}
				}
			}

			sess.MetadataJSON = encodeSessionMetadata(meta)
			sess.UpdatedSeq = tx.Seq()
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
			if shouldQueue {
				q, err := enqueueSessionImportJob(
					tx, sess.SourceKey, sess.SourceRevision, sess.FileSize, c.deps.liveConfigHash(), nowUS,
				)
				if err != nil {
					return err
				}
				queued = q
			}
			finalSess = sess
			committedLiveView = liveView
			committedDisc = localDisc
			return nil
		})
		if errors.Is(txErr, errRepoViewStale) {
			continue
		}
		if txErr != nil {
			return nil, false, false, txErr
		}

		if committedLiveView != nil {
			syncRepositoryView(view, committedLiveView)
		} else {
			if committedDisc.Untrusted && committedDisc.RevokeRepoID != nil {
				markRepoTrustRevokedInView(view, *committedDisc.RevokeRepoID, nowUS)
			}
			if committedDisc.Resolution != nil {
				applyResolutionToView(view, *committedDisc.Resolution)
			}
		}

		return &finalSess, queued, didRestore, nil
	}

	return nil, false, false, ErrUnavailable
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
				if marked, err := c.markSessionSourceMissing(ctx, sess.SourceKey); err == nil && marked {
					stats.MarkedMissing++
				}
			}
			continue
		}

		origSess := sess
		meta := decodeSessionMetadata(sess.MetadataJSON)
		cand := adapter.SessionCandidate{
			RelPath:        sess.SourcePath,
			FileID:         *foundID,
			Fingerprint:    sessionSourceFingerprint(*foundID),
			SourceRevision: sessionSourceRevision(*foundID),
		}
		ReconcileSourceRevision(origSess, &cand)
		revRotated := cand.SourceRevision != origSess.SourceRevision

		if revRotated {
			didUpdate := false
			if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
				live, err := getLiveSessionTx(tx, origSess.SourceKey)
				if err != nil || live == nil {
					return err
				}
				liveMeta := decodeSessionMetadata(live.MetadataJSON)
				if isSessionRevoked(*live) || !IsActiveProspectiveSession(*live, liveMeta, readyKinds) {
					return nil
				}
				rec := reconcileCandWithLive(&origSess, *live, cand)
				if !rec.revRotated {
					return nil
				}
				applyLiveFileReconcile(live, rec)
				live.BodyState = BodyStateSourceReplaced
				liveMeta.BodyStateReason = "source_revision_rotated"
				live.Revision++
				live.MetadataJSON = encodeSessionMetadata(liveMeta)
				live.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(*live); err != nil {
					return err
				}
				didUpdate = true
				return nil
			}); err == nil && didUpdate {
				stats.Updated++
			}
			continue
		}

		hasComplete, err := HasCompleteAppendedRecord(
			ctx, foundRoot, origSess.SourcePath, *foundID, origSess, meta,
			watermarks[origSess.SourceKey], hostAdapter.TailScanCap(), c.tailProbes, c.deps.now(),
		)
		if err != nil {
			continue
		}
		if hasComplete {
			nowUS := c.deps.nowUS()
			didUpdate := false
			didQueue := false
			if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
				live, err := getLiveSessionTx(tx, origSess.SourceKey)
				if err != nil || live == nil {
					return err
				}
				liveMeta := decodeSessionMetadata(live.MetadataJSON)
				if isSessionRevoked(*live) || !IsActiveProspectiveSession(*live, liveMeta, readyKinds) {
					return nil
				}
				if !c.deps.livePolicy().AllowsOptionalWorkspacePathWithHome(
					strPtr(derefStr(live.WorkspaceHint)),
					c.deps.HomeDir,
				) {
					return nil
				}
				if live.SourceRevision != origSess.SourceRevision || live.BodyState == BodyStateSourceReplaced {
					return nil
				}
				rec := reconcileCandWithLive(&origSess, *live, cand)
				if rec.revRotated {
					return nil
				}
				liveWM, err := loadWatermarkForSession(tx.Conn(), *live)
				if err != nil {
					return err
				}
				if isDurablyImportedThrough(liveMeta, liveWM, foundID.Size) {
					return nil
				}
				applyLiveFileReconcile(live, rec)
				if live.BodyState != BodyStateImporting {
					live.BodyState = BodyStateQueued
				}
				live.Revision++
				live.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(*live); err != nil {
					return err
				}
				q, err := enqueueSessionImportJob(
					tx, live.SourceKey, live.SourceRevision, live.FileSize, c.deps.liveConfigHash(), nowUS,
				)
				if err != nil {
					return err
				}
				didUpdate = true
				didQueue = q
				return nil
			}); err == nil && didUpdate {
				stats.Updated++
				if didQueue {
					stats.Queued++
				}
			}
		} else if origSess.FileSize != foundID.Size {
			didUpdate := false
			if err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
				live, err := getLiveSessionTx(tx, origSess.SourceKey)
				if err != nil || live == nil {
					return err
				}
				liveMeta := decodeSessionMetadata(live.MetadataJSON)
				if isSessionRevoked(*live) || !IsActiveProspectiveSession(*live, liveMeta, readyKinds) {
					return nil
				}
				if live.SourceRevision != origSess.SourceRevision {
					return nil
				}
				if foundID.Size <= live.FileSize {
					return nil
				}
				live.FileSize = foundID.Size
				live.FileMtimeUS = identityMtimeUS(*foundID)
				live.SourceFingerprint = cand.Fingerprint
				live.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(live.StartedAtUS, live.EndedAtUS, live.FileMtimeUS)
				live.Revision++
				live.UpdatedSeq = tx.Seq()
				if err := tx.UpsertSession(*live); err != nil {
					return err
				}
				didUpdate = true
				return nil
			}); err == nil && didUpdate {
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
			marked, err := c.markSessionSourceMissing(ctx, sess.SourceKey)
			if err != nil {
				return emitted, err
			}
			if marked {
				emitted++
			}
		}
	}
	return emitted, nil
}

// markSessionSourceMissing sets ONLY source_missing = true on the live catalog
// row inside WithWriteTx (reversible UI/catalog hiding). NEVER deletes
// source_records, episodes, digests, atoms, procedures, or search_docs, and
// NEVER clobbers concurrent access_decision/body_state/prospective_origin!
func (c *CatalogService) markSessionSourceMissing(ctx context.Context, sourceKey string) (bool, error) {
	marked := false
	err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := getLiveSessionTx(tx, sourceKey)
		if err != nil || live == nil || live.SourceMissing {
			return err
		}
		live.SourceMissing = true
		live.Revision++
		live.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(*live); err != nil {
			return err
		}
		marked = true
		return nil
	})
	return marked, err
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
	var modelProfile *string
	var prospRepo, prospWT *string
	var prospClosed *bool
	if old != nil {
		rev = old.Revision + 1
		bodyState = old.BodyState
		accessDec = cloneStringPtr(old.AccessDecision)
		modelProfile = cloneStringPtr(old.ModelProfile)
		prospRepo = cloneStringPtr(old.ProspectiveRepositoryID)
		prospWT = cloneStringPtr(old.ProspectiveWorktreeID)
		prospClosed = cloneBoolPtr(old.ProspectiveOriginClosed)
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
		ModelProfile:            modelProfile,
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

func syncRepositoryView(dst, src *repo.RepositoryCurrentView) {
	if dst == nil || src == nil {
		return
	}
	dst.Repositories = src.Repositories
	dst.Worktrees = src.Worktrees
	dst.Snapshots = src.Snapshots
	dst.Frontier = src.Frontier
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

func mapReadHeaderErr(err error) error {
	if err == nil {
		return nil
	}
	if isConfinedReadErr(err) {
		return mapConfinedErr(err)
	}
	return ErrUnsupported
}

func isConfinedReadErr(err error) bool {
	if errors.Is(err, security.ErrChanged) ||
		errors.Is(err, security.ErrDeadline) ||
		errors.Is(err, security.ErrLimitExceeded) ||
		errors.Is(err, security.ErrInvalidPath) ||
		errors.Is(err, security.ErrUnsupportedType) ||
		errors.Is(err, security.ErrArithmetic) ||
		errors.Is(err, security.ErrIO) ||
		errors.Is(err, security.ErrClosed) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return true
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return true
	}
	var syscallErr *os.SyscallError
	return errors.As(err, &syscallErr)
}
