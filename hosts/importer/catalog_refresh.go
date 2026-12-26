package importer

import (
	"context"
	"errors"
	"os"
	"sort"
	"syscall"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
)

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

	allSessions, existing, watermarks, view, err := c.loadSessionsAndWatermarks(ctx, true)
	if err != nil {
		return stats, err
	}
	byFormatPath := indexSessionsByFormatPath(allSessions)

	c.wsGen++
	seenKeys := make(map[string]struct{})
	openHealthyByKind := make(map[adapter.HostKind][]*security.ConfinedRoot)
	openedRoots, _, _, cleanupRoots := openReadyConfinedRoots(declaredRoots)
	defer cleanupRoots()

	allExhausted := true
	walkLimit := c.WalkPageLimit
	if walkLimit <= 0 {
		walkLimit = 256
	}

	for _, or := range openedRoots {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		decl, root := or.decl, or.root
		hostAdapter := c.deps.adapterForKind(decl.HostKind)
		if hostAdapter == nil {
			continue
		}

		curKey := rootCatalogCursorKey{kind: decl.HostKind, rootPath: decl.RootPath}
		page, err := hostAdapter.WalkPage(root, decl.RootPath, c.rootsAfter[curKey], walkLimit, adapter.WalkBudget{
			MaxEntries: 4096,
			MaxBytes:   16 * 1024 * 1024,
			Deadline:   time.Now().Add(2 * time.Second),
		})
		if err != nil {
			allExhausted = false
			continue
		}
		if !page.Unavailable {
			openHealthyByKind[decl.HostKind] = append(openHealthyByKind[decl.HostKind], root)
		}

		candidates := make([]adapter.SessionCandidate, 0, len(page.Entries))
		toEnrichIdx := make([]int, 0, len(page.Entries))
		for _, ent := range page.Entries {
			stats.Scanned++
			if cached, ok := reuseUnchangedSession(byFormatPath, hostAdapter.SourceFormat(), ent.RelPath, ent.FileID); ok {
				candidates = append(candidates, cached)
				continue
			}
			cand, err := hostAdapter.ReadHeader(root, decl.RootPath, ent.RelPath, ent.FileID)
			if err != nil {
				page.Unavailable = true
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

		type reconciledEntry struct {
			cand        adapter.SessionCandidate
			unavailable bool
		}
		updates := make(map[string]*reconciledEntry, len(candidates))
		for _, cand := range candidates {
			key := candidateSourceKey(cand)
			seenKeys[key] = struct{}{}

			if prev, dup := updates[key]; dup {
				if prev.cand.RelPath != cand.RelPath {
					prev.unavailable = true
					stats.Conflicts++
				}
				continue
			}

			unavail := false
			if old, exists := existing[key]; exists && old.SourcePath != "" && old.SourcePath != cand.RelPath {
				probeID, probeErr := root.ProbeRegularFile(ctx, old.SourcePath)
				if probeErr != nil || probeID != nil {
					unavail = true
					stats.Conflicts++
				}
			}
			cp := cand
			updates[key] = &reconciledEntry{cand: cp, unavailable: unavail}
		}

		if err := root.Revalidate(); err != nil {
			allExhausted = false
			continue
		}
		if !page.Exhausted {
			c.rootsAfter[curKey] = page.NextCursor
			allExhausted = false
		} else {
			delete(c.rootsAfter, curKey)
		}

		orderedKeys := make([]string, 0, len(updates))
		for k := range updates {
			orderedKeys = append(orderedKeys, k)
		}
		sort.Strings(orderedKeys)

		for _, key := range orderedKeys {
			entry := updates[key]
			var oldPtr *store.Session
			wasUnavailable := false
			if old, hasOld := existing[key]; hasOld {
				cp := old
				oldPtr = &cp
				wasUnavailable = old.WorkspaceResolutionKind == WorkspaceResolutionUnavailable
			}
			updated, queued, restored, err := c.applyCatalogUpdate(
				ctx, root, decl.RootPath, hostAdapter, entry.cand, entry.unavailable, oldPtr, watermarks[key], view,
			)
			if err != nil {
				continue
			}
			if updated != nil {
				existing[key] = *updated
				fpKey := formatPathKey{sourceFormat: updated.SourceFormat, sourcePath: updated.SourcePath}
				if updated.SourceMissing || updated.WorkspaceResolutionKind == WorkspaceResolutionUnavailable {
					delete(byFormatPath, fpKey)
				} else {
					byFormatPath[fpKey] = *updated
				}
				stats.Updated++
				if wasUnavailable && updated.WorkspaceResolutionKind != WorkspaceResolutionUnavailable {
					stats.Recovered++
				}
			}
			if queued {
				stats.Queued++
			}
			if restored {
				stats.RestoredMissing++
			}
		}
	}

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
	sourceKey := candidateSourceKey(cand)

	if forceUnavailable {
		res, err := c.writeSessionRMW(ctx, sessionWriteOpt{
			sourceKey:    sourceKey,
			cand:         cand,
			oldSess:      old,
			oldMeta:      oldMeta,
			rootDir:      rootPath,
			fallbackKind: WorkspaceResolutionUnavailable,
		}, func(st *sessionRMWState) (bool, error) {
			if st.live == nil && oldMeta != nil {
				st.meta.RepositoryReadRestrictions = append([]string(nil), oldMeta.RepositoryReadRestrictions...)
				st.meta.ProspectiveOrigin = cloneProspectiveOrigin(oldMeta.ProspectiveOrigin)
			}
			st.meta.BodyStateReason = "duplicate_conflict_unavailable"
			st.sess.MetadataState = MetadataStatePartial
			st.sess.SourceMissing = false
			return false, nil
		})
		if err != nil {
			return nil, false, false, err
		}
		cp := res.sess
		return &cp, false, res.restored, nil
	}

	isAgy := hostAdapter.Kind() == adapter.HostAgy
	if old != nil && isAgy && cand.SourceRevision == old.SourceRevision &&
		old.WorkspaceHint != nil && *old.WorkspaceHint != "" {
		if cand.WorkspaceHint != "" && cand.WorkspaceHint != *old.WorkspaceHint {
			driftCand := cand
			driftCand.WorkspaceHint = *old.WorkspaceHint
			res, err := c.writeSessionRMW(ctx, sessionWriteOpt{
				sourceKey:    sourceKey,
				cand:         driftCand,
				oldSess:      old,
				oldMeta:      oldMeta,
				rootDir:      rootPath,
				fallbackKind: WorkspaceResolutionAmbiguous,
			}, func(st *sessionRMWState) (bool, error) {
				if st.live != nil && st.live.WorkspaceHint != nil && *st.live.WorkspaceHint != "" {
					st.sess.WorkspaceHint = clonePtr(st.live.WorkspaceHint)
				}
				if st.meta.ProspectiveOrigin != nil {
					st.meta.ProspectiveOrigin.Closed = true
				}
				st.sess.ProspectiveOriginClosed = boolPtr(true)
				st.meta.BodyStateReason = "agy_workspace_drift"
				return false, nil
			})
			if err != nil {
				return nil, false, false, err
			}
			cp := res.sess
			return &cp, false, res.restored, nil
		}
		if cand.WorkspaceHint == "" && old.WorkspaceResolutionKind != WorkspaceResolutionUnavailable {
			cand.WorkspaceHint = *old.WorkspaceHint
		}
	}

	var (
		outSess    *store.Session
		outQueued  bool
		outRestore bool
	)
	retryErr := retryOnStaleRepoView(ctx, func(attempt int) error {
		if attempt > 0 {
			if err := c.reloadRepoView(ctx, view); err != nil {
				return err
			}
			c.wsGen++
		}

		disc, err := discoverWorkspace(ctx, c.deps, view, cand.WorkspaceHint, sourceKey, c.wsCache, c.wsGen)
		if err != nil {
			return err
		}

		openProspective := oldMeta != nil && oldMeta.ProspectiveOrigin != nil && !oldMeta.ProspectiveOrigin.Closed
		approved := old != nil && isSessionApproved(*old)
		revoked := old != nil && isSessionRevoked(*old)
		hasAppendedRecord := false
		if !cand.IsSubagent && !revoked && !disc.Untrusted &&
			disc.Kind != WorkspaceResolutionUnavailable && disc.Kind != WorkspaceResolutionAmbiguous &&
			(openProspective || (approved && !isAgy)) {
			if hasNew, err := hasCompleteAppendedRecord(ctx, root, cand.RelPath, cand.FileID, wm, hostAdapter.TailScanCap()); err == nil && hasNew {
				hasAppendedRecord = true
			}
		}

		nowUS := c.deps.nowUS()
		rmwRes, txErr := c.writeSessionRMW(ctx, sessionWriteOpt{
			sourceKey:        sourceKey,
			cand:             cand,
			oldSess:          old,
			oldMeta:          oldMeta,
			rootDir:          rootPath,
			view:             view,
			disc:             &disc,
			persistDiscovery: true,
			nowUS:            nowUS,
		}, func(st *sessionRMWState) (bool, error) {
			if st.live == nil && old != nil {
				if err := checkReposNotPurgedTx(st.tx, st.sess.ResolvedRepositoryID, st.meta.RepositoryReadRestrictions); err != nil {
					return false, err
				}
			} else if err := checkReposNotPurgedTx(st.tx, st.sess.ResolvedRepositoryID, nil); err != nil {
				return false, err
			}
			if st.live == nil {
				if st.disc.Untrusted {
					st.sess.BodyState = BodyStateBlockedUntrusted
					st.meta.BodyStateReason = "untrusted"
				}
				return false, nil
			}
			if st.revoked {
				return false, nil
			}
			if st.revRotated {
				st.sess.BodyState = BodyStateSourceReplaced
				st.meta.BodyStateReason = "source_revision_rotated"
			} else if st.disc.Untrusted {
				st.sess.BodyState = BodyStateBlockedUntrusted
				st.meta.BodyStateReason = "untrusted"
			} else if st.live.BodyState == BodyStateBlockedUntrusted {
				st.sess.BodyState = BodyStateNotImported
				st.meta.BodyStateReason = "trust_restored"
			}

			policyAllows := c.deps.livePolicy().AllowsOptionalWorkspacePathWithHome(
				strPtr(derefStr(st.sess.WorkspaceHint)), c.deps.HomeDir,
			)
			liveOpen := st.meta.ProspectiveOrigin != nil && !st.meta.ProspectiveOrigin.Closed
			if hasAppendedRecord && !st.sess.IsSubagent && !st.disc.Untrusted && policyAllows &&
				st.sess.BodyState != BodyStateSourceReplaced &&
				st.sess.WorkspaceResolutionKind != WorkspaceResolutionUnavailable &&
				st.sess.WorkspaceResolutionKind != WorkspaceResolutionAmbiguous &&
				(liveOpen || (isSessionApproved(*st.live) && !isAgy)) {
				return checkShouldQueueGrowthTx(st.tx, &st.sess, *st.live, &st.meta, cand.FileID.Size, "")
			}
			return false, nil
		})
		if txErr != nil {
			return txErr
		}

		if rmwRes.liveView != nil {
			syncRepositoryView(view, rmwRes.liveView)
		} else {
			if rmwRes.disc.Untrusted && rmwRes.disc.RevokeRepoID != nil {
				markRepoTrustRevokedInView(view, *rmwRes.disc.RevokeRepoID, nowUS)
			}
			if rmwRes.disc.Resolution != nil {
				applyResolutionToView(view, *rmwRes.disc.Resolution)
			}
		}
		cp := rmwRes.sess
		outSess, outQueued, outRestore = &cp, rmwRes.queued, rmwRes.restored
		return nil
	})
	if retryErr != nil {
		return nil, false, false, retryErr
	}
	return outSess, outQueued, outRestore, nil
}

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

	_, openByKind, readyKinds, cleanupRoots := openReadyConfinedRoots(declaredRoots)
	defer cleanupRoots()

	allSessions, _, watermarks, _, err := c.loadSessionsAndWatermarks(ctx, false)
	if err != nil {
		return stats, err
	}

	eligible := make([]store.Session, 0, len(allSessions))
	for _, s := range allSessions {
		if IsActiveProspectiveSession(s, decodeSessionMetadata(s.MetadataJSON), readyKinds) {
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
		roots := openByKind[kind]
		if hostAdapter == nil || len(roots) == 0 {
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
				foundRoot, foundID = r, id
				break
			}
		}
		if probeErr != nil {
			continue
		}
		if foundID == nil {
			if rootKindFullyReady(declaredRoots, kind, len(roots)) && sourceConfirmedMissing(ctx, roots, sess.SourcePath) {
				if marked, err := c.markSessionSourceMissing(ctx, sess.SourceKey); err == nil && marked {
					stats.MarkedMissing++
				}
			}
			continue
		}

		updated, queued := c.refreshActiveOne(ctx, sess, foundRoot, *foundID, hostAdapter, watermarks[sess.SourceKey], readyKinds)
		if updated {
			stats.Updated++
		}
		if queued {
			stats.Queued++
		}
	}

	stats.Exhausted = len(ordered) < MaxActiveRefreshSessions
	return stats, nil
}

func (c *CatalogService) refreshActiveOne(
	ctx context.Context,
	origSess store.Session,
	root *security.ConfinedRoot,
	foundID security.FileIdentity,
	hostAdapter adapter.HostAdapter,
	wm *store.SourceWatermark,
	readyKinds map[adapter.HostKind]bool,
) (didUpdate, didQueue bool) {
	cand := adapter.SessionCandidate{
		RelPath:        origSess.SourcePath,
		FileID:         foundID,
		Fingerprint:    adapter.SessionSourceFingerprint(foundID),
		SourceRevision: adapter.SessionSourceRevision(foundID),
	}
	ReconcileSourceRevision(origSess, &cand)
	revRotated := cand.SourceRevision != origSess.SourceRevision

	var hasComplete bool
	if !revRotated {
		var err error
		hasComplete, err = hasCompleteAppendedRecord(ctx, root, origSess.SourcePath, foundID, wm, hostAdapter.TailScanCap())
		if err != nil {
			return false, false
		}
		if !hasComplete && origSess.FileSize == foundID.Size {
			return false, false
		}
	}

	nowUS := int64(0)
	if hasComplete {
		nowUS = c.deps.nowUS()
	}
	err := c.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := getLiveSessionTx(tx, origSess.SourceKey)
		if err != nil || live == nil {
			return err
		}
		liveMeta := decodeSessionMetadata(live.MetadataJSON)
		if isSessionRevoked(*live) || !IsActiveProspectiveSession(*live, liveMeta, readyKinds) {
			return nil
		}

		shouldQueue := false
		switch {
		case revRotated:
			rec := reconcileCandWithLive(&origSess, *live, cand)
			if !rec.revRotated {
				return nil
			}
			applyLiveFileReconcile(live, rec)
			live.BodyState = BodyStateSourceReplaced
			liveMeta.BodyStateReason = "source_revision_rotated"
		case hasComplete:
			if !c.deps.livePolicy().AllowsOptionalWorkspacePathWithHome(strPtr(derefStr(live.WorkspaceHint)), c.deps.HomeDir) ||
				live.SourceRevision != origSess.SourceRevision || live.BodyState == BodyStateSourceReplaced {
				return nil
			}
			rec := reconcileCandWithLive(&origSess, *live, cand)
			if rec.revRotated {
				return nil
			}
			applyLiveFileReconcile(live, rec)
			var err error
			shouldQueue, err = checkShouldQueueGrowthTx(tx, live, *live, &liveMeta, foundID.Size, "")
			if err != nil || !shouldQueue {
				return err
			}
		default:
			if live.SourceRevision != origSess.SourceRevision || foundID.Size <= live.FileSize {
				return nil
			}
			live.FileSize = foundID.Size
			live.FileMtimeUS = identityMtimeUS(foundID)
			live.SourceFingerprint = cand.Fingerprint
			live.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(live.StartedAtUS, live.EndedAtUS, live.FileMtimeUS)
		}

		live.Revision++
		q, err := commitSessionTx(tx, live, liveMeta, shouldQueue, c.deps.liveConfigHash(), nowUS)
		if err != nil {
			return err
		}
		didUpdate = true
		didQueue = q
		return nil
	})
	return err == nil && didUpdate, didQueue
}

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

func sourceConfirmedMissing(ctx context.Context, roots []*security.ConfinedRoot, relPath string) bool {
	if len(roots) == 0 {
		return false
	}
	for _, r := range roots {
		id, err := r.ProbeRegularFile(ctx, relPath)
		if err != nil || id != nil || r.Revalidate() != nil {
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
		if !ok || healthyKinds[kind] == nil {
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
		if sourceConfirmedMissing(ctx, healthyKinds[kind], sess.SourcePath) {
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

type openedCatalogRoot struct {
	decl CatalogRoot
	root *security.ConfinedRoot
}

func openReadyConfinedRoots(declared []CatalogRoot) (
	opened []openedCatalogRoot,
	openByKind map[adapter.HostKind][]*security.ConfinedRoot,
	readyKinds map[adapter.HostKind]bool,
	cleanup func(),
) {
	openByKind = make(map[adapter.HostKind][]*security.ConfinedRoot)
	readyKinds = make(map[adapter.HostKind]bool)
	for _, decl := range declared {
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
		opened = append(opened, openedCatalogRoot{decl: decl, root: root})
		openByKind[decl.HostKind] = append(openByKind[decl.HostKind], root)
		readyKinds[decl.HostKind] = true
	}
	cleanup = func() {
		for _, o := range opened {
			_ = o.root.Close()
		}
	}
	return opened, openByKind, readyKinds, cleanup
}

func (c *CatalogService) loadSessionsAndWatermarks(
	ctx context.Context,
	includeRepoView bool,
) ([]store.Session, map[string]store.Session, map[string]*store.SourceWatermark, *repo.RepositoryCurrentView, error) {
	var (
		all        []store.Session
		byKey      = make(map[string]store.Session)
		watermarks = make(map[string]*store.SourceWatermark)
		view       *repo.RepositoryCurrentView
	)
	if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		all, err = rx.ListAllSessions()
		if err != nil {
			return err
		}
		for _, s := range all {
			byKey[s.SourceKey] = s
			wm, err := loadWatermarkForSession(rx.Conn(), s)
			if err != nil {
				return err
			}
			if wm != nil {
				watermarks[s.SourceKey] = wm
			}
		}
		if includeRepoView {
			view, err = loadRepositoryCurrentView(rx.Conn())
			return err
		}
		return nil
	}); err != nil {
		return nil, nil, nil, nil, err
	}
	return all, byKey, watermarks, view, nil
}

func newSessionMetaFromCand(cand adapter.SessionCandidate, rootDir string) SessionMetadataBlob {
	return SessionMetadataBlob{
		ParserVersion:    SessionMetadataParserVersion,
		RootDir:          rootDir,
		GitCommitHash:    cand.GitCommitHash,
		GitBranch:        cand.GitBranch,
		GitRepositoryURL: cand.GitRepositoryURL,
		ParentSession:    cand.ParentSession,
		HasParentSession: cand.HasParentSession,
	}
}

func checkReposNotPurgedTx(tx *store.Tx, repoID *string, restrictions []string) error {
	if repoID != nil {
		if purged, err := tx.IsRepositoryPurged(*repoID); err != nil {
			return err
		} else if purged {
			return ErrUnavailable
		}
	}
	for _, rid := range restrictions {
		if purged, err := tx.IsRepositoryPurged(rid); err != nil {
			return err
		} else if purged {
			return ErrUnavailable
		}
	}
	return nil
}

func checkShouldQueueGrowthTx(
	tx *store.Tx,
	sess *store.Session,
	live store.Session,
	meta *SessionMetadataBlob,
	fileSize int64,
	queueReason string,
) (bool, error) {
	liveWM, err := loadWatermarkForSession(tx.Conn(), *sess)
	if err != nil {
		return false, err
	}
	if durableWatermarkEnd(liveWM) >= fileSize {
		return false, nil
	}
	if live.BodyState != BodyStateImporting {
		sess.BodyState = BodyStateQueued
		if queueReason != "" {
			meta.BodyStateReason = queueReason
		}
	}
	return true, nil
}

func commitSessionTx(
	tx *store.Tx,
	sess *store.Session,
	meta SessionMetadataBlob,
	shouldQueue bool,
	configHash [32]byte,
	nowUS int64,
) (bool, error) {
	sess.MetadataJSON = encodeSessionMetadata(meta)
	sess.UpdatedSeq = tx.Seq()
	if err := tx.UpsertSession(*sess); err != nil {
		return false, err
	}
	if !shouldQueue {
		return false, nil
	}
	return enqueueSessionImportJob(tx, sess.SourceKey, sess.SourceRevision, sess.FileSize, configHash, nowUS)
}

func reconcileExistingSession(
	live *store.Session,
	old *store.Session,
	cand adapter.SessionCandidate,
	wsKind string,
	repoID *string,
	wtID *string,
	meta *SessionMetadataBlob,
	preserveNonRepo bool,
) (store.Session, liveFileReconcile) {
	if preserveNonRepo &&
		live.WorkspaceResolutionKind == WorkspaceResolutionNonRepository &&
		wsKind == WorkspaceResolutionRepository {
		wsKind, repoID, wtID = WorkspaceResolutionNonRepository, nil, nil
	}
	rec := reconcileCandWithLive(old, *live, cand)
	sess := buildSessionRow(cand, live, wsKind, repoID, wtID, *meta, false)
	applyLiveFileReconcile(&sess, rec)
	sess.IsSubagent = live.IsSubagent || cand.IsSubagent
	sess.AccessDecision = clonePtr(live.AccessDecision)
	return sess, rec
}

func freezeRevokedSession(sess *store.Session, live store.Session, meta *SessionMetadataBlob) {
	if meta.ProspectiveOrigin != nil {
		meta.ProspectiveOrigin.Closed = true
		sess.ProspectiveOriginClosed = boolPtr(true)
	}
	sess.BodyState = normalizeRevokedBodyState(live.BodyState)
	if meta.BodyStateReason == "" {
		meta.BodyStateReason = "revoked"
	}
}

type formatPathKey struct {
	sourceFormat string
	sourcePath   string
}

func indexSessionsByFormatPath(sessions []store.Session) map[formatPathKey]store.Session {
	idx := make(map[formatPathKey]store.Session, len(sessions))
	for _, s := range sessions {
		if !s.SourceMissing && s.WorkspaceResolutionKind != WorkspaceResolutionUnavailable {
			idx[formatPathKey{sourceFormat: s.SourceFormat, sourcePath: s.SourcePath}] = s
		}
	}
	return idx
}

func reuseUnchangedSession(
	byFormatPath map[formatPathKey]store.Session,
	sourceFormat, relPath string,
	id security.FileIdentity,
) (adapter.SessionCandidate, bool) {
	s, ok := byFormatPath[formatPathKey{sourceFormat: sourceFormat, sourcePath: relPath}]
	if !ok ||
		s.SourceMissing ||
		s.WorkspaceResolutionKind == WorkspaceResolutionUnavailable ||
		s.FileSize != id.Size ||
		s.FileMtimeUS != identityMtimeUS(id) ||
		s.SourceFingerprint != adapter.SessionSourceFingerprint(id) {
		return adapter.SessionCandidate{}, false
	}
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

func buildSessionRow(
	cand adapter.SessionCandidate,
	old *store.Session,
	wsKind string,
	repoID *string,
	wtID *string,
	meta SessionMetadataBlob,
	sourceMissing bool,
) store.Session {
	var rev int64 = 1
	bodyState := BodyStateNotImported
	var accessDec, modelProfile, prospRepo, prospWT *string
	var prospClosed *bool
	if old != nil {
		rev = old.Revision + 1
		bodyState = old.BodyState
		accessDec = clonePtr(old.AccessDecision)
		modelProfile = clonePtr(old.ModelProfile)
		prospRepo = clonePtr(old.ProspectiveRepositoryID)
		prospWT = clonePtr(old.ProspectiveWorktreeID)
		prospClosed = clonePtr(old.ProspectiveOriginClosed)
	}
	if meta.ProspectiveOrigin != nil {
		prospClosed = boolPtr(meta.ProspectiveOrigin.Closed)
	}
	host := ""
	if k, ok := hostKindForFormat(cand.SourceFormat); ok {
		host = string(k)
	}
	mtimeUS := identityMtimeUS(cand.FileID)
	return store.Session{
		SourceKey:               candidateSourceKey(cand),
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
		UpdatedAtUS:             store.ComputeSessionUpdatedAtUS(cand.StartedAtUS, cand.EndedAtUS, mtimeUS),
		MetadataJSON:            encodeSessionMetadata(meta),
	}
}

func roundRobinSlice[T any](items []T, after string, keyFn func(T) string) []T {
	if after == "" || len(items) == 0 {
		return items
	}
	for i, item := range items {
		if keyFn(item) > after {
			if i == 0 {
				return items
			}
			out := make([]T, 0, len(items))
			return append(append(out, items[i:]...), items[:i]...)
		}
	}
	return items
}

func syncRepositoryView(dst, src *repo.RepositoryCurrentView) {
	if dst == nil || src == nil {
		return
	}
	dst.Repositories, dst.Worktrees, dst.Snapshots, dst.Frontier = src.Repositories, src.Worktrees, src.Snapshots, src.Frontier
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
	if inst.CapabilityState == nil || !inst.CapabilityState.TrustRevoked {
		prev := inst.RepositoryRevision
		inst.PredecessorRevision = &prev
		inst.RepositoryRevision = prev + 1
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
	for _, target := range []error{
		security.ErrChanged, security.ErrDeadline, security.ErrLimitExceeded,
		security.ErrInvalidPath, security.ErrUnsupportedType, security.ErrArithmetic,
		security.ErrIO, security.ErrClosed, context.DeadlineExceeded, context.Canceled,
		os.ErrNotExist, os.ErrPermission, os.ErrClosed, os.ErrDeadlineExceeded,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	var errno syscall.Errno
	var pathErr *os.PathError
	var syscallErr *os.SyscallError
	return errors.As(err, &errno) || errors.As(err, &pathErr) || errors.As(err, &syscallErr)
}
