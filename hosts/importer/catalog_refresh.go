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
		decl := or.decl
		root := or.root
		hostAdapter := c.deps.adapterForKind(decl.HostKind)
		if hostAdapter == nil {
			continue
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

		if !page.Exhausted {
			cursor.after = page.NextCursor
			allExhausted = false
			if page.Unavailable {
				cursor.invalidate()
			}
		} else {
			cursor.finishRound()
		}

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
				fpKey := formatPathKey{sourceFormat: updated.SourceFormat, sourcePath: updated.SourcePath}
				if updated.SourceMissing || updated.WorkspaceResolutionKind == WorkspaceResolutionUnavailable {
					delete(byFormatPath, fpKey)
				} else {
					byFormatPath[fpKey] = *updated
				}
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
			finalSess  store.Session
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
				sess, _ := reconcileExistingSession(live, old, cand, WorkspaceResolutionUnavailable, nil, nil, &meta, false)
				if isSessionRevoked(*live) {
					freezeRevokedSession(&sess, *live, &meta, "")
				}
				sess.MetadataState = MetadataStatePartial
				sess.SourceMissing = false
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
			sess.SourceMissing = false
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

	isAgy := hostAdapter.Kind() == adapter.HostAgy
	if old != nil &&
		isAgy &&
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
				driftCand.WorkspaceHint = *live.WorkspaceHint
			} else {
				driftCand.WorkspaceHint = *old.WorkspaceHint
			}
			sess, _ := reconcileExistingSession(live, old, driftCand, WorkspaceResolutionAmbiguous, nil, nil, &meta, false)
			if isSessionRevoked(*live) {
				freezeRevokedSession(&sess, *live, &meta, "")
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

	if old != nil &&
		isAgy &&
		cand.SourceRevision == old.SourceRevision &&
		cand.WorkspaceHint == "" &&
		old.WorkspaceHint != nil && *old.WorkspaceHint != "" &&
		old.WorkspaceResolutionKind != WorkspaceResolutionUnavailable {
		cand.WorkspaceHint = *old.WorkspaceHint
	}

	var (
		outSess    *store.Session
		outQueued  bool
		outRestore bool
	)
	retryErr := retryOnStaleRepoView(ctx, func(attempt int) error {
		if attempt > 0 {
			var freshView *repo.RepositoryCurrentView
			if err := c.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
				var rerr error
				freshView, rerr = loadRepositoryCurrentView(rx.Conn())
				return rerr
			}); err != nil {
				return err
			}
			syncRepositoryView(view, freshView)
			c.wsGen++
		}

		disc, err := discoverWorkspace(ctx, c.deps, view, cand.WorkspaceHint, sourceKey, c.wsCache, c.wsGen)
		if err != nil {
			return err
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
			return err
		}

		wsKind := disc.Kind
		repoID := disc.RepositoryID
		wtID := disc.WorktreeID
		if old != nil && old.WorkspaceResolutionKind == WorkspaceResolutionNonRepository && disc.Kind == WorkspaceResolutionRepository {
			wsKind = WorkspaceResolutionNonRepository
			repoID = nil
			wtID = nil
		}

		probeSess := buildSessionRow(cand, old, wsKind, repoID, wtID, baseMeta, false)

		hasAppendedRecord := false
		openProspective := baseMeta.ProspectiveOrigin != nil && !baseMeta.ProspectiveOrigin.Closed
		approved := probeSess.AccessDecision != nil && *probeSess.AccessDecision == AccessDecisionApproved
		revoked := probeSess.AccessDecision != nil && *probeSess.AccessDecision == AccessDecisionRevoked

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
				if _, err := tx.MarkRepositoryTrustRevoked(*localDisc.RevokeRepoID, nowUS); err != nil {
					return err
				}
			}
			liveView, err := persistDiscoveryResolutionTx(tx, &localDisc)
			if err != nil {
				return err
			}

			live, err := getLiveSessionTx(tx, sourceKey)
			if err != nil {
				return err
			}

			meta, liveMeta, err := mergeLiveSessionMeta(cand, rootPath, oldMeta, live, localDisc, liveView, view)
			if err != nil {
				return err
			}

			if old != nil && live == nil {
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

			sess, rec := reconcileExistingSession(live, old, cand, curKind, curRepoID, curWTID, &meta, true)
			if sess.ResolvedRepositoryID != nil {
				purged, err := tx.IsRepositoryPurged(*sess.ResolvedRepositoryID)
				if err != nil {
					return err
				}
				if purged {
					return ErrUnavailable
				}
			}

			liveRevoked := isSessionRevoked(*live)
			liveApproved := isSessionApproved(*live)
			liveOpenProspective := meta.ProspectiveOrigin != nil && !meta.ProspectiveOrigin.Closed
			shouldQueue := false

			if liveRevoked {
				freezeRevokedSession(&sess, *live, &meta, "revoked")
			} else {
				if rec.revRotated && live.BodyState != BodyStateNotImported {
					sess.BodyState = BodyStateSourceReplaced
					meta.BodyStateReason = "source_revision_rotated"
				} else if localDisc.Untrusted {
					sess.BodyState = BodyStateBlockedUntrusted
					meta.BodyStateReason = "untrusted"
				} else if live.BodyState == BodyStateBlockedUntrusted && !localDisc.Untrusted {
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
		if txErr != nil {
			return txErr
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

		cp := finalSess
		outSess = &cp
		outQueued = queued
		outRestore = didRestore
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
			Fingerprint:    adapter.SessionSourceFingerprint(*foundID),
			SourceRevision: adapter.SessionSourceRevision(*foundID),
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

func mergeLiveSessionMeta(
	cand adapter.SessionCandidate,
	rootDir string,
	oldMeta *SessionMetadataBlob,
	live *store.Session,
	disc workspaceDiscoveryResult,
	liveView *repo.RepositoryCurrentView,
	fallbackView *repo.RepositoryCurrentView,
) (SessionMetadataBlob, SessionMetadataBlob, error) {
	meta := SessionMetadataBlob{
		ParserVersion:    SessionMetadataParserVersion,
		RootDir:          rootDir,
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
		restrView = fallbackView
	}
	if err := RetainReadRestrictions(&meta, nil, cand.WorkspaceHint, disc.RepositoryID, restrView, disc.GitLocation); err != nil {
		return SessionMetadataBlob{}, SessionMetadataBlob{}, err
	}
	return meta, liveMeta, nil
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
		wsKind = WorkspaceResolutionNonRepository
		repoID = nil
		wtID = nil
	}
	rec := reconcileCandWithLive(old, *live, cand)
	sess := buildSessionRow(cand, live, wsKind, repoID, wtID, *meta, false)
	applyLiveFileReconcile(&sess, rec)
	sess.IsSubagent = live.IsSubagent || cand.IsSubagent
	sess.AccessDecision = cloneStringPtr(live.AccessDecision)
	return sess, rec
}

func freezeRevokedSession(
	sess *store.Session,
	live store.Session,
	meta *SessionMetadataBlob,
	fallbackReason string,
) {
	if meta.ProspectiveOrigin != nil {
		meta.ProspectiveOrigin.Closed = true
		sess.ProspectiveOriginClosed = boolPtr(true)
	}
	sess.BodyState = normalizeRevokedBodyState(live.BodyState)
	if fallbackReason != "" && meta.BodyStateReason == "" {
		meta.BodyStateReason = fallbackReason
	}
}

type formatPathKey struct {
	sourceFormat string
	sourcePath   string
}

func indexSessionsByFormatPath(sessions []store.Session) map[formatPathKey]store.Session {
	idx := make(map[formatPathKey]store.Session, len(sessions))
	for _, s := range sessions {
		if s.SourceMissing || s.WorkspaceResolutionKind == WorkspaceResolutionUnavailable {
			continue
		}
		idx[formatPathKey{sourceFormat: s.SourceFormat, sourcePath: s.SourcePath}] = s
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
