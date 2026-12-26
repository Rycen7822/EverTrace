package importer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/ingest"
	"evertrace/storage/store"
)

type ImportWorker struct {
	deps *Dependencies

	mu          sync.Mutex
	piForkCache *PiForkPrefixCache

	CheckpointMaxBytes int
	CheckpointMaxItems int
	CheckpointMaxWall  time.Duration
}

var _ SessionImporter = (*ImportWorker)(nil)

func NewImportWorker(deps *Dependencies) *ImportWorker {
	return &ImportWorker{
		deps:        deps,
		piForkCache: NewPiForkPrefixCache(),
	}
}

func (w *ImportWorker) HasRunnableJob(ctx context.Context) (bool, error) {
	if w == nil || w.deps == nil || w.deps.Store == nil {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var queued []store.Job
	if err := w.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		queued, err = rx.ListQueuedJobsByKind(JobKindSessionImport, w.deps.nowUS(), 1)
		return err
	}); err != nil {
		return false, err
	}
	return len(queued) > 0, nil
}

func (w *ImportWorker) ProcessQueuedOnce(ctx context.Context, limit int) (int, error) {
	if w == nil || w.deps == nil || w.deps.Store == nil || w.deps.Ingest == nil {
		return 0, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 1
	}

	var queued []store.Job
	if err := w.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		queued, err = rx.ListQueuedJobsByKind(JobKindSessionImport, w.deps.nowUS(), limit)
		return err
	}); err != nil {
		return 0, err
	}
	if len(queued) == 0 {
		return 0, nil
	}

	maxRunMiB := int64(w.deps.livePolicy().MaxBodyImportMiBPerRun)
	if maxRunMiB <= 0 {
		maxRunMiB = DefaultMaxBodyImportMiBPerRun
	}
	maxRunBytes := maxRunMiB * 1024 * 1024

	processed := 0
	var runBytes int64
	for _, job := range queued {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		if runBytes >= maxRunBytes {
			break
		}
		consumed, didWork, err := w.processOneJob(ctx, job, maxRunBytes-runBytes)
		runBytes += int64(consumed)
		if didWork {
			processed++
		}
		if err != nil && errors.Is(err, context.Canceled) {
			return processed, err
		}
	}
	return processed, nil
}

type importByteRange struct {
	start int64
	end   int64
}

func (w *ImportWorker) processOneJob(
	ctx context.Context,
	job store.Job,
	remainingRunBytes int64,
) (consumedBytes int, didWork bool, retErr error) {
	sourceKey := sourceKeyFromImportJob(job)

	var (
		sess    *store.Session
		wm      *store.SourceWatermark
		prevRev *string
	)
	if err := w.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		sess, err = getSessionOpt(rx, sourceKey)
		if err != nil || sess == nil {
			return err
		}
		if wm, err = loadWatermarkForSession(rx.Conn(), *sess); err != nil {
			return err
		}
		prevRev, err = loadPreviousWatermarkRevision(rx.Conn(), sessionInstanceID(*sess), sess.SourceRevision)
		return err
	}); err != nil {
		return 0, false, err
	}
	if sess == nil || sess.SourceMissing {
		_ = w.failJobTerminal(ctx, job, sourceKey, nil, "", "source_missing")
		return 0, true, nil
	}
	if isSessionRevoked(*sess) {
		w.clearSessionCaches(sourceKey)
		_ = w.failJobTerminal(ctx, job, sourceKey, nil, "", "revoked")
		return 0, true, nil
	}
	if sess.BodyState == BodyStateBlockedUnapproved || sess.BodyState == BodyStateBlockedScopeUnresolved {
		w.clearSessionCaches(sourceKey)
		_ = w.failJobTerminal(ctx, job, sourceKey, nil, "", "read_not_allowed")
		return 0, true, nil
	}

	meta := decodeSessionMetadata(sess.MetadataJSON)
	hostAdapter := w.deps.adapterForFormat(sess.SourceFormat)
	if hostAdapter == nil {
		_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateFailed, "unsupported_format")
		return 0, true, nil
	}

	if !w.deps.livePolicy().AllowsOptionalWorkspacePathWithHome(
		strPtr(derefStr(sess.WorkspaceHint)),
		w.deps.HomeDir,
	) {
		w.clearSessionCaches(sourceKey)
		_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateBlockedUntrusted, "read_not_allowed")
		return 0, true, nil
	}
	allowed, err := CheckSessionReadAllowed(ctx, w.deps.Store, *sess, meta, w.deps.Authority, w.deps.gitProbe())
	if err != nil || !allowed {
		w.clearSessionCaches(sourceKey)
		_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateBlockedUntrusted, "read_not_allowed")
		return 0, true, nil
	}

	rootDir := w.resolveRootDir(*sess, meta)
	if rootDir == "" {
		return 0, false, ErrUnavailable
	}
	root, err := security.OpenExternalSource(rootDir)
	if err != nil {
		return 0, false, ErrUnavailable
	}
	defer root.Close()

	fileID, err := root.ProbeRegularFile(ctx, sess.SourcePath)
	if err != nil || fileID == nil {
		return 0, false, ErrUnavailable
	}

	cand := adapter.SessionCandidate{
		RelPath:        sess.SourcePath,
		FileID:         *fileID,
		Fingerprint:    adapter.SessionSourceFingerprint(*fileID),
		SourceRevision: adapter.SessionSourceRevision(*fileID),
	}
	ReconcileSourceRevision(*sess, &cand)
	if cand.SourceRevision != sess.SourceRevision {
		_ = w.markSourceReplaced(ctx, job, *sess, *fileID)
		return 0, true, nil
	}

	ranges := pendingImportRanges(wm, fileID.Size)
	if len(ranges) == 0 {
		_ = w.completeSessionEmptyRange(ctx, job, *sess, *fileID)
		return 0, true, nil
	}
	chosen := ranges[0]
	offset := chosen.start

	reader, err := root.OpenRangeReader(ctx, sess.SourcePath, *fileID)
	if err != nil {
		return 0, false, mapConfinedErr(err)
	}
	defer reader.Close()

	if offset > 0 {
		boundary, _, err := reader.ReadRange(ctx, offset-1, 1)
		if err != nil {
			return 0, false, mapConfinedErr(err)
		}
		if len(boundary) != 1 || boundary[0] != '\n' {
			_ = w.markSourceReplaced(ctx, job, *sess, *fileID)
			return 0, true, nil
		}
	}

	w.mu.Lock()
	forkState := LoadPiForkPrefixState(
		ctx, w.deps, hostAdapter, *sess, meta, root, rootDir, sess.SourcePath, reader, *fileID, sourceKey, offset, w.piForkCache,
	)
	w.mu.Unlock()

	maxBytes := w.CheckpointMaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultImportCheckpointBytes
	}
	if remainingRunBytes > 0 && remainingRunBytes < int64(maxBytes) {
		maxBytes = int(remainingRunBytes)
	}
	maxItems := w.CheckpointMaxItems
	if maxItems <= 0 || maxItems > ImportBatchMaxRows {
		maxItems = ImportBatchMaxRows
	}
	maxWall := w.CheckpointMaxWall
	if maxWall <= 0 {
		maxWall = DefaultImportCheckpointWall
	}

	scanRes, err := w.scanCheckpoint(
		ctx, hostAdapter, *sess, reader, chosen, forkState, maxBytes, maxItems, w.deps.now().Add(maxWall),
	)
	if err != nil {
		if errors.Is(err, ErrChanged) {
			_ = w.markSourceReplaced(ctx, job, *sess, *fileID)
			return scanRes.consumed, true, nil
		}
		if errors.Is(err, ErrUnsupported) {
			w.clearSessionCaches(sourceKey)
			_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateFailed, "unsupported_record")
			return scanRes.consumed, true, nil
		}
		return scanRes.consumed, false, err
	}

	if len(scanRes.records) == 0 {
		return scanRes.consumed, false, nil
	}

	revMode := "append"
	if wm == nil && prevRev != nil {
		revMode = "replacement"
	}
	batch := ingest.ExternalBatch{
		SourceInstanceID: sessionInstanceID(*sess),
		SourceRevision:   sess.SourceRevision,
		PreviousRevision: prevRev,
		RevisionMode:     revMode,
		RepositoryID:     sess.ResolvedRepositoryID,
		WorktreeID:       sess.ResolvedWorktreeID,
		Records:          scanRes.records,
	}

	if err := reader.Revalidate(ctx); err != nil {
		if errors.Is(err, security.ErrChanged) {
			_ = w.markSourceReplaced(ctx, job, *sess, *fileID)
			return scanRes.consumed, true, nil
		}
		return scanRes.consumed, false, mapConfinedErr(err)
	}

	var (
		committedWM store.SourceWatermark
		aborted     bool
		clearCaches bool
	)
	err = w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, liveJob, ok, err := validateLiveImportTargetTx(tx, job, sess.SourceRevision, sourceKey)
		if err != nil {
			return err
		}
		if !ok {
			aborted = true
			clearCaches = true
			return nil
		}

		liveMeta := decodeSessionMetadata(live.MetadataJSON)
		if purged, blocked, err := checkLiveSessionRepoBlockTx(tx, *live, liveMeta); err != nil {
			return err
		} else if blocked {
			aborted = true
			clearCaches = true
			reason := "read_not_allowed"
			live.BodyState = BodyStateBlockedUntrusted
			if purged {
				reason = "repository_purged"
				live.BodyState = BodyStateBlockedUnapproved
			}
			liveMeta.BodyStateReason = reason
			live.Revision++
			live.MetadataJSON = encodeSessionMetadata(liveMeta)
			live.UpdatedSeq = tx.Seq()
			if err := tx.UpsertSession(*live); err != nil {
				return err
			}
			return failJobIfActiveTx(tx, job, reason)
		}

		liveWM, err := loadWatermarkForSession(tx.Conn(), *live)
		if err != nil {
			return err
		}
		if liveWM != nil && liveWM.SourceSequence > chosen.start {
			aborted = true
			return nil
		}

		txBatch := batch
		txBatch.RepositoryID = live.ResolvedRepositoryID
		txBatch.WorktreeID = live.ResolvedWorktreeID

		adv, err := w.deps.Ingest.CommitExternalBatch(ctx, tx, txBatch)
		if err != nil {
			return err
		}
		committedWM = adv.Watermark

		targetSize := max(fileID.Size, live.FileSize)
		allComplete := len(pendingImportRanges(&committedWM, targetSize)) == 0 && !scanRes.incompleteAtEOF

		if fileID.Size >= live.FileSize {
			live.FileSize = fileID.Size
			live.FileMtimeUS = identityMtimeUS(*fileID)
			live.SourceFingerprint = cand.Fingerprint
			live.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(live.StartedAtUS, live.EndedAtUS, live.FileMtimeUS)
		}
		live.Revision++

		jobOut := job
		if liveJob != nil {
			jobOut = *liveJob
		}
		if allComplete {
			live.BodyState = BodyStateImported
			liveMeta.BodyStateReason = "completed"
			jobOut.State = "succeeded"
			jobOut.LeaseUntilUS = nil
			term := fmt.Sprintf(`{"outcome":"succeeded","reason":"completed","result_ref":%q}`, jobOut.IdempotencyKey)
			jobOut.TerminalJSON = &term
		} else {
			live.BodyState = BodyStatePartial
			liveMeta.BodyStateReason = "budget_exhausted"
			jobOut.State = "queued"
			jobOut.LeaseUntilUS = nil
		}
		jobOut.TargetWatermark = committedWM.SourceSequence
		jobOut.UpdatedSeq = tx.Seq()
		live.MetadataJSON = encodeSessionMetadata(liveMeta)
		live.UpdatedSeq = tx.Seq()

		if err := tx.UpsertSession(*live); err != nil {
			return err
		}
		return tx.UpsertJob(jobOut)
	})
	if err != nil {
		if ingest.IsPurgeError(err) {
			w.clearSessionCaches(sourceKey)
			_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateBlockedUnapproved, "repository_purged")
			return scanRes.consumed, true, nil
		}
		return scanRes.consumed, false, err
	}
	if aborted {
		if clearCaches {
			w.clearSessionCaches(sourceKey)
		}
		return scanRes.consumed, true, nil
	}

	if forkState != nil {
		verified := forkState.VerifiedUntil
		w.mu.Lock()
		w.piForkCache.RecordProgress(sourceKey, committedWM.SourceSequence, &verified, forkState.ExitedAt, w.deps.now())
		w.mu.Unlock()
	}

	return scanRes.consumed, true, nil
}

type spanAccum struct {
	active  bool
	start   int64
	end     int64
	entries int
}

func (s *spanAccum) extend(start, end int64) {
	if !s.active {
		s.active = true
		s.start = start
		s.end = end
		s.entries = 1
		return
	}
	s.end = end
	s.entries++
}

type checkpointScanResult struct {
	records         []ingest.ExternalRecord
	consumed        int
	incompleteAtEOF bool
}

func (w *ImportWorker) scanCheckpoint(
	ctx context.Context,
	hostAdapter adapter.HostAdapter,
	sess store.Session,
	reader *security.ConfinedRangeReader,
	rng importByteRange,
	forkState *PiForkPrefixState,
	maxBytes int,
	maxItems int,
	deadline time.Time,
) (checkpointScanResult, error) {
	var (
		res             checkpointScanResult
		pending         []byte
		pendingStart    = rng.start
		cursor          = rng.start
		skippedForkSpan spanAccum
		noiseSpan       spanAccum
	)

	srcKind := evidenceSourceKindForHost(hostAdapter.Kind())
	allowCorruptGaps := hostAdapter.AllowCorruptLineGaps()
	oversizedCap := hostAdapter.OversizedRecordCap()
	nowUS := w.deps.nowUS()

	exitForkPrefix := func(at int64) {
		if forkState != nil && forkState.InPrefix {
			if forkState.ExitedAt == nil {
				forkState.ExitedAt = int64Ptr(at)
			}
			forkState.InPrefix = false
		}
	}

	pushRecord := func(raw []byte, start, end int64, cls adapter.ClassifiedRecord) {
		evTime := nowUS
		if cls.EventTimeUS != nil {
			evTime = *cls.EventTimeUS
		}
		role := cls.Role
		if role == "" {
			role = model.ObservationRoleOther
		}
		srcRole := cls.SourceRole
		if srcRole == "" {
			srcRole = model.SourceRoleImported
		}
		res.records = append(res.records, ingest.ExternalRecord{
			SourceSessionRef:  sess.SessionID,
			SourceKind:        srcKind,
			SourceFormat:      sess.SourceFormat,
			RecordIdentity:    fmt.Sprintf("bytes:%d-%d", start, end),
			ObservationRole:   role,
			SourceRole:        srcRole,
			RawBytes:          append([]byte(nil), raw...),
			ByteStart:         start,
			ByteEnd:           end,
			EventTimeUS:       evTime,
			EventTimeProv:     cls.EventTimeProv,
			RecordedAtUS:      nowUS,
			SurfaceEligible:   cls.SurfaceEligible,
			SurfaceSanitizer:  hostAdapter.SanitizeForSurface,
			Unsupported:       cls.Unsupported,
			UnsupportedReason: string(cls.UnsupportedReason),
			HasLifecycle:      role == model.ObservationRoleLifecycle,
		})
	}

	pushGap := func(start, end int64, gapKind string, reason adapter.UnsupportedRecordReason) {
		payload := fmt.Sprintf(
			`{"type":%q,"source_format":%q,"byte_length":%d,"start_byte":%d,"end_byte":%d}`,
			gapKind, sess.SourceFormat, end-start, start, end,
		)
		pushRecord([]byte(payload), start, end, adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleHost,
			SurfaceEligible:   false,
			Unsupported:       true,
			UnsupportedReason: reason,
		})
	}

	flushSpan := func(sp *spanAccum, spanType string) bool {
		if sp.active {
			payload := fmt.Sprintf(
				`{"type":%q,"skipped_entries":%d,"start_byte":%d,"end_byte":%d}`,
				spanType, sp.entries, sp.start, sp.end,
			)
			pushRecord([]byte(payload), sp.start, sp.end, adapter.ClassifiedRecord{
				Role:            model.ObservationRoleStateProbe,
				SourceRole:      model.SourceRoleHost,
				SurfaceEligible: false,
			})
			*sp = spanAccum{}
		}
		return len(res.records) >= maxItems
	}

	for !res.incompleteAtEOF && len(res.records) < maxItems &&
		((res.consumed < maxBytes && cursor < rng.end) || bytes.IndexByte(pending, '\n') >= 0) {

		if !w.deps.now().Before(deadline) {
			break
		}

		if bytes.IndexByte(pending, '\n') < 0 {
			remBudget := maxBytes - res.consumed
			if remBudget <= 0 || cursor >= rng.end {
				break
			}
			want := int(min(int64(min(ChunkReadBytes, remBudget)), rng.end-cursor))
			chunk, eof, err := reader.ReadRange(ctx, cursor, want)
			if err != nil {
				return res, mapConfinedErr(err)
			}
			if len(chunk) == 0 && !eof {
				return res, ErrChanged
			}
			res.consumed += len(chunk)
			pending = append(pending, chunk...)
			cursor += int64(len(chunk))
			if eof && cursor < rng.end {
				return res, ErrChanged
			}
		}

		used := 0
		for len(res.records) < maxItems {
			nl := bytes.IndexByte(pending[used:], '\n')
			if nl < 0 {
				break
			}
			lineStart := pendingStart + int64(used)
			lineEnd := lineStart + int64(nl+1)

			if nl > MaxRecordBytes {
				if oversizedCap > 0 && int64(nl+1) > oversizedCap {
					return res, ErrUnsupported
				}
				exitForkPrefix(lineStart)
				if flushSpan(&skippedForkSpan, "fork_prefix_dedup") || flushSpan(&noiseSpan, "indexed_noise_span") {
					break
				}
				pushGap(lineStart, lineEnd, "oversized_record", adapter.UnsupportedOversized)
				used += nl + 1
				continue
			}

			line := pending[used : used+nl]
			if lineStart > 0 && forkState != nil && forkState.InPrefix {
				if eid, ok := hostAdapter.ExtractEntryID(line); ok {
					if _, inParent := forkState.ParentIDs[eid]; inParent {
						if flushSpan(&noiseSpan, "indexed_noise_span") {
							break
						}
						forkState.VerifiedUntil = lineEnd
						skippedForkSpan.extend(lineStart, lineEnd)
						used += nl + 1
						continue
					}
				}
				exitForkPrefix(lineStart)
				if flushSpan(&skippedForkSpan, "fork_prefix_dedup") {
					break
				}
			}

			cls, clsErr := hostAdapter.ClassifyRecord(line)
			if clsErr != nil || cls.CorruptGap {
				if allowCorruptGaps && lineStart > 0 {
					if flushSpan(&noiseSpan, "indexed_noise_span") {
						break
					}
					pushGap(lineStart, lineEnd, "corrupt_record", adapter.UnsupportedUnknownRecordType)
					used += nl + 1
					continue
				}
				if clsErr != nil {
					return res, ErrUnsupported
				}
			}

			if isCoalesceableSessionNoise(hostAdapter.Kind(), cls) {
				noiseSpan.extend(lineStart, lineEnd)
				used += nl + 1
				continue
			}

			if flushSpan(&noiseSpan, "indexed_noise_span") {
				break
			}
			pushRecord(line, lineStart, lineEnd, cls)
			if lineStart == 0 && forkState != nil && forkState.InPrefix && lineEnd > forkState.VerifiedUntil {
				forkState.VerifiedUntil = lineEnd
			}
			used += nl + 1
		}

		if used > 0 {
			pending = pending[used:]
			pendingStart += int64(used)
		}

		if len(pending) > MaxRecordBytes && bytes.IndexByte(pending, '\n') < 0 {
			exitForkPrefix(pendingStart)
			if flushSpan(&skippedForkSpan, "fork_prefix_dedup") || flushSpan(&noiseSpan, "indexed_noise_span") || len(res.records) > 0 {
				break
			}
			lineEnd, leftover, nextCursor, found, err := scanOversizedLineEnd(
				ctx, reader, pendingStart, int64(len(pending)), cursor, rng.end, oversizedCap, &res.consumed,
			)
			if err != nil {
				return res, err
			}
			if !found {
				res.incompleteAtEOF = true
				break
			}
			pushGap(pendingStart, lineEnd, "oversized_record", adapter.UnsupportedOversized)
			pending = leftover
			pendingStart = lineEnd
			cursor = nextCursor
		} else if len(pending) > 0 && cursor == rng.end && bytes.IndexByte(pending, '\n') < 0 {
			res.incompleteAtEOF = true
			break
		}
	}

	if len(res.records) < maxItems {
		_ = flushSpan(&skippedForkSpan, "fork_prefix_dedup")
	}
	if len(res.records) < maxItems {
		_ = flushSpan(&noiseSpan, "indexed_noise_span")
	}
	return res, nil
}

func scanOversizedLineEnd(
	ctx context.Context,
	reader *security.ConfinedRangeReader,
	lineStart int64,
	bufferedLen int64,
	cursor int64,
	rangeEnd int64,
	maxRecordBytes int64,
	consumed *int,
) (lineEnd int64, leftover []byte, nextCursor int64, found bool, err error) {
	totalLen := bufferedLen
	if maxRecordBytes > 0 && totalLen > maxRecordBytes {
		return 0, nil, cursor, false, ErrUnsupported
	}
	for cursor < rangeEnd {
		if ctx != nil && ctx.Err() != nil {
			return 0, nil, cursor, false, ctx.Err()
		}
		want := int(min(int64(ChunkReadBytes), rangeEnd-cursor))
		chunkStart := cursor
		chunk, eof, rerr := reader.ReadRange(ctx, cursor, want)
		if rerr != nil {
			return 0, nil, cursor, false, mapConfinedErr(rerr)
		}
		if len(chunk) == 0 && !eof {
			return 0, nil, cursor, false, ErrChanged
		}
		*consumed += len(chunk)
		if nl := bytes.IndexByte(chunk, '\n'); nl >= 0 {
			end := chunkStart + int64(nl+1)
			if maxRecordBytes > 0 && end-lineStart > maxRecordBytes {
				return 0, nil, cursor, false, ErrUnsupported
			}
			if rerr := reader.Revalidate(ctx); rerr != nil {
				return 0, nil, cursor, false, mapConfinedErr(rerr)
			}
			rem := make([]byte, len(chunk)-(nl+1))
			copy(rem, chunk[nl+1:])
			return end, rem, chunkStart + int64(len(chunk)), true, nil
		}
		totalLen += int64(len(chunk))
		if maxRecordBytes > 0 && totalLen > maxRecordBytes {
			return 0, nil, cursor, false, ErrUnsupported
		}
		cursor = chunkStart + int64(len(chunk))
		if eof && cursor < rangeEnd {
			return 0, nil, cursor, false, ErrChanged
		}
	}
	return 0, nil, cursor, false, nil
}

func validateLiveImportTargetTx(
	tx *store.Tx,
	job store.Job,
	expectedRevision string,
	sourceKey string,
) (*store.Session, *store.Job, bool, error) {
	live, err := getLiveSessionTx(tx, sourceKey)
	if err != nil {
		return nil, nil, false, err
	}
	liveJob, err := getLiveJobTx(tx, job.JobID)
	if err != nil {
		return nil, nil, false, err
	}
	if liveJob != nil && isTerminalJobState(liveJob.State) {
		return nil, liveJob, false, nil
	}
	fail := func(reason string) (*store.Session, *store.Job, bool, error) {
		return nil, liveJob, false, failJobIfActiveTx(tx, job, reason)
	}
	switch {
	case live == nil:
		return fail("session_deleted")
	case isSessionRevoked(*live):
		return fail("revoked")
	case live.SourceMissing:
		return fail("source_missing")
	case live.SourceRevision != expectedRevision || live.BodyState == BodyStateSourceReplaced:
		return fail("source_replaced")
	case live.BodyState == BodyStateBlockedUntrusted ||
		live.BodyState == BodyStateBlockedUnapproved ||
		live.BodyState == BodyStateBlockedScopeUnresolved:
		return fail("read_not_allowed")
	case live.WorkspaceResolutionKind == WorkspaceResolutionUnavailable ||
		live.WorkspaceResolutionKind == WorkspaceResolutionAmbiguous:
		return fail("scope_unresolved")
	default:
		return live, liveJob, true, nil
	}
}

func isCoalesceableSessionNoise(hostKind adapter.HostKind, cls adapter.ClassifiedRecord) bool {
	if (hostKind == adapter.HostAgy && cls.SurfaceEligible) || cls.Unsupported {
		return false
	}
	switch cls.Role {
	case model.ObservationRoleStateProbe, model.ObservationRoleIntent, model.ObservationRoleResult:
		return true
	default:
		return false
	}
}

func (w *ImportWorker) markSourceReplaced(
	ctx context.Context,
	job store.Job,
	sess store.Session,
	id security.FileIdentity,
) error {
	w.clearSessionCaches(sess.SourceKey)
	fp := adapter.SessionSourceFingerprint(id)

	return w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, err := getLiveSessionTx(tx, sess.SourceKey)
		if err != nil {
			return err
		}
		if live == nil {
			return failJobIfActiveTx(tx, job, "session_deleted")
		}
		if isSessionRevoked(*live) {
			return failJobIfActiveTx(tx, job, "revoked")
		}
		if live.SourceRevision != sess.SourceRevision {
			return failJobIfActiveTx(tx, job, "source_replaced")
		}

		liveMeta := decodeSessionMetadata(live.MetadataJSON)
		live.BodyState = BodyStateSourceReplaced
		live.SourceFingerprint = fp
		live.SourceRevision = fp
		live.FileSize = id.Size
		live.FileMtimeUS = identityMtimeUS(id)
		live.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(live.StartedAtUS, live.EndedAtUS, live.FileMtimeUS)
		live.Revision++
		liveMeta.BodyStateReason = "source_replaced"
		live.MetadataJSON = encodeSessionMetadata(liveMeta)
		live.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(*live); err != nil {
			return err
		}
		return failJobIfActiveTx(tx, job, "source_replaced")
	})
}

func (w *ImportWorker) failJobTerminal(
	ctx context.Context,
	job store.Job,
	sourceKey string,
	sess *store.Session,
	bodyState string,
	reason string,
) error {
	return w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		failReason := reason
		if sess != nil && bodyState != "" {
			live, err := getLiveSessionTx(tx, sourceKey)
			if err != nil {
				return err
			}
			if live != nil {
				if isSessionRevoked(*live) {
					failReason = "revoked"
				} else {
					liveMeta := decodeSessionMetadata(live.MetadataJSON)
					liveMeta.BodyStateReason = reason
					live.BodyState = bodyState
					live.Revision++
					live.MetadataJSON = encodeSessionMetadata(liveMeta)
					live.UpdatedSeq = tx.Seq()
					if err := tx.UpsertSession(*live); err != nil {
						return err
					}
				}
			}
		}
		return failJobIfActiveTx(tx, job, failReason)
	})
}

func (w *ImportWorker) completeSessionEmptyRange(
	ctx context.Context,
	job store.Job,
	sess store.Session,
	id security.FileIdentity,
) error {
	return w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		live, liveJob, ok, err := validateLiveImportTargetTx(tx, job, sess.SourceRevision, sess.SourceKey)
		if err != nil || !ok {
			return err
		}
		liveWM, err := loadWatermarkForSession(tx.Conn(), *live)
		if err != nil {
			return err
		}
		if len(pendingImportRanges(liveWM, max(id.Size, live.FileSize))) > 0 {
			return nil
		}

		if id.Size >= live.FileSize {
			live.FileSize = id.Size
			live.FileMtimeUS = identityMtimeUS(id)
			live.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(live.StartedAtUS, live.EndedAtUS, live.FileMtimeUS)
		}
		liveMeta := decodeSessionMetadata(live.MetadataJSON)
		live.BodyState = BodyStateImported
		live.Revision++
		liveMeta.BodyStateReason = "completed"
		live.MetadataJSON = encodeSessionMetadata(liveMeta)
		live.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(*live); err != nil {
			return err
		}

		jobOut := job
		if liveJob != nil {
			jobOut = *liveJob
		}
		term := fmt.Sprintf(`{"outcome":"succeeded","reason":"completed","result_ref":%q}`, jobOut.IdempotencyKey)
		jobOut.State = "succeeded"
		jobOut.LeaseUntilUS = nil
		jobOut.TerminalJSON = &term
		jobOut.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(jobOut)
	})
}

func (w *ImportWorker) clearSessionCaches(sourceKey string) {
	w.mu.Lock()
	w.piForkCache.ClearSession(sourceKey)
	w.mu.Unlock()
}

func (w *ImportWorker) resolveRootDir(sess store.Session, meta SessionMetadataBlob) string {
	if meta.RootDir != "" {
		return meta.RootDir
	}
	if w.deps.RootsProvider == nil {
		return ""
	}
	kind, ok := hostKindForFormat(sess.SourceFormat)
	if !ok {
		return ""
	}
	for _, r := range w.deps.RootsProvider() {
		if r.HostKind == kind && r.State == RootStateReady {
			return r.RootPath
		}
	}
	return ""
}

func pendingImportRanges(wm *store.SourceWatermark, fileSize int64) []importByteRange {
	start := durableWatermarkEnd(wm)
	if start >= fileSize {
		return nil
	}
	return []importByteRange{{start: start, end: fileSize}}
}
