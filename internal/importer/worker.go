package importer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

// ImportWorker implements SessionImporter with:
//   - atomic single-Tx batch + watermark + session + job commits (<= 200 rows/tx!)
//   - O(1) `offset - 1 == '\n'` in-place rewrite detection
//   - OversizedScanTracker (`active` <= limit-1 vs `waiting_eof` cap 64 + 64B `tail_anchor`)
//   - Pi 16 MiB oversized line cap (Codex/AGY unlimited)
//   - PiForkPrefixCache (8 MiB / 16,384 entry IDs) & `fork_prefix_dedup`
//   - `indexed_noise_span` coalescing (preserving AGY surface-eligible records)
//   - Pi/AGY `corrupt_record` gaps vs Codex fail-closed
type ImportWorker struct {
	deps *Dependencies

	mu            sync.Mutex
	oversized     *OversizedScanTracker
	piForkCache   *PiForkPrefixCache
	nextRangeKind map[string]ImportRangeKind

	// Optional overrides for deterministic testing (0 = defaults).
	CheckpointMaxBytes int
	CheckpointMaxItems int
	CheckpointMaxWall  time.Duration
}

var _ SessionImporter = (*ImportWorker)(nil)

// NewImportWorker constructs an ImportWorker backed by deps.
func NewImportWorker(deps *Dependencies) *ImportWorker {
	return &ImportWorker{
		deps:          deps,
		oversized:     NewOversizedScanTracker(),
		piForkCache:   NewPiForkPrefixCache(),
		nextRangeKind: make(map[string]ImportRangeKind),
	}
}

// OversizedTracker exposes the tracker for diagnostics/tests.
func (w *ImportWorker) OversizedTracker() *OversizedScanTracker {
	return w.oversized
}

// PiForkCache exposes the Pi fork cache for diagnostics/tests.
func (w *ImportWorker) PiForkCache() *PiForkPrefixCache {
	return w.piForkCache
}

// HasRunnableJob reports whether at least one queued session_import_v1 job is
// ready to run (skipping waiting_eof jobs whose on-disk file identity has not
// changed so the scheduler never spins idly!).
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
		queued, err = listQueuedSessionImportJobs(rx.Conn(), w.deps.nowUS(), 128)
		return err
	}); err != nil {
		return false, err
	}
	if len(queued) == 0 {
		return false, nil
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.oversized.HasActive() {
		return true, nil
	}

	// Check if any queued job is NOT parked in waiting_eof.
	var eofQueued []store.Job
	for _, j := range queued {
		key := sourceKeyFromImportJob(j)
		if !w.oversized.IsSessionWaitingAtEOF(key) {
			return true, nil
		}
		eofQueued = append(eofQueued, j)
	}

	// All queued jobs are in waiting_eof: wake ONLY if a file grew or changed on disk!
	for _, j := range eofQueued {
		key := sourceKeyFromImportJob(j)
		if w.eofSessionChangedOnDiskLocked(ctx, key) {
			return true, nil
		}
	}
	return false, nil
}

func (w *ImportWorker) eofSessionChangedOnDiskLocked(ctx context.Context, sourceKey string) bool {
	var sess *store.Session
	_ = w.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		sess, err = loadSessionByKey(rx.Conn(), sourceKey)
		return err
	})
	if sess == nil {
		return true
	}
	meta := decodeSessionMetadata(sess.MetadataJSON)
	rootDir := w.resolveRootDir(*sess, meta)
	if rootDir == "" {
		return false
	}
	root, err := security.OpenExternalSource(rootDir)
	if err != nil {
		return false
	}
	defer root.Close()
	id, err := root.ProbeRegularFile(ctx, sess.SourcePath)
	if err != nil || id == nil {
		return true
	}
	for _, cand := range w.oversized.EOFCandidates() {
		if cand.Key.SessionKey == sourceKey && !cand.State.Identity.SameStamp(*id) {
			return true
		}
	}
	return false
}

// ProcessQueuedOnce processes up to limit queued session_import_v1 jobs with:
//   - Anti-starvation fairness: active oversized scans capped at max(limit-1, 0)
//     so ordinary sessions ALWAYS get >= 1 slot;
//   - Cumulative max_body_import_mib_per_run byte cap;
//   - Single-Tx atomic batch + watermark + session + job commits (<= 200 rows/tx!).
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
		queued, err = listQueuedSessionImportJobs(rx.Conn(), w.deps.nowUS(), 256)
		return err
	}); err != nil {
		return 0, err
	}
	if len(queued) == 0 {
		return 0, nil
	}

	// Partition queued jobs into: active oversized, ordinary, and waiting_eof (only if file changed).
	w.mu.Lock()
	activeCap := limit - 1
	if activeCap < 0 {
		activeCap = 0
	}
	var (
		activeJobs   []store.Job
		ordinaryJobs []store.Job
		wokenEOFJobs []store.Job
	)
	for _, j := range queued {
		sKey := sourceKeyFromImportJob(j)
		if w.oversized.IsSessionActive(sKey) {
			activeJobs = append(activeJobs, j)
		} else if w.oversized.IsSessionWaitingAtEOF(sKey) {
			if w.eofSessionChangedOnDiskLocked(ctx, sKey) {
				wokenEOFJobs = append(wokenEOFJobs, j)
			}
		} else {
			ordinaryJobs = append(ordinaryJobs, j)
		}
	}
	w.mu.Unlock()

	selected := make([]store.Job, 0, limit)
	// First take at most limit-1 active oversized jobs, guaranteeing >= 1 slot for ordinary sessions!
	activeTaken := 0
	for _, j := range activeJobs {
		if activeTaken >= activeCap {
			break
		}
		selected = append(selected, j)
		activeTaken++
	}
	for _, j := range ordinaryJobs {
		if len(selected) >= limit {
			break
		}
		selected = append(selected, j)
	}
	for _, j := range wokenEOFJobs {
		if len(selected) >= limit {
			break
		}
		selected = append(selected, j)
	}
	// If slots remain (no ordinary/woken jobs waiting), utilize remaining active oversized jobs.
	for i := activeTaken; i < len(activeJobs) && len(selected) < limit; i++ {
		selected = append(selected, activeJobs[i])
	}

	maxRunMiB := int64(w.deps.Policy.MaxBodyImportMiBPerRun)
	if maxRunMiB <= 0 {
		maxRunMiB = DefaultMaxBodyImportMiBPerRun
	}
	maxRunBytes := maxRunMiB * 1024 * 1024

	processed := 0
	var runBytes int64
	for _, job := range selected {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		if runBytes >= maxRunBytes {
			break
		}
		consumed, didWork, err := w.processOneJob(ctx, job, maxRunBytes-runBytes, activeCap)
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
	kind  ImportRangeKind
	start int64
	end   int64
}

func (w *ImportWorker) processOneJob(
	ctx context.Context,
	job store.Job,
	remainingRunBytes int64,
	activeOversizedCap int,
) (consumedBytes int, didWork bool, retErr error) {
	sourceKey := sourceKeyFromImportJob(job)

	// Load session, current watermark, and previous revision.
	var (
		sess    *store.Session
		wm      *store.SourceWatermark
		prevRev *string
	)
	if err := w.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		sess, err = loadSessionByKey(rx.Conn(), sourceKey)
		if err != nil || sess == nil {
			return err
		}
		wm, err = loadWatermarkForSession(rx.Conn(), *sess)
		if err != nil {
			return err
		}
		instID := derefStr(sess.SourceInstanceID)
		if instID == "" {
			instID = sess.SourceKey
		}
		prevRev, err = loadPreviousWatermarkRevision(rx.Conn(), instID, sess.SourceRevision)
		return err
	}); err != nil {
		return 0, false, err
	}
	if sess == nil || sess.SourceMissing {
		_ = w.failJobTerminal(ctx, job, sourceKey, nil, "", "source_missing")
		return 0, true, nil
	}

	meta := decodeSessionMetadata(sess.MetadataJSON)
	hostAdapter := w.deps.adapterForFormat(sess.SourceFormat)
	if hostAdapter == nil {
		_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateFailed, "unsupported_format")
		return 0, true, nil
	}

	// Enforce read authorization before reading any transcript bytes.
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

	// Verify file didn't shrink/rotate beneath us.
	cand := adapter.SessionCandidate{
		RelPath:        sess.SourcePath,
		FileID:         *fileID,
		Fingerprint:    sessionSourceFingerprint(*fileID),
		SourceRevision: sessionSourceRevision(*fileID),
	}
	ReconcileSourceRevision(*sess, &cand)
	if cand.SourceRevision != sess.SourceRevision {
		_ = w.markSourceReplaced(ctx, job, *sess, meta, *fileID)
		return 0, true, nil
	}

	// Determine pending byte ranges (Whole or legacy half-fenced Prefix + Suffix).
	ranges := pendingImportRanges(*sess, meta, wm, fileID.Size)
	if len(ranges) == 0 {
		_ = w.completeSessionEmptyRange(ctx, job, *sess, meta, *fileID)
		return 0, true, nil
	}
	chosen := w.chooseImportRange(sourceKey, ranges)
	scanKey := OversizedScanKey{SessionKey: sourceKey, RangeKind: chosen.kind}
	offset := chosen.start

	// Fast skip if parked at EOF with identical identity.
	w.mu.Lock()
	waitingEOF := w.oversized.IsWaitingAtEOF(scanKey, *sess, *fileID, offset, chosen.end)
	w.mu.Unlock()
	if waitingEOF {
		return 0, false, nil
	}

	reader, err := root.OpenRangeReader(ctx, sess.SourcePath, *fileID)
	if err != nil {
		return 0, false, mapConfinedErr(err)
	}
	defer reader.Close()

	// O(1) in-place rewrite guard (import.rs:782-793):
	// Every previously committed JSONL line ended with '\n', so a non-'\n' byte
	// at offset-1 proves an in-place rewrite shifted byte offsets -> SourceReplaced!
	if offset > 0 {
		boundary, _, err := reader.ReadRange(ctx, offset-1, 1)
		if err != nil {
			return 0, false, mapConfinedErr(err)
		}
		if len(boundary) != 1 || boundary[0] != '\n' {
			_ = w.markSourceReplaced(ctx, job, *sess, meta, *fileID)
			return 0, true, nil
		}
	}

	// Revalidate any resumed oversized scan via its 64-byte tail_anchor!
	resumedState, resumedKind, err := w.revalidateResumedOversized(ctx, scanKey, *sess, reader, *fileID, offset, chosen.end)
	if err != nil {
		if errors.Is(err, ErrChanged) {
			_ = w.markSourceReplaced(ctx, job, *sess, meta, *fileID)
			return 0, true, nil
		}
		return 0, false, err
	}
	if resumedKind == ResumedWaitingAtEOF {
		return 0, false, nil
	}

	// Load optional Pi `/fork` prefix dedup state.
	w.mu.Lock()
	forkState := LoadPiForkPrefixState(ctx, w.deps, hostAdapter, *sess, meta, root, rootDir, sess.SourcePath, reader, *fileID, scanKey, offset, w.piForkCache)
	w.mu.Unlock()

	// Checkpoint budgets (strictly <= 200 rows/tx per Step 0 finding #451!).
	maxBytes := w.CheckpointMaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultImportCheckpointBytes
	}
	if remainingRunBytes > 0 && remainingRunBytes < int64(maxBytes) {
		maxBytes = int(remainingRunBytes)
	}
	maxItems := w.CheckpointMaxItems
	if maxItems <= 0 {
		maxItems = ImportBatchMaxRows
	}
	if maxItems > ImportBatchMaxRows {
		maxItems = ImportBatchMaxRows
	}
	maxWall := w.CheckpointMaxWall
	if maxWall <= 0 {
		maxWall = DefaultImportCheckpointWall
	}
	deadline := time.Now().Add(maxWall)

	// Scan lines into an ExternalBatch.
	scanRes, err := w.scanCheckpoint(
		ctx,
		hostAdapter,
		*sess,
		reader,
		*fileID,
		chosen,
		resumedState,
		forkState,
		maxBytes,
		maxItems,
		deadline,
	)
	if err != nil {
		if errors.Is(err, ErrChanged) {
			_ = w.markSourceReplaced(ctx, job, *sess, meta, *fileID)
			return scanRes.consumed, true, nil
		}
		if errors.Is(err, ErrUnsupported) {
			w.clearSessionCaches(sourceKey)
			_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateFailed, "unsupported_record")
			return scanRes.consumed, true, nil
		}
		return scanRes.consumed, false, err
	}

	// Update OversizedScanTracker state before committing.
	w.mu.Lock()
	if scanRes.pausedOversized != nil {
		capSlots := activeOversizedCap
		if capSlots < 1 {
			capSlots = 1
		}
		w.oversized.SaveActive(scanKey, *scanRes.pausedOversized, capSlots)
	} else if scanRes.eofOversized != nil {
		w.oversized.SaveEOF(scanKey, *scanRes.eofOversized)
	} else {
		w.oversized.Remove(scanKey)
	}
	w.mu.Unlock()

	if len(scanRes.records) == 0 {
		// No complete lines committed this turn (e.g. paused mid-oversized scan or trailing incomplete line at EOF).
		// Keep job queued for next checkpoint if paused; keep queued (skipped by HasRunnableJob) if waiting_eof.
		if scanRes.eofOversized != nil {
			return scanRes.consumed, false, nil
		}
		return scanRes.consumed, scanRes.consumed > 0, nil
	}

	instID := derefStr(sess.SourceInstanceID)
	if instID == "" {
		instID = sess.SourceKey
	}
	revMode := "append"
	if wm == nil && prevRev != nil {
		revMode = "replacement"
	}
	var originFence *int64
	if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil && *meta.ProspectiveOrigin.RecordStart > 0 {
		f := *meta.ProspectiveOrigin.RecordStart
		originFence = &f
	}

	batch := ingest.ExternalBatch{
		SourceInstanceID: instID,
		SourceRevision:   sess.SourceRevision,
		PreviousRevision: prevRev,
		RevisionMode:     revMode,
		OriginFence:      originFence,
		RepositoryID:     sess.ResolvedRepositoryID,
		WorktreeID:       sess.ResolvedWorktreeID,
		Records:          scanRes.records,
	}

	// Revalidate file & root right before committing.
	if err := reader.Revalidate(ctx); err != nil {
		if errors.Is(err, security.ErrChanged) {
			_ = w.markSourceReplaced(ctx, job, *sess, meta, *fileID)
			return scanRes.consumed, true, nil
		}
		return scanRes.consumed, false, mapConfinedErr(err)
	}

	// Single atomic SQLite write transaction: source_records + search_docs + work_bindings +
	// source_watermarks + sessions.body_state + jobs.state!
	var committedWM store.SourceWatermark
	err = w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		adv, err := w.deps.Ingest.CommitExternalBatch(ctx, tx, batch)
		if err != nil {
			return err
		}
		committedWM = adv.Watermark

		nextRanges := pendingImportRanges(*sess, meta, &committedWM, fileID.Size)
		allComplete := len(nextRanges) == 0 && scanRes.pausedOversized == nil && scanRes.eofOversized == nil

		sess.FileSize = fileID.Size
		sess.FileMtimeUS = identityMtimeUS(*fileID)
		sess.SourceFingerprint = cand.Fingerprint
		sess.UpdatedAtUS = store.ComputeSessionUpdatedAtUS(sess.StartedAtUS, sess.EndedAtUS, sess.FileMtimeUS)
		sess.Revision++

		if allComplete {
			sess.BodyState = BodyStateImported
			meta.BodyStateReason = "completed"
			job.State = "succeeded"
			job.LeaseUntilUS = nil
			term := fmt.Sprintf(`{"outcome":"succeeded","reason":"completed","result_ref":%q}`, job.IdempotencyKey)
			job.TerminalJSON = &term
		} else {
			sess.BodyState = BodyStatePartial
			meta.BodyStateReason = "budget_exhausted"
			job.State = "queued"
			job.LeaseUntilUS = nil
		}
		job.TargetWatermark = committedWM.SourceSequence
		job.UpdatedSeq = tx.Seq()
		sess.MetadataJSON = encodeSessionMetadata(meta)
		sess.UpdatedSeq = tx.Seq()

		if err := tx.UpsertSession(*sess); err != nil {
			return err
		}
		return tx.UpsertJob(job)
	})
	if err != nil {
		if ingest.IsPurgeError(err) {
			w.clearSessionCaches(sourceKey)
			_ = w.failJobTerminal(ctx, job, sourceKey, sess, BodyStateBlockedUnapproved, "repository_purged")
			return scanRes.consumed, true, nil
		}
		return scanRes.consumed, false, err
	}

	// Record Pi fork prefix progress after durable commit.
	if forkState != nil {
		confirmedEnd := committedWM.SourceSequence
		if chosen.kind == RangeHistoricalPrefix && committedWM.EarlierThroughByte != nil {
			confirmedEnd = *committedWM.EarlierThroughByte
		}
		verified := forkState.VerifiedUntil
		w.mu.Lock()
		w.piForkCache.RecordProgress(scanKey, confirmedEnd, &verified, forkState.ExitedAt, w.deps.now())
		w.mu.Unlock()
	}

	// Alternate half-fenced range turns for fairness.
	w.advanceRangeTurn(sourceKey, chosen.kind, ranges)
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
	pausedOversized *OversizedScanState
	eofOversized    *OversizedScanState
}

func (w *ImportWorker) scanCheckpoint(
	ctx context.Context,
	hostAdapter adapter.HostAdapter,
	sess store.Session,
	reader *security.ConfinedRangeReader,
	id security.FileIdentity,
	rng importByteRange,
	resumed *OversizedScanState,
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

	pushRecord := func(raw []byte, start, end int64, cls adapter.ClassifiedRecord, toolCallID, toolName string) {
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
		rec := ingest.ExternalRecord{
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
			ToolCallID:        toolCallID,
			ToolName:          toolName,
			ToolNamespace:     sess.SessionID,
		}
		res.records = append(res.records, rec)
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
		}, "", "")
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
			}, "", "")
			*sp = spanAccum{}
		}
		return len(res.records) >= maxItems
	}

	// Step 1: Resume an in-progress oversized scan if present!
	if resumed != nil {
		if forkState != nil && forkState.InPrefix {
			if forkState.ExitedAt == nil {
				v := resumed.LineStart
				forkState.ExitedAt = &v
			}
			forkState.InPrefix = false
		}
		scanOut, err := ScanOversizedLineEnd(
			ctx,
			reader,
			resumed.LineStart,
			resumed.ScannedBytes,
			resumed.NextCursor,
			rng.end,
			oversizedCap,
			resumed.TailAnchor,
			&res.consumed,
			maxBytes,
			deadline,
			time.Now,
		)
		if err != nil {
			return res, err
		}
		switch scanOut.Outcome {
		case OversizedFound:
			pushGap(resumed.LineStart, scanOut.LineEnd, "oversized_record", adapter.UnsupportedOversized)
			pending = scanOut.Leftover
			pendingStart = scanOut.LineEnd
			cursor = scanOut.NextCursor
		case OversizedPaused:
			res.pausedOversized = &OversizedScanState{
				SourceInstanceID: derefStr(sess.SourceInstanceID),
				SourceRevision:   sess.SourceRevision,
				Identity:         id,
				LineStart:        resumed.LineStart,
				NextCursor:       scanOut.NextCursor,
				ScannedBytes:     scanOut.ScannedBytes,
				TailAnchor:       scanOut.TailAnchor,
				TouchedAt:        w.deps.now(),
				IsOversized:      true,
			}
			return res, nil
		case OversizedIncompleteAtEOF:
			res.eofOversized = &OversizedScanState{
				SourceInstanceID: derefStr(sess.SourceInstanceID),
				SourceRevision:   sess.SourceRevision,
				Identity:         id,
				LineStart:        resumed.LineStart,
				NextCursor:       scanOut.NextCursor,
				ScannedBytes:     scanOut.ScannedBytes,
				TailAnchor:       scanOut.TailAnchor,
				TouchedAt:        w.deps.now(),
				IsOversized:      true,
			}
			return res, nil
		}
	}

	// Step 2: Stream lines within checkpoint budget.
	for res.pausedOversized == nil && res.eofOversized == nil && len(res.records) < maxItems &&
		((res.consumed < maxBytes && cursor < rng.end) || bytes.IndexByte(pending, '\n') >= 0) {

		if !time.Now().Before(deadline) {
			break
		}

		if bytes.IndexByte(pending, '\n') < 0 {
			remBudget := maxBytes - res.consumed
			if remBudget <= 0 || cursor >= rng.end {
				break
			}
			want := ChunkReadBytes
			if remBudget < want {
				want = remBudget
			}
			if remFile := rng.end - cursor; remFile < int64(want) {
				want = int(remFile)
			}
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
			lineLen := nl

			if lineLen > MaxRecordBytes {
				if oversizedCap > 0 && int64(lineLen+1) > oversizedCap {
					return res, ErrUnsupported
				}
				if forkState != nil && forkState.InPrefix {
					if forkState.ExitedAt == nil {
						v := lineStart
						forkState.ExitedAt = &v
					}
					forkState.InPrefix = false
				}
				if flushSpan(&skippedForkSpan, "fork_prefix_dedup") || flushSpan(&noiseSpan, "indexed_noise_span") {
					break
				}
				pushGap(lineStart, lineEnd, "oversized_record", adapter.UnsupportedOversized)
				used += nl + 1
				continue
			}

			line := pending[used : used+nl]

			// Pi `/fork` prefix dedup (skipping entries already imported in parent).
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
				forkState.InPrefix = false
				if forkState.ExitedAt == nil {
					v := lineStart
					forkState.ExitedAt = &v
				}
				if flushSpan(&skippedForkSpan, "fork_prefix_dedup") {
					break
				}
			}

			cls, clsErr := hostAdapter.ClassifyRecord(line)
			if clsErr != nil {
				if allowCorruptGaps && lineStart > 0 {
					if flushSpan(&noiseSpan, "indexed_noise_span") {
						break
					}
					pushGap(lineStart, lineEnd, "corrupt_record", adapter.UnsupportedUnknownRecordType)
					used += nl + 1
					continue
				}
				return res, ErrUnsupported
			}

			if cls.CorruptGap && allowCorruptGaps && lineStart > 0 {
				if flushSpan(&noiseSpan, "indexed_noise_span") {
					break
				}
				pushGap(lineStart, lineEnd, "corrupt_record", adapter.UnsupportedUnknownRecordType)
				used += nl + 1
				continue
			}

			if isCoalesceableSessionNoise(sess.SourceFormat, cls) {
				noiseSpan.extend(lineStart, lineEnd)
				used += nl + 1
				continue
			}

			if flushSpan(&noiseSpan, "indexed_noise_span") {
				break
			}
			toolCallID, toolName := extractToolPairingMetadata(line, cls)
			pushRecord(line, lineStart, lineEnd, cls, toolCallID, toolName)
			if lineStart == 0 && forkState != nil && forkState.InPrefix {
				if lineEnd > forkState.VerifiedUntil {
					forkState.VerifiedUntil = lineEnd
				}
			}
			used += nl + 1
		}

		if used > 0 {
			pending = pending[used:]
			pendingStart += int64(used)
		}

		// Detect oversized trailing buffer (> 64 KiB without a newline).
		if len(pending) > MaxRecordBytes && bytes.IndexByte(pending, '\n') < 0 {
			if forkState != nil && forkState.InPrefix {
				if forkState.ExitedAt == nil {
					v := pendingStart
					forkState.ExitedAt = &v
				}
				forkState.InPrefix = false
			}
			if flushSpan(&skippedForkSpan, "fork_prefix_dedup") || flushSpan(&noiseSpan, "indexed_noise_span") {
				break
			}
			if len(res.records) > 0 {
				// Commit already-accumulated records first; next checkpoint resumes at pendingStart.
				break
			}
			anchor := TailAnchorSlice(pending)
			scanOut, err := ScanOversizedLineEnd(
				ctx,
				reader,
				pendingStart,
				int64(len(pending)),
				cursor,
				rng.end,
				oversizedCap,
				anchor,
				&res.consumed,
				maxBytes,
				deadline,
				w.deps.now,
			)
			if err != nil {
				return res, err
			}
			switch scanOut.Outcome {
			case OversizedFound:
				pushGap(pendingStart, scanOut.LineEnd, "oversized_record", adapter.UnsupportedOversized)
				pending = scanOut.Leftover
				pendingStart = scanOut.LineEnd
				cursor = scanOut.NextCursor
			case OversizedPaused:
				res.pausedOversized = &OversizedScanState{
					SourceInstanceID: derefStr(sess.SourceInstanceID),
					SourceRevision:   sess.SourceRevision,
					Identity:         id,
					LineStart:        pendingStart,
					NextCursor:       scanOut.NextCursor,
					ScannedBytes:     scanOut.ScannedBytes,
					TailAnchor:       scanOut.TailAnchor,
					TouchedAt:        w.deps.now(),
					IsOversized:      true,
				}
			case OversizedIncompleteAtEOF:
				res.eofOversized = &OversizedScanState{
					SourceInstanceID: derefStr(sess.SourceInstanceID),
					SourceRevision:   sess.SourceRevision,
					Identity:         id,
					LineStart:        pendingStart,
					NextCursor:       scanOut.NextCursor,
					ScannedBytes:     scanOut.ScannedBytes,
					TailAnchor:       scanOut.TailAnchor,
					TouchedAt:        w.deps.now(),
					IsOversized:      true,
				}
			}
		} else if len(pending) > 0 && cursor == rng.end && bytes.IndexByte(pending, '\n') < 0 {
			// Ordinary incomplete trailing line at EOF (<= 64 KiB): park in waiting_eof
			// only if we didn't emit any complete records in this turn.
			if len(res.records) == 0 && !skippedForkSpan.active && !noiseSpan.active {
				res.eofOversized = &OversizedScanState{
					SourceInstanceID: derefStr(sess.SourceInstanceID),
					SourceRevision:   sess.SourceRevision,
					Identity:         id,
					LineStart:        pendingStart,
					NextCursor:       cursor,
					ScannedBytes:     int64(len(pending)),
					TailAnchor:       TailAnchorSlice(pending),
					TouchedAt:        w.deps.now(),
					IsOversized:      false,
				}
			}
			break
		}
	}

	// Flush any remaining coalesced spans if batch still has room.
	if len(res.records) < maxItems {
		_ = flushSpan(&skippedForkSpan, "fork_prefix_dedup")
	}
	if len(res.records) < maxItems {
		_ = flushSpan(&noiseSpan, "indexed_noise_span")
	}
	return res, nil
}

// isCoalesceableSessionNoise matches Rust classify.rs:949-959 exactly:
//   - AGY surface-eligible records (tool calls / GENERIC outputs) are NEVER coalesced!
//   - Otherwise, non-unsupported StateProbe | Intent | Result coalesce into indexed_noise_span.
func isCoalesceableSessionNoise(sourceFormat string, cls adapter.ClassifiedRecord) bool {
	if sourceFormat == "agy_transcript_jsonl_v1" && cls.SurfaceEligible {
		return false
	}
	if cls.Unsupported {
		return false
	}
	switch cls.Role {
	case model.ObservationRoleStateProbe, model.ObservationRoleIntent, model.ObservationRoleResult:
		return true
	default:
		return false
	}
}

// extractToolPairingMetadata extracts optional (toolCallID, toolName) for
// Intent/Result records so ingest populates work_bindings accurately.
func extractToolPairingMetadata(line []byte, cls adapter.ClassifiedRecord) (string, string) {
	if cls.Role != model.ObservationRoleIntent && cls.Role != model.ObservationRoleResult {
		return "", ""
	}
	var obj struct {
		CallID    string `json:"call_id"`
		ToolUseID string `json:"tool_use_id"`
		Name      string `json:"name"`
		ToolName  string `json:"tool_name"`
		Payload   *struct {
			CallID string `json:"call_id"`
			Name   string `json:"name"`
		} `json:"payload"`
		ToolCalls []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(line, &obj); err != nil {
		return "", ""
	}
	id := obj.CallID
	if id == "" {
		id = obj.ToolUseID
	}
	name := obj.ToolName
	if name == "" {
		name = obj.Name
	}
	if obj.Payload != nil {
		if id == "" {
			id = obj.Payload.CallID
		}
		if name == "" {
			name = obj.Payload.Name
		}
	}
	if id == "" && len(obj.ToolCalls) == 1 {
		id = obj.ToolCalls[0].ID
		if name == "" {
			name = obj.ToolCalls[0].Name
		}
	}
	return id, name
}

func (w *ImportWorker) revalidateResumedOversized(
	ctx context.Context,
	scanKey OversizedScanKey,
	sess store.Session,
	reader *security.ConfinedRangeReader,
	id security.FileIdentity,
	offset int64,
	rangeEnd int64,
) (*OversizedScanState, ResumedOversizedKind, error) {
	w.mu.Lock()
	state, fromEOF, found := w.oversized.LookupMatchingCandidate(scanKey, sess, offset, rangeEnd)
	w.mu.Unlock()
	if !found {
		return nil, ResumedNone, nil
	}

	if !state.Identity.SameStamp(id) {
		if !state.Identity.SameFile(id) || id.Size < state.NextCursor {
			w.mu.Lock()
			w.oversized.RemoveFrom(scanKey, fromEOF)
			w.mu.Unlock()
			return nil, ResumedNone, nil
		}
		// 64-byte tail_anchor check: catches in-place prefix rewrite on grown same-inode files!
		if err := VerifyTailAnchor(ctx, reader, state); err != nil {
			return nil, ResumedNone, err
		}
		state.Identity = id
		state.TouchedAt = w.deps.now()
		if fromEOF && state.NextCursor == rangeEnd {
			w.mu.Lock()
			w.oversized.SaveEOF(scanKey, state)
			w.mu.Unlock()
			return nil, ResumedWaitingAtEOF, nil
		}
	}
	return &state, ResumedActive, nil
}

func (w *ImportWorker) markSourceReplaced(
	ctx context.Context,
	job store.Job,
	sess store.Session,
	meta SessionMetadataBlob,
	id security.FileIdentity,
) error {
	w.clearSessionCaches(sess.SourceKey)
	fp := sessionSourceFingerprint(id)
	sess.BodyState = BodyStateSourceReplaced
	sess.SourceFingerprint = fp
	sess.SourceRevision = fp
	sess.FileSize = id.Size
	sess.FileMtimeUS = identityMtimeUS(id)
	sess.Revision++
	meta.BodyStateReason = "source_replaced"
	sess.MetadataJSON = encodeSessionMetadata(meta)

	term := fmt.Sprintf(`{"outcome":"failed","reason":"source_replaced","result_ref":%q}`, job.IdempotencyKey)
	job.State = "failed"
	job.LeaseUntilUS = nil
	job.TerminalJSON = &term

	return w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		sess.UpdatedSeq = tx.Seq()
		job.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(sess); err != nil {
			return err
		}
		return tx.UpsertJob(job)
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
	term := fmt.Sprintf(`{"outcome":"failed","reason":%q,"result_ref":%q}`, reason, job.IdempotencyKey)
	job.State = "failed"
	job.LeaseUntilUS = nil
	job.TerminalJSON = &term
	return w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if sess != nil && bodyState != "" {
			meta := decodeSessionMetadata(sess.MetadataJSON)
			meta.BodyStateReason = reason
			sess.BodyState = bodyState
			sess.Revision++
			sess.MetadataJSON = encodeSessionMetadata(meta)
			sess.UpdatedSeq = tx.Seq()
			if err := tx.UpsertSession(*sess); err != nil {
				return err
			}
		}
		job.UpdatedSeq = tx.Seq()
		return tx.UpsertJob(job)
	})
}

func (w *ImportWorker) completeSessionEmptyRange(
	ctx context.Context,
	job store.Job,
	sess store.Session,
	meta SessionMetadataBlob,
	id security.FileIdentity,
) error {
	sess.BodyState = BodyStateImported
	sess.FileSize = id.Size
	sess.FileMtimeUS = identityMtimeUS(id)
	sess.Revision++
	meta.BodyStateReason = "completed"
	sess.MetadataJSON = encodeSessionMetadata(meta)

	term := fmt.Sprintf(`{"outcome":"succeeded","reason":"completed","result_ref":%q}`, job.IdempotencyKey)
	job.State = "succeeded"
	job.LeaseUntilUS = nil
	job.TerminalJSON = &term

	return w.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		sess.UpdatedSeq = tx.Seq()
		job.UpdatedSeq = tx.Seq()
		if err := tx.UpsertSession(sess); err != nil {
			return err
		}
		return tx.UpsertJob(job)
	})
}

func (w *ImportWorker) clearSessionCaches(sourceKey string) {
	w.mu.Lock()
	w.oversized.ClearSession(sourceKey)
	w.piForkCache.ClearSession(sourceKey)
	delete(w.nextRangeKind, sourceKey)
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

func pendingImportRanges(sess store.Session, meta SessionMetadataBlob, wm *store.SourceWatermark, fileSize int64) []importByteRange {
	var out []importByteRange
	if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil && *meta.ProspectiveOrigin.RecordStart > 0 {
		fence := *meta.ProspectiveOrigin.RecordStart
		prefixEnd := durablePrefixEnd(wm, fence)
		suffixEnd := durableWatermarkEnd(wm, meta)
		if suffixEnd < fileSize {
			out = append(out, importByteRange{kind: RangeProspectiveSuffix, start: suffixEnd, end: fileSize})
		}
		if prefixEnd < fence && fence <= fileSize {
			out = append(out, importByteRange{kind: RangeHistoricalPrefix, start: prefixEnd, end: fence})
		}
		return out
	}
	start := int64(0)
	if wm != nil {
		start = wm.SourceSequence
	}
	if start < fileSize {
		out = append(out, importByteRange{kind: RangeWhole, start: start, end: fileSize})
	}
	return out
}

func (w *ImportWorker) chooseImportRange(sourceKey string, ranges []importByteRange) importByteRange {
	if len(ranges) == 1 {
		return ranges[0]
	}
	w.mu.Lock()
	preferred, ok := w.nextRangeKind[sourceKey]
	w.mu.Unlock()
	if ok {
		for _, r := range ranges {
			if r.kind == preferred {
				return r
			}
		}
	}
	return ranges[0]
}

func (w *ImportWorker) advanceRangeTurn(sourceKey string, used ImportRangeKind, ranges []importByteRange) {
	if len(ranges) <= 1 {
		return
	}
	w.mu.Lock()
	if used == RangeProspectiveSuffix {
		w.nextRangeKind[sourceKey] = RangeHistoricalPrefix
	} else {
		w.nextRangeKind[sourceKey] = RangeProspectiveSuffix
	}
	w.mu.Unlock()
}
