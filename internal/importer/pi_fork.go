package importer

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type piForkWatermarkKey struct {
	sourceRevision string
	sourceSequence int64
	earlierFence   int64
	earlierThrough int64
	hasEarlier     bool
}

type piForkCacheEntry struct {
	childSourceInstanceID string
	childSourceRevision   string
	childDev              uint64
	childIno              uint64
	childCwd              string
	parentSession         string
	parentKey             string
	parentRel             string
	parentIdentity        security.FileIdentity
	parentWatermark       piForkWatermarkKey
	parentIDs             map[string]struct{}
	verifiedPrefixEnd     int64
	prefixEndedAt         *int64
	touchedAt             time.Time
}

// PiForkPrefixState holds the active fork-dedup state for one Pi checkpoint scan.
type PiForkPrefixState struct {
	ParentIDs     map[string]struct{}
	InPrefix      bool
	VerifiedUntil int64
	ExitedAt      *int64
}

// PiForkPrefixCache caches parent entry-ID sets for same-directory Pi `/fork`
// sessions (cap 128 LRU, parent scan cap 8 MiB / 16,384 entry IDs), invalidating
// cleanly whenever the parent file grows/changes or loses read authorization.
type PiForkPrefixCache struct {
	entries         map[OversizedScanKey]piForkCacheEntry
	ParentScanCount int // exported for deterministic verification in tests
}

func NewPiForkPrefixCache() *PiForkPrefixCache {
	return &PiForkPrefixCache{
		entries: make(map[OversizedScanKey]piForkCacheEntry),
	}
}

func (c *PiForkPrefixCache) ClearSession(sessionKey string) {
	for k := range c.entries {
		if k.SessionKey == sessionKey {
			delete(c.entries, k)
		}
	}
}

func (c *PiForkPrefixCache) RecordProgress(
	key OversizedScanKey,
	confirmedEnd int64,
	verifiedUntil *int64,
	exitedAt *int64,
	now time.Time,
) {
	ent, ok := c.entries[key]
	if !ok {
		return
	}
	ent.touchedAt = now
	if exitedAt != nil && confirmedEnd >= *exitedAt {
		v := *exitedAt
		ent.prefixEndedAt = &v
		if v > ent.verifiedPrefixEnd {
			ent.verifiedPrefixEnd = v
		}
		ent.parentIDs = nil
		c.entries[key] = ent
		return
	}
	if verifiedUntil != nil {
		committed := *verifiedUntil
		if confirmedEnd < committed {
			committed = confirmedEnd
		}
		if committed > ent.verifiedPrefixEnd {
			ent.verifiedPrefixEnd = committed
		}
	}
	c.entries[key] = ent
}

func (c *PiForkPrefixCache) insert(key OversizedScanKey, ent piForkCacheEntry, now time.Time) {
	ent.touchedAt = now
	if _, exists := c.entries[key]; !exists && len(c.entries) >= MaxPiForkCacheEntries {
		var (
			oldestKey OversizedScanKey
			oldestAt  time.Time
			first     = true
		)
		for k, v := range c.entries {
			if first || v.touchedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.touchedAt
				first = false
			}
		}
		if !first {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = ent
}

// LoadPiForkPrefixState resolves parent entry IDs for a same-directory Pi `/fork`
// session (never triggers on cross-directory Pi subagents).
func LoadPiForkPrefixState(
	ctx context.Context,
	deps *Dependencies,
	piAdapter adapter.SessionAdapter,
	childSess store.Session,
	childMeta SessionMetadataBlob,
	root *security.ConfinedRoot,
	rootPath string,
	childRel string,
	reader *security.ConfinedRangeReader,
	childID security.FileIdentity,
	scanKey OversizedScanKey,
	offset int64,
	cache *PiForkPrefixCache,
) *PiForkPrefixState {
	if cache == nil || piAdapter == nil || piAdapter.Kind() != adapter.HostPi {
		return nil
	}
	if !childMeta.HasParentSession || childMeta.ParentSession == "" || childSess.IsSubagent {
		return nil
	}
	// Same-directory `/fork` guard: parent must live in the exact same directory.
	childDir := filepath.Dir(filepath.Join(rootPath, childRel))
	if filepath.Dir(childMeta.ParentSession) != childDir {
		return nil
	}

	loc, err := piAdapter.CanonicalizeTranscript(childMeta.ParentSession)
	if err != nil || loc.RootDir != rootPath {
		return nil
	}
	parentRel := loc.RelPath
	parentID, err := root.ProbeRegularFile(ctx, parentRel)
	if err != nil || parentID == nil {
		delete(cache.entries, scanKey)
		return nil
	}
	if parentID.SameFile(childID) {
		delete(cache.entries, scanKey)
		return nil
	}

	// Look up parent session & its durable watermark from SQLite.
	var (
		parentSess *store.Session
		parentWM   *store.SourceWatermark
	)
	_ = deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ps, err := rx.GetSessionByPath(piAdapter.SourceFormat(), parentRel)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		parentSess = ps
		parentWM, err = loadWatermarkForSession(rx.Conn(), *ps)
		return err
	})
	if parentSess == nil || parentWM == nil || parentWM.SourceSequence <= 0 {
		delete(cache.entries, scanKey)
		return nil
	}
	parentMeta := decodeSessionMetadata(parentSess.MetadataJSON)
	if !validateParentScopeCompatible(childSess, *parentSess) {
		delete(cache.entries, scanKey)
		return nil
	}
	allowed, err := CheckSessionReadAllowed(ctx, deps.Store, *parentSess, parentMeta, deps.Authority, deps.gitProbe())
	if err != nil || !allowed {
		delete(cache.entries, scanKey)
		return nil
	}

	wmKey := piForkWatermarkKey{
		sourceRevision: parentWM.SourceRevision,
		sourceSequence: parentWM.SourceSequence,
	}
	if parentWM.EarlierFenceByte != nil && parentWM.EarlierThroughByte != nil {
		wmKey.hasEarlier = true
		wmKey.earlierFence = *parentWM.EarlierFenceByte
		wmKey.earlierThrough = *parentWM.EarlierThroughByte
	}

	now := deps.now()
	childInst := derefStr(childSess.SourceInstanceID)
	childCwd := derefStr(childSess.WorkspaceHint)

	// Check cache hit (invalidates automatically when parent file or watermark grows/changes!).
	if ent, ok := cache.entries[scanKey]; ok &&
		ent.childSourceInstanceID == childInst &&
		ent.childSourceRevision == childSess.SourceRevision &&
		ent.childDev == childID.Dev &&
		ent.childIno == childID.Ino &&
		ent.childCwd == childCwd &&
		ent.parentSession == childMeta.ParentSession &&
		ent.parentIdentity.SameStamp(*parentID) &&
		ent.parentWatermark == wmKey {

		if ent.prefixEndedAt != nil && offset >= *ent.prefixEndedAt {
			return nil
		}
		if ent.parentIDs != nil {
			if offset == ent.verifiedPrefixEnd {
				return &PiForkPrefixState{
					ParentIDs:     ent.parentIDs,
					InPrefix:      true,
					VerifiedUntil: offset,
				}
			}
			verifyFrom := ent.verifiedPrefixEnd
			if offset < verifyFrom {
				verifyFrom = 0
			}
			matched, mismatchAt, ok := piChildPrefixMatchesParent(ctx, piAdapter, reader, verifyFrom, offset, ent.parentIDs)
			if !ok {
				return nil
			}
			if matched {
				ent.verifiedPrefixEnd = offset
				cache.insert(scanKey, ent, now)
				return &PiForkPrefixState{
					ParentIDs:     ent.parentIDs,
					InPrefix:      true,
					VerifiedUntil: offset,
				}
			}
			ent.prefixEndedAt = &mismatchAt
			ent.verifiedPrefixEnd = mismatchAt
			ent.parentIDs = nil
			cache.insert(scanKey, ent, now)
			return nil
		}
		return nil
	}

	// Cache miss or invalidated: scan parent's durably imported byte range(s) up to 8 MiB / 16,384 IDs.
	parentRanges := durableParentImportRanges(parentWM, parentID.Size)
	parentIDs, ok := scanPiParentEntryIDs(ctx, piAdapter, root, parentRel, *parentID, parentRanges)
	if !ok || len(parentIDs) == 0 {
		delete(cache.entries, scanKey)
		return nil
	}
	cache.ParentScanCount++

	ent := piForkCacheEntry{
		childSourceInstanceID: childInst,
		childSourceRevision:   childSess.SourceRevision,
		childDev:              childID.Dev,
		childIno:              childID.Ino,
		childCwd:              childCwd,
		parentSession:         childMeta.ParentSession,
		parentKey:             parentSess.SourceKey,
		parentRel:             parentRel,
		parentIdentity:        *parentID,
		parentWatermark:       wmKey,
		parentIDs:             parentIDs,
	}

	if offset > 0 {
		matched, mismatchAt, ok := piChildPrefixMatchesParent(ctx, piAdapter, reader, 0, offset, parentIDs)
		if !ok {
			return nil
		}
		if !matched {
			ent.prefixEndedAt = &mismatchAt
			ent.verifiedPrefixEnd = mismatchAt
			ent.parentIDs = nil
			cache.insert(scanKey, ent, now)
			return nil
		}
		ent.verifiedPrefixEnd = offset
	}

	cache.insert(scanKey, ent, now)
	return &PiForkPrefixState{
		ParentIDs:     parentIDs,
		InPrefix:      true,
		VerifiedUntil: offset,
	}
}

func validateParentScopeCompatible(child, parent store.Session) bool {
	if parent.SourceMissing || parent.MetadataState != MetadataStateIndexed {
		return false
	}
	if parent.AccessDecision != nil && *parent.AccessDecision == AccessDecisionRevoked {
		return false
	}
	if parent.BodyState != BodyStateImported && parent.BodyState != BodyStatePartial {
		return false
	}
	if derefStr(child.ResolvedRepositoryID) != derefStr(parent.ResolvedRepositoryID) {
		return false
	}
	if derefStr(child.ResolvedWorktreeID) != derefStr(parent.ResolvedWorktreeID) {
		return false
	}
	return true
}

type byteRange struct {
	start int64
	end   int64
}

func durableParentImportRanges(wm *store.SourceWatermark, fileSize int64) []byteRange {
	if wm == nil {
		return nil
	}
	var out []byteRange
	if wm.EarlierFenceByte != nil && wm.EarlierThroughByte != nil {
		if *wm.EarlierThroughByte > 0 {
			end := min(*wm.EarlierThroughByte, fileSize)
			if end > 0 {
				out = append(out, byteRange{start: 0, end: end})
			}
		}
		if wm.ConfirmedPrefixDigest != nil && wm.SourceSequence > *wm.EarlierFenceByte {
			start := *wm.EarlierFenceByte
			end := min(wm.SourceSequence, fileSize)
			if end > start {
				out = append(out, byteRange{start: start, end: end})
			}
		}
		return out
	}
	if wm.SourceSequence > 0 {
		end := min(wm.SourceSequence, fileSize)
		if end > 0 {
			out = append(out, byteRange{start: 0, end: end})
		}
	}
	return out
}

func scanPiParentEntryIDs(
	ctx context.Context,
	piAdapter adapter.SessionAdapter,
	root *security.ConfinedRoot,
	relPath string,
	id security.FileIdentity,
	ranges []byteRange,
) (map[string]struct{}, bool) {
	reader, err := root.OpenRangeReader(ctx, relPath, id)
	if err != nil {
		return nil, false
	}
	defer reader.Close()

	ids := make(map[string]struct{})
	var scannedBytes int64
	for _, rng := range ranges {
		cursor := rng.start
		var pending []byte
		pendingStart := cursor
		for cursor < rng.end {
			if scannedBytes >= MaxForkParentScanBytes || len(ids) >= MaxForkParentEntryIDs {
				break
			}
			want := ChunkReadBytes
			if rem := rng.end - cursor; rem < int64(want) {
				want = int(rem)
			}
			if rem := MaxForkParentScanBytes - scannedBytes; rem < int64(want) {
				want = int(rem)
			}
			if want <= 0 {
				break
			}
			chunk, eof, err := reader.ReadRange(ctx, cursor, want)
			if err != nil {
				return nil, false
			}
			scannedBytes += int64(len(chunk))
			pending = append(pending, chunk...)
			cursor += int64(len(chunk))

			used := 0
			for {
				nl := bytes.IndexByte(pending[used:], '\n')
				if nl < 0 {
					break
				}
				lineStart := pendingStart + int64(used)
				line := pending[used : used+nl]
				used += nl + 1
				if lineStart == 0 || len(line) > MaxRecordBytes {
					continue
				}
				if eid, ok := piAdapter.ExtractEntryID(line); ok {
					ids[eid] = struct{}{}
					if len(ids) >= MaxForkParentEntryIDs {
						break
					}
				}
			}
			pending = pending[used:]
			pendingStart += int64(used)
			if eof {
				break
			}
		}
	}
	if err := reader.Revalidate(ctx); err != nil {
		return nil, false
	}
	return ids, true
}

func piChildPrefixMatchesParent(
	ctx context.Context,
	piAdapter adapter.SessionAdapter,
	reader *security.ConfinedRangeReader,
	from int64,
	until int64,
	parentIDs map[string]struct{},
) (matched bool, mismatchAt int64, ok bool) {
	if from >= until {
		return true, 0, true
	}
	cursor := from
	var pending []byte
	pendingStart := cursor
	for cursor < until {
		want := ChunkReadBytes
		if rem := until - cursor; rem < int64(want) {
			want = int(rem)
		}
		chunk, eof, err := reader.ReadRange(ctx, cursor, want)
		if err != nil {
			return false, 0, false
		}
		pending = append(pending, chunk...)
		cursor += int64(len(chunk))
		used := 0
		for {
			nl := bytes.IndexByte(pending[used:], '\n')
			if nl < 0 {
				break
			}
			lineStart := pendingStart + int64(used)
			line := pending[used : used+nl]
			used += nl + 1
			if lineStart == 0 {
				continue
			}
			if len(line) > MaxRecordBytes {
				return false, lineStart, true
			}
			eid, hasID := piAdapter.ExtractEntryID(line)
			if !hasID {
				return false, lineStart, true
			}
			if _, inParent := parentIDs[eid]; !inParent {
				return false, lineStart, true
			}
		}
		pending = pending[used:]
		pendingStart += int64(used)
		if eof {
			break
		}
	}
	if err := reader.Revalidate(ctx); err != nil {
		return false, 0, false
	}
	return true, 0, true
}
