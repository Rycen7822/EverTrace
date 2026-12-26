package importer

import (
	"bytes"
	"context"
	"time"

	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/storage/store"
)

func IsActiveProspectiveSession(
	sess store.Session,
	meta SessionMetadataBlob,
	readyKinds map[adapter.HostKind]bool,
) bool {
	if sess.SourceMissing {
		return false
	}
	kind, ok := hostKindForFormat(sess.SourceFormat)
	if !ok || !readyKinds[kind] {
		return false
	}
	if sess.WorkspaceResolutionKind == WorkspaceResolutionUnavailable {
		return false
	}
	if sess.AccessDecision != nil && *sess.AccessDecision == AccessDecisionRevoked {
		return false
	}
	if meta.ProspectiveOrigin == nil || meta.ProspectiveOrigin.Closed {
		return false
	}
	switch sess.BodyState {
	case BodyStateQueued,
		BodyStateImporting,
		BodyStateNotImported,
		BodyStateImported,
		BodyStatePartial,
		BodyStateFailed,
		BodyStateSourceReplaced:
		return true
	default:
		return false
	}
}

type newlineProbeEntry struct {
	sourceInstanceID string
	sourceRevision   string
	dev              uint64
	ino              uint64
	start            int64
	scannedTo        int64
	touchedAt        time.Time
}

type NewlineProbeCache struct {
	maxEntries int
	entries    map[string]newlineProbeEntry
}

func NewNewlineProbeCache(maxEntries int) *NewlineProbeCache {
	if maxEntries <= 0 {
		maxEntries = MaxLiveTailProbes
	}
	return &NewlineProbeCache{
		maxEntries: maxEntries,
		entries:    make(map[string]newlineProbeEntry, maxEntries),
	}
}

func (c *NewlineProbeCache) Remove(key string) {
	delete(c.entries, key)
}

func (c *NewlineProbeCache) ValidScannedTo(
	key string,
	sourceInstanceID string,
	sourceRevision string,
	id security.FileIdentity,
	start int64,
) (int64, bool) {
	ent, ok := c.entries[key]
	if !ok {
		return 0, false
	}
	if ent.sourceInstanceID == sourceInstanceID &&
		ent.sourceRevision == sourceRevision &&
		ent.dev == id.Dev &&
		ent.ino == id.Ino &&
		ent.start == start &&
		id.Size >= ent.scannedTo &&
		ent.scannedTo >= start {
		return ent.scannedTo, true
	}
	delete(c.entries, key)
	return 0, false
}

func (c *NewlineProbeCache) Save(
	key string,
	sourceInstanceID string,
	sourceRevision string,
	id security.FileIdentity,
	start int64,
	scannedTo int64,
	now time.Time,
) {
	evictOldestIfFull(c.entries, c.maxEntries, key, func(v newlineProbeEntry) time.Time {
		return v.touchedAt
	})
	c.entries[key] = newlineProbeEntry{
		sourceInstanceID: sourceInstanceID,
		sourceRevision:   sourceRevision,
		dev:              id.Dev,
		ino:              id.Ino,
		start:            start,
		scannedTo:        scannedTo,
		touchedAt:        now,
	}
}

func HasCompleteAppendedRecord(
	ctx context.Context,
	root *security.ConfinedRoot,
	relPath string,
	id security.FileIdentity,
	sess store.Session,
	meta SessionMetadataBlob,
	wm *store.SourceWatermark,
	tailScanCap int64,
	cache *NewlineProbeCache,
	now time.Time,
) (bool, error) {
	if meta.ProspectiveOrigin != nil && meta.ProspectiveOrigin.RecordStart != nil {
		fence := *meta.ProspectiveOrigin.RecordStart
		if fence > 0 && durablePrefixEnd(wm, fence) < fence {
			return true, nil
		}
	}

	durableEnd := durableWatermarkEnd(wm, meta)
	if id.Size <= durableEnd {
		return false, nil
	}

	instID := derefStr(sess.SourceInstanceID)
	if instID == "" {
		instID = sess.SourceKey
	}
	scanStart := durableEnd
	if cache != nil {
		if cached, ok := cache.ValidScannedTo(sess.SourceKey, instID, sess.SourceRevision, id, durableEnd); ok {
			if cached >= id.Size {
				return false, nil
			}
			scanStart = cached
		}
	}

	limitEnd := id.Size
	if tailScanCap > 0 {
		capEnd := durableEnd + tailScanCap
		if capEnd < limitEnd {
			limitEnd = capEnd
		}
	}
	if scanStart >= limitEnd {
		return false, nil
	}

	reader, err := root.OpenRangeReader(ctx, relPath, id)
	if err != nil {
		return false, err
	}
	defer reader.Close()

	cursor := scanStart
	for cursor < limitEnd {
		if ctx != nil && ctx.Err() != nil {
			return false, ctx.Err()
		}
		want := TailScanChunkBytes
		if rem := limitEnd - cursor; rem < int64(want) {
			want = int(rem)
		}
		chunk, eof, err := reader.ReadRange(ctx, cursor, want)
		if err != nil {
			return false, err
		}
		if len(chunk) == 0 {
			if eof {
				break
			}
			return false, ErrChanged
		}
		if bytes.IndexByte(chunk, '\n') >= 0 {
			if err := reader.Revalidate(ctx); err != nil {
				return false, err
			}
			if cache != nil {
				cache.Remove(sess.SourceKey)
			}
			return true, nil
		}
		cursor += int64(len(chunk))
		if eof {
			break
		}
	}

	if err := reader.Revalidate(ctx); err != nil {
		return false, err
	}
	if cache != nil {
		cache.Save(sess.SourceKey, instID, sess.SourceRevision, id, durableEnd, cursor, now)
	}
	return false, nil
}
