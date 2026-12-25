package importer

import (
	"bytes"
	"context"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

// IsActiveProspectiveSession matches Rust tail_probe.rs:23-47 + ADR-0001 #1:
// excludes source_missing, BlockedUntrusted, Unavailable workspace, Revoked
// access, closed prospective_origin, and host kinds whose roots are not ready.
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
		// BlockedUntrusted, BlockedUnapproved, BlockedScopeUnresolved are excluded
		// from fast RefreshActive polling (ADR-0001 #1).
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

// NewlineProbeCache bounds repeated tail scans across active poll ticks
// (cap 64 LRU, matching Rust NewlineProbeCache).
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

func (c *NewlineProbeCache) Clear() {
	clear(c.entries)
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
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		var (
			oldestKey string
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

// HasCompleteAppendedRecord checks whether a session has either:
//  1. Unfinished half-fenced historical prefix bytes (start > 0 && prefixEnd < start), OR
//  2. Complete newline-terminated bytes appended after its durable suffix watermark.
//
// Enforces adapter.TailScanCap() (16 MiB+1 for Codex/Pi, 0=unlimited for AGY):
// non-AGY trailing appends exceeding 16 MiB without '\n' return false so the
// catalog updates metadata without prematurely queueing churn (T-28).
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
	// Half-fenced prospective backfill: queue even if no new suffix bytes arrived.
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

	// Enforce per-adapter tail scan cap (16 MiB+1 for Codex/Pi; 0=unlimited for AGY).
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
