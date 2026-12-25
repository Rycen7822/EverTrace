package agy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"evertrace/internal/adapter"
	hwagy "evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/security"
)

var (
	// ErrInvalidSessionMetadata indicates a transcript path, header, or witness
	// failed AGY layout or strict metadata validation.
	ErrInvalidSessionMetadata = errors.New("agy: invalid session metadata")
	// ErrWalkBudgetExceeded indicates WalkPage exhausted its entry or time budget
	// before making forward progress.
	ErrWalkBudgetExceeded = errors.New("agy: directory walk budget exceeded")
)

// NamespaceWitness captures the validated AGY transcript namespace witness
// frozen from an on-disk transcript file identity.
type NamespaceWitness struct {
	RootSession        string
	Thread             string
	Rollout            string
	TranscriptPath     string
	FilesystemDevice   uint64
	FilesystemInode    uint64
	ObservedFileLength uint64
	MetadataLength     uint64
}

// CanonicalizeTranscript implements adapter.SessionAdapter.
//
// AGY hooks report `transcript_full.jsonl` in `transcriptPath`, while EverTrace
// catalogs and imports the compact sibling `transcript.jsonl`. RelPath is
// ALWAYS canonicalized to `<uuid>/.system_generated/logs/transcript.jsonl`,
// while WitnessRelPath preserves the exact on-disk filename reported by hooks.
func (a *Adapter) CanonicalizeTranscript(absPath string) (adapter.TranscriptLocator, error) {
	return CanonicalizeTranscript(absPath)
}

// CanonicalizeTranscript validates `<app_data_dir>/brain/<uuid>/.system_generated/logs/transcript{,_full}.jsonl`
// and produces both the canonical import relative path and exact witness path.
func CanonicalizeTranscript(absPath string) (adapter.TranscriptLocator, error) {
	brainRoot, canonicalRel, err := hwagy.SessionPath(absPath)
	if err != nil {
		return adapter.TranscriptLocator{}, err
	}
	_, witnessRel, err := hwagy.TranscriptWitnessPath(absPath)
	if err != nil {
		return adapter.TranscriptLocator{}, err
	}
	sessionID, err := hwagy.ConversationIDFromRelative(canonicalRel)
	if err != nil {
		return adapter.TranscriptLocator{}, err
	}
	return adapter.TranscriptLocator{
		RootDir:        brainRoot,
		RelPath:        canonicalRel,
		WitnessRelPath: witnessRel,
		SessionID:      sessionID,
	}, nil
}

// NamespaceFromTranscript builds and validates a NamespaceWitness for an AGY
// native hook call against the exact on-disk transcript file identity.
// Matches evertrace-agy/src/session_import.rs:180-211 (metadata_length = 1,
// requiring observed file_length > 1).
func NamespaceFromTranscript(
	sessionID, agentID, transcriptPath string,
	device, inode, fileLength uint64,
) (NamespaceWitness, error) {
	if transcriptPath == "" || fileLength <= 1 {
		return NamespaceWitness{}, ErrInvalidSessionMetadata
	}
	loc, err := CanonicalizeTranscript(transcriptPath)
	if err != nil {
		return NamespaceWitness{}, ErrInvalidSessionMetadata
	}
	if loc.SessionID != sessionID || (agentID != "" && agentID != loc.SessionID) {
		return NamespaceWitness{}, ErrInvalidSessionMetadata
	}
	return NamespaceWitness{
		RootSession:        sessionID,
		Thread:             loc.SessionID,
		Rollout:            loc.SessionID,
		TranscriptPath:     transcriptPath,
		FilesystemDevice:   device,
		FilesystemInode:    inode,
		ObservedFileLength: fileLength,
		MetadataLength:     1,
	}, nil
}

// SessionSourceFingerprint computes the deterministic SHA-256 fingerprint over
// full kernel stat identity `(dev:ino:size:mtimeSec:mtimeNsec:ctimeSec:ctimeNsec)`.
func SessionSourceFingerprint(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d",
		id.Dev, id.Ino, id.Size,
		id.MtimeSec, id.MtimeNsec,
		id.CtimeSec, id.CtimeNsec,
	)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// SessionSourceRevision computes the deterministic SHA-256 revision key over
// `(dev:ino)`.
func SessionSourceRevision(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d", id.Dev, id.Ino)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// RecordIdentityForRange formats the canonical byte-range record identity used
// for AGY transcript records so append-only step_index rewinds never collide.
func RecordIdentityForRange(start, end int64) string {
	return fmt.Sprintf("bytes:%d-%d", start, end)
}

// WalkPage implements adapter.SessionAdapter for an AGY brain root.
//
// Walks `<brain_root>/<lower_uuid>/.system_generated/logs/transcript.jsonl`
// lexicographically in bounded windows, filtering out non-UUID directories
// (such as `tempmediaStorage` or uppercase UUIDs), tracking cursor progress,
// and surfacing unsupported/symlinked entries via WalkPageResult.Unavailable.
func (a *Adapter) WalkPage(
	root *security.ConfinedRoot,
	rootPath string,
	after string,
	limit int,
	budget adapter.WalkBudget,
) (adapter.WalkPageResult, error) {
	_ = rootPath
	if root == nil {
		return adapter.WalkPageResult{}, ErrInvalidSessionMetadata
	}
	if limit <= 0 {
		limit = 64
	}
	maxEntries := budget.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 1024
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if !budget.Deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, budget.Deadline)
		defer cancel()
	}

	var (
		out           []adapter.WalkEntry
		lastScanned   string
		unavailable   bool
		moreAfterPage bool
		seenEntries   int
	)

	// Each valid UUID directory maps to at most one canonical transcript file
	// `<uuid>/.system_generated/logs/transcript.jsonl`. When `after` carries a
	// slash (either a transcript relPath or `<uuid>/`), that UUID directory is
	// already complete and the next directory window starts strictly after it.
	windowAfter := ""
	if idx := strings.IndexByte(after, '/'); idx >= 0 {
		windowAfter = after[:idx]
	}

	for len(out) < limit {
		remaining := maxEntries - seenEntries
		if remaining < 2 {
			if len(out) == 0 && lastScanned == "" {
				return adapter.WalkPageResult{}, ErrWalkBudgetExceeded
			}
			moreAfterPage = true
			break
		}
		needed := (limit - len(out)) + 1
		windowLimit := remaining / 2
		if windowLimit < 1 {
			windowLimit = 1
		}
		if needed < windowLimit {
			windowLimit = needed
		}
		if windowLimit > 256 {
			windowLimit = 256
		}

		entries, windowHasMore, err := root.ListDirectoryWindow(
			ctx, "", windowAfter, windowLimit, hwagy.ValidConversationUUID,
		)
		if err != nil {
			return adapter.WalkPageResult{}, err
		}
		seenEntries += len(entries)

		var lastWindowName string
		if len(entries) > 0 {
			lastWindowName = entries[len(entries)-1].Name
		}

		brokeEarly := false
		for i, entry := range entries {
			if entry.Type != security.EntryDirectory {
				if entry.Type == security.EntryUnsupported {
					lastScanned = entry.Name + "/"
					unavailable = true
				}
				continue
			}
			rel := entry.Name + "/.system_generated/logs/transcript.jsonl"
			if after != "" && rel <= after {
				continue
			}
			if seenEntries >= maxEntries {
				moreAfterPage = true
				brokeEarly = true
				break
			}
			seenEntries++

			id, err := root.ProbeRegularFile(ctx, rel)
			if err != nil {
				if errors.Is(err, security.ErrUnsupportedType) {
					lastScanned = rel
					unavailable = true
					continue
				}
				return adapter.WalkPageResult{}, err
			}
			if id == nil {
				lastScanned = rel
				continue
			}
			if len(out) == limit {
				moreAfterPage = true
				brokeEarly = true
				break
			}
			out = append(out, adapter.WalkEntry{
				RelPath: rel,
				FileID:  *id,
			})
			lastScanned = rel
			if len(out) == limit {
				if i+1 < len(entries) || windowHasMore {
					moreAfterPage = true
				}
				brokeEarly = true
				break
			}
		}

		if brokeEarly {
			break
		}
		if !windowHasMore || lastWindowName == "" {
			break
		}
		windowAfter = lastWindowName
	}

	if moreAfterPage && lastScanned == "" {
		return adapter.WalkPageResult{}, ErrWalkBudgetExceeded
	}
	nextCursor := lastScanned
	if !moreAfterPage {
		nextCursor = ""
	}
	return adapter.WalkPageResult{
		Entries:     out,
		NextCursor:  nextCursor,
		Exhausted:   !moreAfterPage,
		Unavailable: unavailable,
	}, nil
}

// ReadHeader implements adapter.SessionAdapter for an AGY transcript file.
// Reads the first newline-terminated record (<= 64 KiB) from `relPath`,
// validates strict RFC3339 `created_at`, and builds the canonical
// `SessionCandidate` with `source_instance_id = "session-agy:<uuid>"`.
func (a *Adapter) ReadHeader(
	root *security.ConfinedRoot,
	rootPath string,
	relPath string,
	id security.FileIdentity,
) (adapter.SessionCandidate, error) {
	_ = rootPath
	if root == nil {
		return adapter.SessionCandidate{}, ErrInvalidSessionMetadata
	}
	convID, err := hwagy.ConversationIDFromRelative(relPath)
	if err != nil {
		return adapter.SessionCandidate{}, ErrInvalidSessionMetadata
	}
	remaining := MaxRecordBytes + 1
	firstLine, err := root.ReadFirstRecord(context.Background(), relPath, id, MaxRecordBytes, &remaining)
	if err != nil {
		return adapter.SessionCandidate{}, err
	}
	ts, ok := codex.RecordSourceTimeField(firstLine, "created_at")
	if !ok {
		return adapter.SessionCandidate{}, ErrInvalidSessionMetadata
	}
	startedAt := ts.TimestampUs
	return adapter.SessionCandidate{
		SessionID:        convID,
		SourceInstanceID: "session-agy:" + convID,
		SourceFormat:     SourceFormat,
		LayoutRevision:   SessionLayoutRevision,
		RelPath:          relPath,
		FileID:           id,
		MetadataLength:   1,
		Fingerprint:      SessionSourceFingerprint(id),
		SourceRevision:   SessionSourceRevision(id),
		StartedAtUS:      &startedAt,
	}, nil
}
