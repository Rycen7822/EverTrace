package agy

import (
	"context"
	"errors"
	"strings"

	"evertrace/core/security"
	"evertrace/edge/wire"
	hwagy "evertrace/edge/wire/agy"
	"evertrace/hosts/adapter"
)

var (
	ErrInvalidSessionMetadata = errors.New("agy: invalid session metadata")
	ErrWalkBudgetExceeded     = errors.New("agy: directory walk budget exceeded")
)

// AGY hooks report transcript_full.jsonl while EverTrace imports transcript.jsonl;
// RelPath canonicalizes to transcript.jsonl and WitnessRelPath preserves the hook path.
func (a *Adapter) CanonicalizeTranscript(absPath string) (adapter.TranscriptLocator, error) {
	return CanonicalizeTranscript(absPath)
}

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
	pager := adapter.NewWalkPager(root, budget, 1024)
	defer pager.Close()

	var (
		out           []adapter.WalkEntry
		lastScanned   string
		unavailable   bool
		moreAfterPage bool
	)

	windowAfter := ""
	if idx := strings.IndexByte(after, '/'); idx >= 0 {
		windowAfter = after[:idx]
	}

	for len(out) < limit {
		remaining := pager.Remaining()
		if remaining < 2 {
			if len(out) == 0 && lastScanned == "" {
				return adapter.WalkPageResult{}, ErrWalkBudgetExceeded
			}
			moreAfterPage = true
			break
		}
		windowLimit := min(max(remaining/2, 1), (limit-len(out))+1, 256)

		entries, windowHasMore, err := root.ListDirectoryWindow(
			pager.Context(), "", windowAfter, windowLimit, hwagy.ValidConversationUUID,
		)
		if err != nil {
			return adapter.WalkPageResult{}, err
		}
		pager.Consume(len(entries))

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
			if pager.Remaining() <= 0 {
				moreAfterPage = true
				brokeEarly = true
				break
			}
			pager.Consume(1)

			id, err := root.ProbeRegularFile(pager.Context(), rel)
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
			out = append(out, adapter.WalkEntry{RelPath: rel, FileID: *id})
			lastScanned = rel
			if len(out) == limit {
				if i+1 < len(entries) || windowHasMore {
					moreAfterPage = true
				}
				brokeEarly = true
				break
			}
		}
		if brokeEarly || !windowHasMore || lastWindowName == "" {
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
	ts, ok := wire.RecordSourceTimeField(firstLine, "created_at")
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
		Fingerprint:      adapter.SessionSourceFingerprint(id),
		SourceRevision:   adapter.SessionSourceRevision(id),
		StartedAtUS:      &startedAt,
	}, nil
}
