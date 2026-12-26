package importer

import (
	"bytes"
	"context"

	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/storage/store"
)

func IsActiveProspectiveSession(
	sess store.Session,
	meta SessionMetadataBlob,
	readyKinds map[adapter.HostKind]bool,
) bool {
	if sess.SourceMissing || sess.WorkspaceResolutionKind == WorkspaceResolutionUnavailable {
		return false
	}
	if kind, ok := hostKindForFormat(sess.SourceFormat); !ok || !readyKinds[kind] {
		return false
	}
	if isSessionRevoked(sess) || meta.ProspectiveOrigin == nil || meta.ProspectiveOrigin.Closed {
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

func hasCompleteAppendedRecord(
	ctx context.Context,
	root *security.ConfinedRoot,
	relPath string,
	id security.FileIdentity,
	wm *store.SourceWatermark,
	tailScanCap int64,
) (bool, error) {
	durableEnd := durableWatermarkEnd(wm)
	if id.Size <= durableEnd {
		return false, nil
	}
	limitEnd := id.Size
	if tailScanCap > 0 && durableEnd+tailScanCap < limitEnd {
		limitEnd = durableEnd + tailScanCap
	}

	reader, err := root.OpenRangeReader(ctx, relPath, id)
	if err != nil {
		return false, err
	}
	defer reader.Close()

	for cursor := durableEnd; cursor < limitEnd; {
		if ctx != nil && ctx.Err() != nil {
			return false, ctx.Err()
		}
		want := int(min(int64(ChunkReadBytes), limitEnd-cursor))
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
			return true, reader.Revalidate(ctx)
		}
		cursor += int64(len(chunk))
		if eof {
			break
		}
	}
	return false, reader.Revalidate(ctx)
}
