package governance

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	// MaxExportSelections is the hard selection cap (1..64 items).
	MaxExportSelections = 64
	// ExportStreamChunkBytes is the 64 KiB streaming download chunk size.
	ExportStreamChunkBytes = 64 * 1024
	// ExportDownloadMaxChunk is the 256 KiB hard cap per ReadExportDownload call.
	ExportDownloadMaxChunk uint32 = 256 * 1024
	// ExportMaxOutputBytes is the 160 MiB hard cap on exported bundle size.
	ExportMaxOutputBytes uint64 = 160 * 1024 * 1024

	expMaxDependencies  = 256
	expMaxMetadataBytes = 8 * 1024 * 1024
	expDefaultDeadline  = 30 * time.Second
)

// ExportFileEntry describes one regular file inside a published export directory.
type ExportFileEntry struct {
	FileName  string `json:"file_name"`
	SizeBytes uint64 `json:"size_bytes"`
}

// ExportDownloadResult is returned by lock-free bounded export reads.
type ExportDownloadResult struct {
	ExportID   string            `json:"export_id"`
	Files      []ExportFileEntry `json:"files"`
	FileName   *string           `json:"file_name"`
	Offset     uint64            `json:"offset"`
	TotalBytes uint64            `json:"total_bytes"`
	Data       []byte            `json:"-"`
	DataBase64 string            `json:"data_base64"`
	HasMore    bool              `json:"has_more"`
}

// WebExportResult wraps a Web-safe HumanExportResult (result.Path MUST be nil)
// together with its sorted downloadable file listing.
type WebExportResult struct {
	Result ipc.HumanExportResult `json:"result"`
	Files  []ExportFileEntry     `json:"files"`
}

// ExportDownloadStream streams an exported file in lock-free 64 KiB chunks after
// completing chunk-0 preflight validation.
type ExportDownloadStream struct {
	svc           *OpsService
	exportID      string
	fileName      string
	mediaType     string
	totalBytes    uint64
	chunk0        []byte
	chunk0Sent    bool
	offset        uint64
	hasMore       bool
	sessionActive func() bool
}

// FileName returns the validated export file name.
func (s *ExportDownloadStream) FileName() string { return s.fileName }

// MediaType returns the HTTP Content-Type for this export file.
func (s *ExportDownloadStream) MediaType() string { return s.mediaType }

// TotalBytes returns the verified total byte length of the export file.
func (s *ExportDownloadStream) TotalBytes() uint64 { return s.totalBytes }

// NextChunk yields the next up-to-64 KiB chunk. The first call returns the
// preflighted chunk-0 buffer without re-reading disk. Before every subsequent
// chunk, sessionActive (when provided) is checked so locked/expired sessions
// abort immediately mid-stream.
func (s *ExportDownloadStream) NextChunk(ctx context.Context) (chunk []byte, done bool, err error) {
	if !s.chunk0Sent {
		s.chunk0Sent = true
		if len(s.chunk0) == 0 {
			return nil, true, nil
		}
		c := s.chunk0
		s.chunk0 = nil
		return c, !s.hasMore, nil
	}
	if !s.hasMore {
		return nil, true, nil
	}
	if s.sessionActive != nil && !s.sessionActive() {
		return nil, true, model.NewError(model.ErrorUntrusted, "export download session expired")
	}
	reply, err := s.svc.ReadExportDownload(ctx, s.exportID, &s.fileName, s.offset, ExportStreamChunkBytes)
	if err != nil {
		return nil, true, err
	}
	if reply.TotalBytes != s.totalBytes {
		return nil, true, model.NewError(model.ErrorConflict, "export file size changed during download")
	}
	if len(reply.Data) == 0 {
		return nil, true, model.NewError(model.ErrorStoreCorrupt, "unexpected empty export chunk")
	}
	s.offset += uint64(len(reply.Data))
	if s.offset > ExportMaxOutputBytes {
		return nil, true, model.NewError(model.ErrorResourceExhausted, "export download exceeds 160 MiB limit")
	}
	if s.offset > s.totalBytes || (!reply.HasMore && s.offset != s.totalBytes) {
		return nil, true, model.NewError(model.ErrorConflict, "export download offset mismatch")
	}
	s.hasMore = reply.HasMore
	return reply.Data, !s.hasMore, nil
}

// ValidExportID validates `export-<canonical-uuidv7>`.
func ValidExportID(value string) bool {
	raw, ok := strings.CutPrefix(value, "export-")
	if !ok {
		return false
	}
	_, err := model.ParseUUIDv7(raw)
	return err == nil
}

// ValidExportFileName validates `01..64-(object.md|protected.bin)`.
func ValidExportFileName(name string) bool {
	if len(name) < 4 || name[0] < '0' || name[0] > '9' || name[1] < '0' || name[1] > '9' {
		return false
	}
	idx, err := strconv.Atoi(name[:2])
	if err != nil || idx < 1 || idx > MaxExportSelections {
		return false
	}
	suffix := name[2:]
	return suffix == "-object.md" || suffix == "-protected.bin"
}

// ExportForWeb performs selective confined export and guarantees result.Path == nil
// (never discloses local filesystem paths to browser clients) along with the
// sorted downloadable file list.
func (s *OpsService) ExportForWeb(ctx context.Context, selections []ipc.HumanExportSelection) (*WebExportResult, error) {
	res := s.Export(ctx, selections, true)
	res.Path = nil // Defense-in-depth redaction invariant for Web clients.
	var files []ExportFileEntry
	if res.Status == ipc.HumanExportPublished && res.ExportID != nil && ValidExportID(*res.ExportID) {
		if listing, err := s.ReadExportDownload(ctx, *res.ExportID, nil, 0, ExportStreamChunkBytes); err == nil {
			files = listing.Files
		}
	}
	if files == nil {
		files = []ExportFileEntry{}
	}
	return &WebExportResult{
		Result: *res,
		Files:  files,
	}, nil
}

// Export performs selective confined export of 1..64 objects into
// `<data_dir>/exports/export-<uuid7>/` using ConfinedRoot + Renameat2(RENAME_NOREPLACE).
// When redactPath is true (Web callers), result.Path is ALWAYS nil; CLI callers
// pass redactPath=false to receive the published local directory path.
func (s *OpsService) Export(ctx context.Context, selections []ipc.HumanExportSelection, redactPath bool) *ipc.HumanExportResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, expDefaultDeadline)
		defer cancel()
	}

	result := &ipc.HumanExportResult{
		Status: ipc.HumanExportFailed,
	}
	if err := s.exportInner(ctx, selections, redactPath, result); err != nil {
		var fail expFailure
		if errors.As(err, &fail) {
			switch fail.kind {
			case expFailConflict:
				result.Status = ipc.HumanExportConflict
				result.Reason = opsPtr("selected_content_changed")
			case expFailDenied:
				result.Status = ipc.HumanExportDenied
				result.Reason = opsPtr("content_read_denied")
			case expFailLimit:
				result.Status = ipc.HumanExportFailed
				result.Reason = opsPtr("export_budget_exceeded")
			case expFailCorrupt:
				result.Status = ipc.HumanExportFailed
				result.Reason = opsPtr("protected_content_unavailable_or_corrupt")
			default:
				result.Status = ipc.HumanExportFailed
				result.Reason = opsPtr("export_filesystem_failure")
			}
		} else {
			result.Status = ipc.HumanExportFailed
			result.Reason = opsPtr("export_filesystem_failure")
		}
	}
	if redactPath {
		result.Path = nil
	}
	return result
}

type expFailKind uint8

const (
	expFailConflict expFailKind = iota + 1
	expFailDenied
	expFailLimit
	expFailCorrupt
	expFailIO
)

type expFailure struct {
	kind expFailKind
	msg  string
}

func (f expFailure) Error() string { return f.msg }

func (s *OpsService) exportInner(
	ctx context.Context,
	selections []ipc.HumanExportSelection,
	redactPath bool,
	result *ipc.HumanExportResult,
) error {
	if len(selections) == 0 || len(selections) > MaxExportSelections {
		return expFailure{kind: expFailLimit, msg: "selection count must be 1..64"}
	}
	if err := ctx.Err(); err != nil {
		return expFailure{kind: expFailLimit, msg: "export deadline expired"}
	}

	// Phase 1: Resolve selection + dependency closure + tombstone & repo access gates.
	snap1, err := s.expResolveSelection(ctx, selections)
	if err != nil {
		return err
	}
	result.Frontier = snap1.frontier
	result.ObjectCount = uint16(len(snap1.objects))

	if err := s.expCheckAccess(ctx, snap1); err != nil {
		return err
	}

	// Phase 2: Stage confined files into 0700 .staging-export-<uuid7>/ (0600 files).
	dataDir := s.store.DataDir()
	stage, err := expCreateStage(dataDir)
	if err != nil {
		return err
	}
	defer stage.cleanupIfUnpublished()

	s.mu.RLock()
	casReader := s.casReader
	s.mu.RUnlock()

	for i, obj := range snap1.objects {
		if err := ctx.Err(); err != nil {
			return expFailure{kind: expFailLimit, msg: "export deadline expired"}
		}
		if err := expStageObject(ctx, stage, i+1, snap1.frontier, obj, casReader); err != nil {
			return err
		}
	}
	if err := stage.syncDir(); err != nil {
		return err
	}
	result.TotalBytes = stage.bytes

	// Phase 3: Re-validate selection + dependencies + tombstones + access BEFORE atomic publish
	// so unrelated appends succeed while mutations to selected/dependent objects fail with Conflict.
	snap2, err := s.expResolveSelection(ctx, selections)
	if err != nil {
		return err
	}
	if !expSnapshotsEqual(snap1, snap2) {
		return expFailure{kind: expFailConflict, msg: "selected objects or dependencies changed"}
	}
	if err := s.expCheckAccess(ctx, snap2); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return expFailure{kind: expFailLimit, msg: "export deadline expired"}
	}

	// Phase 4: Atomic publish via ConfinedRoot.PublishDirectoryNoReplace (Renameat2 RENAME_NOREPLACE).
	publishedPath, durable, err := stage.publish(ctx)
	if err != nil {
		return err
	}
	exportID := filepath.Base(publishedPath)
	result.ExportID = &exportID
	if !redactPath {
		result.Path = &publishedPath
	} else {
		result.Path = nil
	}
	if durable {
		result.Status = ipc.HumanExportPublished
		result.Reason = nil
	} else {
		result.Status = ipc.HumanExportPublicationUncertain
		result.Reason = opsPtr("publication_durability_unconfirmed")
	}
	return nil
}

// ReadExportDownload performs a lock-free bounded read directly from the private
// export directory (`0700`/`0600`). Passing fileName == nil lists sorted files.
func (s *OpsService) ReadExportDownload(
	ctx context.Context,
	exportID string,
	fileName *string,
	offset uint64,
	length uint32,
) (*ExportDownloadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, model.NewError(model.ErrorResourceExhausted, err.Error())
	}
	if !ValidExportID(exportID) || length == 0 || length > ExportDownloadMaxChunk {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid export download parameters")
	}
	if fileName != nil && !ValidExportFileName(*fileName) {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid export file name")
	}

	inspected, err := expInspectDirectory(s.store.DataDir(), exportID, fileName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = inspected.root.Close() }()

	if fileName == nil {
		return &ExportDownloadResult{
			ExportID:   exportID,
			Files:      inspected.files,
			FileName:   nil,
			Offset:     0,
			TotalBytes: 0,
			DataBase64: "",
			HasMore:    false,
		}, nil
	}

	var targetEntry *ExportFileEntry
	for i := range inspected.files {
		if inspected.files[i].FileName == *fileName {
			targetEntry = &inspected.files[i]
			break
		}
	}
	if targetEntry == nil {
		return nil, model.NewError(model.ErrorNotFound, "export file not found")
	}

	f, id, err := inspected.root.OpenRegularFile(*fileName)
	if err != nil {
		return nil, expMapConfinedErr(err)
	}
	defer f.Close()

	euid := uint32(os.Geteuid())
	if id.UID != euid || id.Mode&0o077 != 0 {
		return nil, model.NewError(model.ErrorInternal, "export file has unsafe permissions")
	}
	if id.Size < 0 || uint64(id.Size) != targetEntry.SizeBytes {
		return nil, model.NewError(model.ErrorConflict, "export file changed during read")
	}
	if err := inspected.root.RevalidateStable(); err != nil {
		return nil, model.NewError(model.ErrorInternal, "export directory changed during read")
	}

	totalBytes := targetEntry.SizeBytes
	if offset >= totalBytes {
		nameCopy := *fileName
		return &ExportDownloadResult{
			ExportID:   exportID,
			Files:      inspected.files,
			FileName:   &nameCopy,
			Offset:     offset,
			TotalBytes: totalBytes,
			Data:       []byte{},
			DataBase64: "",
			HasMore:    false,
		}, nil
	}

	rem := totalBytes - offset
	toRead := uint64(length)
	if rem < toRead {
		toRead = rem
	}
	buf := make([]byte, int(toRead))
	n, readErr := expPreadAll(int(f.Fd()), buf, int64(offset))
	if readErr != nil || uint64(n) != toRead {
		return nil, model.NewError(model.ErrorConflict, "short or failed read on export file")
	}
	if err := inspected.root.RevalidateStable(); err != nil {
		return nil, model.NewError(model.ErrorInternal, "export directory changed after read")
	}

	end := offset + toRead
	nameCopy := *fileName
	return &ExportDownloadResult{
		ExportID:   exportID,
		Files:      inspected.files,
		FileName:   &nameCopy,
		Offset:     offset,
		TotalBytes: totalBytes,
		Data:       buf,
		DataBase64: base64.StdEncoding.EncodeToString(buf),
		HasMore:    end < totalBytes,
	}, nil
}

// OpenExportDownloadStream performs chunk-0 preflight validation BEFORE callers
// emit HTTP 200 streaming headers, returning clean structured errors on missing,
// corrupt, or unauthorized exports.
func (s *OpsService) OpenExportDownloadStream(
	ctx context.Context,
	exportID, fileName string,
	sessionActive func() bool,
) (*ExportDownloadStream, error) {
	if !ValidExportID(exportID) || !ValidExportFileName(fileName) {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid export_id or file_name")
	}
	if sessionActive != nil && !sessionActive() {
		return nil, model.NewError(model.ErrorUntrusted, "export download session inactive")
	}

	first, err := s.ReadExportDownload(ctx, exportID, &fileName, 0, ExportStreamChunkBytes)
	if err != nil {
		return nil, err
	}
	if first.TotalBytes > ExportMaxOutputBytes {
		return nil, model.NewError(model.ErrorResourceExhausted, "export file exceeds 160 MiB cap")
	}
	chunk0Len := uint64(len(first.Data))
	if chunk0Len > first.TotalBytes || (!first.HasMore && chunk0Len != first.TotalBytes) || (first.HasMore && chunk0Len == 0) {
		return nil, model.NewError(model.ErrorStoreCorrupt, "inconsistent chunk-0 preflight result")
	}

	mediaType := "application/octet-stream"
	if strings.HasSuffix(fileName, ".md") {
		mediaType = "text/markdown; charset=utf-8"
	}
	return &ExportDownloadStream{
		svc:           s,
		exportID:      exportID,
		fileName:      fileName,
		mediaType:     mediaType,
		totalBytes:    first.TotalBytes,
		chunk0:        first.Data,
		offset:        chunk0Len,
		hasMore:       first.HasMore,
		sessionActive: sessionActive,
	}, nil
}

// ---- Export object resolution, dependency closure & staging ----

type expObject struct {
	StableKey    string
	Kind         string
	ObjectID     string
	RevisionID   string
	RepositoryID *string
	WorktreeID   *string
	TaskID       *string
	WorkstreamID *string
	Lifecycle    *string
	Publication  *string
	Support      *string
	UpdatedSeq   int64
	PayloadJSON  string
	SourceRec    *store.SourceRecord
}

type expDepRef struct {
	ref    string
	strict bool
}

type expTombstones struct {
	deletedTargets map[string]struct{} // "<kind>:<id>"
	deletedIDs     map[string]struct{} // "<target_id>"
	deletedRevs    map[string]struct{} // exact_revision_ids from object_deletions
	purgedRepos    map[string]struct{} // repository_id from scope_purges
	suppressedRefs map[string]struct{} // suppression ref hashes
}

func (t *expTombstones) isRefBlocked(ref string) bool {
	if _, ok := t.purgedRepos[ref]; ok {
		return true
	}
	if _, ok := t.deletedIDs[ref]; ok {
		return true
	}
	if _, ok := t.deletedRevs[ref]; ok {
		return true
	}
	return false
}

func expLoadTombstones(rx *store.ReadTx) (*expTombstones, error) {
	dels, err := rx.ListObjectDeletions()
	if err != nil {
		return nil, expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	purges, err := rx.ListScopePurges()
	if err != nil {
		return nil, expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	supps, err := rx.ListSuppressionHashes()
	if err != nil {
		return nil, expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	out := &expTombstones{
		deletedTargets: make(map[string]struct{}, len(dels)),
		deletedIDs:     make(map[string]struct{}, len(dels)),
		deletedRevs:    make(map[string]struct{}, len(dels)),
		purgedRepos:    make(map[string]struct{}, len(purges)),
		suppressedRefs: make(map[string]struct{}, len(supps)),
	}
	for _, d := range dels {
		out.deletedTargets[d.TargetKind+":"+d.TargetID] = struct{}{}
		if d.TargetID != "" {
			out.deletedIDs[d.TargetID] = struct{}{}
		}
		if d.ExactRevisionIDsJSON != "" {
			var revs []string
			if err := json.Unmarshal([]byte(d.ExactRevisionIDsJSON), &revs); err != nil {
				return nil, expFailure{kind: expFailCorrupt, msg: "corrupt object_deletions exact_revision_ids_json"}
			}
			for _, r := range revs {
				if r != "" {
					out.deletedRevs[r] = struct{}{}
				}
			}
		}
		if d.PayloadJSON != "" {
			var lp struct {
				DefaultRetrievalSuppressionRefHashes []string `json:"default_retrieval_suppression_ref_hashes"`
			}
			if json.Unmarshal([]byte(d.PayloadJSON), &lp) == nil {
				for _, h := range lp.DefaultRetrievalSuppressionRefHashes {
					if h != "" {
						out.suppressedRefs[h] = struct{}{}
					}
				}
			}
		}
	}
	for _, p := range purges {
		if p.RepositoryID != "" {
			out.purgedRepos[p.RepositoryID] = struct{}{}
		}
	}
	for _, sh := range supps {
		if sh.RefHash != "" {
			out.suppressedRefs[sh.RefHash] = struct{}{}
		}
	}
	return out, nil
}

type expSnapshot struct {
	frontier       uint64
	objects        []expObject
	dependencies   map[string][]expObject
	extraRepos     map[string]struct{}
	deletedTargets map[string]struct{} // "<kind>:<id>"
	deletedIDs     map[string]struct{} // "<target_id>"
	deletedRevs    map[string]struct{} // forgotten exact_revision_ids
	purgedRepos    map[string]struct{}
	suppressedRefs map[string]struct{}
}

func (s *OpsService) expResolveSelection(ctx context.Context, selections []ipc.HumanExportSelection) (*expSnapshot, error) {
	snap := &expSnapshot{
		dependencies: make(map[string][]expObject),
		extraRepos:   make(map[string]struct{}),
	}

	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}
		snap.frontier = opsUint64(meta.SeqCounter)

		ts, err := expLoadTombstones(rx)
		if err != nil {
			return err
		}
		snap.deletedTargets = ts.deletedTargets
		snap.deletedIDs = ts.deletedIDs
		snap.deletedRevs = ts.deletedRevs
		snap.purgedRepos = ts.purgedRepos
		snap.suppressedRefs = ts.suppressedRefs
		hasPurged := len(ts.purgedRepos) > 0

		byKey := make(map[string]expObject, len(selections))
		orderKeys := make([]string, 0, len(selections))
		charged := make(map[string]struct{})
		expandedObjs := make(map[string]struct{})
		remainingMeta := uint64(expMaxMetadataBytes)
		pendingRefs := make([]expDepRef, 0)

		for _, sel := range selections {
			if err := ctx.Err(); err != nil {
				return expFailure{kind: expFailLimit, msg: "export deadline expired"}
			}
			if !opsValidWireRef(sel.ObjectRef) {
				return expFailure{kind: expFailDenied, msg: "invalid object_ref"}
			}
			if sel.ExpectedRevisionRef != nil && !opsValidWireRef(*sel.ExpectedRevisionRef) {
				return expFailure{kind: expFailDenied, msg: "invalid expected_revision_ref"}
			}
			if ts.isRefBlocked(sel.ObjectRef) {
				return expFailure{kind: expFailDenied, msg: "selected object deleted or purged"}
			}

			obj, err := expLookupCurrentObject(rx.Conn(), sel.ObjectRef)
			if err != nil {
				return err
			}
			if sel.ExpectedRevisionRef != nil && obj.RevisionID != *sel.ExpectedRevisionRef {
				return expFailure{kind: expFailConflict, msg: "expected_revision_ref mismatch"}
			}
			if err := expChargeMeta(obj, charged, &remainingMeta); err != nil {
				return err
			}
			if _, seen := byKey[obj.StableKey]; !seen {
				byKey[obj.StableKey] = obj
				orderKeys = append(orderKeys, obj.StableKey)
			}
			expandedObjs[obj.StableKey+"@"+obj.RevisionID] = struct{}{}
			deps, err := expDirectDependencies(rx, obj, snap.extraRepos, hasPurged)
			if err != nil {
				return err
			}
			pendingRefs = append(pendingRefs, deps...)
		}

		// Collect transitive dependencies within bounded budget.
		// visited[ref] == true means ref was resolved to an object or validated strictly.
		visited := make(map[string]bool)
		for len(pendingRefs) > 0 {
			if err := ctx.Err(); err != nil {
				return expFailure{kind: expFailLimit, msg: "export deadline expired"}
			}
			item := pendingRefs[0]
			pendingRefs = pendingRefs[1:]
			ref := item.ref
			if ref == "" {
				continue
			}
			if ts.isRefBlocked(ref) {
				return expFailure{kind: expFailDenied, msg: "dependency object deleted or purged"}
			}
			if doneStrict, seen := visited[ref]; seen {
				if doneStrict || !item.strict {
					continue
				}
				return expFailure{kind: expFailDenied, msg: "referenced dependency unavailable or purged"}
			}
			if len(visited) >= expMaxDependencies {
				return expFailure{kind: expFailLimit, msg: "dependency count limit exceeded"}
			}
			visited[ref] = item.strict

			depObj, found, err := expLookupAnyObjectOptional(rx.Conn(), ref)
			if err != nil {
				return err
			}
			if !found {
				if item.strict {
					return expFailure{kind: expFailDenied, msg: "referenced dependency unavailable or purged"}
				}
				snap.dependencies[ref] = nil
				continue
			}
			visited[ref] = true
			if err := expChargeMeta(depObj, charged, &remainingMeta); err != nil {
				return err
			}
			snap.dependencies[ref] = []expObject{depObj}

			expKey := depObj.StableKey + "@" + depObj.RevisionID
			if _, already := expandedObjs[expKey]; !already {
				expandedObjs[expKey] = struct{}{}
				nextDeps, err := expDirectDependencies(rx, depObj, snap.extraRepos, hasPurged)
				if err != nil {
					return err
				}
				pendingRefs = append(pendingRefs, nextDeps...)
			}
		}

		sort.Strings(orderKeys)
		snap.objects = make([]expObject, 0, len(orderKeys))
		for _, k := range orderKeys {
			snap.objects = append(snap.objects, byKey[k])
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func expChargeMeta(obj expObject, charged map[string]struct{}, remaining *uint64) error {
	if _, ok := charged[obj.StableKey]; !ok {
		if len(charged) >= expMaxDependencies {
			return expFailure{kind: expFailLimit, msg: "metadata row limit exceeded"}
		}
		charged[obj.StableKey] = struct{}{}
	}
	n := uint64(len(obj.PayloadJSON))
	if n > *remaining {
		return expFailure{kind: expFailLimit, msg: "metadata byte budget exceeded"}
	}
	*remaining -= n
	return nil
}

func (s *OpsService) expCheckAccess(ctx context.Context, snap *expSnapshot) error {
	repoSet := make(map[model.RepositoryID]struct{})
	addRepoStr := func(raw string) error {
		if raw == "" {
			return nil
		}
		if _, purged := snap.purgedRepos[raw]; purged {
			return expFailure{kind: expFailDenied, msg: "repository purged"}
		}
		rid, err := model.ParseRepositoryID(raw)
		if err != nil {
			return expFailure{kind: expFailCorrupt, msg: "corrupt repository_id"}
		}
		repoSet[rid] = struct{}{}
		return nil
	}
	checkOne := func(obj expObject) error {
		// Check object deletion tombstones (by target_kind:id, target_id, and exact_revision_id).
		if obj.Kind == "atom" || obj.Kind == "procedure" || obj.Kind == "core_membership" {
			if _, deleted := snap.deletedTargets[obj.Kind+":"+obj.ObjectID]; deleted {
				return expFailure{kind: expFailDenied, msg: "object deleted"}
			}
		}
		if _, deleted := snap.deletedIDs[obj.ObjectID]; deleted {
			return expFailure{kind: expFailDenied, msg: "object deleted"}
		}
		if _, deleted := snap.deletedRevs[obj.RevisionID]; deleted {
			return expFailure{kind: expFailDenied, msg: "object revision deleted"}
		}
		// Check repository purge tombstones and collect controlling repos.
		if obj.RepositoryID != nil {
			if err := addRepoStr(*obj.RepositoryID); err != nil {
				return err
			}
		}
		// Check suppressed source observations.
		if obj.SourceRec != nil && obj.SourceRec.SuppressionRefHash != nil {
			if _, supp := snap.suppressedRefs[*obj.SourceRec.SuppressionRefHash]; supp {
				return expFailure{kind: expFailDenied, msg: "source observation suppressed"}
			}
		}
		return nil
	}

	for _, obj := range snap.objects {
		if err := checkOne(obj); err != nil {
			return err
		}
	}
	for _, list := range snap.dependencies {
		for _, obj := range list {
			if err := checkOne(obj); err != nil {
				return err
			}
		}
	}
	for repoStr := range snap.extraRepos {
		if err := addRepoStr(repoStr); err != nil {
			return err
		}
	}

	if len(repoSet) == 0 {
		return nil
	}
	repoIDs := make([]model.RepositoryID, 0, len(repoSet))
	for rid := range repoSet {
		repoIDs = append(repoIDs, rid)
	}
	sort.Slice(repoIDs, func(i, j int) bool { return repoIDs[i] < repoIDs[j] })
	blocked, err := s.assessBlockedRepositories(ctx, repoIDs)
	if err != nil {
		return expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	if len(blocked) > 0 {
		return expFailure{kind: expFailDenied, msg: "repository read restricted"}
	}
	return nil
}

type expScopeJSON struct {
	Kind                 string `json:"kind"`
	TaskID               string `json:"task_id"`
	RepositoryInstanceID string `json:"repository_instance_id"`
	RepositoryID         string `json:"repository_id"`
	WorktreeInstanceID   string `json:"worktree_instance_id"`
	WorktreeID           string `json:"worktree_id"`
}

type expCoreScopeJSON struct {
	Kind                 string `json:"kind"`
	ID                   string `json:"id"`
	RepositoryInstanceID string `json:"repository_instance_id"`
	RepositoryID         string `json:"repository_id"`
}

type expAtomDraftJSON struct {
	Scope expScopeJSON `json:"scope"`
	Value struct {
		CriticalRevisionRefs []string `json:"critical_revision_refs"`
	} `json:"value"`
	SourceObservationRefs   []string `json:"source_observation_refs"`
	EvidenceRefs            []string `json:"evidence_refs"`
	SupersedesRevisionRefs  []string `json:"supersedes_revision_refs"`
	SupportsRevisionRefs    []string `json:"supports_revision_refs"`
	ContradictsRevisionRefs []string `json:"contradicts_revision_refs"`
}

type expAtomPayloadJSON struct {
	expAtomDraftJSON
	UserAuthorizationProvenance *struct {
		UserSourceObservationRef string `json:"user_source_observation_ref"`
	} `json:"user_authorization_provenance"`
	PolicyAuthorityProvenance *struct {
		HostResolvedScope expScopeJSON `json:"host_resolved_scope"`
	} `json:"policy_authority_provenance"`
}

type expProcedureDraftJSON struct {
	Scope               expScopeJSON `json:"scope"`
	EvidenceRefs        []string     `json:"evidence_refs"`
	SupportRevisionRefs []string     `json:"support_revision_refs"`
}

type expProcedurePayloadJSON struct {
	ParentRevisionID    *string               `json:"parent_revision_id"`
	Scope               expScopeJSON          `json:"scope"`
	Draft               expProcedureDraftJSON `json:"draft"`
	EvidenceRefs        []string              `json:"evidence_refs"`
	SupportRevisionRefs []string              `json:"support_revision_refs"`
}

type expAtomProposalJSON struct {
	Operation          string             `json:"operation"`
	Draft              *expAtomDraftJSON  `json:"draft"`
	MergedRevisionRefs []string           `json:"merged_revision_refs"`
	Drafts             []expAtomDraftJSON `json:"drafts"`
}

type expProcedureProposalJSON struct {
	Operation          string                 `json:"operation"`
	Draft              *expProcedureDraftJSON `json:"draft"`
	MergedRevisionRefs []string               `json:"merged_revision_refs"`
}

type expCoreMembershipPropJSON struct {
	Action                    string           `json:"action"`
	AtomRevisionID            string           `json:"atom_revision_id"`
	CurrentAtomRevisionID     string           `json:"current_atom_revision_id"`
	ReplacementAtomRevisionID string           `json:"replacement_atom_revision_id"`
	LeftAtomRevisionID        string           `json:"left_atom_revision_id"`
	RightAtomRevisionID       string           `json:"right_atom_revision_id"`
	ScopeIdentity             expCoreScopeJSON `json:"scope_identity"`
}

type expProposalPayloadJSON struct {
	TargetID         json.RawMessage `json:"target_id"`
	BaseRevisionID   *string         `json:"base_revision_id"`
	EvidenceRefs     []string        `json:"evidence_refs"`
	SourceCohortRefs []string        `json:"source_cohort_refs"`
	Payload          struct {
		Kind           string                     `json:"kind"`
		Value          json.RawMessage            `json:"value"`
		Atom           *expAtomProposalJSON       `json:"atom"`
		Procedure      *expProcedureProposalJSON  `json:"procedure"`
		CoreMembership *expCoreMembershipPropJSON `json:"core_membership"`
	} `json:"payload"`
	Acceptance *struct {
		AcceptedTarget struct {
			AtomID               string `json:"atom_id"`
			AtomRevisionID       string `json:"atom_revision_id"`
			CoreMembershipID     string `json:"core_membership_id"`
			MembershipRevisionID string `json:"membership_revision_id"`
			ProcedureID          string `json:"procedure_id"`
			ProcedureRevisionID  string `json:"procedure_revision_id"`
		} `json:"accepted_target"`
		AuthorityBasis struct {
			UserSourceObservationRef string   `json:"user_source_observation_ref"`
			AtomAcceptanceRevisionID string   `json:"atom_acceptance_revision_id"`
			SupportValidationRevID   string   `json:"support_validation_revision_id"`
			CorroboratingRefs        []string `json:"corroborating_refs"`
		} `json:"authority_basis"`
	} `json:"acceptance"`
}

type expCoreMembershipPayloadJSON struct {
	AtomRevisionID                 string           `json:"atom_revision_id"`
	SupportContractRef             string           `json:"support_contract_ref"`
	AuthorizationRevisionRefs      []string         `json:"authorization_revision_refs"`
	SupersedesMembershipRevisionID *string          `json:"supersedes_membership_revision_id"`
	CreatedByAcceptanceRef         string           `json:"created_by_acceptance_ref"`
	ScopeIdentity                  expCoreScopeJSON `json:"scope_identity"`
}

type expSupportContractPayloadJSON struct {
	SuccessorRevisionOrMembershipRef string   `json:"successor_revision_or_membership_ref"`
	SupportRevisionRefs              []string `json:"support_revision_refs"`
	AuthorizationRevisionRefs        []string `json:"authorization_revision_refs"`
	PromotionProposalRevisionID      string   `json:"promotion_proposal_revision_id"`
	DependencyRefs                   []string `json:"dependency_refs"`
}

type expDigestDeltaJSON struct {
	DirectRefs []string `json:"direct_refs"`
}

type expDigestCandidateJSON struct {
	TargetAtomID     *string                   `json:"target_atom_id"`
	TargetProcID     *string                   `json:"target_procedure_id"`
	BaseRevisionID   *string                   `json:"base_revision_id"`
	AtomPayload      *expAtomProposalJSON      `json:"atom_payload"`
	ProcedurePayload *expProcedureProposalJSON `json:"procedure_payload"`
}

type expSemanticDigestPayloadJSON struct {
	EpisodeID             *string  `json:"episode_id"`
	EpisodeRevisionID     *string  `json:"episode_revision_id"`
	TaskID                *string  `json:"task_id"`
	RepositoryID          *string  `json:"repository_id"`
	WorktreeID            *string  `json:"worktree_id"`
	SelectedDirectRefs    []string `json:"selected_direct_refs"`
	SourceRecordRefs      []string `json:"source_record_refs"`
	SourceObservationRefs []string `json:"source_observation_refs"`
	SourceTarget          *struct {
		RepositoryID string `json:"repository_id"`
		WorktreeID   string `json:"worktree_id"`
	} `json:"source_target"`
	Application struct {
		ProgressDelta []expDigestDeltaJSON     `json:"progress_delta"`
		DecisionDelta []expDigestDeltaJSON     `json:"decision_delta"`
		FailedRoutes  []expDigestDeltaJSON     `json:"failed_routes"`
		ResolvedItems []expDigestDeltaJSON     `json:"resolved_items"`
		OpenLoops     []expDigestDeltaJSON     `json:"open_loops"`
		OutcomeDelta  []expDigestDeltaJSON     `json:"outcome_delta"`
		Omissions     []expDigestDeltaJSON     `json:"omissions"`
		Candidates    []expDigestCandidateJSON `json:"candidates"`
	} `json:"application"`
}

type expWorkEpisodePayloadJSON struct {
	TaskID                         string   `json:"task_id"`
	WorkstreamID                   string   `json:"workstream_id"`
	RepositoryInstanceID           *string  `json:"repository_instance_id"`
	RepositoryID                   *string  `json:"repository_id"`
	WorktreeInstanceID             *string  `json:"worktree_instance_id"`
	WorktreeID                     *string  `json:"worktree_id"`
	EntryWorktreeSnapshotID        *string  `json:"entry_worktree_snapshot_id"`
	ExitWorktreeSnapshotID         *string  `json:"exit_worktree_snapshot_id"`
	AttemptIDs                     []string `json:"attempt_ids"`
	FailedAttemptIDs               []string `json:"failed_attempt_ids"`
	InterruptedAttemptIDs          []string `json:"interrupted_attempt_ids"`
	ReturnedButUnselectedAttemptID []string `json:"returned_but_unselected_attempt_ids"`
	SelectedAttemptIDs             []string `json:"selected_attempt_ids"`
	FailureRefs                    []string `json:"failure_refs"`
	VerificationRefs               []string `json:"verification_refs"`
	CaptureReceiptRevisionIDs      []string `json:"capture_receipt_revision_ids"`
	OperationBurstRefs             []string `json:"operation_burst_refs"`
	WorkArtifactRefs               []string `json:"work_artifact_refs"`
	SemanticDigestRefs             []string `json:"semantic_digest_refs"`
	SourceObservationRefs          []string `json:"source_observation_refs"`
	PhaseContract                  struct {
		EntryConditions []string `json:"entry_conditions"`
	} `json:"phase_contract"`
	BoundaryCandidate *struct {
		EvidenceRefs []string `json:"evidence_refs"`
	} `json:"boundary_candidate"`
}

type expWorkstreamPayloadJSON struct {
	TaskID                  string   `json:"task_id"`
	RepositoryInstanceID    *string  `json:"repository_instance_id"`
	RepositoryID            *string  `json:"repository_id"`
	WorktreeInstanceID      *string  `json:"worktree_instance_id"`
	WorktreeID              *string  `json:"worktree_id"`
	ParentWorkstreamID      *string  `json:"parent_workstream_id"`
	DependencyWorkstreamIDs []string `json:"dependency_workstream_ids"`
	WorktreeLineageRefs     []string `json:"worktree_lineage_refs"`
}

type expTaskScopeMembershipJSON struct {
	RepositoryInstanceID *string  `json:"repository_instance_id"`
	RepositoryID         *string  `json:"repository_id"`
	WorktreeInstanceID   *string  `json:"worktree_instance_id"`
	WorktreeID           *string  `json:"worktree_id"`
	WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
	WorktreeIDs          []string `json:"worktree_ids"`
}

type expTaskPayloadJSON struct {
	RepositoryInstanceID  *string                      `json:"repository_instance_id"`
	RepositoryID          *string                      `json:"repository_id"`
	WorktreeInstanceID    *string                      `json:"worktree_instance_id"`
	WorktreeID            *string                      `json:"worktree_id"`
	WorktreeInstanceIDs   []string                     `json:"worktree_instance_ids"`
	WorktreeIDs           []string                     `json:"worktree_ids"`
	Scope                 *expScopeJSON                `json:"scope"`
	ScopeMemberships      []expTaskScopeMembershipJSON `json:"scope_memberships"`
	RequestRootRefs       []string                     `json:"request_root_refs"`
	EvidenceRefs          []string                     `json:"evidence_refs"`
	SourceObservationRefs []string                     `json:"source_observation_refs"`
}

type expWorkAttemptPayloadJSON struct {
	TaskID               string   `json:"task_id"`
	WorkstreamID         string   `json:"workstream_id"`
	EpisodeID            *string  `json:"episode_id"`
	RepositoryInstanceID *string  `json:"repository_instance_id"`
	RepositoryID         *string  `json:"repository_id"`
	WorktreeInstanceID   *string  `json:"worktree_instance_id"`
	WorktreeID           *string  `json:"worktree_id"`
	ResumesFromAttemptID *string  `json:"resumes_from_attempt_id"`
	EvidenceRefs         []string `json:"evidence_refs"`
	SourceObservationRef []string `json:"source_observation_refs"`
	ResultEvidenceIDs    []string `json:"result_evidence_ids"`
	WorkArtifactRefs     []string `json:"work_artifact_refs"`
}

type expWorkArtifactPayloadJSON struct {
	TaskID                *string  `json:"task_id"`
	EpisodeID             *string  `json:"episode_id"`
	AttemptID             *string  `json:"attempt_id"`
	RepositoryInstanceID  *string  `json:"repository_instance_id"`
	RepositoryID          *string  `json:"repository_id"`
	WorktreeInstanceID    *string  `json:"worktree_instance_id"`
	WorktreeID            *string  `json:"worktree_id"`
	SourceObservationRefs []string `json:"source_observation_refs"`
	EvidenceRefs          []string `json:"evidence_refs"`
}

type expSourcePayloadJSON struct {
	SourceObservationID  string  `json:"source_observation_id"`
	SourceReceiptRef     string  `json:"source_receipt_ref"`
	RepositoryInstanceID *string `json:"repository_instance_id"`
	RepositoryID         *string `json:"repository_id"`
	WorktreeInstanceID   *string `json:"worktree_instance_id"`
	WorktreeID           *string `json:"worktree_id"`
	TaskID               *string `json:"task_id"`
}

func expIsStrictEntityRef(ref string) bool {
	for _, prefix := range []string{
		"obs:", "src:", "ep:", "ws:", "repo:", "wt:",
		"atom:", "proc:", "proposal:", "coremem:", "sdig:", "att:", "art:",
	} {
		if strings.HasPrefix(ref, prefix) {
			return true
		}
	}
	_, err := model.ParseRevisionID(ref)
	return err == nil
}

func expContractSupportRefs(conn *sqlite3.Conn, successorRev string) ([]string, error) {
	rawContracts, err := opsQueryStrings(conn,
		`SELECT contract_json FROM support_contracts WHERE successor_ref = ?`, successorRev)
	if err != nil {
		return nil, expFailure{kind: expFailIO, msg: err.Error()}
	}
	var refs []string
	for _, cj := range rawContracts {
		var p expSupportContractPayloadJSON
		if json.Unmarshal([]byte(cj), &p) == nil {
			refs = append(refs, p.SupportRevisionRefs...)
		}
	}
	return refs, nil
}

type expTaskClosure struct {
	repos         []string
	unresolvedWts []string
	strictWts     []string
}

func expTaskRepositoryClosure(conn *sqlite3.Conn, taskID string) (expTaskClosure, error) {
	repoSet := make(map[string]struct{})
	wtAll := make(map[string]struct{})
	wtNoDirectRepo := make(map[string]struct{})

	addRepo := func(s string) bool {
		if s == "" {
			return false
		}
		repoSet[s] = struct{}{}
		return true
	}
	addRepoPtr := func(p *string) bool {
		if p == nil {
			return false
		}
		return addRepo(*p)
	}
	addWt := func(s string, hasDirectRepo bool) {
		if s == "" {
			return
		}
		wtAll[s] = struct{}{}
		if !hasDirectRepo {
			wtNoDirectRepo[s] = struct{}{}
		}
	}
	addWtPtr := func(p *string, hasDirectRepo bool) {
		if p != nil {
			addWt(*p, hasDirectRepo)
		}
	}

	// Sources 1-4: workstreams, work_episodes, work_attempts, work_bindings.
	err := govForEachRow(conn, `
		SELECT repository_id, worktree_id FROM workstreams WHERE task_id = ?
		UNION ALL
		SELECT repository_id, worktree_id FROM work_episodes WHERE task_id = ?
		UNION ALL
		SELECT repository_id, worktree_id FROM work_attempts WHERE task_id = ?
		UNION ALL
		SELECT repository_id, worktree_id FROM work_bindings WHERE primary_task_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		hasRepo := addRepoPtr(govNullText(stmt, 0))
		addWtPtr(govNullText(stmt, 1), hasRepo)
		return nil
	}, taskID, taskID, taskID, taskID)
	if err != nil {
		return expTaskClosure{}, err
	}

	// Sources 5-6: tasks.payload_json (scope_memberships + direct repo/worktree fields).
	taskPayloads, err := opsQueryStrings(conn,
		`SELECT payload_json FROM tasks WHERE task_id = ?`, taskID)
	if err != nil {
		return expTaskClosure{}, err
	}
	for _, raw := range taskPayloads {
		var p expTaskPayloadJSON
		if json.Unmarshal([]byte(raw), &p) != nil {
			continue
		}
		directRepo := addRepoPtr(p.RepositoryInstanceID)
		if addRepoPtr(p.RepositoryID) {
			directRepo = true
		}
		if p.Scope != nil {
			if addRepo(p.Scope.RepositoryInstanceID) {
				directRepo = true
			}
			if addRepo(p.Scope.RepositoryID) {
				directRepo = true
			}
		}
		addWtPtr(p.WorktreeInstanceID, directRepo)
		addWtPtr(p.WorktreeID, directRepo)
		for _, w := range p.WorktreeInstanceIDs {
			addWt(w, directRepo)
		}
		for _, w := range p.WorktreeIDs {
			addWt(w, directRepo)
		}
		if p.Scope != nil {
			addWt(p.Scope.WorktreeInstanceID, directRepo)
			addWt(p.Scope.WorktreeID, directRepo)
		}
		for _, sm := range p.ScopeMemberships {
			smRepo := addRepoPtr(sm.RepositoryInstanceID)
			if addRepoPtr(sm.RepositoryID) {
				smRepo = true
			}
			addWtPtr(sm.WorktreeInstanceID, smRepo)
			addWtPtr(sm.WorktreeID, smRepo)
			for _, w := range sm.WorktreeInstanceIDs {
				addWt(w, smRepo)
			}
			for _, w := range sm.WorktreeIDs {
				addWt(w, smRepo)
			}
		}
	}

	// Source 6 (transitive): resolve every collected worktree_id -> worktrees.repository_id.
	var out expTaskClosure
	if len(wtAll) > 0 {
		wtList := make([]string, 0, len(wtAll))
		for w := range wtAll {
			wtList = append(wtList, w)
		}
		sort.Strings(wtList)
		for _, wtID := range wtList {
			wtRepos, qErr := opsQueryStrings(conn,
				`SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id = ?`, wtID)
			if qErr != nil {
				return expTaskClosure{}, qErr
			}
			resolved := false
			for _, r := range wtRepos {
				if addRepo(r) {
					resolved = true
				}
			}
			if !resolved {
				out.unresolvedWts = append(out.unresolvedWts, wtID)
				if _, strict := wtNoDirectRepo[wtID]; strict {
					out.strictWts = append(out.strictWts, wtID)
				}
			}
		}
	}

	if len(repoSet) > 0 {
		out.repos = make([]string, 0, len(repoSet))
		for r := range repoSet {
			out.repos = append(out.repos, r)
		}
		sort.Strings(out.repos)
	}
	return out, nil
}

func expIsProcedureSupportRepair(
	conn *sqlite3.Conn,
	obj expObject,
	parentRev string,
	childSupport []string,
) (bool, error) {
	if obj.Kind != "procedure" || obj.RepositoryID != nil || obj.Support == nil ||
		*obj.Support != string(SupportStateValid) || len(childSupport) == 0 {
		return false, nil
	}
	type parentRow struct {
		procID      string
		repoID      *string
		payloadJSON string
	}
	pr, err := govQueryRow(conn,
		`SELECT procedure_id, repository_id, payload_json FROM procedures WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (parentRow, error) {
			return parentRow{
				procID:      stmt.ColumnText(0),
				repoID:      govNullText(stmt, 1),
				payloadJSON: stmt.ColumnText(2),
			}, nil
		}, parentRev)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, expFailure{kind: expFailIO, msg: err.Error()}
	}
	if pr.procID != obj.ObjectID || pr.repoID != nil {
		return false, nil
	}
	var parentParsed expProcedurePayloadJSON
	if json.Unmarshal([]byte(pr.payloadJSON), &parentParsed) != nil {
		return false, nil
	}
	parentSup := parentParsed.Draft.SupportRevisionRefs
	if len(parentSup) == 0 {
		parentSup = parentParsed.SupportRevisionRefs
	}
	if len(parentSup) != len(childSupport) {
		return true, nil
	}
	for i := range parentSup {
		if parentSup[i] != childSupport[i] {
			return true, nil
		}
	}
	return false, nil
}

func expDirectDependencies(
	rx *store.ReadTx,
	obj expObject,
	extraRepos map[string]struct{},
	hasPurgedRepos bool,
) ([]expDepRef, error) {
	conn := rx.Conn()
	indexByRef := make(map[string]int)
	var out []expDepRef
	add := func(ref string, strict bool) {
		if ref == "" || ref == obj.ObjectID || ref == obj.RevisionID {
			return
		}
		if idx, ok := indexByRef[ref]; ok {
			if strict {
				out[idx].strict = true
			}
			return
		}
		indexByRef[ref] = len(out)
		out = append(out, expDepRef{ref: ref, strict: strict})
	}
	addPtr := func(ref *string, strict bool) {
		if ref != nil {
			add(*ref, strict)
		}
	}
	addAll := func(refs []string, strict bool) {
		for _, r := range refs {
			add(r, strict)
		}
	}
	addRepo := func(repoID string) {
		if repoID != "" {
			extraRepos[repoID] = struct{}{}
		}
	}
	addRepoPtr := func(repoID *string) {
		if repoID != nil {
			addRepo(*repoID)
		}
	}
	addTask := func(taskID string) error {
		if taskID == "" {
			return nil
		}
		cl, err := expTaskRepositoryClosure(conn, taskID)
		if err != nil {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, r := range cl.repos {
			addRepo(r)
		}
		for _, wt := range cl.strictWts {
			add(wt, true)
		}
		if hasPurgedRepos {
			for _, wt := range cl.unresolvedWts {
				add(wt, true)
			}
		}
		if obj.Kind != "task" || taskID != obj.ObjectID {
			add(taskID, hasPurgedRepos && len(cl.repos) == 0)
		}
		return nil
	}
	addScope := func(sc expScopeJSON) error {
		addRepo(sc.RepositoryInstanceID)
		addRepo(sc.RepositoryID)
		if sc.WorktreeInstanceID != "" {
			add(sc.WorktreeInstanceID, true)
		}
		if sc.WorktreeID != "" {
			add(sc.WorktreeID, true)
		}
		return addTask(sc.TaskID)
	}
	addCoreScope := func(sc expCoreScopeJSON) {
		if sc.Kind == "repository" && sc.ID != "" {
			addRepo(sc.ID)
		}
		addRepo(sc.RepositoryInstanceID)
		addRepo(sc.RepositoryID)
	}
	addAtomDraft := func(d *expAtomDraftJSON) error {
		if d == nil {
			return nil
		}
		if err := addScope(d.Scope); err != nil {
			return err
		}
		addAll(d.Value.CriticalRevisionRefs, true)
		addAll(d.SourceObservationRefs, false)
		addAll(d.EvidenceRefs, false)
		addAll(d.SupportsRevisionRefs, true)
		addAll(d.SupersedesRevisionRefs, false)
		addAll(d.ContradictsRevisionRefs, false)
		return nil
	}
	addAtomProposal := func(ap *expAtomProposalJSON) error {
		if ap == nil {
			return nil
		}
		if err := addAtomDraft(ap.Draft); err != nil {
			return err
		}
		addAll(ap.MergedRevisionRefs, true)
		for i := range ap.Drafts {
			if err := addAtomDraft(&ap.Drafts[i]); err != nil {
				return err
			}
		}
		return nil
	}
	addProcProposal := func(pp *expProcedureProposalJSON) error {
		if pp == nil {
			return nil
		}
		if pp.Draft != nil {
			if err := addScope(pp.Draft.Scope); err != nil {
				return err
			}
			addAll(pp.Draft.EvidenceRefs, false)
			addAll(pp.Draft.SupportRevisionRefs, true)
		}
		addAll(pp.MergedRevisionRefs, true)
		return nil
	}
	addCoreProposal := func(cp *expCoreMembershipPropJSON) {
		if cp == nil {
			return
		}
		add(cp.AtomRevisionID, true)
		add(cp.CurrentAtomRevisionID, true)
		add(cp.ReplacementAtomRevisionID, true)
		add(cp.LeftAtomRevisionID, true)
		add(cp.RightAtomRevisionID, true)
		addCoreScope(cp.ScopeIdentity)
	}

	// Relations outgoing from revision or object ID.
	for _, srcID := range []string{obj.RevisionID, obj.ObjectID} {
		rels, err := rx.ListOutgoingRelations(srcID, "", expMaxDependencies+1)
		if err != nil {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, rel := range rels {
			add(rel.TargetID, false)
		}
	}

	// Column-level scope & structural references.
	if obj.WorktreeID != nil && *obj.WorktreeID != "" {
		wtRepos, err := opsQueryStrings(conn,
			`SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id = ?`, *obj.WorktreeID)
		if err != nil {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, wr := range wtRepos {
			addRepo(wr)
		}
		if obj.Kind != "worktree" {
			add(*obj.WorktreeID, true)
		}
	}
	if obj.WorkstreamID != nil && *obj.WorkstreamID != "" && obj.Kind != "workstream" {
		wsRepos, err := opsQueryStrings(conn,
			`SELECT DISTINCT repository_id FROM workstreams WHERE workstream_id = ? AND repository_id IS NOT NULL`,
			*obj.WorkstreamID)
		if err != nil {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, wr := range wsRepos {
			addRepo(wr)
		}
		add(*obj.WorkstreamID, true)
	}
	if obj.Kind == "task" {
		if err := addTask(obj.ObjectID); err != nil {
			return nil, err
		}
	} else if obj.TaskID != nil {
		if err := addTask(*obj.TaskID); err != nil {
			return nil, err
		}
	}

	raw := []byte(obj.PayloadJSON)
	switch obj.Kind {
	case "atom":
		var p expAtomPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			if err := addAtomDraft(&p.expAtomDraftJSON); err != nil {
				return nil, err
			}
			if p.UserAuthorizationProvenance != nil {
				add(p.UserAuthorizationProvenance.UserSourceObservationRef, false)
			}
			if p.PolicyAuthorityProvenance != nil {
				if err := addScope(p.PolicyAuthorityProvenance.HostResolvedScope); err != nil {
					return nil, err
				}
			}
		}
		if obj.RepositoryID == nil && len(p.SupportsRevisionRefs) == 0 {
			scRefs, err := expContractSupportRefs(conn, obj.RevisionID)
			if err != nil {
				return nil, err
			}
			addAll(scRefs, true)
		}

	case "procedure":
		var p expProcedurePayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			if err := addScope(p.Scope); err != nil {
				return nil, err
			}
			if err := addScope(p.Draft.Scope); err != nil {
				return nil, err
			}
			addAll(p.Draft.EvidenceRefs, false)
			addAll(p.Draft.SupportRevisionRefs, true)
			addAll(p.EvidenceRefs, false)
			addAll(p.SupportRevisionRefs, true)
			childSup := p.Draft.SupportRevisionRefs
			if len(childSup) == 0 {
				childSup = p.SupportRevisionRefs
			}
			if p.ParentRevisionID != nil && *p.ParentRevisionID != "" {
				repaired, err := expIsProcedureSupportRepair(conn, obj, *p.ParentRevisionID, childSup)
				if err != nil {
					return nil, err
				}
				if !repaired {
					add(*p.ParentRevisionID, true)
				}
			}
			if obj.RepositoryID == nil && len(childSup) == 0 {
				scRefs, err := expContractSupportRefs(conn, obj.RevisionID)
				if err != nil {
					return nil, err
				}
				addAll(scRefs, true)
			}
		}

	case "proposal":
		type propCols struct {
			targetID *string
			baseRev  *string
		}
		if cols, err := govQueryRow(conn,
			`SELECT target_id, base_revision_id FROM proposals WHERE proposal_revision_id = ?`,
			func(stmt *sqlite3.Stmt) (propCols, error) {
				return propCols{targetID: govNullText(stmt, 0), baseRev: govNullText(stmt, 1)}, nil
			}, obj.RevisionID); err == nil {
			addPtr(cols.targetID, true)
			addPtr(cols.baseRev, true)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		var p expProposalPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			if len(p.TargetID) > 0 {
				var strID string
				if json.Unmarshal(p.TargetID, &strID) == nil {
					add(strID, true)
				} else {
					var objID struct {
						ID string `json:"id"`
					}
					if json.Unmarshal(p.TargetID, &objID) == nil {
						add(objID.ID, true)
					}
				}
			}
			addPtr(p.BaseRevisionID, true)
			addAll(p.EvidenceRefs, false)
			addAll(p.SourceCohortRefs, false)
			if p.Acceptance != nil {
				ab := p.Acceptance.AuthorityBasis
				add(ab.UserSourceObservationRef, false)
				add(ab.AtomAcceptanceRevisionID, true)
				add(ab.SupportValidationRevID, false)
				addAll(ab.CorroboratingRefs, false)
				at := p.Acceptance.AcceptedTarget
				for _, r := range []string{
					at.AtomID, at.AtomRevisionID, at.CoreMembershipID,
					at.MembershipRevisionID, at.ProcedureID, at.ProcedureRevisionID,
				} {
					add(r, false)
				}
			}
			switch p.Payload.Kind {
			case "atom":
				var ap expAtomProposalJSON
				if len(p.Payload.Value) > 0 && json.Unmarshal(p.Payload.Value, &ap) == nil {
					if err := addAtomProposal(&ap); err != nil {
						return nil, err
					}
				}
			case "procedure":
				var pp expProcedureProposalJSON
				if len(p.Payload.Value) > 0 && json.Unmarshal(p.Payload.Value, &pp) == nil {
					if err := addProcProposal(&pp); err != nil {
						return nil, err
					}
				}
			case "core_membership":
				var cp expCoreMembershipPropJSON
				if len(p.Payload.Value) > 0 && json.Unmarshal(p.Payload.Value, &cp) == nil {
					addCoreProposal(&cp)
				}
			}
			if err := addAtomProposal(p.Payload.Atom); err != nil {
				return nil, err
			}
			if err := addProcProposal(p.Payload.Procedure); err != nil {
				return nil, err
			}
			addCoreProposal(p.Payload.CoreMembership)
		}

	case "core_membership":
		type cmCols struct {
			atomRev string
			scRef   string
		}
		if cols, err := govQueryRow(conn,
			`SELECT atom_revision_id, support_contract_ref FROM core_memberships WHERE membership_revision_id = ?`,
			func(stmt *sqlite3.Stmt) (cmCols, error) {
				return cmCols{atomRev: stmt.ColumnText(0), scRef: stmt.ColumnText(1)}, nil
			}, obj.RevisionID); err == nil {
			add(cols.atomRev, true)
			add(cols.scRef, true)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		var p expCoreMembershipPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			add(p.AtomRevisionID, true)
			add(p.SupportContractRef, true)
			addAll(p.AuthorizationRevisionRefs, false)
			addPtr(p.SupersedesMembershipRevisionID, false)
			add(p.CreatedByAcceptanceRef, false)
			addCoreScope(p.ScopeIdentity)
		}

	case "support_contract":
		var p expSupportContractPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			add(p.SuccessorRevisionOrMembershipRef, false)
			addAll(p.SupportRevisionRefs, true)
			addAll(p.AuthorizationRevisionRefs, false)
			add(p.PromotionProposalRevisionID, false)
			addAll(p.DependencyRefs, false)
		}

	case "semantic_digest":
		type digCols struct {
			epID      *string
			srcInstID *string
		}
		if cols, err := govQueryRow(conn,
			`SELECT episode_id, source_instance_id FROM semantic_digests WHERE semantic_digest_id = ?`,
			func(stmt *sqlite3.Stmt) (digCols, error) {
				return digCols{epID: govNullText(stmt, 0), srcInstID: govNullText(stmt, 1)}, nil
			}, obj.ObjectID); err == nil {
			addPtr(cols.epID, true)
			if obj.RepositoryID == nil && cols.srcInstID != nil && *cols.srcInstID != "" {
				sessRepos, qErr := opsQueryStrings(conn, `
					SELECT DISTINCT resolved_repository_id FROM sessions
					WHERE source_instance_id = ? AND resolved_repository_id IS NOT NULL
					UNION
					SELECT DISTINCT prospective_repository_id FROM sessions
					WHERE source_instance_id = ? AND prospective_repository_id IS NOT NULL
				`, *cols.srcInstID, *cols.srcInstID)
				if qErr != nil {
					return nil, expFailure{kind: expFailIO, msg: qErr.Error()}
				}
				for _, sr := range sessRepos {
					addRepo(sr)
				}
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		var p expSemanticDigestPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			addPtr(p.EpisodeID, true)
			addPtr(p.EpisodeRevisionID, true)
			addRepoPtr(p.RepositoryID)
			addPtr(p.WorktreeID, true)
			if p.TaskID != nil {
				if err := addTask(*p.TaskID); err != nil {
					return nil, err
				}
			}
			if p.SourceTarget != nil {
				addRepo(p.SourceTarget.RepositoryID)
				add(p.SourceTarget.WorktreeID, true)
			}
			addDigestRefs := func(refs []string) {
				for _, r := range refs {
					add(r, expIsStrictEntityRef(r))
				}
			}
			addDigestRefs(p.SelectedDirectRefs)
			addDigestRefs(p.SourceRecordRefs)
			addDigestRefs(p.SourceObservationRefs)
			for _, list := range [][]expDigestDeltaJSON{
				p.Application.ProgressDelta, p.Application.DecisionDelta, p.Application.FailedRoutes,
				p.Application.ResolvedItems, p.Application.OpenLoops, p.Application.OutcomeDelta,
				p.Application.Omissions,
			} {
				for _, d := range list {
					addDigestRefs(d.DirectRefs)
				}
			}
			for i := range p.Application.Candidates {
				c := &p.Application.Candidates[i]
				addPtr(c.TargetAtomID, true)
				addPtr(c.TargetProcID, true)
				addPtr(c.BaseRevisionID, true)
				if err := addAtomProposal(c.AtomPayload); err != nil {
					return nil, err
				}
				if err := addProcProposal(c.ProcedurePayload); err != nil {
					return nil, err
				}
			}
		}

	case "work_episode":
		var p expWorkEpisodePayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			add(p.WorkstreamID, true)
			if err := addTask(p.TaskID); err != nil {
				return nil, err
			}
			addRepoPtr(p.RepositoryInstanceID)
			addRepoPtr(p.RepositoryID)
			addPtr(p.WorktreeInstanceID, true)
			addPtr(p.WorktreeID, true)
			addPtr(p.EntryWorktreeSnapshotID, false)
			addPtr(p.ExitWorktreeSnapshotID, false)
			for _, list := range [][]string{
				p.AttemptIDs, p.FailedAttemptIDs, p.InterruptedAttemptIDs,
				p.ReturnedButUnselectedAttemptID, p.SelectedAttemptIDs,
				p.FailureRefs, p.VerificationRefs, p.CaptureReceiptRevisionIDs,
				p.OperationBurstRefs, p.WorkArtifactRefs, p.PhaseContract.EntryConditions,
			} {
				addAll(list, false)
			}
			addAll(p.SemanticDigestRefs, hasPurgedRepos)
			addAll(p.SourceObservationRefs, hasPurgedRepos)
			if p.BoundaryCandidate != nil {
				addAll(p.BoundaryCandidate.EvidenceRefs, hasPurgedRepos)
			}
		}

	case "task":
		var p expTaskPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			addAll(p.RequestRootRefs, false)
			addAll(p.EvidenceRefs, false)
			addAll(p.SourceObservationRefs, false)
		}

	case "workstream":
		var p expWorkstreamPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			if err := addTask(p.TaskID); err != nil {
				return nil, err
			}
			addRepoPtr(p.RepositoryInstanceID)
			addRepoPtr(p.RepositoryID)
			addPtr(p.WorktreeInstanceID, true)
			addPtr(p.WorktreeID, true)
			addPtr(p.ParentWorkstreamID, true)
			addAll(p.DependencyWorkstreamIDs, true)
			addAll(p.WorktreeLineageRefs, false)
		}

	case "work_attempt":
		type attCols struct {
			episodeID *string
			resumesID *string
		}
		if cols, err := govQueryRow(conn,
			`SELECT episode_id, resumes_from_attempt_id FROM work_attempts WHERE revision_id = ?`,
			func(stmt *sqlite3.Stmt) (attCols, error) {
				return attCols{episodeID: govNullText(stmt, 0), resumesID: govNullText(stmt, 1)}, nil
			}, obj.RevisionID); err == nil {
			addPtr(cols.episodeID, true)
			addPtr(cols.resumesID, false)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		var p expWorkAttemptPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			add(p.WorkstreamID, true)
			addPtr(p.EpisodeID, true)
			if err := addTask(p.TaskID); err != nil {
				return nil, err
			}
			addRepoPtr(p.RepositoryInstanceID)
			addRepoPtr(p.RepositoryID)
			addPtr(p.WorktreeInstanceID, true)
			addPtr(p.WorktreeID, true)
			addPtr(p.ResumesFromAttemptID, false)
			addAll(p.EvidenceRefs, false)
			addAll(p.SourceObservationRef, false)
			addAll(p.ResultEvidenceIDs, false)
			addAll(p.WorkArtifactRefs, false)
		}

	case "work_artifact":
		var p expWorkArtifactPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			if p.TaskID != nil {
				if err := addTask(*p.TaskID); err != nil {
					return nil, err
				}
			}
			addPtr(p.EpisodeID, false)
			addPtr(p.AttemptID, false)
			addRepoPtr(p.RepositoryInstanceID)
			addRepoPtr(p.RepositoryID)
			addPtr(p.WorktreeInstanceID, true)
			addPtr(p.WorktreeID, true)
			addAll(p.SourceObservationRefs, false)
			addAll(p.EvidenceRefs, false)
		}

	case "result_evidence":
		if attID, err := govQueryRow(conn,
			`SELECT attempt_id FROM result_evidence WHERE revision_id = ?`,
			func(stmt *sqlite3.Stmt) (string, error) {
				return stmt.ColumnText(0), nil
			}, obj.RevisionID); err == nil {
			add(attID, true)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}

	case "work_binding":
		if epID, err := govQueryRow(conn,
			`SELECT episode_id FROM work_bindings WHERE revision_id = ?`,
			func(stmt *sqlite3.Stmt) (*string, error) {
				return govNullText(stmt, 0), nil
			}, obj.RevisionID); err == nil {
			addPtr(epID, false)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		var p expWorkArtifactPayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			if p.TaskID != nil {
				if err := addTask(*p.TaskID); err != nil {
					return nil, err
				}
			}
			addRepoPtr(p.RepositoryInstanceID)
			addRepoPtr(p.RepositoryID)
			addPtr(p.WorktreeInstanceID, true)
			addPtr(p.WorktreeID, true)
			addAll(p.SourceObservationRefs, false)
			addAll(p.EvidenceRefs, false)
		}

	case "source_observation", "source_receipt":
		if obj.SourceRec != nil && obj.RepositoryID == nil {
			sessRepos, err := opsQueryStrings(conn, `
				SELECT DISTINCT resolved_repository_id FROM sessions
				WHERE (source_instance_id = ? OR session_id = ?) AND resolved_repository_id IS NOT NULL
				UNION
				SELECT DISTINCT prospective_repository_id FROM sessions
				WHERE (source_instance_id = ? OR session_id = ?) AND prospective_repository_id IS NOT NULL
			`, obj.SourceRec.SourceInstanceID, obj.SourceRec.SourceSessionRef,
				obj.SourceRec.SourceInstanceID, obj.SourceRec.SourceSessionRef)
			if err != nil {
				return nil, expFailure{kind: expFailIO, msg: err.Error()}
			}
			for _, sr := range sessRepos {
				addRepo(sr)
			}
		}
		var p expSourcePayloadJSON
		if json.Unmarshal(raw, &p) == nil {
			add(p.SourceObservationID, false)
			add(p.SourceReceiptRef, false)
			addRepoPtr(p.RepositoryInstanceID)
			addRepoPtr(p.RepositoryID)
			addPtr(p.WorktreeInstanceID, true)
			addPtr(p.WorktreeID, true)
			if p.TaskID != nil {
				if err := addTask(*p.TaskID); err != nil {
					return nil, err
				}
			}
		}

	case "worktree":
		var p struct {
			RepositoryInstanceID *string `json:"repository_instance_id"`
			RepositoryID         *string `json:"repository_id"`
		}
		if json.Unmarshal(raw, &p) == nil {
			addRepoPtr(p.RepositoryInstanceID)
			addRepoPtr(p.RepositoryID)
		}
	}
	return out, nil
}

func expLookupCurrentObject(conn *sqlite3.Conn, ref string) (expObject, error) {
	return expLookupObject(conn, ref, true)
}

func expLookupAnyObject(conn *sqlite3.Conn, ref string) (expObject, error) {
	return expLookupObject(conn, ref, false)
}

func expLookupAnyObjectOptional(conn *sqlite3.Conn, ref string) (expObject, bool, error) {
	return expLookupObjectOptional(conn, ref, false)
}

type expTableSpec struct {
	kind           string
	query          string
	argCount       int // defaults to 2 when 0
	hasIsCurrent   bool
	checkAmbiguous bool
	miscGroup      bool
	depOnly        bool
}

var expTableSpecs = []expTableSpec{
	{
		kind: "atom",
		query: `SELECT atom_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               lifecycle_status, NULL, support_state, updated_seq, payload_json, NULL
		        FROM atoms WHERE (atom_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent:   true,
		checkAmbiguous: true,
	},
	{
		kind: "procedure",
		query: `SELECT procedure_id, revision_id, is_current, repository_id, worktree_id, NULL,
		               NULL, publication_state, support_state, updated_seq, payload_json, NULL
		        FROM procedures WHERE (procedure_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent:   true,
		checkAmbiguous: true,
	},
	{
		kind: "proposal",
		query: `SELECT proposal_id, proposal_revision_id, is_current, repository_id, worktree_id, task_id,
		               status, NULL, NULL, updated_seq, payload_json, NULL
		        FROM proposals WHERE (proposal_id = ? AND is_current = 1) OR proposal_revision_id = ? LIMIT 2`,
		hasIsCurrent:   true,
		checkAmbiguous: true,
	},
	{
		kind: "core_membership",
		query: `SELECT core_membership_id, membership_revision_id, is_current, repository_id, NULL, NULL,
		               CASE WHEN active != 0 THEN 'active' ELSE 'inactive' END, NULL, NULL, updated_seq, payload_json, NULL
		        FROM core_memberships WHERE (core_membership_id = ? AND is_current = 1) OR membership_revision_id = ? LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "semantic_digest",
		query: `SELECT semantic_digest_id, semantic_digest_id, 1, repository_id, worktree_id, task_id,
		               status, NULL, NULL, updated_seq, payload_json, NULL
		        FROM semantic_digests WHERE semantic_digest_id = ?`,
		argCount: 1,
	},
	{
		kind: "task",
		query: `SELECT task_id, revision_id, is_current, NULL, NULL, NULL,
		               lifecycle, NULL, NULL, updated_seq, payload_json, NULL
		        FROM tasks WHERE (task_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "work_episode",
		query: `SELECT episode_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               lifecycle_status, NULL, NULL, updated_seq, payload_json, workstream_id
		        FROM work_episodes WHERE (episode_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "workstream",
		query: `SELECT workstream_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               status, NULL, NULL, updated_seq, payload_json, NULL
		        FROM workstreams WHERE (workstream_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "repository",
		query: `SELECT repository_id, repository_id || '@' || repository_revision, 1, repository_id, NULL, NULL,
		               NULL, NULL, NULL, updated_seq, payload_json, NULL
		        FROM repositories WHERE repository_id = ?`,
		argCount:  1,
		miscGroup: true,
	},
	{
		kind: "worktree",
		query: `SELECT worktree_id, worktree_id || '@' || worktree_revision, 1, repository_id, worktree_id, NULL,
		               lifecycle, NULL, NULL, updated_seq, payload_json, NULL
		        FROM worktrees WHERE worktree_id = ? AND is_current = 1`,
		argCount:  1,
		miscGroup: true,
	},
	{
		kind: "work_artifact",
		query: `SELECT work_artifact_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               payload_status, NULL, NULL, updated_seq, payload_json, NULL
		        FROM work_artifacts WHERE (work_artifact_id = ? AND is_current = 1) OR revision_id = ? LIMIT 1`,
		hasIsCurrent: true,
		miscGroup:    true,
	},
	{
		kind: "work_attempt",
		query: `SELECT attempt_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               lifecycle_status, NULL, NULL, updated_seq, payload_json, workstream_id
		        FROM work_attempts WHERE (attempt_id = ? AND is_current = 1) OR revision_id = ? LIMIT 1`,
		hasIsCurrent: true,
		miscGroup:    true,
	},
	{
		kind: "support_contract",
		query: `SELECT support_contract_revision_id, support_contract_revision_id, 1, NULL, NULL, NULL,
		               NULL, NULL, validation_state, updated_seq, contract_json, NULL
		        FROM support_contracts WHERE support_contract_revision_id = ?`,
		argCount:  1,
		miscGroup: true,
		depOnly:   true,
	},
	{
		kind: "result_evidence",
		query: `SELECT result_evidence_id, revision_id, is_current, NULL, NULL, NULL,
		               completeness, NULL, NULL, updated_seq, payload_json, NULL
		        FROM result_evidence WHERE (result_evidence_id = ? AND is_current = 1) OR revision_id = ? LIMIT 1`,
		hasIsCurrent: true,
		miscGroup:    true,
		depOnly:      true,
	},
	{
		kind: "work_binding",
		query: `SELECT object_id, revision_id, is_current, repository_id, worktree_id, primary_task_id,
		               resolution_state, NULL, NULL, updated_seq, payload_json, primary_workstream_id
		        FROM work_bindings WHERE (object_id = ? AND is_current = 1) OR revision_id = ? OR record_id = ? LIMIT 1`,
		argCount:     3,
		hasIsCurrent: true,
		miscGroup:    true,
		depOnly:      true,
	},
}

func expLookupObject(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, error) {
	obj, found, err := expLookupObjectOptional(conn, ref, requireCurrent)
	if err != nil {
		return expObject{}, err
	}
	if !found {
		return expObject{}, expFailure{kind: expFailConflict, msg: "object reference missing, stale, or ambiguous"}
	}
	return obj, nil
}

func expLookupObjectOptional(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	var matches []expObject
	miscMatched := false

	for _, spec := range expTableSpecs {
		if requireCurrent && spec.depOnly {
			continue
		}
		if spec.miscGroup && miscMatched {
			continue
		}
		obj, ok, err := expQueryTableSpec(conn, spec, ref, requireCurrent)
		if err != nil {
			return expObject{}, false, err
		}
		if ok {
			matches = append(matches, obj)
			if spec.miscGroup {
				miscMatched = true
			}
		}
	}
	if obj, ok, err := expQuerySourceRecord(conn, ref); err != nil {
		return expObject{}, false, err
	} else if ok {
		matches = append(matches, obj)
	}

	if len(matches) == 0 {
		return expObject{}, false, nil
	}
	if len(matches) > 1 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "object reference missing, stale, or ambiguous"}
	}
	return matches[0], true, nil
}

func expQueryTableSpec(conn *sqlite3.Conn, spec expTableSpec, ref string, requireCurrent bool) (expObject, bool, error) {
	stmt, _, err := conn.Prepare(spec.query)
	if err != nil {
		return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
	}
	defer stmt.Close()
	argCount := spec.argCount
	if argCount == 0 {
		argCount = 2
	}
	for i := 1; i <= argCount; i++ {
		stmt.BindText(i, ref)
	}
	if !stmt.Step() {
		return expObject{}, false, stmt.Err()
	}
	if spec.hasIsCurrent && requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected " + spec.kind + " revision is not current"}
	}
	objID := stmt.ColumnText(0)
	obj := expObject{
		StableKey:    spec.kind + ":" + objID,
		Kind:         spec.kind,
		ObjectID:     objID,
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: govNullText(stmt, 3),
		WorktreeID:   govNullText(stmt, 4),
		TaskID:       govNullText(stmt, 5),
		Lifecycle:    govNullText(stmt, 6),
		Publication:  govNullText(stmt, 7),
		Support:      govNullText(stmt, 8),
		UpdatedSeq:   stmt.ColumnInt64(9),
		PayloadJSON:  stmt.ColumnText(10),
		WorkstreamID: govNullText(stmt, 11),
	}
	if spec.checkAmbiguous && stmt.Step() {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "ambiguous " + spec.kind + " ref"}
	}
	return obj, true, stmt.Err()
}

func expQuerySourceRecord(conn *sqlite3.Conn, ref string) (expObject, bool, error) {
	q := `SELECT source_observation_id, source_receipt_id, source_instance_id, source_revision,
	             source_record_identity, source_session_ref, source_kind, observation_role,
	             archive_mode, source_sequence, cas_ref, protected_length, original_length,
	             event_time_us, recorded_at_us, repository_id, worktree_id, task_id,
	             surface_text, suppression_ref_hash, updated_seq, receipt_json, observation_json
	      FROM source_records WHERE source_observation_id = ? OR source_receipt_id = ? LIMIT 1`
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
	}
	defer stmt.Close()
	stmt.BindText(1, ref)
	stmt.BindText(2, ref)
	if !stmt.Step() {
		return expObject{}, false, stmt.Err()
	}
	rec := store.SourceRecord{
		SourceObservationID:  stmt.ColumnText(0),
		SourceReceiptID:      stmt.ColumnText(1),
		SourceInstanceID:     stmt.ColumnText(2),
		SourceRevision:       stmt.ColumnText(3),
		SourceRecordIdentity: stmt.ColumnText(4),
		SourceSessionRef:     stmt.ColumnText(5),
		SourceKind:           stmt.ColumnText(6),
		ObservationRole:      stmt.ColumnText(7),
		ArchiveMode:          stmt.ColumnText(8),
		SourceSequence:       stmt.ColumnInt64(9),
		CasRef:               stmt.ColumnText(10),
		ProtectedLength:      stmt.ColumnInt64(11),
		OriginalLength:       stmt.ColumnInt64(12),
		EventTimeUS:          stmt.ColumnInt64(13),
		RecordedAtUS:         stmt.ColumnInt64(14),
		RepositoryID:         govNullText(stmt, 15),
		WorktreeID:           govNullText(stmt, 16),
		TaskID:               govNullText(stmt, 17),
		SurfaceText:          govNullText(stmt, 18),
		SuppressionRefHash:   govNullText(stmt, 19),
		UpdatedSeq:           stmt.ColumnInt64(20),
		ReceiptJSON:          stmt.ColumnText(21),
		ObservationJSON:      stmt.ColumnText(22),
	}
	kind := "source_observation"
	objID := rec.SourceObservationID
	payload := rec.ObservationJSON
	if ref == rec.SourceReceiptID {
		kind = "source_receipt"
		objID = rec.SourceReceiptID
		payload = rec.ReceiptJSON
	}
	return expObject{
		StableKey:    kind + ":" + objID,
		Kind:         kind,
		ObjectID:     objID,
		RevisionID:   objID,
		RepositoryID: rec.RepositoryID,
		WorktreeID:   rec.WorktreeID,
		TaskID:       rec.TaskID,
		UpdatedSeq:   rec.UpdatedSeq,
		PayloadJSON:  payload,
		SourceRec:    &rec,
	}, true, stmt.Err()
}

func expSnapshotsEqual(a, b *expSnapshot) bool {
	if len(a.objects) != len(b.objects) ||
		len(a.dependencies) != len(b.dependencies) ||
		len(a.extraRepos) != len(b.extraRepos) {
		return false
	}
	for i := range a.objects {
		if !expObjectsEqual(a.objects[i], b.objects[i]) {
			return false
		}
	}
	for k, listA := range a.dependencies {
		listB, ok := b.dependencies[k]
		if !ok || len(listA) != len(listB) {
			return false
		}
		for i := range listA {
			if !expObjectsEqual(listA[i], listB[i]) {
				return false
			}
		}
	}
	for r := range a.extraRepos {
		if _, ok := b.extraRepos[r]; !ok {
			return false
		}
	}
	return true
}

func expObjectsEqual(a, b expObject) bool {
	return a.StableKey == b.StableKey &&
		a.Kind == b.Kind &&
		a.ObjectID == b.ObjectID &&
		a.RevisionID == b.RevisionID &&
		a.UpdatedSeq == b.UpdatedSeq &&
		a.PayloadJSON == b.PayloadJSON
}

// ---- Confined export staging & atomic Renameat2(RENAME_NOREPLACE) publish ----

type expOwnedFile struct {
	name string
	dev  uint64
	ino  uint64
}

type expStage struct {
	parent      *security.ConfinedRoot
	root        *security.ConfinedRoot
	locator     string
	destination string
	files       []expOwnedFile
	bytes       uint64
	published   bool
}

func expCreateStage(dataDir string) (*expStage, error) {
	dataRoot, err := security.OpenOwnedPrivate(dataDir)
	if err != nil {
		return nil, expFailure{kind: expFailIO, msg: "open data_dir confined failed"}
	}
	defer func() { _ = dataRoot.Close() }()

	exportsPath := filepath.Join(dataDir, "exports")
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	if err := unix.Lstat(exportsPath, &st); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			return nil, expFailure{kind: expFailIO, msg: "stat exports dir failed"}
		}
		if err := os.Mkdir(exportsPath, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, expFailure{kind: expFailIO, msg: "mkdir exports dir failed"}
		}
		if err := os.Chmod(exportsPath, 0o700); err != nil {
			return nil, expFailure{kind: expFailIO, msg: "chmod exports dir failed"}
		}
		if err := unix.Lstat(exportsPath, &st); err != nil {
			return nil, expFailure{kind: expFailIO, msg: "re-stat exports dir failed"}
		}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid || st.Mode&0o777 != 0o700 {
		return nil, expFailure{kind: expFailIO, msg: "exports dir must be owned private 0700"}
	}
	if err := dataRoot.RevalidateStable(); err != nil {
		return nil, expFailure{kind: expFailIO, msg: "data_dir changed during exports setup"}
	}

	parent, err := security.OpenOwnedPrivate(exportsPath)
	if err != nil {
		return nil, expFailure{kind: expFailIO, msg: "open exports confined failed"}
	}
	ok := false
	defer func() {
		if !ok {
			_ = parent.Close()
		}
	}()

	reqID, err := opsNewUUIDv7()
	if err != nil {
		return nil, expFailure{kind: expFailIO, msg: err.Error()}
	}
	destination := "export-" + reqID
	stagingName := ".staging-" + destination
	locator := filepath.Join(exportsPath, stagingName)

	if err := parent.RevalidateStable(); err != nil {
		return nil, expFailure{kind: expFailIO, msg: "exports dir changed before staging"}
	}
	if err := os.Mkdir(locator, 0o700); err != nil {
		return nil, expFailure{kind: expFailIO, msg: "create staging dir failed"}
	}
	createdDir := true
	defer func() {
		if !ok && createdDir {
			_ = os.Remove(locator)
		}
	}()
	if err := os.Chmod(locator, 0o700); err != nil {
		return nil, expFailure{kind: expFailIO, msg: "chmod staging dir failed"}
	}
	var createdSt unix.Stat_t
	if err := unix.Lstat(locator, &createdSt); err != nil {
		return nil, expFailure{kind: expFailIO, msg: "stat staging dir failed"}
	}
	stageRoot, err := security.OpenOwnedPrivate(locator)
	if err != nil {
		return nil, expFailure{kind: expFailIO, msg: "open staging confined failed"}
	}
	if stageRoot.Identity().Dev != createdSt.Dev || stageRoot.Identity().Ino != createdSt.Ino {
		createdDir = false
		_ = stageRoot.Close()
		return nil, expFailure{kind: expFailIO, msg: "staging dir identity mismatch"}
	}

	ok = true
	return &expStage{
		parent:      parent,
		root:        stageRoot,
		locator:     locator,
		destination: destination,
	}, nil
}

func (st *expStage) writeFile(ctx context.Context, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return expFailure{kind: expFailLimit, msg: "export deadline expired"}
	}
	nextBytes := st.bytes + uint64(len(data))
	if nextBytes < st.bytes || nextBytes > ExportMaxOutputBytes {
		return expFailure{kind: expFailLimit, msg: "export exceeds 160 MiB cap"}
	}
	if err := st.root.RevalidateStable(); err != nil {
		return expFailure{kind: expFailIO, msg: "staging dir changed"}
	}

	targetPath := filepath.Join(st.locator, name)
	fd, err := unix.Open(targetPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return expFailure{kind: expFailIO, msg: "create staged export file failed"}
	}
	closed := false
	defer func() {
		if !closed {
			_ = unix.Close(fd)
		}
	}()
	var fstat unix.Stat_t
	if err := unix.Fstat(fd, &fstat); err != nil {
		return expFailure{kind: expFailIO, msg: "fstat staged export file failed"}
	}
	st.files = append(st.files, expOwnedFile{name: name, dev: fstat.Dev, ino: fstat.Ino})

	if err := unix.Fchmod(fd, 0o600); err != nil {
		return expFailure{kind: expFailIO, msg: "fchmod staged export file failed"}
	}
	if err := expWriteAllFD(fd, data); err != nil {
		return expFailure{kind: expFailIO, msg: "write staged export file failed"}
	}
	if err := unix.Fsync(fd); err != nil {
		return expFailure{kind: expFailIO, msg: "fsync staged export file failed"}
	}
	closed = true
	if err := unix.Close(fd); err != nil {
		return expFailure{kind: expFailIO, msg: "close staged export file failed"}
	}
	st.bytes = nextBytes
	return nil
}

func (st *expStage) syncDir() error {
	dirFD, err := unix.Open(st.locator, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return expFailure{kind: expFailIO, msg: "open staging dir for sync failed"}
	}
	syncErr := unix.Fsync(dirFD)
	closeErr := unix.Close(dirFD)
	if syncErr != nil || closeErr != nil {
		return expFailure{kind: expFailIO, msg: "fsync staging dir failed"}
	}
	return nil
}

func (st *expStage) publish(ctx context.Context) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, expFailure{kind: expFailLimit, msg: "export deadline expired"}
	}
	target := filepath.Join(filepath.Dir(st.locator), st.destination)
	renameErr := st.parent.PublishDirectoryNoReplace(st.root, st.destination)

	matches := false
	if pubRoot, err := security.OpenOwnedPrivate(target); err == nil {
		matches = pubRoot.Identity().Dev == st.root.Identity().Dev &&
			pubRoot.Identity().Ino == st.root.Identity().Ino
		_ = pubRoot.Close()
	}
	if !matches && renameErr != nil {
		if st.root.RevalidateStable() == nil {
			return "", false, expFailure{kind: expFailIO, msg: "publish export rename failed"}
		}
		st.published = true
		return target, false, nil
	}
	st.published = true

	synced := false
	if pfd, err := unix.Open(st.parent.Path(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
		synced = unix.Fsync(pfd) == nil
		_ = unix.Close(pfd)
	}
	_ = st.root.Close()
	_ = st.parent.Close()
	return target, renameErr == nil && matches && synced, nil
}

func (st *expStage) cleanupIfUnpublished() {
	if st == nil {
		return
	}
	if !st.published && st.root != nil && st.root.RevalidateStable() == nil {
		for _, f := range st.files {
			child := filepath.Join(st.locator, f.name)
			var fst unix.Stat_t
			if unix.Lstat(child, &fst) == nil &&
				fst.Mode&unix.S_IFMT == unix.S_IFREG &&
				fst.Dev == f.dev && fst.Ino == f.ino {
				_ = os.Remove(child)
			}
		}
		if st.root.RevalidateStable() == nil {
			_ = os.Remove(st.locator)
		}
	}
	if st.root != nil {
		_ = st.root.Close()
	}
	if st.parent != nil {
		_ = st.parent.Close()
	}
}

func expStageObject(
	ctx context.Context,
	stage *expStage,
	index int,
	frontier uint64,
	obj expObject,
	casReader ExportCASReader,
) error {
	var prettyBuf bytes.Buffer
	if err := json.Indent(&prettyBuf, []byte(obj.PayloadJSON), "", "  "); err != nil {
		prettyBuf.Reset()
		prettyBuf.WriteString(obj.PayloadJSON)
	}
	prettyJSON := prettyBuf.String()

	var doc strings.Builder
	fmt.Fprintf(&doc,
		"# EverTrace selected object\n\nFrontier: %d\n\nObject: %s\n\nRevision: %s\n\nScope: (%s, %s, %s)\n\nLifecycle: %s; publication: %s; support: %s\n\nComplete stored content (selected object only):\n\n",
		frontier,
		obj.ObjectID,
		obj.RevisionID,
		expOptStr(obj.RepositoryID),
		expOptStr(obj.TaskID),
		expOptStr(obj.WorktreeID),
		expOptStr(obj.Lifecycle),
		expOptStr(obj.Publication),
		expOptStr(obj.Support),
	)
	for _, line := range strings.Split(prettyJSON, "\n") {
		doc.WriteString("    ")
		doc.WriteString(line)
		doc.WriteByte('\n')
	}

	// If this is a source_record and protected bytes are available via CASReader, attach them.
	if obj.SourceRec != nil && casReader != nil {
		rawBytes, err := casReader.ReadProtectedSource(ctx, *obj.SourceRec, ExportMaxOutputBytes-stage.bytes)
		if err != nil {
			return expFailure{kind: expFailCorrupt, msg: "protected source bytes unavailable"}
		}
		if len(rawBytes) > 0 {
			if expIsPlainUTF8Text(rawBytes) {
				doc.WriteString("\n## Complete protected source\n\n")
				for _, line := range strings.Split(string(rawBytes), "\n") {
					doc.WriteString("    ")
					doc.WriteString(line)
					doc.WriteByte('\n')
				}
			} else {
				attachment := fmt.Sprintf("%02d-protected.bin", index)
				fmt.Fprintf(&doc, "\nComplete protected source bytes: [%s](%s) (%d bytes).\n", attachment, attachment, len(rawBytes))
				if err := stage.writeFile(ctx, attachment, rawBytes); err != nil {
					return err
				}
			}
		}
	}

	mdName := fmt.Sprintf("%02d-object.md", index)
	return stage.writeFile(ctx, mdName, []byte(doc.String()))
}

func expOptStr(s *string) string {
	if s == nil || *s == "" {
		return "none"
	}
	return *s
}

func expIsPlainUTF8Text(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' {
			return false
		}
	}
	return true
}

type expInspectedDir struct {
	root  *security.ConfinedRoot
	files []ExportFileEntry
}

func expInspectDirectory(dataDir, exportID string, requestedFile *string) (*expInspectedDir, error) {
	dataRoot, err := security.OpenOwnedPrivate(dataDir)
	if err != nil {
		return nil, model.NewError(model.ErrorInternal, "open data_dir failed")
	}
	_ = dataRoot.Close()

	exportsPath := filepath.Join(dataDir, "exports")
	exportsRoot, err := security.OpenOwnedPrivate(exportsPath)
	if err != nil {
		return nil, model.NewError(model.ErrorNotFound, "exports directory not found")
	}
	_ = exportsRoot.Close()

	targetPath := filepath.Join(exportsPath, exportID)
	exportRoot, err := security.OpenOwnedPrivate(targetPath)
	if err != nil {
		return nil, model.NewError(model.ErrorNotFound, "export bundle not found")
	}
	ok := false
	defer func() {
		if !ok {
			_ = exportRoot.Close()
		}
	}()

	entries, err := os.ReadDir(targetPath)
	if err != nil {
		return nil, model.NewError(model.ErrorInternal, "read export directory failed")
	}
	euid := uint32(os.Geteuid())
	files := make([]ExportFileEntry, 0, len(entries))
	mdSet := make(map[string]struct{})
	for _, de := range entries {
		name := de.Name()
		if !ValidExportFileName(name) {
			return nil, model.NewError(model.ErrorInternal, "unexpected file in export bundle")
		}
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(targetPath, name), &st); err != nil {
			return nil, model.NewError(model.ErrorInternal, "stat export entry failed")
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != euid || st.Mode&0o077 != 0 || st.Size < 0 || uint64(st.Size) > ExportMaxOutputBytes {
			return nil, model.NewError(model.ErrorInternal, "invalid export entry permissions or size")
		}
		files = append(files, ExportFileEntry{FileName: name, SizeBytes: uint64(st.Size)})
		if strings.HasSuffix(name, "-object.md") {
			mdSet[name] = struct{}{}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].FileName < files[j].FileName })

	for _, f := range files {
		if strings.HasSuffix(f.FileName, "-protected.bin") {
			if _, hasMD := mdSet[f.FileName[:2]+"-object.md"]; !hasMD {
				return nil, model.NewError(model.ErrorStoreCorrupt, "orphan protected attachment in export")
			}
		}
	}
	if len(mdSet) == 0 || len(mdSet) > MaxExportSelections {
		return nil, model.NewError(model.ErrorStoreCorrupt, "invalid export bundle file count")
	}
	if requestedFile != nil && !expContainsFile(files, *requestedFile) {
		return nil, model.NewError(model.ErrorNotFound, "requested export file not found")
	}
	if err := exportRoot.RevalidateStable(); err != nil {
		return nil, model.NewError(model.ErrorInternal, "export directory changed during inspection")
	}
	ok = true
	return &expInspectedDir{root: exportRoot, files: files}, nil
}

func expContainsFile(files []ExportFileEntry, name string) bool {
	for _, f := range files {
		if f.FileName == name {
			return true
		}
	}
	return false
}

func expMapConfinedErr(err error) error {
	switch {
	case errors.Is(err, security.ErrInvalidPath):
		return model.NewError(model.ErrorInvalidInput, err.Error())
	case errors.Is(err, security.ErrChanged):
		return model.NewError(model.ErrorConflict, err.Error())
	case errors.Is(err, security.ErrLimitExceeded):
		return model.NewError(model.ErrorResourceExhausted, err.Error())
	case errors.Is(err, security.ErrUnsupportedType):
		return model.NewError(model.ErrorUntrusted, err.Error())
	default:
		return model.NewError(model.ErrorInternal, err.Error())
	}
}

func expWriteAllFD(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func expPreadAll(fd int, buf []byte, offset int64) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := unix.Pread(fd, buf[total:], offset+int64(total))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			break
		}
		total += n
	}
	return total, nil
}
