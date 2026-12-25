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
	Lifecycle    *string
	Publication  *string
	Support      *string
	UpdatedSeq   int64
	PayloadJSON  string
	SourceRec    *store.SourceRecord
}

type expSnapshot struct {
	frontier        uint64
	objects         []expObject
	dependencies    map[string][]expObject
	deletedTargets  map[string]struct{} // "<kind>:<id>"
	purgedRepos     map[string]struct{}
	suppressedRefs  map[string]struct{}
}

func (s *OpsService) expResolveSelection(ctx context.Context, selections []ipc.HumanExportSelection) (*expSnapshot, error) {
	snap := &expSnapshot{
		dependencies:   make(map[string][]expObject),
		deletedTargets: make(map[string]struct{}),
		purgedRepos:    make(map[string]struct{}),
		suppressedRefs: make(map[string]struct{}),
	}

	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}
		snap.frontier = opsUint64(meta.SeqCounter)

		dels, err := rx.ListObjectDeletions()
		if err != nil {
			return expFailure{kind: expFailCorrupt, msg: err.Error()}
		}
		for _, d := range dels {
			snap.deletedTargets[d.TargetKind+":"+d.TargetID] = struct{}{}
		}
		purges, err := rx.ListScopePurges()
		if err != nil {
			return expFailure{kind: expFailCorrupt, msg: err.Error()}
		}
		for _, p := range purges {
			snap.purgedRepos[p.RepositoryID] = struct{}{}
		}
		supps, err := rx.ListSuppressionHashes()
		if err != nil {
			return expFailure{kind: expFailCorrupt, msg: err.Error()}
		}
		for _, sh := range supps {
			snap.suppressedRefs[sh.RefHash] = struct{}{}
		}

		byKey := make(map[string]expObject, len(selections))
		orderKeys := make([]string, 0, len(selections))
		charged := make(map[string]struct{})
		remainingMeta := uint64(expMaxMetadataBytes)
		pendingRefs := make([]string, 0)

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
			deps, err := expDirectDependencies(rx, obj)
			if err != nil {
				return err
			}
			pendingRefs = append(pendingRefs, deps...)
		}

		// Collect transitive dependencies within bounded budget.
		visitedRef := make(map[string]struct{})
		for len(pendingRefs) > 0 {
			if err := ctx.Err(); err != nil {
				return expFailure{kind: expFailLimit, msg: "export deadline expired"}
			}
			ref := pendingRefs[0]
			pendingRefs = pendingRefs[1:]
			if ref == "" {
				continue
			}
			if _, done := visitedRef[ref]; done {
				continue
			}
			if len(visitedRef) >= expMaxDependencies {
				return expFailure{kind: expFailLimit, msg: "dependency count limit exceeded"}
			}
			visitedRef[ref] = struct{}{}

			depObj, err := expLookupAnyObject(rx.Conn(), ref)
			if err != nil {
				var fail expFailure
				if errors.As(err, &fail) && fail.kind == expFailConflict {
					// Referenced external/unmaterialized ref (e.g. non-row ref string); record empty list.
					snap.dependencies[ref] = nil
					continue
				}
				return err
			}
			if err := expChargeMeta(depObj, charged, &remainingMeta); err != nil {
				return err
			}
			snap.dependencies[ref] = []expObject{depObj}
			nextDeps, err := expDirectDependencies(rx, depObj)
			if err != nil {
				return err
			}
			pendingRefs = append(pendingRefs, nextDeps...)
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
	checkOne := func(obj expObject) error {
		// Check object deletion tombstones.
		if obj.Kind == "atom" || obj.Kind == "procedure" || obj.Kind == "core_membership" {
			if _, deleted := snap.deletedTargets[obj.Kind+":"+obj.ObjectID]; deleted {
				return expFailure{kind: expFailDenied, msg: "object deleted"}
			}
		}
		// Check repository purge tombstones and collect controlling repos.
		if obj.RepositoryID != nil && *obj.RepositoryID != "" {
			if _, purged := snap.purgedRepos[*obj.RepositoryID]; purged {
				return expFailure{kind: expFailDenied, msg: "repository purged"}
			}
			rid, err := model.ParseRepositoryID(*obj.RepositoryID)
			if err != nil {
				return expFailure{kind: expFailCorrupt, msg: "corrupt repository_id"}
			}
			repoSet[rid] = struct{}{}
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

	if len(repoSet) == 0 {
		return nil
	}
	repoIDs := make([]model.RepositoryID, 0, len(repoSet))
	for rid := range repoSet {
		repoIDs = append(repoIDs, rid)
	}
	blocked, err := s.assessBlockedRepositories(ctx, repoIDs)
	if err != nil {
		return expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	if len(blocked) > 0 {
		return expFailure{kind: expFailDenied, msg: "repository read restricted"}
	}
	return nil
}

func expDirectDependencies(rx *store.ReadTx, obj expObject) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	add := func(ref string) {
		if ref == "" || ref == obj.ObjectID || ref == obj.RevisionID {
			return
		}
		if _, ok := seen[ref]; ok {
			return
		}
		seen[ref] = struct{}{}
		out = append(out, ref)
	}

	// Relations outgoing from revision or object ID.
	for _, srcID := range []string{obj.RevisionID, obj.ObjectID} {
		rels, err := rx.ListOutgoingRelations(srcID, "", 64)
		if err != nil {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, rel := range rels {
			add(rel.TargetID)
		}
	}
	if obj.WorktreeID != nil {
		add(*obj.WorktreeID)
	}
	if obj.TaskID != nil {
		add(*obj.TaskID)
	}

	// Extract well-known reference arrays from JSON payload for dependency tracking.
	var payload map[string]any
	if json.Unmarshal([]byte(obj.PayloadJSON), &payload) == nil {
		for _, key := range []string{
			"source_observation_refs", "evidence_refs", "supports_revision_refs",
			"support_revision_refs", "supersedes_revision_refs", "contradicts_revision_refs",
			"request_root_refs", "merged_revision_refs",
		} {
			if arr, ok := payload[key].([]any); ok {
				for _, elem := range arr {
					if str, ok := elem.(string); ok {
						add(str)
					}
				}
			}
		}
		for _, key := range []string{"atom_revision_id", "base_revision_id", "episode_id"} {
			if str, ok := payload[key].(string); ok {
				add(str)
			}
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

func expLookupObject(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, error) {
	var matches []expObject

	// 1. atoms
	if obj, ok, err := expQueryAtom(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 2. procedures
	if obj, ok, err := expQueryProcedure(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 3. proposals
	if obj, ok, err := expQueryProposal(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 4. core_memberships
	if obj, ok, err := expQueryCoreMembership(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 5. semantic_digests
	if obj, ok, err := expQueryDigest(conn, ref); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 6. source_records (obs: or src:)
	if obj, ok, err := expQuerySourceRecord(conn, ref); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 7. tasks
	if obj, ok, err := expQueryTask(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 8. work_episodes
	if obj, ok, err := expQueryEpisode(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 9. workstreams
	if obj, ok, err := expQueryWorkstream(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}
	// 10. repositories / worktrees / work_artifacts / result_evidence / work_attempts
	if obj, ok, err := expQueryWorkMisc(conn, ref, requireCurrent); err != nil {
		return expObject{}, err
	} else if ok {
		matches = append(matches, obj)
	}

	if len(matches) != 1 {
		return expObject{}, expFailure{kind: expFailConflict, msg: "object reference missing, stale, or ambiguous"}
	}
	return matches[0], nil
}

func expQueryAtom(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	q := `SELECT atom_id, revision_id, is_current, repository_id, worktree_id, task_id, lifecycle_status, support_state, updated_seq, payload_json
	      FROM atoms WHERE (atom_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`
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
	isCur := stmt.ColumnInt64(2) != 0
	if requireCurrent && !isCur {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected atom revision is not current"}
	}
	lc := stmt.ColumnText(6)
	obj := expObject{
		StableKey:    "atom:" + stmt.ColumnText(0),
		Kind:         "atom",
		ObjectID:     stmt.ColumnText(0),
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: expNullText(stmt, 3),
		WorktreeID:   expNullText(stmt, 4),
		TaskID:       expNullText(stmt, 5),
		Lifecycle:    &lc,
		Support:      expNullText(stmt, 7),
		UpdatedSeq:   stmt.ColumnInt64(8),
		PayloadJSON:  stmt.ColumnText(9),
	}
	if stmt.Step() {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "ambiguous atom ref"}
	}
	return obj, true, stmt.Err()
}

func expQueryProcedure(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	q := `SELECT procedure_id, revision_id, is_current, repository_id, worktree_id, publication_state, support_state, updated_seq, payload_json
	      FROM procedures WHERE (procedure_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`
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
	if requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected procedure revision is not current"}
	}
	pub := stmt.ColumnText(5)
	obj := expObject{
		StableKey:    "procedure:" + stmt.ColumnText(0),
		Kind:         "procedure",
		ObjectID:     stmt.ColumnText(0),
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: expNullText(stmt, 3),
		WorktreeID:   expNullText(stmt, 4),
		Publication:  &pub,
		Support:      expNullText(stmt, 6),
		UpdatedSeq:   stmt.ColumnInt64(7),
		PayloadJSON:  stmt.ColumnText(8),
	}
	if stmt.Step() {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "ambiguous procedure ref"}
	}
	return obj, true, stmt.Err()
}

func expQueryProposal(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	q := `SELECT proposal_id, proposal_revision_id, is_current, repository_id, worktree_id, task_id, status, updated_seq, payload_json
	      FROM proposals WHERE (proposal_id = ? AND is_current = 1) OR proposal_revision_id = ? LIMIT 2`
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
	if requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected proposal revision is not current"}
	}
	st := stmt.ColumnText(6)
	obj := expObject{
		StableKey:    "proposal:" + stmt.ColumnText(0),
		Kind:         "proposal",
		ObjectID:     stmt.ColumnText(0),
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: expNullText(stmt, 3),
		WorktreeID:   expNullText(stmt, 4),
		TaskID:       expNullText(stmt, 5),
		Lifecycle:    &st,
		UpdatedSeq:   stmt.ColumnInt64(7),
		PayloadJSON:  stmt.ColumnText(8),
	}
	if stmt.Step() {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "ambiguous proposal ref"}
	}
	return obj, true, stmt.Err()
}

func expQueryCoreMembership(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	q := `SELECT core_membership_id, membership_revision_id, is_current, repository_id, active, updated_seq, payload_json
	      FROM core_memberships WHERE (core_membership_id = ? AND is_current = 1) OR membership_revision_id = ? LIMIT 2`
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
	if requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected core membership revision is not current"}
	}
	lc := "inactive"
	if stmt.ColumnInt64(4) != 0 {
		lc = "active"
	}
	obj := expObject{
		StableKey:    "core_membership:" + stmt.ColumnText(0),
		Kind:         "core_membership",
		ObjectID:     stmt.ColumnText(0),
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: expNullText(stmt, 3),
		Lifecycle:    &lc,
		UpdatedSeq:   stmt.ColumnInt64(5),
		PayloadJSON:  stmt.ColumnText(6),
	}
	return obj, true, stmt.Err()
}

func expQueryDigest(conn *sqlite3.Conn, ref string) (expObject, bool, error) {
	q := `SELECT semantic_digest_id, repository_id, worktree_id, task_id, status, updated_seq, payload_json
	      FROM semantic_digests WHERE semantic_digest_id = ?`
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
	}
	defer stmt.Close()
	stmt.BindText(1, ref)
	if !stmt.Step() {
		return expObject{}, false, stmt.Err()
	}
	id := stmt.ColumnText(0)
	st := stmt.ColumnText(4)
	return expObject{
		StableKey:    "semantic_digest:" + id,
		Kind:         "semantic_digest",
		ObjectID:     id,
		RevisionID:   id,
		RepositoryID: expNullText(stmt, 1),
		WorktreeID:   expNullText(stmt, 2),
		TaskID:       expNullText(stmt, 3),
		Lifecycle:    &st,
		UpdatedSeq:   stmt.ColumnInt64(5),
		PayloadJSON:  stmt.ColumnText(6),
	}, true, stmt.Err()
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
		RepositoryID:         expNullText(stmt, 15),
		WorktreeID:           expNullText(stmt, 16),
		TaskID:               expNullText(stmt, 17),
		SurfaceText:          expNullText(stmt, 18),
		SuppressionRefHash:   expNullText(stmt, 19),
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

func expQueryTask(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	q := `SELECT task_id, revision_id, is_current, lifecycle, updated_seq, payload_json
	      FROM tasks WHERE (task_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`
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
	if requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected task revision is not current"}
	}
	lc := stmt.ColumnText(3)
	return expObject{
		StableKey:   "task:" + stmt.ColumnText(0),
		Kind:        "task",
		ObjectID:    stmt.ColumnText(0),
		RevisionID:  stmt.ColumnText(1),
		Lifecycle:   &lc,
		UpdatedSeq:  stmt.ColumnInt64(4),
		PayloadJSON: stmt.ColumnText(5),
	}, true, stmt.Err()
}

func expQueryEpisode(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	q := `SELECT episode_id, revision_id, is_current, repository_id, worktree_id, task_id, lifecycle_status, updated_seq, payload_json
	      FROM work_episodes WHERE (episode_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`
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
	if requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected episode revision is not current"}
	}
	lc := stmt.ColumnText(6)
	return expObject{
		StableKey:    "work_episode:" + stmt.ColumnText(0),
		Kind:         "work_episode",
		ObjectID:     stmt.ColumnText(0),
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: expNullText(stmt, 3),
		WorktreeID:   expNullText(stmt, 4),
		TaskID:       expNullText(stmt, 5),
		Lifecycle:    &lc,
		UpdatedSeq:   stmt.ColumnInt64(7),
		PayloadJSON:  stmt.ColumnText(8),
	}, true, stmt.Err()
}

func expQueryWorkstream(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	q := `SELECT workstream_id, revision_id, is_current, repository_id, worktree_id, task_id, status, updated_seq, payload_json
	      FROM workstreams WHERE (workstream_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`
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
	if requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected workstream revision is not current"}
	}
	st := stmt.ColumnText(6)
	return expObject{
		StableKey:    "workstream:" + stmt.ColumnText(0),
		Kind:         "workstream",
		ObjectID:     stmt.ColumnText(0),
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: expNullText(stmt, 3),
		WorktreeID:   expNullText(stmt, 4),
		TaskID:       expNullText(stmt, 5),
		Lifecycle:    &st,
		UpdatedSeq:   stmt.ColumnInt64(7),
		PayloadJSON:  stmt.ColumnText(8),
	}, true, stmt.Err()
}

func expQueryWorkMisc(conn *sqlite3.Conn, ref string, requireCurrent bool) (expObject, bool, error) {
	// repositories
	{
		stmt, _, err := conn.Prepare(`SELECT repository_id, repository_revision, updated_seq, payload_json FROM repositories WHERE repository_id = ?`)
		if err != nil {
			return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
		}
		stmt.BindText(1, ref)
		if stmt.Step() {
			id := stmt.ColumnText(0)
			rev := fmt.Sprintf("%s@%d", id, stmt.ColumnInt64(1))
			obj := expObject{
				StableKey:    "repository:" + id,
				Kind:         "repository",
				ObjectID:     id,
				RevisionID:   rev,
				RepositoryID: &id,
				UpdatedSeq:   stmt.ColumnInt64(2),
				PayloadJSON:  stmt.ColumnText(3),
			}
			stmt.Close()
			return obj, true, nil
		}
		stmt.Close()
	}
	// worktrees
	{
		stmt, _, err := conn.Prepare(`SELECT worktree_id, worktree_revision, repository_id, lifecycle, updated_seq, payload_json FROM worktrees WHERE worktree_id = ? AND is_current = 1`)
		if err != nil {
			return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
		}
		stmt.BindText(1, ref)
		if stmt.Step() {
			id := stmt.ColumnText(0)
			rev := fmt.Sprintf("%s@%d", id, stmt.ColumnInt64(1))
			rid := stmt.ColumnText(2)
			lc := stmt.ColumnText(3)
			obj := expObject{
				StableKey:    "worktree:" + id,
				Kind:         "worktree",
				ObjectID:     id,
				RevisionID:   rev,
				RepositoryID: &rid,
				WorktreeID:   &id,
				Lifecycle:    &lc,
				UpdatedSeq:   stmt.ColumnInt64(4),
				PayloadJSON:  stmt.ColumnText(5),
			}
			stmt.Close()
			return obj, true, nil
		}
		stmt.Close()
	}
	// work_artifacts
	{
		stmt, _, err := conn.Prepare(`SELECT work_artifact_id, revision_id, is_current, repository_id, worktree_id, task_id, payload_status, updated_seq, payload_json FROM work_artifacts WHERE (work_artifact_id = ? AND is_current = 1) OR revision_id = ? LIMIT 1`)
		if err != nil {
			return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
		}
		stmt.BindText(1, ref)
		stmt.BindText(2, ref)
		if stmt.Step() {
			if requireCurrent && stmt.ColumnInt64(2) == 0 {
				stmt.Close()
				return expObject{}, false, expFailure{kind: expFailConflict, msg: "artifact revision not current"}
			}
			lc := stmt.ColumnText(6)
			obj := expObject{
				StableKey:    "work_artifact:" + stmt.ColumnText(0),
				Kind:         "work_artifact",
				ObjectID:     stmt.ColumnText(0),
				RevisionID:   stmt.ColumnText(1),
				RepositoryID: expNullText(stmt, 3),
				WorktreeID:   expNullText(stmt, 4),
				TaskID:       expNullText(stmt, 5),
				Lifecycle:    &lc,
				UpdatedSeq:   stmt.ColumnInt64(7),
				PayloadJSON:  stmt.ColumnText(8),
			}
			stmt.Close()
			return obj, true, nil
		}
		stmt.Close()
	}
	// work_attempts
	{
		stmt, _, err := conn.Prepare(`SELECT attempt_id, revision_id, is_current, repository_id, worktree_id, task_id, lifecycle_status, updated_seq, payload_json FROM work_attempts WHERE (attempt_id = ? AND is_current = 1) OR revision_id = ? LIMIT 1`)
		if err != nil {
			return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
		}
		stmt.BindText(1, ref)
		stmt.BindText(2, ref)
		if stmt.Step() {
			if requireCurrent && stmt.ColumnInt64(2) == 0 {
				stmt.Close()
				return expObject{}, false, expFailure{kind: expFailConflict, msg: "attempt revision not current"}
			}
			lc := stmt.ColumnText(6)
			obj := expObject{
				StableKey:    "work_attempt:" + stmt.ColumnText(0),
				Kind:         "work_attempt",
				ObjectID:     stmt.ColumnText(0),
				RevisionID:   stmt.ColumnText(1),
				RepositoryID: expNullText(stmt, 3),
				WorktreeID:   expNullText(stmt, 4),
				TaskID:       expNullText(stmt, 5),
				Lifecycle:    &lc,
				UpdatedSeq:   stmt.ColumnInt64(7),
				PayloadJSON:  stmt.ColumnText(8),
			}
			stmt.Close()
			return obj, true, nil
		}
		stmt.Close()
	}
	return expObject{}, false, nil
}

func expNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnText(col)
	return &v
}

func expSnapshotsEqual(a, b *expSnapshot) bool {
	if len(a.objects) != len(b.objects) || len(a.dependencies) != len(b.dependencies) {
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

	reqID, err := opsNewUUIDv7()
	if err != nil {
		_ = parent.Close()
		return nil, expFailure{kind: expFailIO, msg: err.Error()}
	}
	destination := "export-" + reqID
	stagingName := ".staging-" + destination
	locator := filepath.Join(exportsPath, stagingName)

	if err := parent.RevalidateStable(); err != nil {
		_ = parent.Close()
		return nil, expFailure{kind: expFailIO, msg: "exports dir changed before staging"}
	}
	if err := os.Mkdir(locator, 0o700); err != nil {
		_ = parent.Close()
		return nil, expFailure{kind: expFailIO, msg: "create staging dir failed"}
	}
	if err := os.Chmod(locator, 0o700); err != nil {
		_ = os.Remove(locator)
		_ = parent.Close()
		return nil, expFailure{kind: expFailIO, msg: "chmod staging dir failed"}
	}
	var createdSt unix.Stat_t
	if err := unix.Lstat(locator, &createdSt); err != nil {
		_ = os.Remove(locator)
		_ = parent.Close()
		return nil, expFailure{kind: expFailIO, msg: "stat staging dir failed"}
	}
	stageRoot, err := security.OpenOwnedPrivate(locator)
	if err != nil {
		_ = os.Remove(locator)
		_ = parent.Close()
		return nil, expFailure{kind: expFailIO, msg: "open staging confined failed"}
	}
	if stageRoot.Identity().Dev != createdSt.Dev || stageRoot.Identity().Ino != createdSt.Ino {
		_ = stageRoot.Close()
		_ = parent.Close()
		return nil, expFailure{kind: expFailIO, msg: "staging dir identity mismatch"}
	}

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
	var fstat unix.Stat_t
	if err := unix.Fstat(fd, &fstat); err != nil {
		_ = unix.Close(fd)
		return expFailure{kind: expFailIO, msg: "fstat staged export file failed"}
	}
	st.files = append(st.files, expOwnedFile{name: name, dev: fstat.Dev, ino: fstat.Ino})

	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = unix.Close(fd)
		return expFailure{kind: expFailIO, msg: "fchmod staged export file failed"}
	}
	if err := expWriteAllFD(fd, data); err != nil {
		_ = unix.Close(fd)
		return expFailure{kind: expFailIO, msg: "write staged export file failed"}
	}
	if err := unix.Fsync(fd); err != nil {
		_ = unix.Close(fd)
		return expFailure{kind: expFailIO, msg: "fsync staged export file failed"}
	}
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

	entries, err := os.ReadDir(targetPath)
	if err != nil {
		_ = exportRoot.Close()
		return nil, model.NewError(model.ErrorInternal, "read export directory failed")
	}
	euid := uint32(os.Geteuid())
	files := make([]ExportFileEntry, 0, len(entries))
	mdSet := make(map[string]struct{})
	for _, de := range entries {
		name := de.Name()
		if !ValidExportFileName(name) {
			_ = exportRoot.Close()
			return nil, model.NewError(model.ErrorInternal, "unexpected file in export bundle")
		}
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(targetPath, name), &st); err != nil {
			_ = exportRoot.Close()
			return nil, model.NewError(model.ErrorInternal, "stat export entry failed")
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != euid || st.Mode&0o077 != 0 || st.Size < 0 || uint64(st.Size) > ExportMaxOutputBytes {
			_ = exportRoot.Close()
			return nil, model.NewError(model.ErrorInternal, "invalid export entry permissions or size")
		}
		files = append(files, ExportFileEntry{
			FileName:  name,
			SizeBytes: uint64(st.Size),
		})
		if strings.HasSuffix(name, "-object.md") {
			mdSet[name] = struct{}{}
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].FileName < files[j].FileName
	})

	for _, f := range files {
		if strings.HasSuffix(f.FileName, "-protected.bin") {
			expectedMD := f.FileName[:2] + "-object.md"
			if _, ok := mdSet[expectedMD]; !ok {
				_ = exportRoot.Close()
				return nil, model.NewError(model.ErrorStoreCorrupt, "orphan protected attachment in export")
			}
		}
	}
	if len(mdSet) == 0 || len(mdSet) > MaxExportSelections {
		_ = exportRoot.Close()
		return nil, model.NewError(model.ErrorStoreCorrupt, "invalid export bundle file count")
	}
	if requestedFile != nil {
		found := false
		for _, f := range files {
			if f.FileName == *requestedFile {
				found = true
				break
			}
		}
		if !found {
			_ = exportRoot.Close()
			return nil, model.NewError(model.ErrorNotFound, "requested export file not found")
		}
	}
	if err := exportRoot.RevalidateStable(); err != nil {
		_ = exportRoot.Close()
		return nil, model.NewError(model.ErrorInternal, "export directory changed during inspection")
	}
	return &expInspectedDir{root: exportRoot, files: files}, nil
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
