package ops

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"evertrace/core/model"
	"evertrace/edge/ipc"
)

const (
	MaxExportSelections           = 64
	ExportStreamChunkBytes        = 64 * 1024
	ExportDownloadMaxChunk uint32 = 256 * 1024
	ExportMaxOutputBytes   uint64 = 160 * 1024 * 1024

	expMaxDependencies  = 256
	expMaxMetadataBytes = 8 * 1024 * 1024
	expDefaultDeadline  = 30 * time.Second
)

type ExportFileEntry struct {
	FileName  string `json:"file_name"`
	SizeBytes uint64 `json:"size_bytes"`
}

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

type WebExportResult struct {
	Result ipc.HumanExportResult `json:"result"`
	Files  []ExportFileEntry     `json:"files"`
}

type ExportDownloadStream struct {
	svc           *Service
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

func (s *ExportDownloadStream) FileName() string { return s.fileName }

func (s *ExportDownloadStream) MediaType() string { return s.mediaType }

func (s *ExportDownloadStream) TotalBytes() uint64 { return s.totalBytes }

// NextChunk yields the preflighted chunk-0 buffer on the first call, then
// checks sessionActive before each subsequent 64 KiB read.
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

func ValidExportID(value string) bool {
	raw, ok := strings.CutPrefix(value, "export-")
	if !ok {
		return false
	}
	_, err := model.ParseUUIDv7(raw)
	return err == nil
}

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

// ExportForWeb exports selected objects with Result.Path redacted to nil and returns the sorted file list.
func (s *Service) ExportForWeb(ctx context.Context, selections []ipc.HumanExportSelection) (*WebExportResult, error) {
	res := s.Export(ctx, selections, true)
	res.Path = nil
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

func (s *Service) Export(ctx context.Context, selections []ipc.HumanExportSelection, redactPath bool) *ipc.HumanExportResult {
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

func (s *Service) exportInner(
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

	snap1, err := s.expResolveSelection(ctx, selections)
	if err != nil {
		return err
	}
	result.Frontier = snap1.frontier
	result.ObjectCount = uint16(len(snap1.objects))

	if err := s.expCheckAccess(ctx, snap1); err != nil {
		return err
	}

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
func (s *Service) ReadExportDownload(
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

// OpenExportDownloadStream preflights chunk 0 so callers return structured errors
// before emitting HTTP 200 streaming headers.
func (s *Service) OpenExportDownloadStream(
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
