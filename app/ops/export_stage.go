package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/model"
	"evertrace/core/security"
	"golang.org/x/sys/unix"
)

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
