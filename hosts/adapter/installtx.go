package adapter

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"evertrace/core/security"

	"golang.org/x/sys/unix"
)

const MaxInstallFileBytes int64 = 1024 * 1024

var (
	ErrInstallInvalidType        = errors.New("adapter: installation target has invalid path, type, or format")
	ErrInstallInvalidPermissions = errors.New("adapter: installation target or parent has unsafe permissions")
	ErrInstallResourceExhausted  = errors.New("adapter: installation file exceeds 1 MiB budget")
	ErrInstallConcurrentEdit     = errors.New("adapter: target file changed concurrently (TOCTOU)")
	ErrInstallIO                 = errors.New("adapter: installation filesystem operation failed")
)

var installNonceCounter atomic.Uint64

func nextInstallNonce() string {
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf(
		"%d-%d-%d-%s",
		os.Getpid(),
		time.Now().UnixNano(),
		installNonceCounter.Add(1),
		hex.EncodeToString(rnd[:]),
	)
}

type InstallFile struct {
	path string
	base string

	parentFD  int
	parentDev uint64
	parentIno uint64

	hasOriginal   bool
	originalID    security.FileIdentity
	originalBytes []byte

	hasPublished bool
	publishedID  security.FileIdentity

	hasDesired   bool
	desiredBytes []byte

	backupName string
	backupPath string
	hasBackup  bool
	backupID   security.FileIdentity

	tempName string
	tempPath string
	hasTemp  bool

	changed bool
	mode    uint32
	closed  bool
}

func OpenInstallFile(path string) (*InstallFile, error) {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil || len(parts) == 0 {
		return nil, ErrInstallInvalidType
	}
	uid := uint32(os.Geteuid())

	parentFD, parentSt, err := openNoSymlinkParentDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if parentSt.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(parentFD)
		return nil, ErrInstallInvalidType
	}
	if parentSt.Uid != uid || parentSt.Mode&0o022 != 0 {
		_ = unix.Close(parentFD)
		return nil, ErrInstallInvalidPermissions
	}

	base := parts[len(parts)-1]
	f := &InstallFile{
		path:      path,
		base:      base,
		parentFD:  parentFD,
		parentDev: parentSt.Dev,
		parentIno: parentSt.Ino,
		mode:      0o600,
	}

	var st unix.Stat_t
	err = security.FstatatNoEINTR(parentFD, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			_ = f.Close()
			return nil, ErrInstallInvalidType
		}
		if st.Uid != uid || st.Mode&0o022 != 0 {
			_ = f.Close()
			return nil, ErrInstallInvalidPermissions
		}
		if st.Size < 0 || st.Size > MaxInstallFileBytes {
			_ = f.Close()
			return nil, ErrInstallResourceExhausted
		}
		beforeID := security.FileIdentityFromStat(&st)
		content, err := readExactAt(parentFD, base, beforeID)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		f.hasOriginal = true
		f.originalID = beforeID
		f.originalBytes = content
	} else if !errors.Is(err, unix.ENOENT) {
		_ = f.Close()
		return nil, ErrInstallIO
	}

	return f, nil
}

func (f *InstallFile) Close() error {
	if f == nil || f.closed {
		return nil
	}
	f.closed = true
	if f.parentFD >= 0 {
		err := unix.Close(f.parentFD)
		f.parentFD = -1
		return err
	}
	return nil
}

func (f *InstallFile) Path() string { return f.path }

func (f *InstallFile) Original() ([]byte, bool) {
	if !f.hasOriginal {
		return nil, false
	}
	out := make([]byte, len(f.originalBytes))
	copy(out, f.originalBytes)
	return out, true
}

func (f *InstallFile) OriginalIdentity() (security.FileIdentity, bool) {
	return f.originalID, f.hasOriginal
}

func (f *InstallFile) PublishedIdentity() (security.FileIdentity, bool) {
	return f.publishedID, f.hasPublished
}

func (f *InstallFile) BackupPath() string { return f.backupPath }
func (f *InstallFile) TempPath() string   { return f.tempPath }
func (f *InstallFile) IsChanged() bool    { return f.changed }

func (f *InstallFile) SetMode(mode uint32) {
	f.mode = mode & 0o777
}

func (f *InstallFile) SetDesired(content []byte) {
	cp := make([]byte, len(content))
	copy(cp, content)
	f.desiredBytes = cp
	f.hasDesired = true
}

func (f *InstallFile) SetDelete() {
	f.desiredBytes = nil
	f.hasDesired = false
}

func (f *InstallFile) IsUnchangedFromOriginal() bool {
	if f.hasOriginal != f.hasDesired {
		return false
	}
	if !f.hasOriginal {
		return true
	}
	return bytes.Equal(f.originalBytes, f.desiredBytes)
}

func (f *InstallFile) originalIDPtr() *security.FileIdentity {
	if !f.hasOriginal {
		return nil
	}
	id := f.originalID
	return &id
}

func (f *InstallFile) publishedIDPtr() *security.FileIdentity {
	if !f.hasPublished {
		return nil
	}
	id := f.publishedID
	return &id
}

func (f *InstallFile) Revalidate(expected *security.FileIdentity) error {
	if f.closed || f.parentFD < 0 {
		return ErrInstallIO
	}
	parentPath := filepath.Dir(f.path)
	var curParent, heldParent unix.Stat_t
	if err := security.FstatatNoEINTR(unix.AT_FDCWD, parentPath, &curParent, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrInstallIO
	}
	if err := security.FstatNoEINTR(f.parentFD, &heldParent); err != nil {
		return ErrInstallIO
	}
	if curParent.Mode&unix.S_IFMT != unix.S_IFDIR ||
		heldParent.Dev != curParent.Dev ||
		heldParent.Ino != curParent.Ino ||
		heldParent.Dev != f.parentDev ||
		heldParent.Ino != f.parentIno {
		return ErrInstallConcurrentEdit
	}

	var cur unix.Stat_t
	err := security.FstatatNoEINTR(f.parentFD, f.base, &cur, unix.AT_SYMLINK_NOFOLLOW)
	if expected == nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return ErrInstallConcurrentEdit
	}
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ErrInstallConcurrentEdit
		}
		return ErrInstallIO
	}
	if cur.Mode&unix.S_IFMT != unix.S_IFREG || !security.FileIdentityFromStat(&cur).SameStamp(*expected) {
		return ErrInstallConcurrentEdit
	}
	return nil
}

func (f *InstallFile) Publish() error {
	if err := f.Revalidate(f.originalIDPtr()); err != nil {
		return err
	}
	if f.IsUnchangedFromOriginal() {
		return nil
	}
	if f.hasDesired {
		if int64(len(f.desiredBytes)) > MaxInstallFileBytes {
			return ErrInstallResourceExhausted
		}
		if f.mode&0o022 != 0 {
			return ErrInstallInvalidPermissions
		}
	}

	if f.hasOriginal {
		if err := f.writeBackup(); err != nil {
			return err
		}
	}
	if err := f.Revalidate(f.originalIDPtr()); err != nil {
		return err
	}

	if f.hasDesired {
		return f.publishReplacement()
	}
	if err := unix.Unlinkat(f.parentFD, f.base, 0); err != nil {
		return ErrInstallIO
	}
	f.changed = true
	f.hasPublished = false
	if err := security.FsyncFD(f.parentFD); err != nil {
		return ErrInstallIO
	}
	return nil
}

func (f *InstallFile) writeBackup() error {
	backupName := ".evertrace-backup-" + nextInstallNonce()
	backupPath := filepath.Join(filepath.Dir(f.path), backupName)
	fd, err := security.OpenatNoEINTR(f.parentFD, backupName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return ErrInstallIO
	}
	f.backupName = backupName
	f.backupPath = backupPath
	f.hasBackup = true

	writeErr := func() error {
		if err := security.FchmodNoEINTR(fd, 0o600); err != nil {
			return ErrInstallIO
		}
		if err := security.WriteAllFD(fd, f.originalBytes); err != nil {
			return ErrInstallIO
		}
		if err := security.FsyncFD(fd); err != nil {
			return ErrInstallIO
		}
		var st unix.Stat_t
		if err := security.FstatNoEINTR(fd, &st); err != nil {
			return ErrInstallIO
		}
		f.backupID = security.FileIdentityFromStat(&st)
		return nil
	}()
	closeErr := unix.Close(fd)
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return ErrInstallIO
	}
	if err := security.FsyncFD(f.parentFD); err != nil {
		return ErrInstallIO
	}
	return nil
}

func (f *InstallFile) publishReplacement() error {
	tmpName := ".evertrace-install-" + nextInstallNonce()
	tmpPath := filepath.Join(filepath.Dir(f.path), tmpName)
	fd, err := security.OpenatNoEINTR(f.parentFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return ErrInstallIO
	}
	f.tempName = tmpName
	f.tempPath = tmpPath
	f.hasTemp = true

	var heldTmpID security.FileIdentity
	var hasHeldTmp bool

	pubErr := func() error {
		if err := security.WriteAllFD(fd, f.desiredBytes); err != nil {
			return ErrInstallIO
		}
		if err := security.FchmodNoEINTR(fd, f.mode); err != nil {
			return ErrInstallIO
		}
		if err := security.FsyncFD(fd); err != nil {
			return ErrInstallIO
		}
		var st unix.Stat_t
		if err := security.FstatNoEINTR(fd, &st); err != nil {
			return ErrInstallIO
		}
		heldTmpID = security.FileIdentityFromStat(&st)
		hasHeldTmp = true

		if err := f.Revalidate(f.originalIDPtr()); err != nil {
			return err
		}
		if err := security.RenameatNoEINTR(f.parentFD, tmpName, f.parentFD, f.base); err != nil {
			return ErrInstallIO
		}
		f.changed = true
		f.hasTemp = false
		f.tempName = ""
		f.tempPath = ""

		// Re-stat the held fd after rename so publishedID reflects any post-rename ctime update.
		var postSt unix.Stat_t
		if err := security.FstatNoEINTR(fd, &postSt); err != nil {
			return ErrInstallIO
		}
		f.publishedID = security.FileIdentityFromStat(&postSt)
		f.hasPublished = true
		if err := security.FsyncFD(f.parentFD); err != nil {
			return ErrInstallIO
		}
		return nil
	}()

	if f.hasTemp && hasHeldTmp {
		var curTmp unix.Stat_t
		if err := security.FstatatNoEINTR(f.parentFD, tmpName, &curTmp, unix.AT_SYMLINK_NOFOLLOW); err == nil &&
			curTmp.Mode&unix.S_IFMT == unix.S_IFREG &&
			security.FileIdentityFromStat(&curTmp).SameStamp(heldTmpID) {
			if unix.Unlinkat(f.parentFD, tmpName, 0) == nil {
				f.hasTemp = false
				f.tempName = ""
				f.tempPath = ""
			}
		}
	}
	_ = unix.Close(fd)
	return pubErr
}

// Rollback restores the backup only if Revalidate proves no concurrent edit since Publish.
func (f *InstallFile) Rollback() error {
	if f.IsUnchangedFromOriginal() || !f.changed {
		return f.Revalidate(f.originalIDPtr())
	}
	if err := f.Revalidate(f.publishedIDPtr()); err != nil {
		return err
	}

	if f.hasOriginal {
		if !f.hasBackup || f.backupName == "" {
			return ErrInstallIO
		}
		uid := uint32(os.Geteuid())
		var st unix.Stat_t
		if err := security.FstatatNoEINTR(f.parentFD, f.backupName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return ErrInstallIO
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG ||
			st.Uid != uid ||
			st.Mode&0o777 != 0o600 ||
			!security.FileIdentityFromStat(&st).SameStamp(f.backupID) {
			return ErrInstallConcurrentEdit
		}
		content, err := readExactAt(f.parentFD, f.backupName, f.backupID)
		if err != nil {
			return err
		}
		if !bytes.Equal(content, f.originalBytes) {
			return ErrInstallConcurrentEdit
		}
		restoreMode := f.originalID.Mode & 0o777
		if restoreMode == 0 || restoreMode&0o022 != 0 {
			restoreMode = f.mode
		}
		if err := chmodAtRegular(f.parentFD, f.backupName, f.backupID, restoreMode); err != nil {
			return err
		}
		if err := security.RenameatNoEINTR(f.parentFD, f.backupName, f.parentFD, f.base); err != nil {
			return ErrInstallIO
		}
	} else if f.hasPublished {
		if err := unix.Unlinkat(f.parentFD, f.base, 0); err != nil {
			return ErrInstallIO
		}
	}

	if err := security.FsyncFD(f.parentFD); err != nil {
		return ErrInstallIO
	}
	return nil
}

type Tx struct {
	files []*InstallFile
}

type TxResult struct {
	Backups []string
}

type TxError struct {
	Stage          string
	Cause          error
	Preserved      []string
	RollbackErrors []error
}

func (e *TxError) Error() string {
	return fmt.Sprintf("adapter: install tx failed during %s: %v (preserved: %v)", e.Stage, e.Cause, e.Preserved)
}

func (e *TxError) Unwrap() error {
	return e.Cause
}

func NewTx() *Tx {
	return &Tx{}
}

func (tx *Tx) Add(f *InstallFile) *InstallFile {
	tx.files = append(tx.files, f)
	return f
}

func (tx *Tx) Stage(path string, desired []byte) (*InstallFile, error) {
	f, err := OpenInstallFile(path)
	if err != nil {
		return nil, err
	}
	f.SetDesired(desired)
	tx.files = append(tx.files, f)
	return f, nil
}

func (tx *Tx) StageDelete(path string) (*InstallFile, error) {
	f, err := OpenInstallFile(path)
	if err != nil {
		return nil, err
	}
	f.SetDelete()
	tx.files = append(tx.files, f)
	return f, nil
}

func (tx *Tx) Files() []*InstallFile {
	return tx.files
}

func (tx *Tx) Backups() []string {
	var out []string
	for _, f := range tx.files {
		if f.BackupPath() != "" {
			out = append(out, f.BackupPath())
		}
	}
	return out
}

func (tx *Tx) Commit(postPublish func() error) (*TxResult, error) {
	stage := "pre-publish validation"
	for _, f := range tx.files {
		if err := f.Revalidate(f.originalIDPtr()); err != nil {
			preserved, rbErrs := tx.Rollback()
			return nil, &TxError{
				Stage:          stage,
				Cause:          err,
				Preserved:      preserved,
				RollbackErrors: rbErrs,
			}
		}
	}

	stage = "configuration publication"
	for _, f := range tx.files {
		if err := f.Publish(); err != nil {
			preserved, rbErrs := tx.Rollback()
			return nil, &TxError{
				Stage:          stage,
				Cause:          err,
				Preserved:      preserved,
				RollbackErrors: rbErrs,
			}
		}
	}

	if postPublish != nil {
		stage = "post-publish verification"
		for _, f := range tx.files {
			expected := f.publishedIDPtr()
			if f.IsUnchangedFromOriginal() {
				expected = f.originalIDPtr()
			}
			if err := f.Revalidate(expected); err != nil {
				preserved, rbErrs := tx.Rollback()
				return nil, &TxError{
					Stage:          stage,
					Cause:          err,
					Preserved:      preserved,
					RollbackErrors: rbErrs,
				}
			}
		}
		stage = "post-publish hook"
		if err := postPublish(); err != nil {
			preserved, rbErrs := tx.Rollback()
			return nil, &TxError{
				Stage:          stage,
				Cause:          err,
				Preserved:      preserved,
				RollbackErrors: rbErrs,
			}
		}
	}

	return &TxResult{Backups: tx.Backups()}, nil
}

func (tx *Tx) Rollback() ([]string, []error) {
	var (
		preserved []string
		errs      []error
	)
	for i := len(tx.files) - 1; i >= 0; i-- {
		f := tx.files[i]
		if err := f.Rollback(); err != nil {
			errs = append(errs, err)
			preserved = append(preserved, f.Path())
		}
		if f.TempPath() != "" {
			preserved = append(preserved, f.TempPath())
		}
		if bp := f.BackupPath(); bp != "" {
			var st unix.Stat_t
			if unix.Fstatat(unix.AT_FDCWD, bp, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
				preserved = append(preserved, bp)
			}
		}
	}
	return preserved, errs
}

func (tx *Tx) Close() error {
	var firstErr error
	for _, f := range tx.files {
		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func EnsureInstallParent(dir string) error {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil {
		return ErrInstallInvalidType
	}
	cur := "/"
	for _, part := range parts {
		next := filepath.Join(cur, part)
		var st unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, next, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return ErrInstallInvalidType
			}
			cur = next
			continue
		}
		if !errors.Is(err, unix.ENOENT) {
			return ErrInstallIO
		}
		if err := unix.Mkdir(next, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return ErrInstallIO
		}
		if err := unix.Fstatat(unix.AT_FDCWD, next, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return ErrInstallIO
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ErrInstallInvalidType
		}
		cur = next
	}
	return nil
}

func DirExistsNoSymlink(dir string) (bool, error) {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil {
		return false, ErrInstallInvalidType
	}
	cur := "/"
	for _, part := range parts {
		cur = filepath.Join(cur, part)
		var st unix.Stat_t
		err := security.FstatatNoEINTR(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return false, ErrInstallInvalidType
			}
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, ErrInstallIO
	}
	return true, nil
}

func ShellQuotePath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", ErrInstallInvalidType
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return "", ErrInstallInvalidType
		}
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'", nil
}

func openNoSymlinkParentDir(parentPath string) (int, unix.Stat_t, error) {
	fd, st, err := security.OpenNoSymlinkDir(parentPath)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, security.ErrInvalidPath) {
			return -1, unix.Stat_t{}, ErrInstallInvalidType
		}
		return -1, unix.Stat_t{}, ErrInstallIO
	}
	return fd, st, nil
}

func readExactAt(parentFD int, name string, expected security.FileIdentity) ([]byte, error) {
	fd, err := security.OpenatNoEINTR(parentFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, ErrInstallInvalidType
		}
		return nil, ErrInstallIO
	}
	defer unix.Close(fd)

	var opened unix.Stat_t
	if err := security.FstatNoEINTR(fd, &opened); err != nil {
		return nil, ErrInstallIO
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG || !security.FileIdentityFromStat(&opened).SameStamp(expected) {
		return nil, ErrInstallConcurrentEdit
	}

	limit := expected.Size
	buf := make([]byte, 0, int(limit))
	var chunk [8192]byte
	for {
		n, err := security.ReadNoEINTR(fd, chunk[:])
		if err != nil {
			return nil, ErrInstallIO
		}
		if n == 0 {
			break
		}
		if int64(len(buf)+n) > limit {
			return nil, ErrInstallConcurrentEdit
		}
		buf = append(buf, chunk[:n]...)
	}
	if int64(len(buf)) != limit {
		return nil, ErrInstallConcurrentEdit
	}

	var after, entry unix.Stat_t
	if err := security.FstatNoEINTR(fd, &after); err != nil {
		return nil, ErrInstallIO
	}
	if err := security.FstatatNoEINTR(parentFD, name, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, ErrInstallIO
	}
	if !security.FileIdentityFromStat(&after).SameStamp(expected) ||
		!security.FileIdentityFromStat(&entry).SameStamp(expected) {
		return nil, ErrInstallConcurrentEdit
	}
	return buf, nil
}

func chmodAtRegular(parentFD int, name string, expected security.FileIdentity, mode uint32) error {
	fd, err := security.OpenatNoEINTR(parentFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrInstallIO
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := security.FstatNoEINTR(fd, &st); err != nil {
		return ErrInstallIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !security.FileIdentityFromStat(&st).SameStamp(expected) {
		return ErrInstallConcurrentEdit
	}
	if err := security.FchmodNoEINTR(fd, mode); err != nil {
		return ErrInstallIO
	}
	return nil
}
