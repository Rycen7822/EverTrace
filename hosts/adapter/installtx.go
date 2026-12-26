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

	hasOriginal   bool
	originalID    security.FileIdentity
	originalBytes []byte

	hasPublished bool
	publishedID  security.FileIdentity

	hasDesired   bool
	desiredBytes []byte

	backupPath string
	tempPath   string

	changed bool
	mode    uint32
	closed  bool
}

func mapSafeErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrSafeInvalidPerms):
		return ErrInstallInvalidPermissions
	case errors.Is(err, ErrSafeInvalidType):
		return ErrInstallInvalidType
	case errors.Is(err, ErrSafeOversize):
		return ErrInstallResourceExhausted
	case errors.Is(err, ErrSafeChanged):
		return ErrInstallConcurrentEdit
	default:
		return ErrInstallIO
	}
}

func OpenInstallFile(path string) (*InstallFile, error) {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil || len(parts) == 0 {
		return nil, ErrInstallInvalidType
	}
	uid := []uint32{uint32(os.Geteuid())}
	parent := filepath.Dir(path)
	realDirs, err := AncestorsAreRealDirs(parent, false)
	if err != nil {
		return nil, mapSafeErr(err)
	}
	if !realDirs {
		return nil, ErrInstallInvalidType
	}
	if _, err := CheckDir(parent, uid); err != nil {
		return nil, mapSafeErr(err)
	}

	f := &InstallFile{path: path, mode: 0o600}
	st, err := LstatNoFollow(path)
	if err == nil {
		if err := ValidateSafeStat(&st, unix.S_IFREG, uid); err != nil {
			return nil, mapSafeErr(err)
		}
		if st.Size < 0 || st.Size > MaxInstallFileBytes {
			return nil, ErrInstallResourceExhausted
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, ErrInstallIO
		}
		if int64(len(content)) > MaxInstallFileBytes {
			return nil, ErrInstallResourceExhausted
		}
		f.hasOriginal = true
		f.originalID = security.FileIdentityFromStat(&st)
		f.originalBytes = content
	} else if !errors.Is(err, ErrSafeNotFound) {
		return nil, mapSafeErr(err)
	}
	return f, nil
}

func (f *InstallFile) Close() error {
	if f != nil {
		f.closed = true
	}
	return nil
}

func (f *InstallFile) Path() string { return f.path }

func (f *InstallFile) Original() ([]byte, bool) {
	if !f.hasOriginal {
		return nil, false
	}
	return append([]byte(nil), f.originalBytes...), true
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

func (f *InstallFile) SetMode(mode uint32) { f.mode = mode & 0o777 }

func (f *InstallFile) SetDesired(content []byte) {
	f.desiredBytes = append([]byte(nil), content...)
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
	return !f.hasOriginal || bytes.Equal(f.originalBytes, f.desiredBytes)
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
	if f.closed {
		return ErrInstallIO
	}
	st, err := LstatNoFollow(f.path)
	if expected == nil {
		if errors.Is(err, ErrSafeNotFound) {
			return nil
		}
		return ErrInstallConcurrentEdit
	}
	if err != nil {
		if errors.Is(err, ErrSafeNotFound) {
			return ErrInstallConcurrentEdit
		}
		return ErrInstallIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !security.FileIdentityFromStat(&st).SameStamp(*expected) {
		return ErrInstallConcurrentEdit
	}
	return nil
}

func writePrivateFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrInstallIO
	}
	_, wErr := file.Write(data)
	var chErr error
	if wErr == nil && mode != 0o600 {
		chErr = file.Chmod(mode)
	}
	var syncErr error
	if wErr == nil && chErr == nil {
		syncErr = file.Sync()
	}
	cErr := file.Close()
	if wErr != nil || chErr != nil || syncErr != nil || cErr != nil {
		_ = os.Remove(path)
		return ErrInstallIO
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

	parent := filepath.Dir(f.path)
	if f.hasOriginal {
		backupPath := filepath.Join(parent, ".evertrace-backup-"+nextInstallNonce())
		if err := writePrivateFile(backupPath, f.originalBytes, 0o600); err != nil {
			return err
		}
		f.backupPath = backupPath
	}

	if !f.hasDesired {
		if err := os.Remove(f.path); err != nil {
			return ErrInstallIO
		}
		f.changed = true
		f.hasPublished = false
		return nil
	}

	tmpPath := filepath.Join(parent, ".evertrace-install-"+nextInstallNonce())
	if err := writePrivateFile(tmpPath, f.desiredBytes, os.FileMode(f.mode)); err != nil {
		return err
	}
	f.tempPath = tmpPath
	if err := os.Rename(tmpPath, f.path); err != nil {
		_ = os.Remove(tmpPath)
		return ErrInstallIO
	}
	f.tempPath = ""
	f.changed = true

	st, err := LstatNoFollow(f.path)
	if err != nil {
		return ErrInstallIO
	}
	f.publishedID = security.FileIdentityFromStat(&st)
	f.hasPublished = true
	return nil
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
		if f.backupPath == "" {
			return ErrInstallIO
		}
		restoreMode := f.originalID.Mode & 0o777
		if restoreMode == 0 || restoreMode&0o022 != 0 {
			restoreMode = f.mode
		}
		if err := os.Chmod(f.backupPath, os.FileMode(restoreMode)); err != nil {
			return ErrInstallIO
		}
		if err := os.Rename(f.backupPath, f.path); err != nil {
			return ErrInstallIO
		}
		return nil
	}
	if f.hasPublished {
		if err := os.Remove(f.path); err != nil {
			return ErrInstallIO
		}
	}
	return nil
}

func EnsureInstallParent(dir string) error {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil {
		return ErrInstallInvalidType
	}
	cur := "/"
	for _, part := range parts {
		cur = filepath.Join(cur, part)
		st, err := LstatNoFollow(cur)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return ErrInstallInvalidType
			}
			continue
		}
		if !errors.Is(err, ErrSafeNotFound) {
			return ErrInstallIO
		}
		if err := os.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return ErrInstallIO
		}
		if st, err := LstatNoFollow(cur); err != nil {
			return ErrInstallIO
		} else if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ErrInstallInvalidType
		}
	}
	return nil
}

func DirExistsNoSymlink(dir string) (bool, error) {
	if _, err := security.ValidateLexicalAbsolutePath(dir); err != nil {
		return false, ErrInstallInvalidType
	}
	realDirs, err := AncestorsAreRealDirs(dir, true)
	if err != nil {
		return false, ErrInstallIO
	}
	if !realDirs {
		return false, ErrInstallInvalidType
	}
	st, err := LstatNoFollow(dir)
	if errors.Is(err, ErrSafeNotFound) {
		return false, nil
	}
	if err != nil {
		return false, ErrInstallIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false, ErrInstallInvalidType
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
