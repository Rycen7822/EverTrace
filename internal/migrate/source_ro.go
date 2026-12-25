package migrate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"evertrace/internal/security"

	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	// LegacyApplicationID is 0x4556534A ("EVSJ"), identifying Rust v4-v8 SQLite stores.
	LegacyApplicationID int64 = 0x4556534A
	minLegacyUserVer    int64 = 4
	maxLegacyUserVer    int64 = 8
)

// legacySourceLock holds an optional non-mutating flock on an existing sibling
// `<parent>/<source_data_dir>.writer.lock` file. It never creates a lock file in
// the source parent directory so dry-runs and read-only sources remain untouched.
type legacySourceLock struct {
	fd int
}

func acquireOptionalSourceLock(sourceDataDir string) (*legacySourceLock, error) {
	parent := filepath.Dir(sourceDataDir)
	lockName := filepath.Base(sourceDataDir) + ".writer.lock"
	lockPath := filepath.Join(parent, lockName)

	fd, err := unix.Open(lockPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return &legacySourceLock{fd: -1}, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: source lock path is symlink: %s", ErrUnsafePath, lockPath)
		}
		return nil, fmt.Errorf("migrate: open source lock %q: %w", lockPath, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: fstat source lock: %v", ErrUnsafePath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: source lock is not a regular file", ErrUnsafePath)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrWriterAlreadyRunning
		}
		return nil, fmt.Errorf("migrate: flock source writer lock: %w", err)
	}
	return &legacySourceLock{fd: fd}, nil
}

func (l *legacySourceLock) Close() {
	if l == nil || l.fd < 0 {
		return
	}
	_ = unix.Flock(l.fd, unix.LOCK_UN)
	_ = unix.Close(l.fd)
	l.fd = -1
}

// roSQLiteHandle wraps a strictly read-only SQLite connection along with any
// disposable temp copy created when an uncheckpointed non-empty -wal existed.
type roSQLiteHandle struct {
	conn    *sqlite3.Conn
	tempDir string
	dev     uint64
	ino     uint64
}

func (h *roSQLiteHandle) Close() error {
	var firstErr error
	if h == nil {
		return nil
	}
	if h.conn != nil {
		firstErr = h.conn.Close()
		h.conn = nil
	}
	if h.tempDir != "" {
		if err := os.RemoveAll(h.tempDir); err != nil && firstErr == nil {
			firstErr = err
		}
		h.tempDir = ""
	}
	return firstErr
}

// validateNoSymlinkPath verifies every directory component from "/" to path has no
// symlinks and returns the final unix.Stat_t (regular file or directory).
func validateNoSymlinkPath(path string, expectDir bool) (unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil || len(parts) == 0 {
		return unix.Stat_t{}, fmt.Errorf("%w: invalid absolute path %q", ErrUnsafePath, path)
	}
	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return unix.Stat_t{}, fmt.Errorf("%w: open /: %v", ErrUnsafePath, err)
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()
	for _, comp := range parts[:len(parts)-1] {
		nextFD, err := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		curFD = -1
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return unix.Stat_t{}, os.ErrNotExist
			}
			return unix.Stat_t{}, fmt.Errorf("%w: ancestor %q: %v", ErrUnsafePath, comp, err)
		}
		curFD = nextFD
	}

	var st unix.Stat_t
	if err := unix.Fstatat(curFD, parts[len(parts)-1], &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, os.ErrNotExist
		}
		return unix.Stat_t{}, fmt.Errorf("%w: stat %q: %v", ErrUnsafePath, path, err)
	}
	ft := st.Mode & unix.S_IFMT
	if expectDir && ft != unix.S_IFDIR {
		return unix.Stat_t{}, fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, path)
	}
	if !expectDir && ft != unix.S_IFREG {
		return unix.Stat_t{}, fmt.Errorf("%w: %q is not a regular file", ErrUnsafePath, path)
	}
	return st, nil
}

// hashRegularFileNoFollow computes the SHA-256 hex digest of path without following symlinks.
func hashRegularFileNoFollow(path string) (string, unix.Stat_t, error) {
	st, err := validateNoSymlinkPath(path, false)
	if err != nil {
		return "", unix.Stat_t{}, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", unix.Stat_t{}, fmt.Errorf("%w: open %q: %v", ErrUnsafePath, path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var fdSt unix.Stat_t
	if err := unix.Fstat(fd, &fdSt); err != nil {
		return "", unix.Stat_t{}, err
	}
	if fdSt.Dev != st.Dev || fdSt.Ino != st.Ino || fdSt.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", unix.Stat_t{}, fmt.Errorf("%w: file identity changed while hashing %q", ErrUnsafePath, path)
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", unix.Stat_t{}, err
	}
	return hex.EncodeToString(h.Sum(nil)), fdSt, nil
}

// openLegacySQLiteReadOnly opens a legacy SQLite database strictly read-only without
// creating or modifying ANY file or sidecar (-wal/-shm) in the source directory.
//   - If no non-empty `-wal` exists, opens directly with `file:<encoded>?mode=ro&immutable=1`
//     and `OPEN_READONLY|OPEN_URI|OPEN_NOFOLLOW` + `PRAGMA query_only = ON`.
//   - If a non-empty `-wal` exists (uncheckpointed unclean stop), copies `.sqlite` + `-wal` + `-shm`
//     into a private `0700` temp directory and opens the staged copy read-only so uncommitted
//     WAL frames are visible while the source directory experiences zero writes.
func openLegacySQLiteReadOnly(dbPath string) (*roSQLiteHandle, error) {
	dbSt, err := validateNoSymlinkPath(dbPath, false)
	if err != nil {
		return nil, err
	}

	walPath := dbPath + "-wal"
	shmPath := dbPath + "-shm"
	hasDirtyWAL := false
	if walSt, walErr := validateNoSymlinkPath(walPath, false); walErr == nil {
		if walSt.Size > 0 {
			hasDirtyWAL = true
		}
	} else if !errors.Is(walErr, os.ErrNotExist) {
		return nil, walErr
	}
	if _, shmErr := validateNoSymlinkPath(shmPath, false); shmErr != nil && !errors.Is(shmErr, os.ErrNotExist) {
		return nil, shmErr
	}

	if !hasDirtyWAL {
		uri := immutableReadOnlyURI(dbPath)
		conn, err := sqlite3.OpenFlags(uri, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
		if err != nil {
			return nil, fmt.Errorf("migrate: open read-only immutable %q: %w", dbPath, err)
		}
		if err := conn.Exec(`PRAGMA query_only = ON;`); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("migrate: set query_only on %q: %w", dbPath, err)
		}
		return &roSQLiteHandle{conn: conn, dev: dbSt.Dev, ino: dbSt.Ino}, nil
	}

	// Non-empty WAL present: copy to a private 0700 temp directory so SQLite can read
	// WAL frames cleanly without mutating or creating sidecars in SourceDataDir.
	tmpDir, err := os.MkdirTemp("", "et-migrate-ro-*")
	if err != nil {
		return nil, fmt.Errorf("migrate: create ro wal staging dir: %w", err)
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	base := filepath.Base(dbPath)
	stagedDB := filepath.Join(tmpDir, base)
	if err := copyFilePrivate(dbPath, stagedDB, 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if err := copyFilePrivate(walPath, stagedDB+"-wal", 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if _, shmErr := validateNoSymlinkPath(shmPath, false); shmErr == nil {
		if err := copyFilePrivate(shmPath, stagedDB+"-shm", 0o600); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
	}

	// Open the staged copy with READONLY|NOFOLLOW (SQLite may read/index -wal via -shm
	// inside tmpDir, while original SourceDataDir is never touched). If SQLite needs to
	// create -shm for WAL read on the disposable copy, OPEN_READWRITE on the temp copy
	// with PRAGMA query_only=ON is only used if pure OPEN_READONLY fails due to missing -shm.
	conn, err := sqlite3.OpenFlags(stagedDB, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		// Retry on disposable temp copy if -shm was absent and SQLite requires -shm creation to read -wal.
		conn, err = sqlite3.OpenFlags(stagedDB, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, fmt.Errorf("migrate: open staged wal copy %q: %w", stagedDB, err)
		}
	}
	if err := conn.Exec(`PRAGMA query_only = ON;`); err != nil {
		_ = conn.Close()
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("migrate: set query_only on staged wal copy: %w", err)
	}
	return &roSQLiteHandle{conn: conn, tempDir: tmpDir, dev: dbSt.Dev, ino: dbSt.Ino}, nil
}

func immutableReadOnlyURI(path string) string {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return "file:" + strings.Join(parts, "/") + "?mode=ro&immutable=1"
}

func validateLegacyHeader(conn *sqlite3.Conn) (appID int64, userVer int64, err error) {
	appID, err = queryPragmaInt64(conn, `PRAGMA application_id`)
	if err != nil {
		return 0, 0, err
	}
	if appID != LegacyApplicationID {
		return appID, 0, fmt.Errorf("%w: application_id=0x%08x want 0x%08x (EVSJ)", ErrUnsupportedSchema, appID, LegacyApplicationID)
	}
	userVer, err = queryPragmaInt64(conn, `PRAGMA user_version`)
	if err != nil {
		return appID, 0, err
	}
	if userVer < minLegacyUserVer || userVer > maxLegacyUserVer {
		return appID, userVer, fmt.Errorf("%w: user_version=%d supported range [%d..%d]", ErrUnsupportedSchema, userVer, minLegacyUserVer, maxLegacyUserVer)
	}
	return appID, userVer, nil
}

func queryPragmaInt64(conn *sqlite3.Conn, sqlText string) (int64, error) {
	stmt, _, err := conn.Prepare(sqlText)
	if err != nil {
		return 0, fmt.Errorf("migrate: prepare %s: %w", sqlText, err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, fmt.Errorf("migrate: step %s: %w", sqlText, err)
		}
		return 0, fmt.Errorf("migrate: %s returned no rows", sqlText)
	}
	return stmt.ColumnInt64(0), nil
}

func copyFilePrivate(srcPath, dstPath string, mode uint32) error {
	st, err := validateNoSymlinkPath(srcPath, false)
	if err != nil {
		return err
	}
	srcFD, err := unix.Open(srcPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: open src %q: %v", ErrUnsafePath, srcPath, err)
	}
	srcFile := os.NewFile(uintptr(srcFD), srcPath)
	defer srcFile.Close()

	var fdSt unix.Stat_t
	if err := unix.Fstat(srcFD, &fdSt); err != nil {
		return err
	}
	if fdSt.Dev != st.Dev || fdSt.Ino != st.Ino || fdSt.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: src file identity changed: %q", ErrUnsafePath, srcPath)
	}

	dstDir := filepath.Dir(dstPath)
	if err := ensurePrivateDirPath(dstDir); err != nil {
		return err
	}

	dstFD, err := unix.Open(dstPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return fmt.Errorf("migrate: create %q: %w", dstPath, err)
	}
	dstFile := os.NewFile(uintptr(dstFD), dstPath)
	if _, err := io.Copy(dstFile, srcFile); err != nil {
		_ = dstFile.Close()
		_ = os.Remove(dstPath)
		return fmt.Errorf("migrate: copy to %q: %w", dstPath, err)
	}
	if err := unix.Fchmod(dstFD, mode); err != nil {
		_ = dstFile.Close()
		_ = os.Remove(dstPath)
		return fmt.Errorf("migrate: chmod %q: %w", dstPath, err)
	}
	if err := dstFile.Sync(); err != nil {
		_ = dstFile.Close()
		_ = os.Remove(dstPath)
		return fmt.Errorf("migrate: fsync %q: %w", dstPath, err)
	}
	return dstFile.Close()
}

func ensurePrivateDirPath(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func writeFileAtomicPrivate(path string, data []byte, mode uint32) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".et-report-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(os.FileMode(mode)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, clean); err != nil {
		return err
	}
	ok = true
	return fsyncDir(dir)
}

func fsyncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

func copyNonDBAssets(sourceDir, stageDir string) ([]string, error) {
	assets := []string{
		filepath.Join("keys", "active.key"),
		filepath.Join("runtime", "interactive_llm_daily_usage.json"),
		filepath.Join("runtime", "hook-runtime-v1.json"),
		"config.toml",
	}
	copied := make([]string, 0, len(assets))
	for _, rel := range assets {
		src := filepath.Join(sourceDir, rel)
		if _, err := validateNoSymlinkPath(src, false); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("migrate: validate asset %s: %w", rel, err)
		}
		dst := filepath.Join(stageDir, rel)
		if err := copyFilePrivate(src, dst, 0o600); err != nil {
			return nil, fmt.Errorf("migrate: copy asset %s: %w", rel, err)
		}
		copied = append(copied, filepath.ToSlash(rel))
	}
	return copied, nil
}
