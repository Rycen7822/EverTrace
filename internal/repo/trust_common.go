package repo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

const maxHostTrustJSONBytes = 1024 * 1024

var (
	// Canonical host-trust error sentinels wrapped over repo package sentinels.
	ErrTrustInvalidFormat = fmt.Errorf("%w: invalid host trust format", ErrInvalidEvidence)
	ErrTrustUnsafePath    = fmt.Errorf("%w: unsafe host trust path or permissions", ErrInvalidInput)
	ErrTrustOversize      = fmt.Errorf("%w: host trust file or project count exceeds limit", ErrInvalidEvidence)
	ErrTrustDeadline      = fmt.Errorf("%w: host trust read deadline exceeded", ErrProbeUnavailable)
	ErrTrustIO            = fmt.Errorf("%w: host trust filesystem error", ErrInvalidEvidence)
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func equalPtr[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// prepareTrustJSONBytes enforces size and valid UTF-8 bounds on raw host trust
// JSON payloads and strips an optional leading UTF-8 BOM.
func prepareTrustJSONBytes(raw []byte, maxBytes int) ([]byte, error) {
	if len(raw) > maxBytes {
		return nil, ErrTrustOversize
	}
	if !utf8.Valid(raw) {
		return nil, ErrTrustInvalidFormat
	}
	return bytes.TrimPrefix(raw, utf8BOM), nil
}

// walkPathAncestors normalizes cwd into a lexical absolute path and walks it
// upward toward "/", invoking visit for each ancestor until visit returns true
// or the filesystem root has been visited.
func walkPathAncestors(cwd string, visit func(cur string) bool) error {
	norm, ok := normalizeLexicalAbsolute(cwd)
	if !ok {
		return ErrTrustUnsafePath
	}
	for cur := norm; ; {
		if visit(cur) {
			return nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

// readConfinedHostTrust reads a single owner-confined host trust config file
// through the shared stamp cache and converts parseState's decision into
// Layer-0 model.TrustEvidence.
func readConfinedHostTrust(
	ctx context.Context,
	adapterRoot, fileName, repoPath, hostKind, refPrefix string,
	parseState func(raw []byte) (model.TrustState, error),
) model.TrustEvidence {
	if repoPath == "" {
		return unknownTrustEvidence()
	}
	file, ok := readConfinedOwnerFile(ctx, adapterRoot, fileName)
	if !ok {
		return unknownTrustEvidence()
	}
	state, err := parseState(file.bytes)
	if err != nil {
		return unknownTrustEvidence()
	}
	return model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: repoPath,
		HostKind:                hostKind,
		EvidenceRefs:            []string{fmt.Sprintf("%s:%d:%d", refPrefix, file.identity.Dev, file.identity.Ino)},
	}
}

func isSafeOwnedStat(st *unix.Stat_t, wantType uint32, euid uint32) bool {
	return st.Mode&unix.S_IFMT == wantType && st.Uid == euid && st.Mode&0o022 == 0
}

func checkSafeOptionalStat(path string, wantType uint32, euid uint32) (unix.Stat_t, bool, error) {
	var st unix.Stat_t
	err := security.LstatNoEINTR(path, &st)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, false, nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return unix.Stat_t{}, false, ErrTrustUnsafePath
		}
		return unix.Stat_t{}, false, ErrTrustIO
	}
	if !isSafeOwnedStat(&st, wantType, euid) {
		return unix.Stat_t{}, false, ErrTrustUnsafePath
	}
	return st, true, nil
}

func checkSafeOptionalDirBoundary(dir string, euid uint32) (unix.Stat_t, bool, error) {
	if _, ok := normalizeLexicalAbsolute(dir); !ok {
		return unix.Stat_t{}, false, ErrTrustUnsafePath
	}
	if !ancestorsAreRealDirs(dir, true) {
		return unix.Stat_t{}, false, ErrTrustUnsafePath
	}
	return checkSafeOptionalStat(dir, unix.S_IFDIR, euid)
}

// ReadSafeOptionalOwnedFile validates that all existing ancestors of dir are
// real non-symlink directories, checks dir is owned by euid with mode&0o022==0,
// and reads `<dir>/<fileName>` with O_NOFOLLOW|O_NONBLOCK and pre/post TOCTOU
// stamp verification. Returns exists=false only on confirmed ENOENT.
func ReadSafeOptionalOwnedFile(dir, fileName string, maxBytes int64) ([]byte, security.FileIdentity, bool, error) {
	normDir, ok := normalizeLexicalAbsolute(dir)
	if !ok {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}
	if _, err := security.ValidateStrictRelativePath(fileName); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}
	if !ancestorsAreRealDirs(normDir, true) {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}
	uid := uint32(os.Geteuid())

	dirFD, err := security.OpenNoEINTR(normDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, false, nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
		}
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	defer unix.Close(dirFD)

	var dirSt unix.Stat_t
	if err := security.FstatNoEINTR(dirFD, &dirSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if !isSafeOwnedStat(&dirSt, unix.S_IFDIR, uid) {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}

	var preSt unix.Stat_t
	if err := security.FstatatNoEINTR(dirFD, fileName, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, false, nil
		}
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if !isSafeOwnedStat(&preSt, unix.S_IFREG, uid) {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}
	if preSt.Size < 0 || preSt.Size > maxBytes {
		return nil, security.FileIdentity{}, false, ErrTrustOversize
	}

	fd, err := security.OpenatNoEINTR(dirFD, fileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
		}
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	defer unix.Close(fd)

	var openSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &openSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if !isSafeOwnedStat(&openSt, unix.S_IFREG, uid) {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}
	if openSt.Size < 0 || openSt.Size > maxBytes {
		return nil, security.FileIdentity{}, false, ErrTrustOversize
	}
	beforeID := security.FileIdentityFromStat(&openSt)
	if !beforeID.SameStamp(security.FileIdentityFromStat(&preSt)) {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}

	buf := make([]byte, 0, int(beforeID.Size))
	var chunk [8192]byte
	for {
		n, readErr := security.ReadNoEINTR(fd, chunk[:])
		if readErr != nil {
			return nil, security.FileIdentity{}, false, ErrTrustIO
		}
		if n == 0 {
			break
		}
		if int64(len(buf)+n) > maxBytes {
			return nil, security.FileIdentity{}, false, ErrTrustOversize
		}
		buf = append(buf, chunk[:n]...)
	}

	var afterSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(beforeID) || int64(len(buf)) != beforeID.Size {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	return buf, beforeID, true, nil
}

func forEachSafeProjectJSON(ctx context.Context, projectsPath string, maxFiles int, fn func(name, fullPath string) error) error {
	entries, err := os.ReadDir(projectsPath)
	if err != nil {
		return ErrTrustIO
	}
	count := 0
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return ErrTrustDeadline
		}
		name := entry.Name()
		if filepath.Ext(name) != ".json" {
			continue
		}
		if !utf8.ValidString(name) {
			return ErrTrustUnsafePath
		}
		count++
		if count > maxFiles {
			return ErrTrustOversize
		}
		if err := fn(name, filepath.Join(projectsPath, name)); err != nil {
			return err
		}
	}
	return nil
}
