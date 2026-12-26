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

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
)

const maxHostTrustJSONBytes = 1024 * 1024

var (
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

func prepareTrustJSONBytes(raw []byte, maxBytes int) ([]byte, error) {
	if len(raw) > maxBytes {
		return nil, ErrTrustOversize
	}
	if !utf8.Valid(raw) {
		return nil, ErrTrustInvalidFormat
	}
	return bytes.TrimPrefix(raw, utf8BOM), nil
}

func walkPathAncestors(cwd string, visit func(cur string) bool) error {
	norm, ok := wire.NormalizeLexicalAbsolute(cwd)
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
	if _, ok := wire.NormalizeLexicalAbsolute(dir); !ok {
		return unix.Stat_t{}, false, ErrTrustUnsafePath
	}
	if !ancestorsAreRealDirs(dir, true) {
		return unix.Stat_t{}, false, ErrTrustUnsafePath
	}
	return checkSafeOptionalStat(dir, unix.S_IFDIR, euid)
}

func mapTrustSafeReadErr(err error, changedAsUnsafe bool) error {
	switch {
	case errors.Is(err, adapter.ErrSafeOversize):
		return ErrTrustOversize
	case errors.Is(err, adapter.ErrSafeInvalidType), errors.Is(err, adapter.ErrSafeInvalidPerms):
		return ErrTrustUnsafePath
	case errors.Is(err, adapter.ErrSafeChanged):
		if changedAsUnsafe {
			return ErrTrustUnsafePath
		}
		return ErrTrustIO
	default:
		return ErrTrustIO
	}
}

func ReadSafeOptionalOwnedFile(dir, fileName string, maxBytes int64) ([]byte, security.FileIdentity, bool, error) {
	normDir, ok := wire.NormalizeLexicalAbsolute(dir)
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
	preID := security.FileIdentityFromStat(&preSt)
	buf, id, exists, err := adapter.ReadRegularNoFollowAt(dirFD, fileName, maxBytes, []uint32{uid}, &preID, false)
	if err != nil {
		return nil, security.FileIdentity{}, false, mapTrustSafeReadErr(err, false)
	}
	if !exists {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	return buf, id, true, nil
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
