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
)

const maxHostTrustJSONBytes = 1024 * 1024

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
	if len(raw) > maxBytes || !utf8.Valid(raw) {
		return nil, ErrInvalidEvidence
	}
	return bytes.TrimPrefix(raw, utf8BOM), nil
}

// walkPathAncestors normalizes cwd into a lexical absolute path and walks it
// upward toward "/", invoking visit for each ancestor until visit returns true
// or the filesystem root has been visited.
func walkPathAncestors(cwd string, visit func(cur string) bool) error {
	norm, ok := normalizeLexicalAbsolute(cwd)
	if !ok {
		return ErrInvalidInput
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
	err := lstatNoEINTR(path, &st)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, false, nil
		}
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	if !isSafeOwnedStat(&st, wantType, euid) {
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	return st, true, nil
}

func checkSafeOptionalDirBoundary(dir string, euid uint32) (unix.Stat_t, bool, error) {
	if _, ok := normalizeLexicalAbsolute(dir); !ok {
		return unix.Stat_t{}, false, ErrInvalidInput
	}
	if !ancestorsAreRealDirs(dir, true) {
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	return checkSafeOptionalStat(dir, unix.S_IFDIR, euid)
}

func forEachSafeProjectJSON(ctx context.Context, projectsPath string, maxFiles int, fn func(name, fullPath string) error) error {
	entries, err := os.ReadDir(projectsPath)
	if err != nil {
		return ErrInvalidEvidence
	}
	count := 0
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return ErrProbeUnavailable
		}
		name := entry.Name()
		if filepath.Ext(name) != ".json" {
			continue
		}
		if !utf8.ValidString(name) {
			return ErrInvalidEvidence
		}
		count++
		if count > maxFiles {
			return ErrInvalidEvidence
		}
		if err := fn(name, filepath.Join(projectsPath, name)); err != nil {
			return err
		}
	}
	return nil
}
