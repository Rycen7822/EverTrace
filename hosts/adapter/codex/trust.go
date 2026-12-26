package codex

import (
	"errors"
	"fmt"
	"os"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"golang.org/x/sys/unix"
)

const (
	MaxTrustConfigBytes int64 = 256 * 1024

	DefaultProjectDocMaxBytes uint64 = 32 * 1024

	MaxSkillDepth = 6

	maxAncestorWalk = 128
)

var (
	ErrTrustInvalidPath = errors.New("codex: repository path is invalid")
	ErrTrustMalformed   = errors.New("codex: trust configuration is malformed")
	ErrUnsafeRoot       = errors.New("codex: session root identity is unsafe or stale")
	ErrInventoryParse   = errors.New("codex: finite host source selection is unavailable")
	ErrInventoryBudget  = fmt.Errorf("%w: %w", adapter.ErrInventoryBudget, security.ErrLimitExceeded)
	ErrAssetInvalid     = fmt.Errorf("%w: codex invalid finite asset", adapter.ErrInventoryInvalid)
	ErrAssetUnsupported = fmt.Errorf("%w: codex unsupported finite asset syntax", adapter.ErrInventoryUnsupported)
)

func ParseRepositoryTrust(configBytes []byte, canonicalRepoPath string) (model.TrustState, error) {
	if canonicalRepoPath == "" || len(canonicalRepoPath) > wire.MaxPathBytes ||
		!wire.ValidLexicalAbsolutePath(canonicalRepoPath) {
		return model.TrustUnknown, ErrTrustInvalidPath
	}
	state, err := repo.ParseCodexRepositoryTrust(configBytes, canonicalRepoPath)
	if err != nil {
		if errors.Is(err, repo.ErrTrustUnsafePath) {
			return model.TrustUnknown, ErrTrustInvalidPath
		}
		return model.TrustUnknown, ErrTrustMalformed
	}
	return state, nil
}

func HasPrivateOwnerAncestor(path string, owner uint32) bool {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil {
		return false
	}
	private := false
	checkDir := func(p string) bool {
		var st unix.Stat_t
		if err := unix.Fstatat(unix.AT_FDCWD, p, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return false
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false
		}
		if private {
			if st.Uid != owner {
				return false
			}
		} else {
			if (st.Uid != 0 && st.Uid != owner) || (st.Mode&0o022 != 0 && st.Mode&0o1000 == 0) {
				return false
			}
		}
		if st.Uid == owner && st.Mode&0o077 == 0 {
			private = true
		}
		return true
	}
	if !checkDir("/") {
		return false
	}
	cur := ""
	for _, comp := range parts {
		cur += "/" + comp
		if !checkDir(cur) {
			return false
		}
	}
	return private
}

func ValidateRootIdentity(path string, expectedDev, expectedIno uint64) error {
	if _, err := security.ValidateLexicalAbsolutePath(path); err != nil {
		return ErrUnsafeRoot
	}
	owner := uint32(os.Geteuid())
	allowRelaxed := HasPrivateOwnerAncestor(path, owner)

	var before unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, path, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrUnsafeRoot
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR ||
		before.Dev != expectedDev || before.Ino != expectedIno ||
		before.Uid != owner ||
		(!allowRelaxed && before.Mode&0o022 != 0) {
		return ErrUnsafeRoot
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrUnsafeRoot
	}
	var pinned unix.Stat_t
	fstatErr := unix.Fstat(fd, &pinned)
	_ = unix.Close(fd)
	if fstatErr != nil {
		return ErrUnsafeRoot
	}

	var after unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, path, &after, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrUnsafeRoot
	}
	if pinned.Mode&unix.S_IFMT != unix.S_IFDIR || after.Mode&unix.S_IFMT != unix.S_IFDIR ||
		pinned.Dev != expectedDev || pinned.Ino != expectedIno ||
		after.Dev != expectedDev || after.Ino != expectedIno ||
		pinned.Uid != owner || after.Uid != owner ||
		(!allowRelaxed && (pinned.Mode&0o022 != 0 || after.Mode&0o022 != 0)) {
		return ErrUnsafeRoot
	}
	return nil
}

type QualifiedSessionRoot struct {
	Path           string
	Dev            uint64
	Ino            uint64
	LayoutRevision string
}

func (q QualifiedSessionRoot) Revalidate() error {
	return ValidateRootIdentity(q.Path, q.Dev, q.Ino)
}

func QualifySessionRoot(path, layoutRevision string, expectedDev, expectedIno uint64) (QualifiedSessionRoot, error) {
	if layoutRevision != LayoutRevision {
		return QualifiedSessionRoot{}, ErrUnsafeRoot
	}
	if err := ValidateRootIdentity(path, expectedDev, expectedIno); err != nil {
		return QualifiedSessionRoot{}, err
	}
	return QualifiedSessionRoot{
		Path:           path,
		Dev:            expectedDev,
		Ino:            expectedIno,
		LayoutRevision: layoutRevision,
	}, nil
}
