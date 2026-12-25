package pi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/security"

	"golang.org/x/sys/unix"
)

const maxTrustFileBytes int64 = 1024 * 1024

var (
	ErrTrustInvalidFormat = errors.New("pi: invalid trust.json format")
	ErrTrustUnsafePath    = errors.New("pi: unsafe trust.json path or permissions")
	ErrTrustOversize      = errors.New("pi: trust.json exceeds 1 MiB budget")
	ErrTrustIO            = errors.New("pi: trust.json filesystem error")
)

// TrustDecision mirrors Pi's `findNearestTrustEntry` outcomes.
type TrustDecision uint8

const (
	// TrustExplicitTrue indicates explicit `true` on cwd or its nearest decided ancestor.
	TrustExplicitTrue TrustDecision = iota + 1
	// TrustExplicitFalse indicates explicit `false` on cwd or its nearest decided ancestor.
	TrustExplicitFalse
	// TrustExplicitNull indicates `null` on cwd or an ancestor with no decided ancestor above it.
	TrustExplicitNull
	// TrustAbsent indicates neither cwd nor any ancestor appears in trust.json (or file absent).
	TrustAbsent
)

// IsTrusted reports whether Pi trusts `<cwd>/.pi/` project assets (only ExplicitTrue).
func (d TrustDecision) IsTrusted() bool {
	return d == TrustExplicitTrue
}

// ProjectTrustEvidence pairs a TrustDecision with the matched ancestor path.
type ProjectTrustEvidence struct {
	Decision    TrustDecision
	MatchedPath string
}

// TrustStore holds normalized entries from `<agent_dir>/trust.json`.
type TrustStore struct {
	entries map[string]*bool
}

// IsEmpty reports whether trust.json contained no entries.
func (s *TrustStore) IsEmpty() bool {
	return s == nil || len(s.entries) == 0
}

// ParseTrustStore parses Pi's `<agent_dir>/trust.json` (<= 1 MiB, UTF-8 with
// optional BOM, flat object `{ "<lexical-abs-path>": true | false | null }`),
// rejecting malformed values, non-lexical keys, and conflicting duplicates.
func ParseTrustStore(data []byte) (*TrustStore, error) {
	if int64(len(data)) > maxTrustFileBytes {
		return nil, ErrTrustOversize
	}
	if !utf8.Valid(data) {
		return nil, ErrTrustInvalidFormat
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrTrustInvalidFormat
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, ErrTrustInvalidFormat
	}

	entries := make(map[string]*bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, ErrTrustInvalidFormat
		}
		rawKey, ok := keyTok.(string)
		if !ok {
			return nil, ErrTrustInvalidFormat
		}
		valTok, err := dec.Token()
		if err != nil {
			return nil, ErrTrustInvalidFormat
		}
		var decision *bool
		switch v := valTok.(type) {
		case bool:
			b := v
			decision = &b
		case nil:
			decision = nil
		default:
			return nil, ErrTrustInvalidFormat
		}

		normKey, ok := hwcodex.NormalizeLexicalAbsolute(rawKey)
		if !ok {
			return nil, ErrTrustInvalidFormat
		}
		if existing, dup := entries[normKey]; dup && !optBoolEqual(existing, decision) {
			return nil, ErrTrustInvalidFormat
		}
		entries[normKey] = decision
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, ErrTrustInvalidFormat
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, ErrTrustInvalidFormat
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrTrustInvalidFormat
	}

	return &TrustStore{entries: entries}, nil
}

// Lookup evaluates Pi's nearest-ancestor lookup (`findNearestTrustEntry` in
// Pi's `trust-manager.ts`): explicit `true`/`false` decides trust; explicit
// `null` defers to ancestors and yields TrustExplicitNull (untrusted) only if
// no ancestor carries `true`/`false`.
func (s *TrustStore) Lookup(cwd string) (ProjectTrustEvidence, error) {
	normalized, ok := hwcodex.NormalizeLexicalAbsolute(cwd)
	if !ok {
		return ProjectTrustEvidence{}, ErrTrustUnsafePath
	}
	if s == nil || len(s.entries) == 0 {
		return ProjectTrustEvidence{Decision: TrustAbsent}, nil
	}

	var nearestNull string
	cur := normalized
	for {
		if entry, exists := s.entries[cur]; exists {
			if entry != nil {
				if *entry {
					return ProjectTrustEvidence{
						Decision:    TrustExplicitTrue,
						MatchedPath: cur,
					}, nil
				}
				return ProjectTrustEvidence{
					Decision:    TrustExplicitFalse,
					MatchedPath: cur,
				}, nil
			}
			if nearestNull == "" {
				nearestNull = cur
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	if nearestNull != "" {
		return ProjectTrustEvidence{
			Decision:    TrustExplicitNull,
			MatchedPath: nearestNull,
		}, nil
	}
	return ProjectTrustEvidence{Decision: TrustAbsent}, nil
}

// ReadTrustStore safely reads `<agent_dir>/trust.json` without following
// symlinks, enforcing `uid == euid`, `mode&0o022 == 0`, and `<= 1 MiB`.
// Missing `<agent_dir>` or missing `trust.json` returns an empty TrustStore.
func ReadTrustStore(agentDir string) (*TrustStore, *security.FileIdentity, []byte, error) {
	normalized, ok := hwcodex.NormalizeLexicalAbsolute(agentDir)
	if !ok {
		return nil, nil, nil, ErrTrustUnsafePath
	}
	data, id, exists, err := readSafeOptionalOwnedFile(normalized, "trust.json", maxTrustFileBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	if !exists {
		return &TrustStore{}, nil, nil, nil
	}
	store, err := ParseTrustStore(data)
	if err != nil {
		return nil, nil, nil, err
	}
	return store, &id, data, nil
}

// ReadTrust implements adapter.TrustInventoryAdapter.ReadTrust, returning Layer
// 0 model.TrustEvidence with zero dependency on internal/repo.
//
// Repository trust mapping matches evertrace-engine/src/repository/session_catalog.rs:
//   - ExplicitTrue          -> model.TrustTrusted
//   - ExplicitFalse         -> model.TrustUntrusted
//   - ExplicitNull | Absent -> model.TrustUnknown
func (*Adapter) ReadTrust(_ context.Context, roots adapter.TrustRoots) (model.TrustEvidence, error) {
	if roots.WorkspacePath == "" {
		return model.TrustEvidence{
			State:            model.TrustUnknown,
			HostKind:         string(adapter.HostPi),
			PolicySourceKind: "pi_trust_json",
		}, nil
	}
	normWorkspace, ok := hwcodex.NormalizeLexicalAbsolute(roots.WorkspacePath)
	if !ok {
		return model.TrustEvidence{}, ErrTrustUnsafePath
	}

	agentDir := roots.HostConfigDir
	if agentDir == "" && roots.HomeDir != "" {
		resolved, err := DefaultAgentDir(roots.HomeDir, "")
		if err != nil {
			return model.TrustEvidence{}, ErrTrustUnsafePath
		}
		agentDir = resolved
	}
	if agentDir == "" {
		return model.TrustEvidence{
			State:                   model.TrustUnknown,
			CanonicalRepositoryPath: normWorkspace,
			HostKind:                string(adapter.HostPi),
			PolicySourceKind:        "pi_trust_json",
		}, nil
	}

	store, fileID, rawBytes, err := ReadTrustStore(agentDir)
	if err != nil {
		return model.TrustEvidence{}, err
	}
	ev, err := store.Lookup(normWorkspace)
	if err != nil {
		return model.TrustEvidence{}, err
	}

	state := model.TrustUnknown
	switch ev.Decision {
	case TrustExplicitTrue:
		state = model.TrustTrusted
	case TrustExplicitFalse:
		state = model.TrustUntrusted
	case TrustExplicitNull, TrustAbsent:
		state = model.TrustUnknown
	}

	out := model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: normWorkspace,
		HostKind:                string(adapter.HostPi),
		PolicySourceKind:        "pi_trust_json",
	}
	if fileID != nil {
		sum := sha256.Sum256(rawBytes)
		out.ContentDigest = hex.EncodeToString(sum[:])
		out.SourceRevision = fmt.Sprintf("%d:%d", fileID.Dev, fileID.Ino)
		out.EvidenceRefs = []string{fmt.Sprintf("pi_trust:%d:%d", fileID.Dev, fileID.Ino)}
	}
	return out, nil
}

// readSafeOptionalOwnedFile validates all existing ancestors of dir are real
// non-symlink directories, checks dir is owned by euid with mode&0o022 == 0,
// and reads `<dir>/<fileName>` with O_NOFOLLOW|O_NONBLOCK and pre/post TOCTOU
// verification. Returns exists=false only on confirmed ENOENT.
func readSafeOptionalOwnedFile(dir, fileName string, maxBytes int64) ([]byte, security.FileIdentity, bool, error) {
	if _, err := security.ValidateStrictRelativePath(fileName); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}
	uid := uint32(os.Geteuid())

	cur := dir
	for {
		var st unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, false, ErrTrustIO
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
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
	if err := unix.Fstat(dirFD, &dirSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if dirSt.Mode&unix.S_IFMT != unix.S_IFDIR || dirSt.Uid != uid || dirSt.Mode&0o022 != 0 {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}

	var preSt unix.Stat_t
	if err := unix.Fstatat(dirFD, fileName, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, false, nil
		}
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if preSt.Mode&unix.S_IFMT != unix.S_IFREG || preSt.Uid != uid || preSt.Mode&0o022 != 0 {
		return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
	}
	if preSt.Size < 0 || preSt.Size > maxBytes {
		return nil, security.FileIdentity{}, false, ErrTrustOversize
	}

	fd, err := unix.Openat(dirFD, fileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, security.FileIdentity{}, false, ErrTrustUnsafePath
		}
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	defer unix.Close(fd)

	var openSt unix.Stat_t
	if err := unix.Fstat(fd, &openSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if openSt.Mode&unix.S_IFMT != unix.S_IFREG || openSt.Uid != uid || openSt.Mode&0o022 != 0 {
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
		n, err := unix.Read(fd, chunk[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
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
	if err := unix.Fstat(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(beforeID) || int64(len(buf)) != beforeID.Size {
		return nil, security.FileIdentity{}, false, ErrTrustIO
	}
	return buf, beforeID, true, nil
}

func optBoolEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
