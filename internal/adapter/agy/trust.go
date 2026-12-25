package agy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/security"
)

const (
	maxTrustFileBytes int64 = 1024 * 1024
	maxProjectFiles         = 512
)

var (
	ErrTrustInvalidFormat = errors.New("agy: invalid trust json format")
	ErrTrustUnsafePath    = errors.New("agy: unsafe trust path or permissions")
	ErrTrustOversize      = errors.New("agy: trust file or project count exceeds limit")
	ErrTrustDeadline      = errors.New("agy: trust read deadline exceeded")
	ErrTrustIO            = errors.New("agy: trust filesystem I/O error")
)

type dirStamp struct {
	dev       uint64
	ino       uint64
	mtimeSec  int64
	mtimeNsec int64
	mode      uint32
	uid       uint32
}

type fileStamp struct {
	dev       uint64
	ino       uint64
	size      int64
	mtimeSec  int64
	mtimeNsec int64
	ctimeSec  int64
	ctimeNsec int64
	mode      uint32
	uid       uint32
}

type namedFileStamp struct {
	name  string
	stamp fileStamp
}

// TrustStamp captures a metadata snapshot of AGY trust directories and JSON
// files for cache invalidation and before/after TOCTOU verification.
type TrustStamp struct {
	hasCLIDir       bool
	cliDir          dirStamp
	hasSettingsFile bool
	settingsFile    fileStamp
	hasConfigDir    bool
	configDir       dirStamp
	hasProjectsDir  bool
	projectsDir     dirStamp
	projectFiles    []namedFileStamp
}

// Equal reports whether two TrustStamps match exactly.
func (s TrustStamp) Equal(other TrustStamp) bool {
	if s.hasCLIDir != other.hasCLIDir ||
		s.cliDir != other.cliDir ||
		s.hasSettingsFile != other.hasSettingsFile ||
		s.settingsFile != other.settingsFile ||
		s.hasConfigDir != other.hasConfigDir ||
		s.configDir != other.configDir ||
		s.hasProjectsDir != other.hasProjectsDir ||
		s.projectsDir != other.projectsDir {
		return false
	}
	return slices.Equal(s.projectFiles, other.projectFiles)
}

// TrustStore holds deduplicated normalized workspace roots extracted from
// `<gemini>/antigravity-cli/settings.json` and `<gemini>/config/projects/*.json`.
type TrustStore struct {
	trustedRoots map[string]struct{}
}

// Lookup evaluates nearest-ancestor workspace trust for cwd against s.
// Returns `(model.TrustTrusted, matchedPath, nil)` or `(model.TrustUnknown, "", nil)`.
func (s *TrustStore) Lookup(cwd string) (model.TrustState, string, error) {
	norm, ok := codex.NormalizeLexicalAbsolute(cwd)
	if !ok {
		return model.TrustUnknown, "", ErrTrustUnsafePath
	}
	if s == nil || len(s.trustedRoots) == 0 {
		return model.TrustUnknown, "", nil
	}
	cur := norm
	for {
		if _, found := s.trustedRoots[cur]; found {
			return model.TrustTrusted, cur, nil
		}
		if cur == "/" {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return model.TrustUnknown, "", nil
}

// Roots returns the sorted list of trusted workspace roots in s.
func (s *TrustStore) Roots() []string {
	if s == nil || len(s.trustedRoots) == 0 {
		return nil
	}
	return sortedKeys(s.trustedRoots)
}

// Digest returns a deterministic lowercase 64-hex SHA-256 digest of the trusted
// roots in s.
func (s *TrustStore) Digest() string {
	h := sha256.New()
	h.Write([]byte("evertrace-agy-trust-v1\x00"))
	for _, root := range s.Roots() {
		h.Write([]byte(root))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func parseSettingsJSON(raw []byte) ([]string, error) {
	if int64(len(raw)) > maxTrustFileBytes {
		return nil, ErrTrustOversize
	}
	obj, ok := parseJSONObjectBytes(raw)
	if !ok {
		return nil, ErrTrustInvalidFormat
	}
	rawList, exists := obj["trustedWorkspaces"]
	if !exists {
		return nil, nil
	}
	trimmed := strings.TrimSpace(string(rawList))
	if trimmed == "null" {
		return nil, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(rawList, &entries); err != nil {
		return nil, ErrTrustInvalidFormat
	}
	var out []string
	for _, item := range entries {
		var text string
		if err := json.Unmarshal(item, &text); err != nil {
			return nil, ErrTrustInvalidFormat
		}
		if p, ok := codex.NormalizeLexicalAbsolute(text); ok {
			out = append(out, p)
		} else if p, ok := DecodeFileURI(text); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func parseProjectJSONPaths(raw []byte) ([]string, error) {
	if int64(len(raw)) > maxTrustFileBytes {
		return nil, ErrTrustOversize
	}
	obj, ok := parseJSONObjectBytes(raw)
	if !ok {
		return nil, ErrTrustInvalidFormat
	}
	rawPR, exists := obj["projectResources"]
	if !exists {
		return nil, nil
	}
	prObj, ok := parseJSONObjectBytes(rawPR)
	if !ok {
		return nil, nil
	}
	rawResources, exists := prObj["resources"]
	if !exists {
		return nil, nil
	}
	if strings.TrimSpace(string(rawResources)) == "null" {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawResources, &items); err != nil {
		return nil, ErrTrustInvalidFormat
	}
	var out []string
	for _, item := range items {
		itemObj, ok := parseJSONObjectBytes(item)
		if !ok {
			continue
		}
		if rawURI, ok := itemObj["folderUri"]; ok {
			var uri string
			if json.Unmarshal(rawURI, &uri) == nil {
				if p, ok := DecodeFileURI(uri); ok {
					out = append(out, p)
				}
			}
		}
		if rawGit, ok := itemObj["gitFolder"]; ok {
			if gitObj, ok := parseJSONObjectBytes(rawGit); ok {
				if rawURI, ok := gitObj["folderUri"]; ok {
					var uri string
					if json.Unmarshal(rawURI, &uri) == nil {
						if p, ok := DecodeFileURI(uri); ok {
							out = append(out, p)
						}
					}
				}
			}
		}
	}
	return out, nil
}

// ReadTrustStore reads read-only AGY workspace trust roots from `cliDir/settings.json`
// and `configDir/projects/*.json` with owner/permission/symlink/size/context checks.
func ReadTrustStore(ctx context.Context, cliDir, configDir string) (*TrustStore, error) {
	if err := checkTrustCtx(ctx); err != nil {
		return nil, err
	}
	uid := currentUID()
	allowed := []uint32{uid}
	store := &TrustStore{trustedRoots: make(map[string]struct{})}

	if cliDir != "" {
		if err := checkTrustCtx(ctx); err != nil {
			return nil, err
		}
		dirID, err := checkSafeOptionalDirBoundary(cliDir, allowed)
		if err != nil {
			return nil, mapSafeErrToTrustErr(err)
		}
		if dirID != nil {
			raw, _, exists, err := readSafeOptionalBoundedFile(
				filepath.Join(cliDir, "settings.json"),
				allowed,
				maxTrustFileBytes,
			)
			if err != nil {
				return nil, mapSafeErrToTrustErr(err)
			}
			if exists {
				if err := checkTrustCtx(ctx); err != nil {
					return nil, err
				}
				roots, err := parseSettingsJSON(raw)
				if err != nil {
					return nil, err
				}
				for _, r := range roots {
					store.trustedRoots[r] = struct{}{}
				}
			}
		}
	}

	if configDir != "" {
		if err := checkTrustCtx(ctx); err != nil {
			return nil, err
		}
		cfgID, err := checkSafeOptionalDirBoundary(configDir, allowed)
		if err != nil {
			return nil, mapSafeErrToTrustErr(err)
		}
		if cfgID != nil {
			projectsDir := filepath.Join(configDir, "projects")
			projID, err := checkSafeOptionalDirBoundary(projectsDir, allowed)
			if err != nil {
				return nil, mapSafeErrToTrustErr(err)
			}
			if projID != nil {
				entries, err := os.ReadDir(projectsDir)
				if err != nil {
					return nil, ErrTrustIO
				}
				jsonCount := 0
				for _, entry := range entries {
					if err := checkTrustCtx(ctx); err != nil {
						return nil, err
					}
					name := entry.Name()
					if filepath.Ext(name) != ".json" {
						continue
					}
					jsonCount++
					if jsonCount > maxProjectFiles {
						return nil, ErrTrustOversize
					}
					raw, _, exists, err := readSafeOptionalBoundedFile(
						filepath.Join(projectsDir, name),
						allowed,
						maxTrustFileBytes,
					)
					if err != nil {
						return nil, mapSafeErrToTrustErr(err)
					}
					if !exists {
						return nil, ErrTrustIO
					}
					if err := checkTrustCtx(ctx); err != nil {
						return nil, err
					}
					paths, err := parseProjectJSONPaths(raw)
					if err != nil {
						return nil, err
					}
					for _, p := range paths {
						store.trustedRoots[p] = struct{}{}
					}
				}
			}
		}
	}

	return store, nil
}

// ProbeTrustStamp probes metadata stamps and evidence references for AGY trust
// roots (`cliDir/settings.json` and `configDir/projects/*.json`).
func ProbeTrustStamp(ctx context.Context, cliDir, configDir string) (TrustStamp, []string, error) {
	if err := checkTrustCtx(ctx); err != nil {
		return TrustStamp{}, nil, err
	}
	uid := currentUID()
	allowed := []uint32{uid}
	var (
		stamp TrustStamp
		refs  []string
	)

	if cliDir != "" {
		dirID, err := checkSafeOptionalDirBoundary(cliDir, allowed)
		if err != nil {
			return TrustStamp{}, nil, mapSafeErrToTrustErr(err)
		}
		if dirID != nil {
			stamp.hasCLIDir = true
			stamp.cliDir = toDirStamp(*dirID)
			fileID, err := safeCheckFile(filepath.Join(cliDir, "settings.json"), allowed)
			switch {
			case err == nil:
				refs = append(refs, fmt.Sprintf("agy_trust_settings:%d:%d", fileID.Dev, fileID.Ino))
				stamp.hasSettingsFile = true
				stamp.settingsFile = toFileStamp(fileID)
			case errors.Is(err, errSafeNotFound):
			default:
				return TrustStamp{}, nil, mapSafeErrToTrustErr(err)
			}
		}
	}

	if configDir != "" {
		cfgID, err := checkSafeOptionalDirBoundary(configDir, allowed)
		if err != nil {
			return TrustStamp{}, nil, mapSafeErrToTrustErr(err)
		}
		if cfgID != nil {
			stamp.hasConfigDir = true
			stamp.configDir = toDirStamp(*cfgID)
			projectsDir := filepath.Join(configDir, "projects")
			projID, err := safeCheckDir(projectsDir, allowed)
			switch {
			case err == nil:
				refs = append(refs, fmt.Sprintf("agy_trust_projects:%d:%d", projID.Dev, projID.Ino))
				stamp.hasProjectsDir = true
				stamp.projectsDir = toDirStamp(projID)
				entries, err := os.ReadDir(projectsDir)
				if err != nil {
					return TrustStamp{}, nil, ErrTrustIO
				}
				for _, entry := range entries {
					if err := checkTrustCtx(ctx); err != nil {
						return TrustStamp{}, nil, err
					}
					name := entry.Name()
					if filepath.Ext(name) != ".json" {
						continue
					}
					if len(stamp.projectFiles) >= maxProjectFiles {
						return TrustStamp{}, nil, ErrTrustOversize
					}
					fID, err := safeCheckFile(filepath.Join(projectsDir, name), allowed)
					if err != nil {
						return TrustStamp{}, nil, mapSafeErrToTrustErr(err)
					}
					stamp.projectFiles = append(stamp.projectFiles, namedFileStamp{
						name:  name,
						stamp: toFileStamp(fID),
					})
				}
				sort.Slice(stamp.projectFiles, func(i, j int) bool {
					return stamp.projectFiles[i].name < stamp.projectFiles[j].name
				})
			case errors.Is(err, errSafeNotFound):
			default:
				return TrustStamp{}, nil, mapSafeErrToTrustErr(err)
			}
		}
	}

	return stamp, refs, nil
}

// ReadTrust implements adapter.TrustInventoryAdapter, returning a validated
// Layer-0 `model.TrustEvidence` (Trusted | Unknown) with zero internal/repo
// dependency.
//
// Respects the explicit-override boundary: when `roots.ExplicitOverride` is
// true, it NEVER falls back to the default `~/.gemini` directory!
func (a *Adapter) ReadTrust(ctx context.Context, roots adapter.TrustRoots) (model.TrustEvidence, error) {
	cliDir, configDir, err := resolveTrustDirs(roots)
	if err != nil {
		return model.TrustEvidence{}, err
	}
	if cliDir == "" && configDir == "" {
		return model.TrustEvidence{
			State:            model.TrustUnknown,
			HostKind:         string(adapter.HostAgy),
			PolicySourceKind: "agy_workspace_trust",
		}, nil
	}

	beforeStamp, refs, err := ProbeTrustStamp(ctx, cliDir, configDir)
	if err != nil {
		return model.TrustEvidence{}, err
	}
	store, err := ReadTrustStore(ctx, cliDir, configDir)
	if err != nil {
		return model.TrustEvidence{}, err
	}
	afterStamp, _, err := ProbeTrustStamp(ctx, cliDir, configDir)
	if err != nil {
		return model.TrustEvidence{}, err
	}
	if !beforeStamp.Equal(afterStamp) {
		return model.TrustEvidence{}, ErrTrustUnsafePath
	}

	state := model.TrustUnknown
	matchedPath := ""
	if roots.WorkspacePath != "" {
		state, matchedPath, err = store.Lookup(roots.WorkspacePath)
		if err != nil {
			return model.TrustEvidence{}, err
		}
	}

	canonicalRepoPath := matchedPath
	if canonicalRepoPath == "" && roots.WorkspacePath != "" {
		if norm, ok := codex.NormalizeLexicalAbsolute(roots.WorkspacePath); ok {
			canonicalRepoPath = norm
		}
	}

	ev := model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: canonicalRepoPath,
		HostKind:                string(adapter.HostAgy),
		PolicySourceKind:        "agy_workspace_trust",
		ContentDigest:           store.Digest(),
		EvidenceRefs:            dedupeSorted(refs),
	}
	if err := ev.Validate(); err != nil {
		return model.TrustEvidence{}, err
	}
	return ev, nil
}

func resolveTrustDirs(roots adapter.TrustRoots) (cliDir, configDir string, err error) {
	if roots.HostConfigDir != "" {
		norm, ok := codex.NormalizeLexicalAbsolute(roots.HostConfigDir)
		if !ok {
			return "", "", ErrTrustUnsafePath
		}
		if filepath.Base(norm) == "config" {
			parent := filepath.Dir(norm)
			if parent != "/" && parent != norm {
				return filepath.Join(parent, "antigravity-cli"), norm, nil
			}
			return "", norm, nil
		}
		return filepath.Join(norm, "antigravity-cli"), filepath.Join(norm, "config"), nil
	}
	if roots.ExplicitOverride {
		// Explicit override active with no host config dir: never mix default ~/.gemini.
		return "", "", nil
	}
	if roots.HomeDir == "" {
		return "", "", nil
	}
	gemini, err := GeminiDirFromEnv(roots.HomeDir, "")
	if err != nil {
		return "", "", ErrTrustUnsafePath
	}
	return filepath.Join(gemini, "antigravity-cli"), filepath.Join(gemini, "config"), nil
}

func toDirStamp(id security.FileIdentity) dirStamp {
	return dirStamp{
		dev:       id.Dev,
		ino:       id.Ino,
		mtimeSec:  id.MtimeSec,
		mtimeNsec: id.MtimeNsec,
		mode:      id.Mode,
		uid:       id.UID,
	}
}

func toFileStamp(id security.FileIdentity) fileStamp {
	return fileStamp{
		dev:       id.Dev,
		ino:       id.Ino,
		size:      id.Size,
		mtimeSec:  id.MtimeSec,
		mtimeNsec: id.MtimeNsec,
		ctimeSec:  id.CtimeSec,
		ctimeNsec: id.CtimeNsec,
		mode:      id.Mode,
		uid:       id.UID,
	}
}

func checkTrustCtx(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ErrTrustDeadline
	}
	return nil
}

func mapSafeErrToTrustErr(err error) error {
	switch {
	case errors.Is(err, errSafeInvalidType), errors.Is(err, errSafeInvalidPerms):
		return ErrTrustUnsafePath
	case errors.Is(err, errSafeOversize):
		return ErrTrustOversize
	default:
		return ErrTrustIO
	}
}
