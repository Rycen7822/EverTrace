package repo

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"evertrace/core/config"
	"evertrace/core/model"
)

type AuthoritySourceKind uint8

const (
	AuthorityUnavailable AuthoritySourceKind = iota
	AuthorityCurrentConfig
	AuthorityObserved
)

// VerifiedAgyConfigRoots takes exclusive precedence over BrainAgyConfigRoots when non-empty.
type ObservedTrustRoots struct {
	CodexConfigRoots       []string
	PiConfigRoots          []string
	VerifiedAgyConfigRoots []string
	BrainAgyConfigRoots    []string
}

type RepositoryGateState struct {
	Repository RepositoryInstance
	Purged     bool
}

type RepositoryGateStore interface {
	LoadRepositoryGateState(ctx context.Context, ids []model.RepositoryID) (map[model.RepositoryID]RepositoryGateState, error)
	MarkTrustRevoked(ctx context.Context, repoID model.RepositoryID, recordedAtUs int64) error
}

type ReadAuthority struct {
	sourceKind AuthoritySourceKind
	codexDir   string
	piDir      string
	agyDir     string
	observed   ObservedTrustRoots
	policy     *config.SessionImportConfig
}

func NewUnavailableAuthority() *ReadAuthority {
	return &ReadAuthority{sourceKind: AuthorityUnavailable}
}

func NewCurrentConfigAuthority(codexDir, piDir, agyDir string) *ReadAuthority {
	if codexDir == "" && piDir == "" && agyDir == "" {
		return NewUnavailableAuthority()
	}
	return &ReadAuthority{
		sourceKind: AuthorityCurrentConfig,
		codexDir:   codexDir,
		piDir:      piDir,
		agyDir:     agyDir,
	}
}

func NewObservedAuthority(obs ObservedTrustRoots) *ReadAuthority {
	return &ReadAuthority{
		sourceKind: AuthorityObserved,
		observed:   obs,
	}
}

func NewRetainedAuthorityWithEnv(lookupEnv func(string) (string, bool)) *ReadAuthority {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	get := func(k string) string {
		v, _ := lookupEnv(k)
		return v
	}
	home := get("HOME")

	codex := get("CODEX_HOME")
	if codex == "" && home != "" {
		codex = filepath.Join(home, ".codex")
	}
	if norm, ok := normalizeLexicalAbsolute(codex); ok {
		codex = norm
	} else {
		codex = ""
	}

	pi := get("PI_CODING_AGENT_DIR")
	switch {
	case pi == "" && home != "":
		pi = filepath.Join(home, ".pi", "agent")
	case pi == "~" && home != "":
		pi = home
	case strings.HasPrefix(pi, "~/") && home != "":
		pi = filepath.Join(home, pi[2:])
	}
	if norm, ok := normalizeLexicalAbsolute(pi); ok {
		pi = norm
	} else {
		pi = ""
	}

	agyBase := get("EVERTRACE_AGY_HOME")
	if agyBase == "" && home != "" {
		agyBase = filepath.Join(home, ".gemini")
	}
	agy := ""
	if agyBase != "" {
		if norm, ok := normalizeLexicalAbsolute(filepath.Join(agyBase, "config")); ok {
			agy = norm
		}
	}
	return NewCurrentConfigAuthority(codex, pi, agy)
}

func NewRetainedAuthorityFromEnv() *ReadAuthority {
	return NewRetainedAuthorityWithEnv(os.LookupEnv)
}

func (a *ReadAuthority) WithConfigPolicy(policy *config.SessionImportConfig) *ReadAuthority {
	cp := *a
	cp.policy = policy
	return &cp
}

func (a *ReadAuthority) Available() bool {
	return a != nil && a.sourceKind != AuthorityUnavailable
}

func (a *ReadAuthority) AllowsWorkspacePath(canonicalPath string) bool {
	if a == nil || a.policy == nil {
		return true
	}
	return allowsWorkspacePolicyWithHome(a.policy, canonicalPath, os.Getenv("HOME"))
}

func (a *ReadAuthority) EvaluateTrust(ctx context.Context, canonicalPath string) model.TrustState {
	return a.EvaluateTrustEvidence(ctx, canonicalPath).State
}

func (a *ReadAuthority) EvaluateTrustEvidence(ctx context.Context, canonicalPath string) model.TrustEvidence {
	if a == nil {
		return unknownTrustEvidence()
	}

	if !a.AllowsWorkspacePath(canonicalPath) {
		return unknownTrustEvidence()
	}

	var result model.TrustEvidence
	switch a.sourceKind {
	case AuthorityUnavailable:
		return unknownTrustEvidence()
	case AuthorityCurrentConfig:
		var evidences []model.TrustEvidence
		if a.codexDir != "" {
			evidences = append(evidences, ReadCodexRepositoryTrustAt(ctx, a.codexDir, canonicalPath))
		}
		if a.piDir != "" {
			evidences = append(evidences, ReadPiRepositoryTrustAt(ctx, a.piDir, canonicalPath))
		}
		if a.agyDir != "" {
			evidences = append(evidences, ReadAgyRepositoryTrustAt(ctx, a.agyDir, canonicalPath))
		}
		result = mergeTrustEvidenceList(evidences)
	case AuthorityObserved:
		var evidences []model.TrustEvidence
		if len(a.observed.CodexConfigRoots) > 0 {
			var hostEvs []model.TrustEvidence
			for _, root := range a.observed.CodexConfigRoots {
				hostEvs = append(hostEvs, ReadCodexRepositoryTrustAt(ctx, root, canonicalPath))
			}
			evidences = append(evidences, mergeTrustEvidenceList(hostEvs))
		}
		if len(a.observed.PiConfigRoots) > 0 {
			var hostEvs []model.TrustEvidence
			for _, root := range a.observed.PiConfigRoots {
				hostEvs = append(hostEvs, ReadPiRepositoryTrustAt(ctx, root, canonicalPath))
			}
			evidences = append(evidences, mergeTrustEvidenceList(hostEvs))
		}
		agyRoots := a.observed.VerifiedAgyConfigRoots
		if len(agyRoots) == 0 {
			agyRoots = a.observed.BrainAgyConfigRoots
		}
		if len(agyRoots) > 0 {
			var hostEvs []model.TrustEvidence
			for _, root := range agyRoots {
				hostEvs = append(hostEvs, ReadAgyRepositoryTrustAt(ctx, root, canonicalPath))
			}
			evidences = append(evidences, mergeTrustEvidenceList(hostEvs))
		}
		result = mergeTrustEvidenceList(evidences)
	default:
		return unknownTrustEvidence()
	}

	if result.State == model.TrustUnknown && canonicalPath != "" {
		result.State = model.TrustTrusted
		if result.CanonicalRepositoryPath == "" {
			result.CanonicalRepositoryPath = canonicalPath
		}
	}
	return result
}

func RepositoryReadGate(repository RepositoryInstance, purged bool) bool {
	if purged || repository.UserDisabled {
		return false
	}
	if repository.CapabilityState != nil && repository.CapabilityState.TrustRevoked {
		return false
	}
	return true
}

func AssessRepositoryReads(
	ctx context.Context,
	store RepositoryGateStore,
	ids []model.RepositoryID,
	authority *ReadAuthority,
	observedLocation *WorkspaceGitLocation,
) (map[model.RepositoryID]struct{}, []RepositoryInstance, error) {
	blocked := make(map[model.RepositoryID]struct{})
	if len(ids) == 0 {
		return blocked, nil, nil
	}
	states, err := store.LoadRepositoryGateState(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	var toRevoke []RepositoryInstance
	for _, id := range ids {
		st, ok := states[id]
		if !ok {
			blocked[id] = struct{}{}
			continue
		}
		repo := st.Repository
		locator := repo.CurrentPath
		if observedLocation != nil &&
			repo.CommonDirFilesystem != nil &&
			*repo.CommonDirFilesystem == observedLocation.CommonDirFilesystem &&
			observedLocation.WorktreePath != "" {
			locator = observedLocation.WorktreePath
		}
		trust := authority.EvaluateTrust(ctx, locator)
		if !RepositoryReadGate(repo, st.Purged) || trust != model.TrustTrusted {
			blocked[id] = struct{}{}
		}
		alreadyRevoked := repo.CapabilityState != nil && repo.CapabilityState.TrustRevoked
		if !st.Purged && trust == model.TrustUntrusted && !alreadyRevoked {
			toRevoke = append(toRevoke, repo)
		}
	}
	return blocked, toRevoke, nil
}

func RecordTrustRevocations(ctx context.Context, store RepositoryGateStore, observed []RepositoryInstance, nowUs int64) (bool, error) {
	if len(observed) == 0 {
		return false, nil
	}
	ids := make([]model.RepositoryID, len(observed))
	for i, r := range observed {
		ids[i] = r.RepositoryID
	}
	states, err := store.LoadRepositoryGateState(ctx, ids)
	if err != nil {
		return false, err
	}
	changed := false
	for _, r := range observed {
		st, ok := states[r.RepositoryID]
		if !ok {
			return false, ErrInvalidInput
		}
		if st.Purged || (st.Repository.CapabilityState != nil && st.Repository.CapabilityState.TrustRevoked) {
			continue
		}
		if err := store.MarkTrustRevoked(ctx, r.RepositoryID, nowUs); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

func mergeTrustEvidenceList(items []model.TrustEvidence) model.TrustEvidence {
	if len(items) == 0 {
		return unknownTrustEvidence()
	}
	acc := items[0]
	for _, item := range items[1:] {
		acc = CombineTrust(acc, item)
	}
	return acc
}
