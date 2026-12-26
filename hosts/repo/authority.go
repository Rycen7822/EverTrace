package repo

import (
	"context"
	"os"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/hosts/adapter"
)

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
	available  bool
	codexRoots []string
	piRoots    []string
	policy     *config.SessionImportConfig
}

func NewUnavailableAuthority() *ReadAuthority {
	return &ReadAuthority{}
}

func NewCurrentConfigAuthority(codexDir, piDir, agyDir string) *ReadAuthority {
	if codexDir == "" && piDir == "" && agyDir == "" {
		return NewUnavailableAuthority()
	}
	var obs ObservedTrustRoots
	if codexDir != "" {
		obs.CodexConfigRoots = []string{codexDir}
	}
	if piDir != "" {
		obs.PiConfigRoots = []string{piDir}
	}
	return NewObservedAuthority(obs)
}

func NewObservedAuthority(obs ObservedTrustRoots) *ReadAuthority {
	return &ReadAuthority{
		available:  true,
		codexRoots: obs.CodexConfigRoots,
		piRoots:    obs.PiConfigRoots,
	}
}

func NewRetainedAuthorityWithEnv(lookupEnv func(string) (string, bool)) *ReadAuthority {
	homes := adapter.ResolveHostHomes(lookupEnv)
	return NewCurrentConfigAuthority(homes.CodexHome, homes.PiAgentDir, homes.GeminiConfigDir)
}

func (a *ReadAuthority) WithConfigPolicy(policy *config.SessionImportConfig) *ReadAuthority {
	cp := *a
	cp.policy = policy
	return &cp
}

func (a *ReadAuthority) Available() bool {
	return a != nil && a.available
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
	if a == nil || !a.available || !a.AllowsWorkspacePath(canonicalPath) {
		return unknownTrustEvidence()
	}

	result := unknownTrustEvidence()
	for _, root := range a.codexRoots {
		result = CombineTrust(result, ReadCodexRepositoryTrustAt(ctx, root, canonicalPath))
	}
	for _, root := range a.piRoots {
		result = CombineTrust(result, ReadPiRepositoryTrustAt(ctx, root, canonicalPath))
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
	return repository.CapabilityState == nil || !repository.CapabilityState.TrustRevoked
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
