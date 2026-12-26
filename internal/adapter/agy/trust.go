package agy

import (
	"context"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire"
	"evertrace/internal/model"
	"evertrace/internal/repo"
)

// TrustStamp and TrustStore alias the canonical AGY workspace trust types in
// internal/repo.
type (
	TrustStamp = repo.AgyTrustStamp
	TrustStore = repo.AgyTrustStore
)

// Canonical AGY workspace trust error sentinels (shared with internal/repo).
var (
	ErrTrustInvalidFormat = repo.ErrTrustInvalidFormat
	ErrTrustUnsafePath    = repo.ErrTrustUnsafePath
	ErrTrustOversize      = repo.ErrTrustOversize
	ErrTrustDeadline      = repo.ErrTrustDeadline
	ErrTrustIO            = repo.ErrTrustIO
)

// ReadTrustStore reads read-only AGY workspace trust roots from
// `cliDir/settings.json` and `configDir/projects/*.json` via internal/repo.
func ReadTrustStore(ctx context.Context, cliDir, configDir string) (*TrustStore, error) {
	return repo.ReadAgyTrustStore(ctx, cliDir, configDir)
}

// ProbeTrustStamp probes metadata stamps and evidence references for AGY trust
// roots (`cliDir/settings.json` and `configDir/projects/*.json`) via internal/repo.
func ProbeTrustStamp(ctx context.Context, cliDir, configDir string) (TrustStamp, []string, error) {
	return repo.ProbeAgyTrustStamp(ctx, cliDir, configDir)
}

// ReadTrust implements adapter.TrustInventoryAdapter, returning a validated
// Layer-0 `model.TrustEvidence` (Trusted | Unknown).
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
		if norm, ok := hostwire.NormalizeLexicalAbsolute(roots.WorkspacePath); ok {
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
		norm, ok := hostwire.NormalizeLexicalAbsolute(roots.HostConfigDir)
		if !ok {
			return "", "", ErrTrustUnsafePath
		}
		cliDir, configDir = repo.AgyTrustRootsFromConfig(norm)
		return cliDir, configDir, nil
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
	cliDir, configDir = repo.AgyTrustRootsFromConfig(gemini)
	return cliDir, configDir, nil
}
