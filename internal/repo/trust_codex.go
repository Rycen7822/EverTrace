package repo

import (
	"context"
	"fmt"
	"unicode/utf8"

	toml "github.com/pelletier/go-toml/v2"

	"evertrace/internal/model"
)

// ParseCodexRepositoryTrust parses only `[projects."<canonicalPath>"].trust_level`
// from Codex `config.toml` bytes. Never returns unrelated project entries.
func ParseCodexRepositoryTrust(configBytes []byte, canonicalRepoPath string) (model.TrustState, error) {
	if _, ok := normalizeLexicalAbsolute(canonicalRepoPath); !ok {
		return model.TrustUnknown, ErrInvalidInput
	}
	if !utf8.Valid(configBytes) {
		return model.TrustUnknown, ErrInvalidEvidence
	}
	var doc map[string]any
	if err := toml.Unmarshal(configBytes, &doc); err != nil {
		return model.TrustUnknown, ErrInvalidEvidence
	}
	rawProjects, ok := doc["projects"]
	if !ok {
		return model.TrustUnknown, nil
	}
	projects, ok := rawProjects.(map[string]any)
	if !ok {
		return model.TrustUnknown, nil
	}
	rawProject, ok := projects[canonicalRepoPath]
	if !ok {
		return model.TrustUnknown, nil
	}
	project, ok := rawProject.(map[string]any)
	if !ok {
		return model.TrustUnknown, nil
	}
	level, ok := project["trust_level"].(string)
	if !ok {
		return model.TrustUnknown, nil
	}
	switch level {
	case "trusted":
		return model.TrustTrusted, nil
	case "untrusted":
		return model.TrustUntrusted, nil
	default:
		return model.TrustUnknown, nil
	}
}

// ReadCodexRepositoryTrustAt reads `<codexHome>/config.toml` via confined
// stamp-cached access and returns TrustEvidence for repoPath.
func ReadCodexRepositoryTrustAt(ctx context.Context, codexHome, repoPath string) model.TrustEvidence {
	if repoPath == "" {
		return unknownTrustEvidence()
	}
	file, ok := readConfinedOwnerFile(ctx, codexHome, "config.toml")
	if !ok {
		return unknownTrustEvidence()
	}
	state, err := ParseCodexRepositoryTrust(file.bytes, repoPath)
	if err != nil {
		return unknownTrustEvidence()
	}
	return model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: repoPath,
		HostKind:                "codex",
		EvidenceRefs:            []string{fmt.Sprintf("codex_config:%d:%d", file.identity.Dev, file.identity.Ino)},
	}
}
