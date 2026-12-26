package repo

import (
	"context"
	"unicode/utf8"

	toml "github.com/pelletier/go-toml/v2"

	"evertrace/internal/model"
)

// ParseCodexRepositoryTrust parses only `[projects."<canonicalPath>"].trust_level`
// from Codex `config.toml` bytes. Never returns unrelated project entries.
func ParseCodexRepositoryTrust(configBytes []byte, canonicalRepoPath string) (model.TrustState, error) {
	if _, ok := normalizeLexicalAbsolute(canonicalRepoPath); !ok {
		return model.TrustUnknown, ErrTrustUnsafePath
	}
	if !utf8.Valid(configBytes) {
		return model.TrustUnknown, ErrTrustInvalidFormat
	}
	var doc map[string]any
	if err := toml.Unmarshal(configBytes, &doc); err != nil {
		return model.TrustUnknown, ErrTrustInvalidFormat
	}
	projects, ok := doc["projects"].(map[string]any)
	if !ok {
		return model.TrustUnknown, nil
	}
	project, ok := projects[canonicalRepoPath].(map[string]any)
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
	return readConfinedHostTrust(ctx, codexHome, "config.toml", repoPath, "codex", "codex_config", func(raw []byte) (model.TrustState, error) {
		return ParseCodexRepositoryTrust(raw, repoPath)
	})
}
