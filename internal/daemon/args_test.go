//go:build linux

package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/config"
)

func TestResolveConfigPathEmptyEnvFailsClosed(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	defaultDir := filepath.Join(homeDir, ".evertrace")
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = filepath.Join(root, "data")
	cfg.Llm.Enabled = false
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := eff.ToTOML()
	if err != nil {
		t.Fatal(err)
	}
	defaultCfg := filepath.Join(defaultDir, "config.toml")
	if err := os.WriteFile(defaultCfg, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}

	lookup := func(k string) (string, bool) {
		switch k {
		case "HOME":
			return homeDir, true
		case "EVERTRACE_CONFIG":
			return "", true
		default:
			return "", false
		}
	}

	// Empty EVERTRACE_CONFIG must fail closed instead of falling back to $HOME.
	if _, err := ResolveConfigPath("", lookup); !errors.Is(err, config.ErrConfigEnvEmpty) {
		t.Fatalf("ResolveConfigPath(empty EVERTRACE_CONFIG) got %v, want ErrConfigEnvEmpty", err)
	}
	if _, err := Open(context.Background(), Options{LookupEnv: lookup}); !errors.Is(err, config.ErrConfigEnvEmpty) {
		t.Fatalf("daemon.Open(empty EVERTRACE_CONFIG) got %v, want ErrConfigEnvEmpty", err)
	}

	// Explicit --config still overrides empty EVERTRACE_CONFIG.
	got, err := ResolveConfigPath(defaultCfg, lookup)
	if err != nil || got != defaultCfg {
		t.Fatalf("ResolveConfigPath(explicit) = (%q, %v), want (%q, nil)", got, err, defaultCfg)
	}

	// Missing HOME still fails with ErrHomeUnavailable when EVERTRACE_CONFIG is unset.
	emptyLookup := func(string) (string, bool) { return "", false }
	if _, err := ResolveConfigPath("", emptyLookup); !errors.Is(err, config.ErrHomeUnavailable) {
		t.Fatalf("ResolveConfigPath(missing HOME) got %v, want ErrHomeUnavailable", err)
	}
}
