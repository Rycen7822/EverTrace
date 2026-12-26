package codex

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"evertrace/core/model"
	"evertrace/hosts/repo"
)

func TestTrustPolicyReadback(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	codexHome := filepath.Join(tmp, "codex")
	repoPath := filepath.Join(tmp, "repo")
	for _, d := range []string{codexHome, repoPath} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cfgPath := filepath.Join(codexHome, "config.toml")

	if err := os.WriteFile(cfgPath, []byte("[projects.\""+repoPath+"\"]\ntrust_level = \"trusted\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ev := repo.ReadCodexRepositoryTrustAt(context.Background(), codexHome, repoPath)
	if ev.Validate() != nil || ev.State != model.TrustTrusted {
		t.Fatalf("expected TrustTrusted evidence, got %+v", ev)
	}

	if err := os.WriteFile(cfgPath, []byte("[projects.\""+repoPath+"\"]\ntrust_level = \"untrusted\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev = repo.ReadCodexRepositoryTrustAt(context.Background(), codexHome, repoPath)
	if ev.State != model.TrustUntrusted {
		t.Fatalf("expected TrustUntrusted, got %+v", ev)
	}

	evOther := repo.ReadCodexRepositoryTrustAt(context.Background(), codexHome, filepath.Join(tmp, "other-repo"))
	if evOther.State != model.TrustUnknown {
		t.Fatalf("expected TrustUnknown for unlisted repo, got %+v", evOther)
	}

	if err := os.WriteFile(cfgPath, []byte("not valid toml = ["), 0o600); err != nil {
		t.Fatal(err)
	}
	ev = repo.ReadCodexRepositoryTrustAt(context.Background(), codexHome, repoPath)
	if ev.State != model.TrustUnknown {
		t.Fatalf("expected malformed config.toml to fail closed to TrustUnknown, got %+v", ev)
	}

	_ = os.Remove(cfgPath)
	realCfg := filepath.Join(tmp, "real-config.toml")
	if err := os.WriteFile(realCfg, []byte("[projects.\""+repoPath+"\"]\ntrust_level = \"trusted\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realCfg, cfgPath); err != nil {
		t.Fatal(err)
	}
	ev = repo.ReadCodexRepositoryTrustAt(context.Background(), codexHome, repoPath)
	if ev.State != model.TrustUnknown {
		t.Fatalf("expected symlinked config.toml to fail closed to TrustUnknown, got %+v", ev)
	}
}
