package codex

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/hosts/adapter"
)

func TestProbeInstallHostLiveCLI(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	codexHome := filepath.Join(dir, "codex_home")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}

	makeFakeCodex := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	good := makeFakeCodex("codex-good", `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.154.0"
elif [ "$1" = "features" ] && [ "$2" = "list" ]; then
  if [ "$CODEX_HOME" != "`+codexHome+`" ]; then exit 2; fi
  echo "plugins      stable  true"
  echo "codex_hooks  beta    true"
fi
`)
	a := New()
	defer a.Close()
	probe, err := a.ProbeHost(context.Background(), good, codexHome)
	if err != nil {
		t.Fatalf("ProbeHost(good) failed: %v", err)
	}
	if probe.HostKind != adapter.HostCodex || probe.Version != "codex-cli 0.154.0" || !probe.HooksSupported || !probe.HooksEnabled {
		t.Fatalf("unexpected probe: %+v", probe)
	}

	disabled := makeFakeCodex("codex-disabled", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 1.2.3-rc.1"; else echo "hooks false"; fi
`)
	probe2, err := a.ProbeHost(context.Background(), disabled, codexHome)
	if err != nil || probe2.HooksEnabled {
		t.Fatalf("expected hooks disabled probe, got %+v err=%v", probe2, err)
	}

	ambig := makeFakeCodex("codex-ambig", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.154.0"; else printf "hooks true\ncodex_hooks false\n"; fi
`)
	if _, err := a.ProbeHost(context.Background(), ambig, codexHome); err == nil {
		t.Fatal("expected ambiguous hooks feature lines to fail")
	}

	badVer := makeFakeCodex("codex-badver", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "other-cli 1.0.0"; else echo "hooks true"; fi
`)
	if _, err := a.ProbeHost(context.Background(), badVer, codexHome); err == nil {
		t.Fatal("expected bad CLI version prefix to fail")
	}

	oversized := makeFakeCodex("codex-big", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.154.0"; else head -c 20000 /dev/zero | tr '\0' 'a'; fi
`)
	if _, err := a.ProbeHost(context.Background(), oversized, codexHome); err != adapter.ErrInstallResourceExhausted {
		t.Fatalf("expected ErrInstallResourceExhausted on oversized output, got %v", err)
	}

	if !ValidCLIVersion("codex-cli 0.154.0") || !ValidCLIVersion("codex-cli 1.0.0-rc.1") {
		t.Fatal("expected valid codex-cli versions")
	}
	for _, bad := range []string{"codex-cli", "other 1.0", "codex-cli 1.0\nextra", "codex-cli 1.0\x1b[31m", "codex-cli " + strings.Repeat("1", 120)} {
		if ValidCLIVersion(bad) {
			t.Fatalf("expected ValidCLIVersion(%q) to be false", bad)
		}
	}
}
