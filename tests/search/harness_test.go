//go:build linux

package search_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/edge/ipc"
	"evertrace/hosts/repo"
	"evertrace/tests/testkit"
)

const testVecDims = 64

func testEnvLookup(key string) (string, bool) {
	if key == "TEST_API_KEY" {
		return "sk-test-local-stub-token", true
	}
	return "", false
}

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.CleanupBinaries()
	os.Exit(code)
}

func writeCodexTrustConfig(t *testing.T, codexDir string, entries map[string]string) {
	t.Helper()
	var b strings.Builder
	for p, level := range entries {
		b.WriteString("[projects.\"")
		b.WriteString(p)
		b.WriteString("\"]\ntrust_level = \"")
		b.WriteString(level)
		b.WriteString("\"\n\n")
	}
	testkit.WriteFile600(t, filepath.Join(codexDir, "config.toml"), []byte(b.String()))
	repo.ResetTrustCaches()
}

func collectEnvelopeRevs(env *ipc.McpResultEnvelope) []string {
	if env == nil {
		return nil
	}
	var out []string
	for _, list := range [][]ipc.McpItem{
		env.Items.NormativeConstraints,
		env.Items.Procedures,
		env.Items.Evidence,
	} {
		for _, it := range list {
			if it.ObjectRevisionRef != nil && *it.ObjectRevisionRef != "" {
				out = append(out, *it.ObjectRevisionRef)
			}
		}
	}
	return out
}

func collectEnvelopeTexts(env *ipc.McpResultEnvelope) []string {
	if env == nil {
		return nil
	}
	var out []string
	for _, list := range [][]ipc.McpItem{
		env.Items.NormativeConstraints,
		env.Items.Procedures,
		env.Items.Evidence,
	} {
		for _, it := range list {
			if it.Text != nil && *it.Text != "" {
				out = append(out, *it.Text)
			}
		}
	}
	return out
}
