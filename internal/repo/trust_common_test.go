package repo

import (
	"testing"

	"evertrace/internal/model"
)

func TestDecodeFileURIAndTrustParsersParity(t *testing.T) {
	validURIs := []struct {
		raw  string
		want string
	}{
		{"file:///tmp/my%20repo", "/tmp/my repo"},
		{"file://localhost/work/evertrace/", "/work/evertrace"},
		{"file:///a/b/c", "/a/b/c"},
	}
	for _, tc := range validURIs {
		got, ok := DecodeFileURI(tc.raw)
		if !ok || got != tc.want {
			t.Fatalf("DecodeFileURI(%q) = (%q, %v), want (%q, true)", tc.raw, got, ok, tc.want)
		}
	}
	for _, bad := range []string{
		"",
		"https://example.com/repo",
		"file://remote-host/repo",
		"file:///tmp/repo?x=1",
		"file:///tmp/repo#frag",
		"file:///tmp/../escape",
		"file:///tmp/%2e%2e/escape",
		"file:///tmp/a%00b",
		"file:///tmp/a%2fb",
		"file:///tmp/a%5cb",
		"file:///tmp/a\\b",
	} {
		if got, ok := DecodeFileURI(bad); ok {
			t.Fatalf("DecodeFileURI(%q) unexpectedly accepted: %q", bad, got)
		}
	}

	// AGY settings & project JSON edge cases.
	bomSettings := append(append([]byte(nil), utf8BOM...), []byte(`{"trustedWorkspaces":["/work/a","file:///work/b%20c"]}`)...)
	roots, err := parseAgySettingsJSON(bomSettings)
	if err != nil || len(roots) != 2 || roots[0] != "/work/a" || roots[1] != "/work/b c" {
		t.Fatalf("parseAgySettingsJSON: got (%v, %v)", roots, err)
	}
	if _, err := parseAgySettingsJSON([]byte(`{"trustedWorkspaces":[123]}`)); err == nil {
		t.Fatalf("expected error on non-string trustedWorkspaces entry")
	}
	if r, err := parseAgySettingsJSON([]byte(`{"trustedWorkspaces":null}`)); err != nil || len(r) != 0 {
		t.Fatalf("null trustedWorkspaces should return empty, got (%v, %v)", r, err)
	}

	projJSON := []byte(`{"projectResources":{"resources":[{"folderUri":"file:///p1"},` +
		`{"gitFolder":{"folderUri":"file:///p2"}},"skip-me"]}}`)
	projRoots, err := ParseAgyProjectJSON(projJSON)
	if err != nil || len(projRoots) != 2 || projRoots[0] != "/p1" || projRoots[1] != "/p2" {
		t.Fatalf("ParseAgyProjectJSON: got (%v, %v)", projRoots, err)
	}
	if _, err := ParseAgyProjectJSON([]byte(`{"projectResources":{"resources":"not-array"}}`)); err == nil {
		t.Fatalf("expected error on non-array resources")
	}

	// Codex trust parser edge cases.
	tomlCfg := []byte("[projects.\"/work/ok\"]\ntrust_level = \"trusted\"\n[projects.\"/work/no\"]\ntrust_level = \"untrusted\"\n")
	if st, err := ParseCodexRepositoryTrust(tomlCfg, "/work/ok"); err != nil || st != model.TrustTrusted {
		t.Fatalf("codex trusted: got (%s, %v)", st, err)
	}
	if st, err := ParseCodexRepositoryTrust(tomlCfg, "/work/no"); err != nil || st != model.TrustUntrusted {
		t.Fatalf("codex untrusted: got (%s, %v)", st, err)
	}
	if st, err := ParseCodexRepositoryTrust(tomlCfg, "/work/other"); err != nil || st != model.TrustUnknown {
		t.Fatalf("codex unlisted: got (%s, %v)", st, err)
	}
	if _, err := ParseCodexRepositoryTrust(tomlCfg, "relative/path"); err == nil {
		t.Fatalf("expected error on relative canonicalRepoPath")
	}
}
