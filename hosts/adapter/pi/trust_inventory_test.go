package pi_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/model"
	"evertrace/hosts/repo"
)

func TestTrustStoreNearestAncestorNullInheritanceAndValidation(t *testing.T) {
	store, err := repo.ParsePiTrustStore([]byte(`{
		"/work": true,
		"/work/denied": false,
		"/work/inherited/": null,
		"/solo-null": null
	}`))
	if err != nil {
		t.Fatalf("ParsePiTrustStore: %v", err)
	}

	exact, err := store.Lookup("/work")
	if err != nil || exact.Decision != repo.PiExplicitTrue || !exact.Decision.IsTrusted() || exact.MatchedPath != "/work" {
		t.Fatalf("exact lookup: %+v err=%v", exact, err)
	}
	child, err := store.Lookup("/work/repo/sub")
	if err != nil || child.Decision != repo.PiExplicitTrue || child.MatchedPath != "/work" {
		t.Fatalf("child lookup: %+v err=%v", child, err)
	}
	denied, err := store.Lookup("/work/denied/nested")
	if err != nil || denied.Decision != repo.PiExplicitFalse || denied.Decision.IsTrusted() || denied.MatchedPath != "/work/denied" {
		t.Fatalf("denied lookup: %+v err=%v", denied, err)
	}
	inherited, err := store.Lookup("/work/inherited")
	if err != nil || inherited.Decision != repo.PiExplicitTrue || !inherited.Decision.IsTrusted() || inherited.MatchedPath != "/work" {
		t.Fatalf("null inheritance lookup: %+v err=%v", inherited, err)
	}
	soloNull, err := store.Lookup("/solo-null/sub")
	if err != nil || soloNull.Decision != repo.PiExplicitNull || soloNull.Decision.IsTrusted() || soloNull.MatchedPath != "/solo-null" {
		t.Fatalf("solo null lookup: %+v err=%v", soloNull, err)
	}
	absent, err := store.Lookup("/other/repo")
	if err != nil || absent.Decision != repo.PiAbsent || absent.Decision.IsTrusted() || absent.MatchedPath != "" {
		t.Fatalf("absent lookup: %+v err=%v", absent, err)
	}

	bomStore, err := repo.ParsePiTrustStore([]byte("\xef\xbb\xbf" + `{"/repo": true}`))
	if err != nil {
		t.Fatalf("BOM parse failed: %v", err)
	}
	if ev, err := bomStore.Lookup("/repo"); err != nil || !ev.Decision.IsTrusted() {
		t.Fatalf("BOM lookup: %+v err=%v", ev, err)
	}

	for _, bad := range [][]byte{
		[]byte(`[]`),
		[]byte(`{"/repo": "yes"}`),
		[]byte(`{"/repo": 1}`),
		[]byte(`{"relative/repo": true}`),
		[]byte(`{"/repo/../escape": true}`),
		[]byte(`{"/repo": true, "/repo/": false}`),
		[]byte(`{"/repo": true, "/repo/": null}`),
		[]byte(`{"/repo": true, "/repo": false}`),
		[]byte(`{invalid`),
	} {
		if _, err := repo.ParsePiTrustStore(bad); !errors.Is(err, repo.ErrTrustInvalidFormat) {
			t.Errorf("expected ErrTrustInvalidFormat for %s, got %v", bad, err)
		}
	}
	if _, err := store.Lookup("relative/path"); !errors.Is(err, repo.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for relative lookup, got %v", err)
	}
	if _, err := store.Lookup("/repo/../other"); !errors.Is(err, repo.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for traversal lookup, got %v", err)
	}
}

func TestReadTrustReturnsValidModelTrustEvidenceAndRejectsSymlinks(t *testing.T) {
	tmp := makePrivateTempDir(t)
	agent := filepath.Join(tmp, "agent")
	mkdirMode0700(t, agent)
	ctx := context.Background()

	ev := repo.ReadPiRepositoryTrustAt(ctx, agent, "/work/repo")
	if ev.Validate() != nil || ev.State != model.TrustUnknown || len(ev.EvidenceRefs) != 0 {
		t.Fatalf("absent ReadPiRepositoryTrustAt: %+v", ev)
	}

	trustPath := filepath.Join(agent, "trust.json")
	writeFile0600(t, trustPath, []byte(`{
		"/work": true,
		"/work/denied": false,
		"/work/inherited": null,
		"/solo-null": null
	}`))

	cases := []struct {
		ws   string
		want model.TrustState
	}{
		{"/work/repo", model.TrustTrusted},
		{"/work/inherited/sub", model.TrustTrusted},
		{"/work/denied/sub", model.TrustUntrusted},
		{"/solo-null/sub", model.TrustUnknown},
		{"/elsewhere", model.TrustUnknown},
	}
	for _, tc := range cases {
		got := repo.ReadPiRepositoryTrustAt(ctx, agent, tc.ws)
		if err := got.Validate(); err != nil {
			t.Fatalf("TrustEvidence.Validate(%s): %v", tc.ws, err)
		}
		if got.State != tc.want || got.HostKind != "pi" || len(got.EvidenceRefs) != 1 || !strings.HasPrefix(got.EvidenceRefs[0], "pi_trust:") {
			t.Fatalf("ReadPiRepositoryTrustAt(%s) = %+v, want state=%s", tc.ws, got, tc.want)
		}
	}

	if err := os.Chmod(trustPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := repo.ReadPiTrustStore(agent); !errors.Is(err, repo.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for 0666 trust.json, got %v", err)
	}

	_ = os.Remove(trustPath)
	outside := filepath.Join(tmp, "outside.json")
	writeFile0600(t, outside, []byte(`{"/work": true}`))
	if err := os.Symlink(outside, trustPath); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := repo.ReadPiTrustStore(agent); !errors.Is(err, repo.ErrTrustUnsafePath) {
		t.Fatalf("expected ErrTrustUnsafePath for symlink trust.json, got %v", err)
	}
}
