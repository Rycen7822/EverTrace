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
	store, err := repo.ParsePiTrustStore([]byte(`{"/work": true, "/work/denied": false, "/work/inherited/": null, "/solo-null": null}`))
	if err != nil {
		t.Fatalf("ParsePiTrustStore: %v", err)
	}
	for _, tc := range []struct {
		path, matched string
		dec           repo.PiTrustDecision
		trusted       bool
	}{
		{"/work", "/work", repo.PiExplicitTrue, true},
		{"/work/repo/sub", "/work", repo.PiExplicitTrue, true},
		{"/work/denied/nested", "/work/denied", repo.PiExplicitFalse, false},
		{"/work/inherited", "/work", repo.PiExplicitTrue, true},
		{"/solo-null/sub", "/solo-null", repo.PiExplicitNull, false},
		{"/other/repo", "", repo.PiAbsent, false},
	} {
		if got, err := store.Lookup(tc.path); err != nil || got.Decision != tc.dec || got.Decision.IsTrusted() != tc.trusted || got.MatchedPath != tc.matched {
			t.Fatalf("Lookup(%s) = (%+v, %v)", tc.path, got, err)
		}
	}

	bomStore, err := repo.ParsePiTrustStore([]byte("\xef\xbb\xbf" + `{"/repo": true}`))
	if err != nil {
		t.Fatalf("BOM parse: %v", err)
	}
	if ev, err := bomStore.Lookup("/repo"); err != nil || !ev.Decision.IsTrusted() {
		t.Fatalf("BOM lookup: %+v err=%v", ev, err)
	}

	for _, bad := range []string{
		`[]`, `{"/repo": "yes"}`, `{"/repo": 1}`, `{"relative/repo": true}`, `{"/repo/../escape": true}`,
		`{"/repo": true, "/repo/": false}`, `{"/repo": true, "/repo/": null}`, `{"/repo": true, "/repo": false}`, `{invalid`,
	} {
		if _, err := repo.ParsePiTrustStore([]byte(bad)); !errors.Is(err, repo.ErrTrustInvalidFormat) {
			t.Errorf("ParsePiTrustStore(%s) got %v, want ErrTrustInvalidFormat", bad, err)
		}
	}
	for _, bad := range []string{"relative/path", "/repo/../other"} {
		if _, err := store.Lookup(bad); !errors.Is(err, repo.ErrTrustUnsafePath) {
			t.Fatalf("Lookup(%s) got %v, want ErrTrustUnsafePath", bad, err)
		}
	}
}

func TestReadTrustReturnsValidModelTrustEvidenceAndRejectsSymlinks(t *testing.T) {
	tmp := makePrivateTempDir(t)
	agent := filepath.Join(tmp, "agent")
	mkdirMode0700(t, agent)
	ctx := context.Background()

	if ev := repo.ReadPiRepositoryTrustAt(ctx, agent, "/work/repo"); ev.Validate() != nil || ev.State != model.TrustUnknown || len(ev.EvidenceRefs) != 0 {
		t.Fatalf("absent ReadPiRepositoryTrustAt: %+v", ev)
	}

	trustPath := filepath.Join(agent, "trust.json")
	writeFile0600(t, trustPath, []byte(`{"/work": true, "/work/denied": false, "/work/inherited": null, "/solo-null": null}`))

	for _, tc := range []struct {
		ws   string
		want model.TrustState
	}{
		{"/work/repo", model.TrustTrusted}, {"/work/inherited/sub", model.TrustTrusted},
		{"/work/denied/sub", model.TrustUntrusted}, {"/solo-null/sub", model.TrustUnknown}, {"/elsewhere", model.TrustUnknown},
	} {
		got := repo.ReadPiRepositoryTrustAt(ctx, agent, tc.ws)
		if got.Validate() != nil || got.State != tc.want || got.HostKind != "pi" || len(got.EvidenceRefs) != 1 || !strings.HasPrefix(got.EvidenceRefs[0], "pi_trust:") {
			t.Fatalf("ReadPiRepositoryTrustAt(%s) = %+v, want %s", tc.ws, got, tc.want)
		}
	}

	if err := os.Chmod(trustPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := repo.ReadPiTrustStore(agent); !errors.Is(err, repo.ErrTrustUnsafePath) {
		t.Fatalf("0666 trust.json got %v, want ErrTrustUnsafePath", err)
	}

	_ = os.Remove(trustPath)
	outside := filepath.Join(tmp, "outside.json")
	writeFile0600(t, outside, []byte(`{"/work": true}`))
	if err := os.Symlink(outside, trustPath); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := repo.ReadPiTrustStore(agent); !errors.Is(err, repo.ErrTrustUnsafePath) {
		t.Fatalf("symlink trust.json got %v, want ErrTrustUnsafePath", err)
	}
}
