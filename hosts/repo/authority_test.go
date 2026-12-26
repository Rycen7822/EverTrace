package repo

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"evertrace/core/config"
	"evertrace/core/model"
)

func writeFile600(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func mkdir700(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func TestThreeStageAuthorityMatrixAndUntrustedDominance(t *testing.T) {
	ResetTrustCaches()
	dir := makePrivateTempDir(t)
	codexDir := filepath.Join(dir, "codex")
	piDir := filepath.Join(dir, "pi")
	for _, p := range []string{codexDir, piDir} {
		mkdir700(t, p)
	}

	repoA := "/tmp/example-repo-a"
	repoB := "/tmp/example-repo-b"
	unlisted := "/tmp/unlisted-repo"

	ctx := context.Background()

	unavail := NewUnavailableAuthority()
	if got := unavail.EvaluateTrust(ctx, unlisted); got != model.TrustUnknown {
		t.Fatalf("Unavailable authority must fail closed, got %s", got)
	}

	auth := NewCurrentConfigAuthority(codexDir, piDir, "")
	if got := auth.EvaluateTrust(ctx, repoA); got != model.TrustTrusted {
		t.Fatalf("expected default-trusted repoA, got %s", got)
	}
	if got := auth.EvaluateTrust(ctx, unlisted); got != model.TrustTrusted {
		t.Fatalf("expected unlisted repo default-trusted, got %s", got)
	}

	gatedOptIn := auth.WithConfigPolicy(&config.SessionImportConfig{
		OptInOnly:    true,
		IncludePaths: []string{repoA},
	})
	if got := gatedOptIn.EvaluateTrust(ctx, repoA); got != model.TrustTrusted {
		t.Fatalf("included repo should be trusted, got %s", got)
	}
	if got := gatedOptIn.EvaluateTrust(ctx, unlisted); got != model.TrustUnknown {
		t.Fatalf("opt_in_only non-included repo must return Unknown, got %s", got)
	}
	gatedExclude := auth.WithConfigPolicy(&config.SessionImportConfig{
		ExcludePaths: []string{repoA},
	})
	if got := gatedExclude.EvaluateTrust(ctx, repoA); got != model.TrustUnknown {
		t.Fatalf("excluded repo must return Unknown, got %s", got)
	}
	if got := gatedExclude.EvaluateTrust(ctx, repoA+"-other"); got != model.TrustTrusted {
		t.Fatalf("exclude_paths must respect component boundaries, got %s", got)
	}

	writeFile600(t, filepath.Join(piDir, "trust.json"), fmt.Appendf(nil, `{%q: false}`+"\n", repoA))
	if got := auth.EvaluateTrust(ctx, repoA); got != model.TrustUntrusted {
		t.Fatalf("Pi explicit false must return Untrusted, got %s", got)
	}

	writeFile600(t, filepath.Join(codexDir, "config.toml"),
		fmt.Appendf(nil, "[projects.%q]\ntrust_level = \"untrusted\"\n", repoB))
	if got := auth.EvaluateTrust(ctx, repoB); got != model.TrustUntrusted {
		t.Fatalf("Codex untrusted must return Untrusted, got %s", got)
	}
}

func TestPiTrustStoreNearestAncestorNullDeferralAndBOM(t *testing.T) {
	bom := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{
		"/work": true,
		"/work/denied": false,
		"/work/inherited/": null,
		"/solo-null": null
	}`)...)
	store, err := ParsePiTrustStore(bom)
	if err != nil {
		t.Fatalf("ParsePiTrustStore: %v", err)
	}

	cases := []struct {
		path    string
		want    PiTrustDecision
		matched string
	}{
		{"/work", PiExplicitTrue, "/work"},
		{"/work/repo/sub", PiExplicitTrue, "/work"},
		{"/work/denied/nested", PiExplicitFalse, "/work/denied"},
		{"/work/inherited", PiExplicitTrue, "/work"},
		{"/solo-null/sub", PiExplicitNull, "/solo-null"},
		{"/other/repo", PiAbsent, ""},
	}
	for _, tc := range cases {
		ev, err := store.Lookup(tc.path)
		if err != nil || ev.Decision != tc.want || ev.MatchedPath != tc.matched {
			t.Fatalf("Lookup(%q): got (%+v, %v), want (%v, %q)", tc.path, ev, err, tc.want, tc.matched)
		}
	}

	for _, bad := range [][]byte{
		[]byte(`[]`),
		[]byte(`{"/repo": "yes"}`),
		[]byte(`{"relative/repo": true}`),
		[]byte(`{"/repo/../escape": true}`),
		[]byte(`{"/repo": true, "/repo/": false}`),
		[]byte(`{invalid`),
	} {
		if _, err := ParsePiTrustStore(bad); err == nil {
			t.Fatalf("expected error parsing invalid Pi trust.json: %s", bad)
		}
	}
}

type memGateStore struct {
	mu     sync.Mutex
	states map[model.RepositoryID]RepositoryGateState
}

func (m *memGateStore) LoadRepositoryGateState(_ context.Context, ids []model.RepositoryID) (map[model.RepositoryID]RepositoryGateState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[model.RepositoryID]RepositoryGateState, len(ids))
	for _, id := range ids {
		if st, ok := m.states[id]; ok {
			out[id] = st
		}
	}
	return out, nil
}

func (m *memGateStore) MarkTrustRevoked(_ context.Context, repoID model.RepositoryID, recordedAtUs int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[repoID]
	if !ok {
		return ErrInvalidInput
	}
	if st.Repository.CapabilityState == nil {
		st.Repository.CapabilityState = &RepositoryCapabilityState{}
	}
	st.Repository.CapabilityState.TrustRevoked = true
	st.Repository.RecordedAtUs = recordedAtUs
	m.states[repoID] = st
	return nil
}

func TestStickyTrustRevokedAndReadGates(t *testing.T) {
	ResetTrustCaches()
	dir := makePrivateTempDir(t)
	codexDir := filepath.Join(dir, "codex")
	mkdir700(t, codexDir)

	repoPath := "/tmp/sticky-repo"
	repoID := model.NewRepositoryID()
	store := &memGateStore{
		states: map[model.RepositoryID]RepositoryGateState{
			repoID: {
				Repository: RepositoryInstance{
					RepositoryID:       repoID,
					RepositoryRevision: 1,
					CurrentPath:        repoPath,
				},
			},
		},
	}
	auth := NewCurrentConfigAuthority(codexDir, "", "")
	ctx := context.Background()
	checkReadGate := func(id model.RepositoryID) (bool, error) {
		blocked, toRevoke, err := AssessRepositoryReads(ctx, store, []model.RepositoryID{id}, auth, nil)
		if err != nil {
			return false, err
		}
		if _, err := RecordTrustRevocations(ctx, store, toRevoke, 0); err != nil {
			return false, err
		}
		_, isBlocked := blocked[id]
		return !isBlocked, nil
	}

	ok, err := checkReadGate(repoID)
	if err != nil || !ok {
		t.Fatalf("expected initially allowed, got (%v, %v)", ok, err)
	}

	cfgPath := filepath.Join(codexDir, "config.toml")
	writeFile600(t, cfgPath, fmt.Appendf(nil, "[projects.%q]\ntrust_level = \"untrusted\"\n", repoPath))
	ok, err = checkReadGate(repoID)
	if err != nil || ok {
		t.Fatalf("expected untrusted repo blocked, got (%v, %v)", ok, err)
	}
	if st := store.states[repoID]; st.Repository.CapabilityState == nil || !st.Repository.CapabilityState.TrustRevoked {
		t.Fatalf("expected sticky trust_revoked=true to be persisted")
	}

	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	ok, err = checkReadGate(repoID)
	if err != nil || ok {
		t.Fatalf("sticky trust_revoked must keep repo blocked even after config removal, got (%v, %v)", ok, err)
	}

	writeFile600(t, cfgPath, fmt.Appendf(nil, "[projects.%q]\ntrust_level = \"trusted\"\n", repoPath))
	purgedID := model.NewRepositoryID()
	disabledID := model.NewRepositoryID()
	store.states[purgedID] = RepositoryGateState{
		Repository: RepositoryInstance{RepositoryID: purgedID, CurrentPath: repoPath},
		Purged:     true,
	}
	store.states[disabledID] = RepositoryGateState{
		Repository: RepositoryInstance{RepositoryID: disabledID, CurrentPath: repoPath, UserDisabled: true},
	}
	if ok, err := checkReadGate(purgedID); err != nil || ok {
		t.Fatalf("purged repo must stay blocked")
	}
	if ok, err := checkReadGate(disabledID); err != nil || ok {
		t.Fatalf("user_disabled repo must stay blocked")
	}
}

func TestNewRetainedAuthorityWithEnvExpandsPiTildeAndFailsClosed(t *testing.T) {
	ResetTrustCaches()
	dir := makePrivateTempDir(t)
	customPi := filepath.Join(dir, "custom-pi")
	mkdir700(t, customPi)
	repoPath := "/tmp/env-pi-untrusted"
	writeFile600(t, filepath.Join(customPi, "trust.json"), fmt.Appendf(nil, "{%q: false}\n", repoPath))

	env := map[string]string{
		"HOME":                dir,
		"PI_CODING_AGENT_DIR": "~/custom-pi",
	}
	auth := NewRetainedAuthorityWithEnv(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if !auth.Available() {
		t.Fatalf("expected available authority")
	}
	if got := auth.EvaluateTrust(context.Background(), repoPath); got != model.TrustUntrusted {
		t.Fatalf("expected Pi ~/custom-pi trust.json Untrusted, got %s", got)
	}

	emptyAuth := NewRetainedAuthorityWithEnv(func(string) (string, bool) { return "", false })
	if emptyAuth.Available() {
		t.Fatalf("empty env must produce unavailable authority")
	}
}
