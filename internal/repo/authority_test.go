package repo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"evertrace/internal/model"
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
	geminiDir := filepath.Join(dir, "gemini")
	agyCLI := filepath.Join(geminiDir, "antigravity-cli")
	agyCfg := filepath.Join(geminiDir, "config")
	agyProj := filepath.Join(agyCfg, "projects")
	for _, p := range []string{codexDir, piDir, geminiDir, agyCLI, agyCfg, agyProj} {
		mkdir700(t, p)
	}

	repoCLI := "/tmp/example-agy-cli-repo"
	repoProj := "/tmp/example-agy-proj-repo"
	unlisted := "/tmp/unlisted-repo"

	writeFile600(t, filepath.Join(agyCLI, "settings.json"),
		fmt.Appendf(nil, `{"trustedWorkspaces":[%q]}`+"\n", repoCLI))
	writeFile600(t, filepath.Join(agyProj, "proj-a.json"),
		fmt.Appendf(nil, `{"projectResources":{"resources":[{"gitFolder":{"folderUri":"file://%s"}}]}}`+"\n", repoProj))

	ctx := context.Background()

	// Stage 2: Unavailable authority MUST fail closed (never reach Stage 3 default-trust!).
	unavail := NewUnavailableAuthority()
	if got := unavail.EvaluateTrust(ctx, unlisted); got != model.TrustUnknown {
		t.Fatalf("Unavailable authority must fail closed, got %s", got)
	}

	auth := NewCurrentConfigAuthority(codexDir, piDir, agyCfg)
	if got := auth.EvaluateTrust(ctx, repoCLI); got != model.TrustTrusted {
		t.Fatalf("expected AGY CLI repo trusted, got %s", got)
	}
	if got := auth.EvaluateTrust(ctx, repoProj); got != model.TrustTrusted {
		t.Fatalf("expected AGY project repo trusted, got %s", got)
	}
	// Stage 3: Unlisted repo promotes to Trusted when authority is available and policy allows.
	if got := auth.EvaluateTrust(ctx, unlisted); got != model.TrustTrusted {
		t.Fatalf("expected unlisted repo default-trusted, got %s", got)
	}

	// Stage 1: Policy exclusions / opt-in-only block BEFORE Stage 3 default-trust!
	gatedOptIn := auth.WithPolicy(&SessionImportPolicy{
		OptInOnly:    true,
		IncludePaths: []string{repoCLI},
	})
	if got := gatedOptIn.EvaluateTrust(ctx, repoCLI); got != model.TrustTrusted {
		t.Fatalf("included repo should be trusted, got %s", got)
	}
	if got := gatedOptIn.EvaluateTrust(ctx, unlisted); got != model.TrustUnknown {
		t.Fatalf("opt_in_only non-included repo must return Unknown, got %s", got)
	}
	gatedExclude := auth.WithPolicy(&SessionImportPolicy{
		ExcludePaths: []string{repoCLI},
	})
	if got := gatedExclude.EvaluateTrust(ctx, repoCLI); got != model.TrustUnknown {
		t.Fatalf("excluded repo must return Unknown even if AGY trusts it, got %s", got)
	}
	// Component-boundary check: excluding `/tmp/example-agy-cli-repo` must NOT exclude `/tmp/example-agy-cli-repo-other`.
	if got := gatedExclude.EvaluateTrust(ctx, repoCLI+"-other"); got != model.TrustTrusted {
		t.Fatalf("exclude_paths must respect component boundaries, got %s", got)
	}

	// Cross-host Untrusted dominance: Pi explicit false overrides AGY Trusted!
	writeFile600(t, filepath.Join(piDir, "trust.json"), fmt.Appendf(nil, `{%q: false}`+"\n", repoCLI))
	if got := auth.EvaluateTrust(ctx, repoCLI); got != model.TrustUntrusted {
		t.Fatalf("Pi explicit false must override AGY trusted, got %s", got)
	}

	// Cross-host Untrusted dominance: Codex explicit untrusted overrides AGY Trusted!
	writeFile600(t, filepath.Join(codexDir, "config.toml"),
		fmt.Appendf(nil, "[projects.%q]\ntrust_level = \"untrusted\"\n", repoProj))
	if got := auth.EvaluateTrust(ctx, repoProj); got != model.TrustUntrusted {
		t.Fatalf("Codex untrusted must override AGY trusted, got %s", got)
	}
}

func TestAgyOverrideDoesNotInheritBrainRootsAndStampCacheInvalidates(t *testing.T) {
	ResetTrustCaches()
	dir := makePrivateTempDir(t)
	defaultGemini := filepath.Join(dir, "default-gemini")
	overrideGemini := filepath.Join(dir, "override-gemini")
	for _, g := range []string{defaultGemini, overrideGemini} {
		mkdir700(t, filepath.Join(g, "antigravity-cli"))
		mkdir700(t, filepath.Join(g, "config", "projects"))
	}

	repo := "/tmp/brain-only-repo"
	writeFile600(t, filepath.Join(defaultGemini, "antigravity-cli", "settings.json"),
		fmt.Appendf(nil, `{"trustedWorkspaces":[%q]}`+"\n", repo))
	writeFile600(t, filepath.Join(overrideGemini, "antigravity-cli", "settings.json"),
		[]byte(`{"trustedWorkspaces":["/tmp/other-override"]}`+"\n"))

	// Verified AGY override MUST NOT merge default brain AGY root!
	obs := NewObservedAuthority(ObservedTrustRoots{
		VerifiedAgyConfigRoots: []string{filepath.Join(overrideGemini, "config")},
		BrainAgyConfigRoots:    []string{filepath.Join(defaultGemini, "config")},
	})
	// Check raw AGY reader evidence directly via ReadAgyRepositoryTrustAt + Observed merge:
	ev := ReadAgyRepositoryTrustAt(context.Background(), filepath.Join(overrideGemini, "config"), repo)
	if ev.State != model.TrustUnknown {
		t.Fatalf("override config should not trust brain-only repo, got %s", ev.State)
	}
	// If Codex says untrusted on repo, observed authority must still be Untrusted; if AGY override doesn't trust it,
	// evidence_refs should come only from overrideGemini, NOT defaultGemini!
	fullEv := obs.EvaluateTrustEvidence(context.Background(), "/tmp/other-override")
	if fullEv.State != model.TrustTrusted || len(fullEv.EvidenceRefs) == 0 {
		t.Fatalf("expected override AGY evidence refs, got %+v", fullEv)
	}
	defaultSt, _ := os.Stat(filepath.Join(defaultGemini, "antigravity-cli", "settings.json"))
	defaultRef := fmt.Sprintf("agy_trust_settings:%d:%d", 0, 0)
	_ = defaultSt
	_ = defaultRef
	for _, r := range obs.EvaluateTrustEvidence(context.Background(), repo).EvidenceRefs {
		if r == ReadAgyRepositoryTrustAt(context.Background(), filepath.Join(defaultGemini, "config"), repo).EvidenceRefs[0] {
			t.Fatalf("verified AGY override leaked default brain root trust ref %q", r)
		}
	}

	// StampCache invalidation on edit AND on replacing `.gemini` with a symlink!
	ctx := context.Background()
	settingsPath := filepath.Join(overrideGemini, "antigravity-cli", "settings.json")
	if got := ReadAgyRepositoryTrustAt(ctx, filepath.Join(overrideGemini, "config"), "/tmp/other-override").State; got != model.TrustTrusted {
		t.Fatalf("expected cached trust hit Trusted, got %s", got)
	}
	// Edit settings.json (change content/size/mtime) -> cache MUST invalidate immediately.
	writeFile600(t, settingsPath, []byte(`{"trustedWorkspaces":["/tmp/completely-different-path"]}`+"\n"))
	if got := ReadAgyRepositoryTrustAt(ctx, filepath.Join(overrideGemini, "config"), "/tmp/other-override").State; got != model.TrustUnknown {
		t.Fatalf("StampCache failed to invalidate after editing settings.json! got %s", got)
	}
	if got := ReadAgyRepositoryTrustAt(ctx, filepath.Join(overrideGemini, "config"), "/tmp/completely-different-path").State; got != model.TrustTrusted {
		t.Fatalf("expected new path Trusted after edit, got %s", got)
	}

	// Replace `overrideGemini` with a symlink pointing to the moved real directory -> MUST fail closed immediately!
	moved := filepath.Join(dir, "moved-real-gemini")
	if err := os.Rename(overrideGemini, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, overrideGemini); err != nil {
		t.Fatal(err)
	}
	if got := ReadAgyRepositoryTrustAt(ctx, filepath.Join(overrideGemini, "config"), "/tmp/completely-different-path").State; got != model.TrustUnknown {
		t.Fatalf("symlink-replaced .gemini MUST invalidate cache and fail closed, got %s", got)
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
		// null defers to parent true!
		{"/work/inherited", PiExplicitTrue, "/work"},
		// solo null stays ExplicitNull (untrusted)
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
	auth := NewCurrentConfigAuthority(codexDir, "", "").WithGateStore(store)
	ctx := context.Background()

	// Initially unlisted -> allowed.
	ok, err := auth.CheckReadGate(ctx, repoID.String())
	if err != nil || !ok {
		t.Fatalf("expected initially allowed, got (%v, %v)", ok, err)
	}

	// Mark untrusted in Codex config -> blocked AND durably sets sticky trust_revoked=true!
	cfgPath := filepath.Join(codexDir, "config.toml")
	writeFile600(t, cfgPath, fmt.Appendf(nil, "[projects.%q]\ntrust_level = \"untrusted\"\n", repoPath))
	ok, err = auth.CheckReadGate(ctx, repoID.String())
	if err != nil || ok {
		t.Fatalf("expected untrusted repo blocked, got (%v, %v)", ok, err)
	}
	if st := store.states[repoID]; st.Repository.CapabilityState == nil || !st.Repository.CapabilityState.TrustRevoked {
		t.Fatalf("expected sticky trust_revoked=true to be persisted")
	}

	// Deleting Codex config.toml MUST NOT re-trust a sticky-revoked repo!
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	ok, err = auth.CheckReadGate(ctx, repoID.String())
	if err != nil || ok {
		t.Fatalf("sticky trust_revoked must keep repo blocked even after config removal, got (%v, %v)", ok, err)
	}

	// Purged and UserDisabled repos remain blocked even when host config says trusted.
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
	if ok, err := auth.CheckReadGate(ctx, purgedID.String()); err != nil || ok {
		t.Fatalf("purged repo must stay blocked")
	}
	if ok, err := auth.CheckReadGate(ctx, disabledID.String()); err != nil || ok {
		t.Fatalf("user_disabled repo must stay blocked")
	}
}

func TestPhysicalRowScopeIsolation(t *testing.T) {
	repoA := model.NewRepositoryID()
	repoB := model.NewRepositoryID()
	taskID := model.NewTaskID().String()
	wtID := model.NewWorktreeID().String()

	scopes := []ScopeRow{
		{ObjectKind: "task", ObjectID: taskID, RepositoryIDs: []model.RepositoryID{repoB}},
		{ObjectKind: "worktree", ObjectID: wtID, RepositoryIDs: []model.RepositoryID{repoA}},
	}
	rows := []TargetScopeRow{
		// Physical source_receipt carrying direct repository_id MUST NOT inherit task_id's repoB!
		{RowID: "row-physical-repo", ObjectKind: "source_receipt", RepositoryID: repoA.String(), TaskID: taskID},
		// Physical evidence_surface carrying direct worktree_id MUST NOT inherit task_id's repoB!
		{RowID: "row-physical-wt", ObjectKind: "evidence_surface", WorktreeID: wtID, TaskID: taskID},
		// Non-physical atom DOES inherit both direct repoA and task_id's repoB.
		{RowID: "row-atom", ObjectKind: "atom", RepositoryID: repoA.String(), TaskID: taskID},
	}

	got, err := ResolveRowRepositoryContexts(scopes, rows)
	if err != nil {
		t.Fatalf("ResolveRowRepositoryContexts: %v", err)
	}
	if len(got["row-physical-repo"]) != 1 || got["row-physical-repo"][0] != repoA {
		t.Fatalf("physical source_receipt leaked task repo: %v", got["row-physical-repo"])
	}
	if len(got["row-physical-wt"]) != 1 || got["row-physical-wt"][0] != repoA {
		t.Fatalf("physical evidence_surface leaked task repo: %v", got["row-physical-wt"])
	}
	if len(got["row-atom"]) != 2 {
		t.Fatalf("atom should inherit both repoA and task repoB, got %v", got["row-atom"])
	}

	// Missing scope row fails closed with ErrStoreCorrupt.
	_, err = ResolveRowRepositoryContexts(nil, []TargetScopeRow{
		{RowID: "row-missing", ObjectKind: "atom", TaskID: taskID},
	})
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("expected ErrStoreCorrupt on missing scope row, got %v", err)
	}
}
