package mcp

import (
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/repo"
)

func newTestDeviceKey(t *testing.T) *security.DeviceKey {
	t.Helper()
	keyDir := filepath.Join(t.TempDir(), "keys")
	key, err := security.NewDeviceKeyStore(keyDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate device key: %v", err)
	}
	return key
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func makeCall(action, workspace, input string, refs ...string) wire.CanonicalBindingCall {
	return wire.CanonicalBindingCall{
		Action:    action,
		Workspace: workspace,
		Input:     input,
		Refs:      refs,
	}
}

func makeIssue(sessionID string, call wire.CanonicalBindingCall, boundCwd *string) BindingIssue {
	return BindingIssue{
		SessionID:                sessionID,
		TurnID:                   "turn-1",
		ToolUseID:                "tool-1",
		BoundCwd:                 boundCwd,
		Action:                   call.Action,
		Workspace:                call.Workspace,
		Input:                    call.Input,
		Refs:                     call.Refs,
		LauncherProtocolRevision: wire.BindingProtocolRevision,
	}
}

func strPtr(s string) *string { return &s }

func TestBindingSingleUseAtomicConcurrentAndTTL(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0).UTC())
	auth, err := NewBindingAuthority(newTestDeviceKey(t), WithBindingClock(clk.Now))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}

	orig := makeCall("search", "@active", "find memory", "atom:019c0000-0000-7000-8000-000000000001")
	grant, err := auth.Issue(makeIssue("sess-1", orig, nil))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !strings.HasPrefix(grant.BoundWorkspace, wire.BoundWorkspacePrefix) {
		t.Fatalf("expected @bound:v1: prefix, got %q", grant.BoundWorkspace)
	}
	if wantExp := clk.Now().Add(ClaimTTL).UnixMicro(); grant.ExpiresAtUS != wantExp {
		t.Fatalf("ExpiresAtUS = %d, want %d", grant.ExpiresAtUS, wantExp)
	}

	const workers = 16
	boundCall := makeCall("search", grant.BoundWorkspace, "find memory", "atom:019c0000-0000-7000-8000-000000000001")
	var (
		wg        sync.WaitGroup
		successes atomic.Int32
		failures  atomic.Int32
	)
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resolved, rErr := auth.Resolve(boundCall)
			if rErr == nil {
				if resolved.Mechanism != ScopeExactClaim || resolved.Anchor == nil || resolved.Anchor.SessionID != "sess-1" {
					t.Errorf("unexpected resolved scope: %+v", resolved)
				}
				successes.Add(1)
			} else {
				failures.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if successes.Load() != 1 || failures.Load() != workers-1 {
		t.Fatalf("concurrent consume: successes=%d failures=%d, want 1/%d", successes.Load(), failures.Load(), workers-1)
	}

	if _, err := auth.Resolve(boundCall); err != ErrScopeUnresolved {
		t.Fatalf("replay expected ErrScopeUnresolved, got %v", err)
	}
	after, err := auth.Resolve(makeCall("search", "@active", "again"))
	if err != nil || after.Mechanism != ScopeCwdOnly || after.Anchor != nil {
		t.Fatalf("follow-up @active leaked state: %+v err=%v", after, err)
	}

	grantTTL, err := auth.Issue(makeIssue("sess-ttl", orig, nil))
	if err != nil {
		t.Fatalf("Issue TTL: %v", err)
	}
	clk.Advance(ClaimTTL)
	if _, err := auth.Resolve(makeCall("search", grantTTL.BoundWorkspace, "find memory", "atom:019c0000-0000-7000-8000-000000000001")); err != ErrScopeUnresolved {
		t.Fatalf("expected expired claim to fail with ErrScopeUnresolved, got %v", err)
	}
}

func TestBindingCapacity256AndEvictionAfterTTL(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0).UTC())
	auth, err := NewBindingAuthority(newTestDeviceKey(t), WithBindingClock(clk.Now))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}

	orig := makeCall("search", "@active", "cap-test")
	for i := range BindingCapacity {
		if _, err := auth.Issue(makeIssue("sess-cap", orig, nil)); err != nil {
			t.Fatalf("Issue #%d failed unexpectedly: %v", i, err)
		}
	}
	if got := auth.ActiveClaimCount(); got != BindingCapacity {
		t.Fatalf("ActiveClaimCount = %d, want %d", got, BindingCapacity)
	}
	if _, err := auth.Issue(makeIssue("sess-cap", orig, nil)); err != ErrScopeUnresolved {
		t.Fatalf("257th Issue expected ErrScopeUnresolved, got %v", err)
	}

	clk.Advance(ClaimTTL + time.Millisecond)
	if _, err := auth.Issue(makeIssue("sess-cap", orig, nil)); err != nil {
		t.Fatalf("Issue after TTL cleanup failed: %v", err)
	}
}

func TestBindingHMACPathHintCanonicalizationAndOrderedRefs(t *testing.T) {
	key := newTestDeviceKey(t)
	auth, err := NewBindingAuthority(key)
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}

	bareCall := makeCall("add", "/workspace/my-repo", "keep go vet clean", "ref:first", "ref:second")
	grantBare, err := auth.Issue(makeIssue("sess-bare", bareCall, nil))
	if err != nil {
		t.Fatalf("Issue bare abs path: %v", err)
	}
	resolved, err := auth.Resolve(makeCall("add", grantBare.BoundWorkspace, "keep go vet clean", "ref:first", "ref:second"))
	if err != nil {
		t.Fatalf("Resolve bare abs path failed (HMAC mismatch regression!): %v", err)
	}
	if resolved.Workspace.Kind != wire.WorkspacePathHint ||
		resolved.Workspace.Value != "/workspace/my-repo" ||
		resolved.Workspace.Canonical() != "path_hint:/workspace/my-repo" {
		t.Fatalf("unexpected canonicalized workspace: %+v", resolved.Workspace)
	}

	hintCall := makeCall("add", "path_hint:/workspace/my-repo", "keep go vet clean", "ref:first", "ref:second")
	grantHint, err := auth.Issue(makeIssue("sess-hint", hintCall, nil))
	if err != nil {
		t.Fatalf("Issue path_hint: %v", err)
	}
	if _, err := auth.Resolve(makeCall("add", grantHint.BoundWorkspace, "keep go vet clean", "ref:first", "ref:second")); err != nil {
		t.Fatalf("Resolve path_hint failed: %v", err)
	}

	grantOrdered, err := auth.Issue(makeIssue("sess-ord", bareCall, nil))
	if err != nil {
		t.Fatalf("Issue ordered refs: %v", err)
	}
	swapped := makeCall("add", grantOrdered.BoundWorkspace, "keep go vet clean", "ref:second", "ref:first")
	if _, err := auth.Resolve(swapped); err != ErrScopeUnresolved {
		t.Fatalf("swapped refs order MUST fail HMAC, got err=%v", err)
	}
	if auth.ActiveClaimCount() != 0 {
		t.Fatalf("tampered attempt failed to consume claim, remaining=%d", auth.ActiveClaimCount())
	}
	if _, err := auth.Resolve(makeCall("add", grantOrdered.BoundWorkspace, "keep go vet clean", "ref:first", "ref:second")); err != ErrScopeUnresolved {
		t.Fatalf("retrying with original refs after tamper must fail, got %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*wire.CanonicalBindingCall)
	}{
		{"action", func(c *wire.CanonicalBindingCall) { c.Action = "get" }},
		{"input", func(c *wire.CanonicalBindingCall) { c.Input = "tampered" }},
		{"refs_extra", func(c *wire.CanonicalBindingCall) { c.Refs = append(c.Refs, "ref:third") }},
		{"refs_drop", func(c *wire.CanonicalBindingCall) { c.Refs = c.Refs[:1] }},
		{"workspace_token", func(c *wire.CanonicalBindingCall) { c.Workspace += "x" }},
	} {
		g, err := auth.Issue(makeIssue("sess-mut", bareCall, nil))
		if err != nil {
			t.Fatalf("%s issue: %v", tc.name, err)
		}
		tampered := makeCall("add", g.BoundWorkspace, "keep go vet clean", "ref:first", "ref:second")
		tc.mutate(&tampered)
		if _, err := auth.Resolve(tampered); err != ErrScopeUnresolved {
			t.Fatalf("mutation %s expected ErrScopeUnresolved, got %v", tc.name, err)
		}
	}

	gRestart, err := auth.Issue(makeIssue("sess-restart", bareCall, nil))
	if err != nil {
		t.Fatalf("issue restart: %v", err)
	}
	restarted, err := NewBindingAuthority(key)
	if err != nil {
		t.Fatalf("restarted NewBindingAuthority: %v", err)
	}
	if _, err := restarted.Resolve(makeCall("add", gRestart.BoundWorkspace, "keep go vet clean", "ref:first", "ref:second")); err != ErrScopeUnresolved {
		t.Fatalf("claim survived authority restart unexpectedly: %v", err)
	}

	badIssue := makeIssue("sess-bad", makeCall("search", gRestart.BoundWorkspace, "x"), nil)
	if _, err := auth.Issue(badIssue); err != ErrScopeUnresolved {
		t.Fatalf("Issue with @bound:v1: workspace must fail, got %v", err)
	}
	badRev := makeIssue("sess-badrev", bareCall, nil)
	badRev.LauncherProtocolRevision = 99
	if _, err := auth.Issue(badRev); err != ErrScopeUnresolved {
		t.Fatalf("Issue with bad protocol revision must fail, got %v", err)
	}
}

func TestBindingPinClientCwdAndAgyBoundCwdIsolation(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0).UTC())
	auth, err := NewBindingAuthority(newTestDeviceKey(t), WithBindingClock(clk.Now))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}

	pluginCwd := "/home/u/.gemini/config/plugins/evertrace"
	for _, bad := range []string{"", "relative/path", "/repo/../escape", "/bad\npath"} {
		if err := auth.PinClientCwd("conn-bad", bad); err != ErrScopeUnresolved {
			t.Fatalf("PinClientCwd(%q) expected ErrScopeUnresolved, got %v", bad, err)
		}
		if _, err := auth.Issue(makeIssue("sess-bad", makeCall("search", "@active", "q"), strPtr(bad))); err != ErrScopeUnresolved {
			t.Fatalf("Issue bound_cwd(%q) expected ErrScopeUnresolved, got %v", bad, err)
		}
	}

	if err := auth.PinClientCwd("agy-shared", pluginCwd); err != nil {
		t.Fatalf("PinClientCwd: %v", err)
	}
	if err := auth.PinClientCwd("agy-shared", pluginCwd); err != nil {
		t.Fatalf("PinClientCwd repeat same cwd: %v", err)
	}
	if err := auth.PinClientCwd("agy-shared", "/workspace/repo-a"); err != ErrScopeUnresolved {
		t.Fatalf("PinClientCwd drift on same connection must fail, got %v", err)
	}

	orig := makeCall("search", "@active", "needle")
	reportA := &ObservedHostReport{
		HostKind:           "agy",
		Home:               "/home/u/.gemini",
		ConfigRoot:         "/home/u/.gemini/config",
		Cwd:                "/workspace/repo-a",
		SelectionsObserved: true,
		ObservedRoots:      repo.ObservedTrustRoots{VerifiedAgyConfigRoots: []string{"/home/u/.gemini/config"}},
	}
	reportB := &ObservedHostReport{
		HostKind:           "agy",
		Home:               "/home/u/.gemini",
		ConfigRoot:         "/home/u/.gemini/config",
		Cwd:                "/workspace/repo-b",
		SelectionsObserved: true,
		ObservedRoots:      repo.ObservedTrustRoots{VerifiedAgyConfigRoots: []string{"/home/u/.gemini/config"}},
	}

	grantA, err := auth.IssueWithReport(makeIssue("sess-a", orig, strPtr("/workspace/repo-a")), reportA)
	if err != nil {
		t.Fatalf("IssueWithReport A: %v", err)
	}
	grantB, err := auth.IssueWithReport(makeIssue("sess-b", orig, strPtr("/workspace/repo-b")), reportB)
	if err != nil {
		t.Fatalf("IssueWithReport B: %v", err)
	}

	scopeA, err := auth.Resolve(makeCall("search", grantA.BoundWorkspace, "needle"))
	if err != nil {
		t.Fatalf("Resolve A: %v", err)
	}
	if scopeA.EffectiveCwd(pluginCwd) != "/workspace/repo-a" {
		t.Fatalf("scopeA EffectiveCwd = %q", scopeA.EffectiveCwd(pluginCwd))
	}
	auth.RetainInventoryReport("agy-shared", scopeA.EffectiveCwd(pluginCwd), scopeA)

	scopeB, err := auth.Resolve(makeCall("search", grantB.BoundWorkspace, "needle"))
	if err != nil {
		t.Fatalf("Resolve B: %v", err)
	}
	if scopeB.EffectiveCwd(pluginCwd) != "/workspace/repo-b" {
		t.Fatalf("scopeB EffectiveCwd = %q", scopeB.EffectiveCwd(pluginCwd))
	}
	auth.RetainInventoryReport("agy-shared", scopeB.EffectiveCwd(pluginCwd), scopeB)

	unbound, err := auth.Resolve(makeCall("search", "@active", "after"))
	if err != nil {
		t.Fatalf("Resolve unbound: %v", err)
	}
	if unbound.Mechanism != ScopeCwdOnly || unbound.BoundCwd != nil || unbound.EffectiveCwd(pluginCwd) != pluginCwd {
		t.Fatalf("unbound call leaked bound_cwd: %+v eff=%q", unbound, unbound.EffectiveCwd(pluginCwd))
	}

	connScoped := ResolvedScope{
		Workspace: wire.PublicWorkspace{Kind: wire.WorkspaceActive},
		BoundCwd:  strPtr("/workspace/repo-a"),
		Mechanism: ScopeConnectionScoped,
	}
	if got := connScoped.EffectiveCwd(pluginCwd); got != pluginCwd {
		t.Fatalf("ConnectionScoped must ignore bound_cwd, got %q", got)
	}

	pending := auth.PendingInventoryContexts(8)
	if len(pending) != 2 {
		t.Fatalf("expected 2 pending inventory contexts, got %d", len(pending))
	}
	if pending[0].Cwd != "/workspace/repo-a" || pending[1].Cwd != "/workspace/repo-b" {
		t.Fatalf("unexpected pending inventory order: %+v", pending)
	}
	auth.AdmitInventoryContext("agy-shared", "/workspace/repo-a", pending[0].Token+999)
	if len(auth.PendingInventoryContexts(8)) != 2 {
		t.Fatal("stale token cleared pending inventory context")
	}
	auth.AdmitInventoryContext("agy-shared", "/workspace/repo-a", pending[0].Token)
	rem := auth.PendingInventoryContexts(8)
	if len(rem) != 1 || rem[0].Cwd != "/workspace/repo-b" {
		t.Fatalf("expected only repo-b pending, got %+v", rem)
	}

	for i := range MaxInventoryCwdsPerConnection + 4 {
		clk.Advance(time.Millisecond)
		cwd := "/workspace/slot-" + string(rune('a'+i))
		rep := &ObservedHostReport{
			HostKind:   "agy",
			Home:       "/home/u/.gemini",
			ConfigRoot: "/home/u/.gemini/config",
			Cwd:        cwd,
		}
		g, err := auth.IssueWithReport(makeIssue("sess-slot", orig, strPtr(cwd)), rep)
		if err != nil {
			t.Fatalf("Issue slot %d: %v", i, err)
		}
		sc, err := auth.Resolve(makeCall("search", g.BoundWorkspace, "needle"))
		if err != nil {
			t.Fatalf("Resolve slot %d: %v", i, err)
		}
		auth.RetainInventoryReport("agy-shared", cwd, sc)
	}
	if slots := auth.ActiveInventorySlots("agy-shared"); len(slots) != MaxInventoryCwdsPerConnection {
		t.Fatalf("ActiveInventorySlots = %d, want capped at %d", len(slots), MaxInventoryCwdsPerConnection)
	}
}

func TestBindingLoadFromKeyDir(t *testing.T) {
	keyDir := filepath.Join(t.TempDir(), "keys")
	if _, err := LoadBindingAuthorityFromKeyDir(keyDir); err != ErrScopeUnresolved {
		t.Fatalf("missing key dir expected ErrScopeUnresolved, got %v", err)
	}
	if _, err := security.NewDeviceKeyStore(keyDir).LoadOrCreate(); err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	auth, err := LoadBindingAuthorityFromKeyDir(keyDir)
	if err != nil {
		t.Fatalf("LoadBindingAuthorityFromKeyDir: %v", err)
	}
	orig := makeCall("search", "@active", "ok")
	g, err := auth.Issue(makeIssue("s1", orig, nil))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := auth.Resolve(makeCall("search", g.BoundWorkspace, "ok")); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
}

func TestBindingExplicitRepoAndWorktreeWorkspace(t *testing.T) {
	auth, err := NewBindingAuthority(newTestDeviceKey(t))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()

	resRepo, err := auth.Resolve(makeCall("search", repoID.String(), "q"))
	if err != nil || resRepo.Mechanism != ScopeExplicit || resRepo.Workspace.Kind != wire.WorkspaceRepository {
		t.Fatalf("explicit repo resolve failed: %+v err=%v", resRepo, err)
	}
	resWt, err := auth.Resolve(makeCall("search", wtID.String(), "q"))
	if err != nil || resWt.Mechanism != ScopeExplicit || resWt.Workspace.Kind != wire.WorkspaceWorktree {
		t.Fatalf("explicit worktree resolve failed: %+v err=%v", resWt, err)
	}
}
