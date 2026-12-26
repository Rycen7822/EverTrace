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
	key, err := security.NewDeviceKeyStore(filepath.Join(t.TempDir(), "keys")).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate device key: %v", err)
	}
	return key
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock { return &fakeClock{now: start} }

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
	return wire.CanonicalBindingCall{Action: action, Workspace: workspace, Input: input, Refs: refs}
}

func makeIssue(sessionID string, call wire.CanonicalBindingCall, boundCwd *string) BindingIssue {
	return BindingIssue{
		SessionID:                sessionID,
		TurnID:                   "turn-1",
		ToolUseID:                "tool-1",
		BoundCwd:                 boundCwd,
		Workspace:                call.Workspace,
		LauncherProtocolRevision: wire.BindingProtocolRevision,
	}
}

func strPtr(s string) *string { return &s }

func TestBindingSingleUseConcurrentTTLAndCapacity(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0).UTC())
	auth, err := NewBindingAuthority(nil, WithBindingClock(clk.Now))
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

	grantTTL, err := auth.Issue(makeIssue("sess-ttl", orig, nil))
	if err != nil {
		t.Fatalf("Issue TTL: %v", err)
	}
	clk.Advance(ClaimTTL)
	if _, err := auth.Resolve(makeCall("search", grantTTL.BoundWorkspace, "find memory")); err != ErrScopeUnresolved {
		t.Fatalf("expired claim expected ErrScopeUnresolved, got %v", err)
	}

	// Capacity 256 + TTL eviction.
	for i := range BindingCapacity {
		if _, err := auth.Issue(makeIssue("sess-cap", orig, nil)); err != nil {
			t.Fatalf("Issue #%d failed: %v", i, err)
		}
	}
	if _, err := auth.Issue(makeIssue("sess-cap", orig, nil)); err != ErrScopeUnresolved {
		t.Fatalf("257th Issue expected ErrScopeUnresolved, got %v", err)
	}
	clk.Advance(ClaimTTL + time.Millisecond)
	if _, err := auth.Issue(makeIssue("sess-cap", orig, nil)); err != nil {
		t.Fatalf("Issue after TTL cleanup failed: %v", err)
	}
}

func TestBindingValidationBoundCwdAndExplicitWorkspaces(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0).UTC())
	auth, err := NewBindingAuthority(nil, WithBindingClock(clk.Now))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}

	for _, bad := range []string{"", "relative/path", "/repo/../escape", "/bad\npath"} {
		if _, err := auth.Issue(makeIssue("sess-bad", makeCall("search", "@active", "q"), strPtr(bad))); err != ErrScopeUnresolved {
			t.Fatalf("Issue bound_cwd(%q) expected ErrScopeUnresolved, got %v", bad, err)
		}
	}
	badRev := makeIssue("sess-badrev", makeCall("search", "@active", "q"), nil)
	badRev.LauncherProtocolRevision = 99
	if _, err := auth.Issue(badRev); err != ErrScopeUnresolved {
		t.Fatalf("Issue with bad protocol revision must fail, got %v", err)
	}

	bareCall := makeCall("add", "/workspace/my-repo", "keep go vet clean")
	grantBare, err := auth.Issue(makeIssue("sess-bare", bareCall, nil))
	if err != nil {
		t.Fatalf("Issue bare abs path: %v", err)
	}
	if _, err := auth.Issue(makeIssue("sess-nested", makeCall("search", grantBare.BoundWorkspace, "x"), nil)); err != ErrScopeUnresolved {
		t.Fatalf("Issue with @bound:v1: workspace must fail, got %v", err)
	}
	resolved, err := auth.Resolve(makeCall("add", grantBare.BoundWorkspace, "keep go vet clean"))
	if err != nil || resolved.Workspace.Kind != wire.WorkspacePathHint || resolved.Workspace.Canonical() != "path_hint:/workspace/my-repo" {
		t.Fatalf("unexpected canonicalized workspace: %+v err=%v", resolved, err)
	}

	pluginCwd := "/home/u/.gemini/config/plugins/evertrace"
	orig := makeCall("search", "@active", "needle")
	report := &ObservedHostReport{
		HostKind:      "agy",
		ObservedRoots: repo.ObservedTrustRoots{VerifiedAgyConfigRoots: []string{"/home/u/.gemini/config"}},
	}
	grantA, err := auth.IssueWithReport(makeIssue("sess-a", orig, strPtr("/workspace/repo-a")), report)
	if err != nil {
		t.Fatalf("IssueWithReport A: %v", err)
	}
	grantB, err := auth.IssueWithReport(makeIssue("sess-b", orig, strPtr("/workspace/repo-b")), report)
	if err != nil {
		t.Fatalf("IssueWithReport B: %v", err)
	}
	scopeA, err := auth.Resolve(makeCall("search", grantA.BoundWorkspace, "needle"))
	if err != nil || scopeA.EffectiveCwd(pluginCwd) != "/workspace/repo-a" {
		t.Fatalf("scopeA EffectiveCwd = %q err=%v", scopeA.EffectiveCwd(pluginCwd), err)
	}
	scopeB, err := auth.Resolve(makeCall("search", grantB.BoundWorkspace, "needle"))
	if err != nil || scopeB.EffectiveCwd(pluginCwd) != "/workspace/repo-b" {
		t.Fatalf("scopeB EffectiveCwd = %q err=%v", scopeB.EffectiveCwd(pluginCwd), err)
	}
	unbound, err := auth.Resolve(makeCall("search", "@active", "after"))
	if err != nil || unbound.Mechanism != ScopeCwdOnly || unbound.BoundCwd != nil || unbound.EffectiveCwd(pluginCwd) != pluginCwd {
		t.Fatalf("unbound call leaked bound_cwd: %+v", unbound)
	}

	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	rRepo, err := auth.Resolve(makeCall("search", repoID.String(), "q"))
	if err != nil || rRepo.Mechanism != ScopeExplicit || rRepo.Workspace.Kind != wire.WorkspaceRepository {
		t.Fatalf("explicit repo resolve failed: %+v err=%v", rRepo, err)
	}
	rWt, err := auth.Resolve(makeCall("search", wtID.String(), "q"))
	if err != nil || rWt.Mechanism != ScopeExplicit || rWt.Workspace.Kind != wire.WorkspaceWorktree {
		t.Fatalf("explicit worktree resolve failed: %+v err=%v", rWt, err)
	}
}
