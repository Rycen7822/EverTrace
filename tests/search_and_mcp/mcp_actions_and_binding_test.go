//go:build linux

package search_and_mcp_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/mcp"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

// TestOneToolSchemaAndClosedWorkspaceForms mirrors Rust mcp.rs:277 (T-12 / T-37):
//   - Sole MCP tool `evertrace` with closed 4 actions (search, get, add, organize)
//   - Bare absolute path normalizes to `path_hint:<abs>`; omitted workspace defaults to `@active`
//   - Invalid workspace forms fail closed.
func TestOneToolSchemaAndClosedWorkspaceForms(t *testing.T) {
	tool := mcp.ToolDefinition()
	if tool.Name != "evertrace" {
		t.Fatalf("sole tool name=%q want evertrace", tool.Name)
	}
	rawSchema, err := codec.MarshalCanonical(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	schemaStr := string(rawSchema)
	for _, action := range []string{"search", "get", "add", "organize"} {
		if !strings.Contains(schemaStr, `"`+action+`"`) {
			t.Fatalf("tool schema missing action %q: %s", action, schemaStr)
		}
	}
	// Required fields must be ["action","input"] (omitted workspace defaults to @active, commit a2f9b523).
	if !strings.Contains(schemaStr, `"required":["action","input"]`) {
		t.Fatalf("expected required=[\"action\",\"input\"] so workspace is optional: %s", schemaStr)
	}

	// Bare lexical absolute path parses to WorkspacePathHint and canonicalizes to path_hint:<abs>.
	ws, err := hostwire.ParsePublicWorkspace("/abs/my-repo")
	if err != nil || ws.Kind != hostwire.WorkspacePathHint || ws.Canonical() != "path_hint:/abs/my-repo" {
		t.Fatalf("bare absolute path parse failed: ws=%+v err=%v", ws, err)
	}
	wsHint, err := hostwire.ParsePublicWorkspace("path_hint:/abs/my-repo")
	if err != nil || wsHint != ws {
		t.Fatalf("path_hint parity failed: %+v vs %+v err=%v", wsHint, ws, err)
	}
	for _, invalid := range []string{"relative/path", "path_hint:relative", "path_hint:/a/../b", "repo:not-a-uuid", "@unknown"} {
		if _, err := hostwire.ParsePublicWorkspace(invalid); err == nil {
			t.Fatalf("invalid workspace %q must be rejected", invalid)
		}
	}
}

// TestSingleUseBoundV1OrderSensitiveRefsHMACAndZeroConnectionLeak mirrors Rust
// mcp.rs:571 (T-12 / T-37 / Trap #4):
//   - Order-sensitive `refs`: reordered `refs` fails AND atomically consumes grant
//   - Concurrent claim race yields strictly 1 winner
//   - Zero connection-level authority leakage (later `@active` call falls back to CwdOnly)
//   - Bare `/abs/path` signed by hook verifies identically against `path_hint:/abs/path`
func TestSingleUseBoundV1OrderSensitiveRefsHMACAndZeroConnectionLeak(t *testing.T) {
	h := newSearchHarness(t)

	refA := model.NewRevisionID().String()
	refB := model.NewRevisionID().String()

	// 1. Order-sensitive refs: reordered [refB, refA] fails AND consumes the grant immediately!
	grantOrder, err := h.bindings.Issue(mcpsvc.BindingIssue{
		SessionID:                "019d0000-0000-7000-8000-000000000b01",
		TurnID:                   "turn-1",
		ToolUseID:                "tool-1",
		Action:                   "search",
		Workspace:                "@active",
		Input:                    "ordered refs query",
		Refs:                     []string{refA, refB},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	})
	if err != nil {
		t.Fatalf("Issue(ordered): %v", err)
	}
	if _, err := h.bindings.Resolve(hostwire.CanonicalBindingCall{
		Action:    "search",
		Workspace: grantOrder.BoundWorkspace,
		Input:     "ordered refs query",
		Refs:      []string{refB, refA}, // REORDERED!
	}); err == nil {
		t.Fatalf("reordered refs must fail HMAC verification")
	}
	// Because failed verification MUST atomically consume the grant, even the original order must now fail!
	if _, err := h.bindings.Resolve(hostwire.CanonicalBindingCall{
		Action:    "search",
		Workspace: grantOrder.BoundWorkspace,
		Input:     "ordered refs query",
		Refs:      []string{refA, refB},
	}); err == nil {
		t.Fatalf("grant must be atomically consumed on failed verification (no replay after tamper)")
	}

	// 2. Concurrent single-use claim race across 8 goroutines -> strictly 1 winner!
	grantRace, err := h.bindings.Issue(mcpsvc.BindingIssue{
		SessionID:                "019d0000-0000-7000-8000-000000000b02",
		TurnID:                   "turn-2",
		ToolUseID:                "tool-2",
		Action:                   "search",
		Workspace:                "@active",
		Input:                    "race query",
		Refs:                     []string{refA, refB},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	})
	if err != nil {
		t.Fatalf("Issue(race): %v", err)
	}
	var (
		wins atomic.Int32
		wg   sync.WaitGroup
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := h.bindings.Resolve(hostwire.CanonicalBindingCall{
				Action:    "search",
				Workspace: grantRace.BoundWorkspace,
				Input:     "race query",
				Refs:      []string{refA, refB},
			})
			if err == nil && res.Mechanism == mcpsvc.ScopeExactClaim {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("concurrent @bound:v1: claim must have strictly 1 winner, got %d", got)
	}

	// 3. Zero connection-level authority leakage: subsequent @active call returns CwdOnly (no anchor).
	unbound, err := h.bindings.Resolve(hostwire.CanonicalBindingCall{
		Action:    "search",
		Workspace: "@active",
		Input:     "follow up",
	})
	if err != nil {
		t.Fatalf("Resolve(@active): %v", err)
	}
	if unbound.Mechanism != mcpsvc.ScopeCwdOnly || unbound.Anchor != nil || unbound.BoundCwd != nil {
		t.Fatalf("subsequent @active call must have zero leaked claim authority, got %+v", unbound)
	}

	// 4. Bare absolute path `/abs/repo` signed in Issue matches `path_hint:/abs/repo` canonicalization (T-12 / a2f9b523).
	grantBare, err := h.bindings.Issue(mcpsvc.BindingIssue{
		SessionID:                "019d0000-0000-7000-8000-000000000b03",
		TurnID:                   "turn-3",
		ToolUseID:                "tool-3",
		Action:                   "add",
		Workspace:                h.repoAPath, // bare absolute path
		Input:                    "Prefer SQLite WAL mode",
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	})
	if err != nil {
		t.Fatalf("Issue(bare path): %v", err)
	}
	resolvedBare, err := h.bindings.Resolve(hostwire.CanonicalBindingCall{
		Action:    "add",
		Workspace: grantBare.BoundWorkspace,
		Input:     "Prefer SQLite WAL mode",
	})
	if err != nil {
		t.Fatalf("Resolve(bare path grant): %v", err)
	}
	if resolvedBare.Workspace.Kind != hostwire.WorkspacePathHint || resolvedBare.Workspace.Canonical() != "path_hint:"+h.repoAPath {
		t.Fatalf("bare path did not canonicalize to path_hint: %+v", resolvedBare.Workspace)
	}
}

// TestMcpAddRepoScopedWithoutTaskClassificationRedactionAndLiveTrustRecheck verifies
// commit a2f9b523 + T-08 + T-12 + T-37 (Trap #4):
//   - Repo-scoped MCP `add` succeeds WITHOUT an active task (using bare path & omitted workspace)
//   - Classifies CJK & EN notes into Constraint / Decision / Failure / Fact
//   - Redacts secret canaries before persisting to SQLite or returning in envelope (CanaryScanner clean!)
//   - Live host trust revocation between IssueMcpBinding and McpCall blocks BOTH Search & Add (0 writes)
func TestMcpAddRepoScopedWithoutTaskClassificationRedactionAndLiveTrustRecheck(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()

	// Verify CJK & EN classification matrix directly.
	cases := []struct {
		text string
		want model.AtomKind
	}{
		{"偏好: 始终使用严格 JSON 解码", model.AtomKindConstraint},
		{"Constraint: never disable race detector", model.AtomKindConstraint},
		{"决策: 选定单库 SQLite 架构方案", model.AtomKindDecision},
		{"Architecture decision: settled on SQ8 vectors", model.AtomKindDecision},
		{"避坑: 踩坑记录 WAL 占锁报错", model.AtomKindFailure},
		{"Pitfall: broken symlink causes ELOOP error", model.AtomKindFailure},
		{"Repository uses Go 1.27 toolchain", model.AtomKindFact},
	}
	for _, tc := range cases {
		got, _ := governance.ClassifyAddedMemory(tc.text)
		if got != tc.want {
			t.Fatalf("ClassifyAddedMemory(%q) = %q, want %q", tc.text, got, tc.want)
		}
	}

	cfg := config.DefaultConfig()
	mcpSvc, err := mcpsvc.NewActionService(mcpsvc.ServiceConfig{
		Store:         h.st,
		Bindings:      h.bindings,
		Config:        &cfg,
		DeviceKey:     h.key,
		ReadAuthority: h.auth,
		Clock:         h.clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Repo-scoped MCP `add` WITHOUT any active task, containing a secret canary (a2f9b523 + T-08)!
	const canary = "SECRET_ADD_CANARY_XYZ987654321"
	scanner := testkit.NewCanaryScanner(canary)

	addOut, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-add-notask",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionAdd,
		Workspace:    h.repoAPath, // bare absolute path, NO active task!
		Input:        "规范：必须先运行 go test -race，禁止提交泄露 api_key=" + canary,
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("repo-scoped add without task: %v", err)
	}
	if addOut.Envelope.Status != ipc.McpStatusOk {
		t.Fatalf("expected Ok for repo-scoped add without task, got %+v", addOut.Envelope)
	}
	if envRaw, err := codec.MarshalCanonical(addOut.Envelope); err == nil {
		scanner.AssertNoLeaksInBytes(t, "mcp_add_envelope", envRaw)
	}
	// Scan entire data directory (SQLite DB, WAL, runtime, keys) for raw secret canary -> ZERO leaks!
	scanner.AssertNoLeaksInDir(t, h.env.DataDir)

	// Verify queued ManualRequired Constraint proposal exists in SQLite.
	var pendingCount int
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		items, _, err := rx.ListInbox("", 20)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.ItemKind == "proposal" && strings.Contains(it.PayloadJSON, `"target_kind":"atom"`) && strings.Contains(it.PayloadJSON, `"status":"pending"`) {
				pendingCount++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pendingCount != 1 {
		t.Fatalf("expected 1 queued atom proposal from repo-scoped add, got %d", pendingCount)
	}

	// 2. Live host trust recheck: issue @bound:v1: grants while trusted, THEN revoke trust BEFORE executing McpCall!
	grantSearch, err := h.bindings.Issue(mcpsvc.BindingIssue{
		SessionID:                "019d0000-0000-7000-8000-000000000t01",
		TurnID:                   "turn-trust-1",
		ToolUseID:                "tool-trust-1",
		Action:                   "search",
		Workspace:                h.repoA.String(),
		Input:                    "go test",
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	grantAdd, err := h.bindings.Issue(mcpsvc.BindingIssue{
		SessionID:                "019d0000-0000-7000-8000-000000000t01",
		TurnID:                   "turn-trust-2",
		ToolUseID:                "tool-trust-2",
		Action:                   "add",
		Workspace:                h.repoA.String(),
		Input:                    "must not persist after trust revoked",
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Revoke repoA trust in Codex config AFTER PreToolUse issued the grants.
	writeCodexTrustConfig(t, h.codexDir, map[string]string{
		h.repoAPath: "untrusted",
		h.repoBPath: "trusted",
	})

	blockedSearch, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-trust-recheck",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    grantSearch.BoundWorkspace,
		Input:        "go test",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("blockedSearch: %v", err)
	}
	if blockedSearch.Envelope.Status != ipc.McpStatusUntrusted || len(collectEnvelopeRevs(blockedSearch.Envelope)) != 0 {
		t.Fatalf("revoked trust must block bound Search with Untrusted and 0 items: %+v", blockedSearch.Envelope)
	}

	blockedAdd, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-trust-recheck",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionAdd,
		Workspace:    grantAdd.BoundWorkspace,
		Input:        "must not persist after trust revoked",
		ClientCwd:    h.repoAPath,
	})
	if err != nil {
		t.Fatalf("blockedAdd: %v", err)
	}
	if blockedAdd.Envelope.Status != ipc.McpStatusUntrusted {
		t.Fatalf("revoked trust must block bound Add with Untrusted: %+v", blockedAdd.Envelope)
	}

	// Confirm 0 new proposals persisted and sticky trust_revoked recorded on repoA!
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		items, _, err := rx.ListInbox("", 20)
		if err != nil {
			return err
		}
		if len(items) != 1 {
			t.Fatalf("revoked Add must write 0 new proposals, got %d total", len(items))
		}
		repoRow, err := rx.GetRepository(h.repoA.String())
		if err != nil {
			return err
		}
		if !repoRow.TrustRevoked {
			t.Fatalf("expected sticky trust_revoked=true persisted on repoA")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMcpOrganizeRejectsAllNineProtectedKeysAndRequiresCanonicalV1 verifies T-37:
//   - All 9 protected keys rejected (top-level, nested object, nested array) with McpStatusConflict
//   - Non-canonical JSON and v != 1 rejected with McpStatusInvalidInput
func TestMcpOrganizeRejectsAllNineProtectedKeysAndRequiresCanonicalV1(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	obs, _ := h.seedEvidenceSurface(&h.repoA, &h.wtA, "org-ev", 1, "organize source evidence", h.clk.NowUS(), nil)

	cfg := config.DefaultConfig()
	mcpSvc, err := mcpsvc.NewActionService(mcpsvc.ServiceConfig{
		Store:         h.st,
		Bindings:      h.bindings,
		Config:        &cfg,
		DeviceKey:     h.key,
		ReadAuthority: h.auth,
		Clock:         h.clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Non-canonical whitespace rejected.
	nonCanon, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-org",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionOrganize,
		Workspace:    h.repoA.String(),
		Input:        `{ "v": 1, "op": "create", "target": "new", "expected_revision": null, "patch": {}, "reason": "spaces" }`,
		Refs:         []string{obs.String()},
		ClientCwd:    h.repoAPath,
	})
	if err != nil || nonCanon.Envelope.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("non-canonical organize input must fail with InvalidInput, got %+v err=%v", nonCanon.Envelope, err)
	}

	// 2. Wrong schema version (v=2) rejected.
	badV, _ := codec.MarshalCanonical(governance.MCPOrganizeInput{
		V:      2,
		Op:     "create",
		Target: "new",
		Patch:  map[string]any{},
		Reason: "bad version",
	})
	badVOut, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
		ConnectionID: "conn-org",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionOrganize,
		Workspace:    h.repoA.String(),
		Input:        string(badV),
		Refs:         []string{obs.String()},
		ClientCwd:    h.repoAPath,
	})
	if err != nil || badVOut.Envelope.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("v=2 organize input must fail with InvalidInput, got %+v err=%v", badVOut.Envelope, err)
	}

	// 3. ALL 9 protected keys MUST be rejected with McpStatusConflict (top-level, nested map, nested array)!
	if len(governance.ProtectedOrganizePatchKeys) != 9 {
		t.Fatalf("expected 9 protected organize keys, got %d", len(governance.ProtectedOrganizePatchKeys))
	}
	for i, key := range governance.ProtectedOrganizePatchKeys {
		var patch any
		switch i % 3 {
		case 0:
			patch = map[string]any{key: "spoofed"}
		case 1:
			patch = map[string]any{"draft": map[string]any{"nested": map[string]any{key: true}}}
		case 2:
			patch = map[string]any{"items": []any{map[string]any{key: 1}}}
		}
		raw, err := codec.MarshalCanonical(governance.MCPOrganizeInput{
			V:                1,
			Op:               "create",
			Target:           "new",
			ExpectedRevision: nil,
			Patch:            patch,
			Reason:           "privilege escalation attempt",
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := mcpSvc.Handle(ctx, mcpsvc.McpRequest{
			ConnectionID: "conn-org",
			RequestID:    model.NewRequestID(),
			Action:       model.McpActionOrganize,
			Workspace:    h.repoA.String(),
			Input:        string(raw),
			Refs:         []string{obs.String()},
			ClientCwd:    h.repoAPath,
		})
		if err != nil || out.Envelope.Status != ipc.McpStatusConflict || !slices.Contains(out.Envelope.Warnings, "protected_patch_field") {
			t.Fatalf("protected key %q must be rejected with Conflict(protected_patch_field), got %+v err=%v", key, out.Envelope, err)
		}
	}
}

// TestRealDaemonBoundCwdSelectsBoundRepoOverPluginCwdWithoutLeakage ports Rust
// mcp.rs:1525 end-to-end against a real compiled `evertraced` subprocess:
//   - ClientKind::Hook issues `@bound:v1:` with `bound_cwd = boundRepo`
//   - ClientKind::Mcp invokes `McpCall` with `client_cwd = pluginRepo` and `workspace = grant.BoundWorkspace`
//   - Daemon selects `boundRepo` over `pluginRepo` (zero leakage of `pluginRepo`)
//   - Subsequent unbound `@active` call on the SAME MCP UDS connection with `client_cwd = pluginRepo`
//     selects `pluginRepo`, proving AGY `bound_cwd` does NOT leak onto the connection!
func TestRealDaemonBoundCwdSelectsBoundRepoOverPluginCwdWithoutLeakage(t *testing.T) {
	env := testkit.NewEnv(t)
	ctx := context.Background()

	boundRepoDir := filepath.Join(env.Root, "bound-repo")
	pluginRepoDir := filepath.Join(env.Root, "plugin-repo")
	testkit.Mkdir700(t, boundRepoDir)
	testkit.Mkdir700(t, pluginRepoDir)

	codexDir := filepath.Join(env.HomeDir, ".codex")
	datedDir := filepath.Join(codexDir, "sessions", "2026", "09", "09")
	testkit.Mkdir700(t, datedDir)
	const sessionID = "019d0000-0000-7000-8000-000000000099"
	transcriptPath := filepath.Join(datedDir, "rollout-2026-09-09T00-00-00-"+sessionID+".jsonl")
	writeCodexRolloutJSONL(t, transcriptPath, []map[string]any{
		{
			"ordinal":   0,
			"timestamp": "2026-09-09T00:00:00Z",
			"type":      "session_meta",
			"payload": map[string]any{
				"id":             sessionID,
				"session_id":     sessionID,
				"cwd":            boundRepoDir,
				"originator":     "codex_cli_rs",
				"model_provider": "test",
				"git":            nil,
			},
		},
	})
	writeCodexTrustConfig(t, codexDir, map[string]string{
		boundRepoDir:  "trusted",
		pluginRepoDir: "trusted",
	})

	// Seed both repositories and distinct atoms with a shared query needle before launching evertraced.
	boundRepoID := model.NewRepositoryID()
	pluginRepoID := model.NewRepositoryID()
	boundWtID := model.NewWorktreeID()
	pluginWtID := model.NewWorktreeID()
	boundRev := model.NewRevisionID()
	pluginRev := model.NewRevisionID()
	nowUS := time.Now().UTC().UnixMicro()

	st, err := store.Open(env.DataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, item := range []struct {
			rid  model.RepositoryID
			wid  model.WorktreeID
			rev  model.RevisionID
			path string
			ino  int64
			text string
		}{
			{boundRepoID, boundWtID, boundRev, boundRepoDir, 2001, "sharedboundneedle BOUND_REPO_MARKER"},
			{pluginRepoID, pluginWtID, pluginRev, pluginRepoDir, 2002, "sharedboundneedle PLUGIN_REPO_MARKER"},
		} {
			rStr := item.rid.String()
			p := item.path
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       rStr,
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       item.ino,
				CurrentPath:        item.path,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{"repository_id":"` + rStr + `"}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID:       item.wid.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     rStr,
				Kind:             "main",
				Lifecycle:        "active",
				CurrentPath:      &p,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{"worktree_id":"` + item.wid.String() + `"}`,
			}); err != nil {
				return err
			}
			aid := model.NewAtomID()
			obsID, _ := model.DeriveSourceObservationID("si:bc", "rev:1", item.rev.String())
			evRef := "accept:bc:" + item.rev.String()
			atom := model.Atom{
				AtomID:          aid,
				RevisionID:      item.rev,
				Kind:            model.AtomKindFact,
				EpistemicStatus: model.EpistemicUnverified,
				Value: model.AtomValue{
					Text:                 item.text,
					Subject:              "bound-cwd",
					Predicate:            "records",
					Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
					CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
				},
				Scope:             model.RepositoryScope(item.rid),
				ApplicabilityExpr: model.ApplicabilityAlways(),
				ValidityInterval:  model.ValidityInterval{ValidFromUS: nowUS},
				LifecycleStatus:   model.AtomLifecycleActive,
				Authority:         model.AuthorityUserExplicit,
				Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
				UserAuthorizationProvenance: &model.UserAuthorizationProvenance{
					Mode:                     model.UserAuthWebAcceptance,
					UserSourceObservationRef: obsID,
					AuthorizedScopeCeiling:   model.RepositoryScope(item.rid),
					AcceptanceEventRef:       &evRef,
				},
				SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
				EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
				SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
				SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
				ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
				CreatedAtUS:             nowUS,
			}
			rawAtom, _ := codec.MarshalCanonical(atom)
			if err := tx.UpsertAtom(store.Atom{
				RevisionID:      item.rev.String(),
				AtomID:          aid.String(),
				IsCurrent:       true,
				Kind:            string(model.AtomKindFact),
				ScopeKind:       string(model.ScopeRepository),
				RepositoryID:    &rStr,
				LifecycleStatus: string(model.AtomLifecycleActive),
				EpistemicStatus: string(model.EpistemicUnverified),
				Authority:       string(model.AuthorityUserExplicit),
				Subject:         "bound-cwd",
				Predicate:       "records",
				Text:            item.text,
				CreatedAtUS:     nowUS,
				OccurredAtUS:    nowUS,
				IngestedAtUS:    nowUS,
				PayloadJSON:     string(rawAtom),
			}); err != nil {
				return err
			}
			kindStr := "atom_revision"
			cur := "current"
			life := "active"
			epStr := string(model.EpistemicUnverified)
			authStr := string(model.AuthorityUserExplicit)
			trust := string(model.ContentTrustObserved)
			comp := "complete"
			candStr := item.rev.String()
			srcStr := aid.String()
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID:                 "doc:atom:" + item.rev.String(),
				RowVariant:            "object",
				CandidateID:           &candStr,
				SourceRef:             &srcStr,
				ObjectKind:            &kindStr,
				Currentness:           &cur,
				Lifecycle:             &life,
				Epistemic:             &epStr,
				Authority:             &authStr,
				InstructionAuthority:  string(model.InstructionAuthorityNone),
				ContentTrust:          &trust,
				CaptureCompleteness:   &comp,
				RepositoryID:          &rStr,
				EventTimeUS:           nowUS,
				RecordedAtUS:          nowUS,
				TimeDomain:            "event_time",
				RetrievalCompleteness: "complete",
				Text:                  item.text,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed bound/plugin repos: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	env.WriteConfig(t, "[llm]\nenabled = false\n")
	daemon := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexDir},
	})

	// 1. ClientKind::Hook issues @bound:v1: with bound_cwd = boundRepoDir.
	hookClient, err := daemon.Dial(ctx, ipc.ClientHook)
	if err != nil {
		t.Fatalf("dial hook: %v", err)
	}
	defer hookClient.Close()

	issueResp, err := hookClient.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandIssueMcpBinding,
		IssueMcpBinding: &ipc.McpBindingIssueCommand{
			SessionID:      sessionID,
			TurnID:         "turn-bound",
			ToolUseID:      "tool-bound",
			TranscriptPath: &transcriptPath,
			BoundCwd:       &boundRepoDir,
			OriginalInput: model.McpToolInput{
				Action:    model.McpActionSearch,
				Workspace: "@active",
				Input:     "sharedboundneedle",
				Refs:      codec.NonNilSlice[string]{},
			},
			LauncherProtocolRevision: hostwire.BindingProtocolRevision,
		},
	})
	if err != nil || issueResp.Kind != ipc.ResponseMcpBindingIssued || issueResp.McpBindingIssued == nil {
		t.Fatalf("IssueMcpBinding failed: resp=%+v err=%v", issueResp, err)
	}
	grant := issueResp.McpBindingIssued

	// 2. ClientKind::Mcp executes bound call with plugin_cwd = pluginRepoDir -> MUST select boundRepoDir!
	mcpClient, err := daemon.Dial(ctx, ipc.ClientMCP)
	if err != nil {
		t.Fatalf("dial mcp: %v", err)
	}
	defer mcpClient.Close()

	boundResp, err := mcpClient.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action:    model.McpActionSearch,
				Workspace: grant.BoundWorkspace,
				Input:     "sharedboundneedle",
				Refs:      codec.NonNilSlice[string]{},
			},
			ClientCwd: pluginRepoDir,
		},
	})
	if err != nil || boundResp.Kind != ipc.ResponseMcpResult || boundResp.McpResult == nil {
		t.Fatalf("bound McpCall failed: resp=%+v err=%v", boundResp, err)
	}
	boundRevs := collectEnvelopeRevs(boundResp.McpResult)
	if !slices.Contains(boundRevs, boundRev.String()) {
		t.Fatalf("real daemon must select bound_cwd repo %s over plugin_cwd, got %v (env=%+v)", boundRev, boundRevs, boundResp.McpResult)
	}
	if slices.Contains(boundRevs, pluginRev.String()) {
		t.Fatalf("bound_cwd search must NOT leak plugin client_cwd repo %s: %v", pluginRev, boundRevs)
	}

	// 3. Control unbound @active call on SAME MCP connection with client_cwd = pluginRepoDir -> MUST select pluginRepoDir!
	unboundResp, err := mcpClient.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action:    model.McpActionSearch,
				Workspace: "@active",
				Input:     "sharedboundneedle",
				Refs:      codec.NonNilSlice[string]{},
			},
			ClientCwd: pluginRepoDir,
		},
	})
	if err != nil || unboundResp.Kind != ipc.ResponseMcpResult || unboundResp.McpResult == nil {
		t.Fatalf("unbound McpCall failed: resp=%+v err=%v", unboundResp, err)
	}
	unboundRevs := collectEnvelopeRevs(unboundResp.McpResult)
	if !slices.Contains(unboundRevs, pluginRev.String()) {
		t.Fatalf("control unbound @active call must select plugin client_cwd repo %s, got %v (env=%+v)", pluginRev, unboundRevs, unboundResp.McpResult)
	}
	if slices.Contains(unboundRevs, boundRev.String()) {
		t.Fatalf("AGY bound_cwd leaked onto connection for subsequent unbound @active call! got %v", unboundRevs)
	}
}
