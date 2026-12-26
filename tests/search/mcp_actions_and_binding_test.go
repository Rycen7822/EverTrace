//go:build linux

package search_test

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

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
	memtest.WriteCodexRolloutJSONL(t, transcriptPath, []map[string]any{
		{
			"ordinal":   0,
			"timestamp": "2026-09-09T00:00:00Z",
			"type":      "session_meta",
			"payload": map[string]any{
				"id": sessionID, "session_id": sessionID, "cwd": boundRepoDir,
				"originator": "codex_cli_rs", "model_provider": "test", "git": nil,
			},
		},
	})
	memtest.WriteCodexTrustConfig(t, codexDir, map[string]string{
		boundRepoDir:  "trusted",
		pluginRepoDir: "trusted",
	})

	boundRepoID, pluginRepoID := model.NewRepositoryID(), model.NewRepositoryID()
	boundWtID, pluginWtID := model.NewWorktreeID(), model.NewWorktreeID()
	boundRev, pluginRev := model.NewRevisionID(), model.NewRevisionID()
	nowUS := time.Now().UTC().UnixMicro()

	st, err := store.Open(env.DataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	memtest.SeedRepository(t, st, boundRepoID, boundRepoDir, 2001, nowUS)
	memtest.SeedRepository(t, st, pluginRepoID, pluginRepoDir, 2002, nowUS)
	memtest.SeedWorktree(t, st, boundWtID, boundRepoID, boundRepoDir, nowUS)
	memtest.SeedWorktree(t, st, pluginWtID, pluginRepoID, pluginRepoDir, nowUS)
	memtest.SeedAtomWithSearchDoc(
		t, st, model.NewAtomID(), boundRev, "repository", &boundRepoID,
		"bound-cwd", "sharedboundneedle BOUND_REPO_MARKER", nowUS,
	)
	memtest.SeedAtomWithSearchDoc(
		t, st, model.NewAtomID(), pluginRev, "repository", &pluginRepoID,
		"bound-cwd", "sharedboundneedle PLUGIN_REPO_MARKER", nowUS,
	)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	env.WriteConfig(t, "[llm]\nenabled = false\n")
	daemon := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexDir},
	})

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
				Action: model.McpActionSearch, Workspace: "@active",
				Input: "sharedboundneedle", Refs: codec.NonNilSlice[string]{},
			},
			LauncherProtocolRevision: wire.BindingProtocolRevision,
		},
	})
	if err != nil || issueResp.Kind != ipc.ResponseMcpBindingIssued || issueResp.McpBindingIssued == nil {
		t.Fatalf("IssueMcpBinding failed: resp=%+v err=%v", issueResp, err)
	}
	grant := issueResp.McpBindingIssued

	mcpClient, err := daemon.Dial(ctx, ipc.ClientMCP)
	if err != nil {
		t.Fatalf("dial mcp: %v", err)
	}
	defer mcpClient.Close()

	boundResp, err := mcpClient.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action: model.McpActionSearch, Workspace: grant.BoundWorkspace,
				Input: "sharedboundneedle", Refs: codec.NonNilSlice[string]{},
			},
			ClientCwd: pluginRepoDir,
		},
	})
	if err != nil || boundResp.Kind != ipc.ResponseMcpResult || boundResp.McpResult == nil {
		t.Fatalf("bound McpCall failed: resp=%+v err=%v", boundResp, err)
	}
	boundRevs := collectEnvelopeRevs(boundResp.McpResult)
	if !slices.Contains(boundRevs, boundRev.String()) {
		t.Fatalf("real daemon must select bound_cwd repo %s over plugin_cwd, got %v", boundRev, boundRevs)
	}
	if slices.Contains(boundRevs, pluginRev.String()) {
		t.Fatalf("bound_cwd search must NOT leak plugin client_cwd repo %s: %v", pluginRev, boundRevs)
	}

	unboundResp, err := mcpClient.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action: model.McpActionSearch, Workspace: "@active",
				Input: "sharedboundneedle", Refs: codec.NonNilSlice[string]{},
			},
			ClientCwd: pluginRepoDir,
		},
	})
	if err != nil || unboundResp.Kind != ipc.ResponseMcpResult || unboundResp.McpResult == nil {
		t.Fatalf("unbound McpCall failed: resp=%+v err=%v", unboundResp, err)
	}
	unboundRevs := collectEnvelopeRevs(unboundResp.McpResult)
	if !slices.Contains(unboundRevs, pluginRev.String()) {
		t.Fatalf("control unbound @active call must select plugin client_cwd repo %s, got %v", pluginRev, unboundRevs)
	}
	if slices.Contains(unboundRevs, boundRev.String()) {
		t.Fatalf("AGY bound_cwd leaked onto connection for subsequent unbound @active call: %v", unboundRevs)
	}
}
