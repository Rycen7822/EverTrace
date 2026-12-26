//go:build linux

package e2e_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/tests/testkit"
)

func piHookPayload(event, cwd, sid string, transcript any, extra map[string]any) map[string]any {
	m := map[string]any{
		"host_kind": "pi", "cwd": cwd, "hook_event_name": event,
		"model": "claude-sonnet-4-5", "permission_mode": "default",
		"session_id": sid, "transcript_path": transcript,
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestHookNativeNodeJSPiExtensionEndToEndWithRealCompiledDaemon(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoDir := filepath.Join(env.Root, "pi-ws")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "main.go", []byte("package main\n"), "init")

	piRoot := testkit.NewPiFixtureRoot(t, env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{repoDir: testkit.BoolPtr(true)})
	testkit.StartDaemon(t, env, testkit.DaemonOptions{Env: []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir}})

	if _, err := wire.LoadRuntimeSnapshot(env.SnapshotPath); err != nil {
		t.Fatalf("daemon did not publish valid runtime snapshot: %v", err)
	}

	sessionID := testkit.NewLowerUUIDv7(t)
	encodedDir := filepath.Join(piRoot.SessionsDir, testkit.EncodePiCwdDir(repoDir))
	testkit.Mkdir700(t, encodedDir)
	lazySession := filepath.Join(encodedDir, fmt.Sprintf("2026-12-25T15-00-00-000Z_%s.jsonl", sessionID))
	headerLine := fmt.Sprintf(
		`{"type":"session","version":3,"id":%q,"timestamp":"2026-12-25T15:00:00.000Z","cwd":%q}`+"\n"+
			`{"type":"message","id":"u1","timestamp":"2026-12-25T15:00:01.000Z",`+
			`"message":{"role":"user","content":"hello pi e2e","timestamp":1798210801000}}`+"\n",
		sessionID, repoDir,
	)

	runner := testkit.NewPiExtensionRunner(t, bins.Require(t, "evertrace-hook"), env.SnapshotPath)
	ctxSpec := testkit.PiContextSpec{
		Cwd: repoDir, SessionID: sessionID, SessionFile: lazySession,
		ModelProvider: "anthropic", ModelID: "claude-sonnet-4-5",
	}
	runRes := runner.Run(t, ctxSpec, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "startup"}},
		{Event: "before_agent_start", Payload: map[string]any{"messageType": "user", "prompt": "hello pi e2e"}},
		{Event: "create_file", FilePath: lazySession, FileContent: headerLine},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{
			"toolName": wire.EvertraceToolName, "toolCallId": "pi-call-1",
			"input": map[string]any{"action": "search", "workspace": "@active", "input": "pi_e2e_probe", "refs": []string{}},
		}},
		{Event: "agent_end", Payload: map[string]any{}},
	})
	if len(runRes.Steps) != 6 {
		t.Fatalf("expected 6 steps, got %d", len(runRes.Steps))
	}

	var mutated map[string]any
	if err := json.Unmarshal(runRes.Steps[4].MutatedInput, &mutated); err != nil {
		t.Fatalf("unmarshal mutated_input: %v", err)
	}
	boundWS, _ := mutated["workspace"].(string)
	if !strings.HasPrefix(boundWS, wire.BoundWorkspacePrefix) {
		t.Fatalf("expected Node Pi extension to rewrite workspace to @bound:v1:, got %q", boundWS)
	}

	mcpDrv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{
		Binary: bins.Require(t, "evertrace-mcp"), ConfigPath: env.ConfigPath, Cwd: repoDir,
		Env: []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir},
	})
	if _, err := mcpDrv.Initialize("2025-11-25"); err != nil {
		t.Fatalf("mcp Initialize: %v", err)
	}
	callResp, err := mcpDrv.CallTool(2, model.McpToolInput{
		Action: model.McpActionSearch, Workspace: boundWS, Input: "pi_e2e_probe", Refs: codec.NonNilSlice[string]{},
	})
	if err != nil || callResp.Error != nil {
		t.Fatalf("mcp tools/call failed: resp=%+v err=%v", callResp, err)
	}
	callEnv, callIsErr := e2eDecodeMCPEnvelope(t, callResp)
	if callIsErr || (callEnv.Status != ipc.McpStatusOk && callEnv.Status != ipc.McpStatusNoMatch) {
		t.Fatalf("unexpected MCP search result for @bound:v1: token: %+v", callEnv)
	}
	if err := mcpDrv.Close(); err != nil {
		t.Fatalf("mcp Close: %v", err)
	}

	dbPath := filepath.Join(env.StoreDir, "evertrace.sqlite")
	if !e2ePollUntil(5*time.Second, 50*time.Millisecond, func() bool {
		c, ok := e2eQueryInt64(dbPath, `SELECT COUNT(*) FROM sessions WHERE session_id = ?`, sessionID)
		return ok && c > 0
	}) {
		t.Fatalf("expected real evertraced to record lazy Turn-1 Pi session %s in SQLite", sessionID)
	}

	hookBindAssertZeroSpoolAndCASFiles(t, env)
}
