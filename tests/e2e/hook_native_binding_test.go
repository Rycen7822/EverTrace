//go:build linux

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/storage/store"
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

func writeFlakyHookScript(t testing.TB, dir, name, countFile, logFile string, failOnCall int) string {
	t.Helper()
	body := fmt.Sprintf(
		"#!/bin/sh\nn=0\nif [ -f %q ]; then n=$(cat %q); fi\nn=$((n + 1))\nprintf '%%s' \"$n\" > %q\n"+
			"cat >> %q\nprintf '\\n' >> %q\nif [ \"$n\" -eq %d ]; then exit 1; fi\nexit 0\n",
		countFile, countFile, countFile, logFile, logFile, failOnCall,
	)
	return testkit.WriteStubHookScript(t, dir, name, body)
}

func TestHookNativeStableLauncherPreToolUseUDSIssueAndExactRewrite(t *testing.T) {
	env := testkit.NewEnv(t)
	snap := env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation: 1, RecoveryGate: wire.RecoveryGateDisabled, RecoveryPreflightTimeoutMs: 250,
	})
	if limits, err := snap.SpoolLimits(); err != nil ||
		limits.HighWatermarkBytes != 256*1024 || limits.LowWatermarkBytes != 64*1024 ||
		limits.MaxMainFiles != 8 || limits.EmergencySlots != 2 {
		t.Fatalf("unexpected spool limits: %+v err=%v", limits, err)
	}

	const boundToken = "@bound:v1:01234567890123456789012345678901"
	var (
		mu        sync.Mutex
		callCount int
	)
	srv := env.StartMockUDS(t, "s20-native-test", ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientHook {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "hook client required")
			}
			if cmd.Kind != ipc.CommandIssueMcpBinding || cmd.IssueMcpBinding == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "expected IssueMcpBinding")
			}
			issue := cmd.IssueMcpBinding
			if issue.SessionID != "session-native" || issue.AgentID == nil || *issue.AgentID != "agent-native" ||
				issue.OriginalInput.Workspace != "@active" || issue.OriginalInput.Input != "needle" ||
				len(issue.OriginalInput.Refs) != 1 || issue.OriginalInput.Refs[0] != "atom:a" {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("unexpected issue: %+v", issue))
			}
			mu.Lock()
			callCount++
			mu.Unlock()
			return ipc.Response{
				Kind:             ipc.ResponseMcpBindingIssued,
				McpBindingIssued: &ipc.McpBindingIssuedResponse{BoundWorkspace: boundToken, ExpiresAtUS: 1},
			}, nil
		},
	})

	harness := testkit.NewHookHarness(t, env)
	native := fmt.Sprintf(
		`{"agent_id":"agent-native","cwd":"/workspace/project","hook_event_name":"PreToolUse","model":"gpt-5",`+
			`"permission_mode":"default","session_id":"session-native",`+
			`"tool_input":{"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},`+
			`"tool_name":%q,"tool_use_id":"tool-native","transcript_path":null,"turn_id":"turn-native"}`,
		wire.EvertraceToolName,
	)

	res := harness.Invoke(context.Background(), []byte(native))
	if res.Err != nil || res.ExitCode != 0 || res.Stderr != "" {
		t.Fatalf("native PreToolUse binding failed: %+v", res)
	}
	wantStdout := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",` +
		`"updatedInput":{"action":"search","workspace":"` + boundToken + `","input":"needle","refs":["atom:a"]}}}`
	if res.Stdout != wantStdout {
		t.Fatalf("stdout mismatch:\n got: %s\nwant: %s", res.Stdout, wantStdout)
	}

	mu.Lock()
	gotCalls := callCount
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("expected 1 IssueMcpBinding RPC, got %d", gotCalls)
	}
	_ = srv.Close()

	for i, unchanged := range []string{
		strings.Replace(native, wire.EvertraceToolName, "mcp__other__evertrace", 1),
		native,
		strings.Replace(native, "{", `{"unknown":true,`, 1),
	} {
		if out := harness.Invoke(context.Background(), []byte(unchanged)); out.Err != nil || out.ExitCode != 0 ||
			out.Stdout != "" || out.Stderr != "" {
			t.Fatalf("unchanged case %d failed: %+v", i, out)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiHooksBindNestedCodemodeSkipRecallCueAndNotifyWithoutSpool(t *testing.T) {
	env := testkit.NewEnv(t)
	projectSessions := filepath.Join(env.Root, "sessions", "--workspace-project--")
	testkit.Mkdir700(t, projectSessions)

	sessionID := "019d0000-0000-7000-8000-000000000042"
	transcript := filepath.Join(projectSessions, fmt.Sprintf("2026-12-04T08-00-00-000Z_%s.jsonl", sessionID))
	testkit.WriteFile600(t, transcript, []byte(fmt.Sprintf(
		`{"type":"session","version":3,"id":%q,"timestamp":"2026-12-04T08:00:00.000Z","cwd":"/workspace/project"}`+"\n",
		sessionID,
	)))
	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation: 1, RecoveryGate: wire.RecoveryGateDisabled, RecoveryPreflightTimeoutMs: 250,
	})

	var (
		mu   sync.Mutex
		step int
	)
	env.StartMockUDS(t, "pi-hook-test", ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientHook {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "hook client required")
			}
			mu.Lock()
			cur := step
			step++
			mu.Unlock()
			switch cur {
			case 0, 1, 3, 4:
				obs := cmd.ObserveSessionSource
				if cmd.Kind != ipc.CommandObserveSessionSource || obs == nil ||
					obs.SessionID != sessionID || obs.TranscriptPath != transcript {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("step %d: %s %+v", cur, cmd.Kind, obs))
				}
				return ipc.Response{
					Kind:                  ipc.ResponseSessionSourceObserved,
					SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: cur == 0},
				}, nil
			case 2:
				issue := cmd.IssueMcpBinding
				if cmd.Kind != ipc.CommandIssueMcpBinding || issue == nil || issue.SessionID != sessionID ||
					issue.ToolUseID != "call_1/0" || issue.TranscriptPath == nil || *issue.TranscriptPath != transcript ||
					issue.OriginalInput.Workspace != "@active" {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("step 2: %s %+v", cmd.Kind, issue))
				}
				return ipc.Response{
					Kind: ipc.ResponseMcpBindingIssued,
					McpBindingIssued: &ipc.McpBindingIssuedResponse{
						BoundWorkspace: "@bound:v1:01234567890123456789012345678901", ExpiresAtUS: 1,
					},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("extra step %d: %s", cur, cmd.Kind))
			}
		},
	})

	harness := testkit.NewHookHarness(t, env)
	wantBound := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",` +
		`"updatedInput":{"action":"search","workspace":"@bound:v1:01234567890123456789012345678901","input":"needle","refs":[]}}}`

	for _, tc := range []struct {
		name  string
		event string
		extra map[string]any
		want  string
	}{
		{"SessionStart", "SessionStart", map[string]any{"source": "fork"}, ""},
		{"UserPromptSubmit", "UserPromptSubmit", map[string]any{"turn_id": "turn-1", "prompt": "check memory"}, ""},
		{"PreToolUse_evertrace", "PreToolUse", map[string]any{
			"turn_id": "turn-1", "tool_use_id": "call_1/0", "tool_name": wire.EvertraceToolName,
			"tool_input": map[string]any{"action": "search", "workspace": "@active", "input": "needle", "refs": []string{}},
		}, wantBound},
		{"PreToolUse_bash", "PreToolUse", map[string]any{
			"turn_id": "turn-1", "tool_use_id": "call_1/0", "tool_name": "bash",
			"tool_input": map[string]any{"command": "echo ok"},
		}, ""},
		{"PostToolUse_bash", "PostToolUse", map[string]any{
			"turn_id": "turn-1", "tool_use_id": "call_1/0", "tool_name": "bash",
			"tool_input": map[string]any{"command": "echo ok"}, "tool_response": map[string]any{"output": "ok"},
		}, ""},
		{"Stop", "Stop", map[string]any{"turn_id": "turn-1", "reason": "agent_end"}, ""},
	} {
		res := harness.InvokeJSON(context.Background(), piHookPayload(tc.event, "/workspace/project", sessionID, transcript, tc.extra))
		if res.Err != nil || res.ExitCode != 0 || res.Stderr != "" || res.Stdout != tc.want {
			t.Fatalf("%s failed: got=%+v wantStdout=%q", tc.name, res, tc.want)
		}
	}

	mu.Lock()
	totalSteps := step
	mu.Unlock()
	if totalSteps != 5 {
		t.Fatalf("expected exactly 5 UDS hook RPCs, got %d", totalSteps)
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiBashRecoveryBarrierAllowsCompleteBlocksFailClosedAndSkipsComplexShell(t *testing.T) {
	env := testkit.NewEnv(t)
	worktree := filepath.Join(env.Root, "repo")
	sub := filepath.Join(worktree, "sub")
	testkit.Mkdir700(t, sub)

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation: 1, RecoveryGate: wire.RecoveryGateActive,
		RecoveryAdapterManifestID: "native-hook-v1-generation-1", RecoveryPreflightTimeoutMs: 1_000, ConfigHashByte: 2,
	})

	var (
		mu   sync.Mutex
		step int
	)
	srv := env.StartMockUDS(t, "pi-recovery-hook-test", ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientHook || cmd.Kind != ipc.CommandRecoveryBarrier || cmd.RecoveryBarrier == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("unexpected %s", cmd.Kind))
			}
			loc := cmd.RecoveryBarrier
			mu.Lock()
			cur := step
			step++
			mu.Unlock()
			switch cur {
			case 2:
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "not admitted")
			case 3:
				return ipc.Response{}, model.NewError(model.ErrorInternal, "probe error")
			case 0, 4:
				bid := model.NewRecoveryBundleID()
				return ipc.Response{Kind: ipc.ResponseRecoveryTerminal, RecoveryTerminal: &ipc.RecoveryTerminalResponse{
					RecoveryCaptureRequestID: loc.RecoveryCaptureRequestID, PendingRevisionID: loc.PendingRevisionID,
					TerminalRevisionID: model.NewRevisionID(), Status: ipc.RecoveryRequestComplete,
					RecoveryBundleID: &bid, DurableTerminalProven: true,
				}}, nil
			case 1:
				return ipc.Response{Kind: ipc.ResponseRecoveryTerminal, RecoveryTerminal: &ipc.RecoveryTerminalResponse{
					RecoveryCaptureRequestID: loc.RecoveryCaptureRequestID, PendingRevisionID: loc.PendingRevisionID,
					TerminalRevisionID: model.NewRevisionID(), Status: ipc.RecoveryRequestFailed, DurableTerminalProven: true,
				}}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInternal, fmt.Sprintf("extra step %d", cur))
			}
		},
	})

	harness := testkit.NewHookHarness(t, env)
	invokeBashAt := func(cwd, toolUseID, command string) string {
		t.Helper()
		res := harness.InvokeJSON(context.Background(), piHookPayload("PreToolUse", cwd, "pi-recovery-sess", nil, map[string]any{
			"tool_name": "bash", "tool_use_id": toolUseID, "turn_id": "turn-1",
			"tool_input": map[string]any{"command": command},
		}))
		if res.Err != nil || res.ExitCode != 0 || res.Stderr != "" {
			t.Fatalf("invokeBashAt(%q) failed: %+v", command, res)
		}
		return res.Stdout
	}

	if out := invokeBashAt(worktree, "call_1", "git reset --hard"); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("step 0 expected allow, got %q", out)
	}
	out1 := invokeBashAt(worktree, "call_2", "cd sub && git reset --hard")
	if !strings.Contains(out1, `"permissionDecision":"deny"`) || !strings.Contains(out1, "Blocked by EverTrace recovery barrier") {
		t.Fatalf("step 1 expected fail-closed deny, got %q", out1)
	}
	if out := invokeBashAt(worktree, "call_2b", "rm untracked.txt"); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("step 2 expected allow after NotAdmitted, got %q", out)
	}
	if out := invokeBashAt(worktree, "call_2c", "git reset --hard"); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("step 3 expected fail-closed deny on Internal error, got %q", out)
	}

	customPayload := piHookPayload("PreToolUse", worktree, "pi-recovery-sess", nil, map[string]any{
		"tool_name": "deploy_patch", "tool_use_id": "call_custom_1", "turn_id": "turn-1",
		"tool_input": map[string]any{"target": "a.rs"},
	})
	if res := harness.InvokeJSON(context.Background(), customPayload); !strings.Contains(res.Stdout, `"permissionDecision":"allow"`) {
		t.Fatalf("step 4 expected allow for custom Pi tool, got %+v", res)
	}

	mu.Lock()
	gotSteps := step
	mu.Unlock()
	if gotSteps != 5 {
		t.Fatalf("expected 5 RecoveryBarrier steps, got %d", gotSteps)
	}
	_ = srv.Close()

	if res := harness.InvokeJSON(context.Background(), customPayload); !strings.Contains(res.Stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("offline custom tool expected fail-closed deny, got %+v", res)
	}
	truncPayload := piHookPayload("PreToolUse", worktree, "pi-recovery-sess", nil, map[string]any{
		"tool_name": "bash", "tool_use_id": "call_trunc", "turn_id": "turn-1", "tool_input": map[string]any{"_truncated": true},
	})
	if res := harness.InvokeJSON(context.Background(), truncPayload); !strings.Contains(res.Stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("truncated bash expected fail-closed deny, got %+v", res)
	}

	for _, tc := range []struct{ cwd, id, cmd, want string }{
		{worktree, "call_3", "rm -rf $VAR", `"permissionDecision":"allow"`},
		{worktree, "call_3b", "echo $VAR && git reset --hard", `"permissionDecision":"allow"`},
		{worktree, "call_4", "cat a | rm tracked.txt", `"permissionDecision":"allow"`},
		{worktree, "call_5", "rm tracked.txt && cargo test", `"permissionDecision":"deny"`},
		{worktree, "call_6", "git reset --hard && cargo test 2>&1 | tail -n 20", `"permissionDecision":"deny"`},
		{sub, "call_7", fmt.Sprintf("cd %s && git reset --hard", worktree), `"permissionDecision":"deny"`},
	} {
		if out := invokeBashAt(tc.cwd, tc.id, tc.cmd); !strings.Contains(out, tc.want) {
			t.Fatalf("cmd %q expected %s, got %q", tc.cmd, tc.want, out)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiExtensionNodeJSRespectsSnapshotTimeoutFailClosedAndBudgets(t *testing.T) {
	realHook := testkit.BuildBinaries(t).Require(t, "evertrace-hook")
	env := testkit.NewEnv(t)

	publishGate := func(gate wire.RecoveryGateMode, timeoutMs uint32) {
		t.Helper()
		manifest := ""
		if gate == wire.RecoveryGateActive {
			manifest = "native-hook-v1-generation-1"
		}
		env.PublishSnapshot(t, testkit.SnapshotOptions{
			Generation: 1, RecoveryGate: gate, RecoveryAdapterManifestID: manifest,
			RecoveryPreflightTimeoutMs: timeoutMs, ConfigHashByte: 3,
		})
	}
	publishGate(wire.RecoveryGateActive, 500)

	allowJSON := "#!/bin/sh\nprintf '%s' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}'\nexit 0\n"
	stubsDir := filepath.Join(env.Root, "stubs")
	okHook := testkit.WriteStubHookScript(t, stubsDir, "hook-ok.sh", allowJSON)
	silentExit0Hook := testkit.WriteStubHookScript(t, stubsDir, "hook-silent-zero.sh", "#!/bin/sh\nexit 0\n")
	failHook := testkit.WriteStubHookScript(t, stubsDir, "hook-fail.sh", "#!/bin/sh\nexit 1\n")
	slowHook := testkit.WriteStubHookScript(t, stubsDir, "hook-slow.sh", "#!/bin/sh\nsleep 4\nexit 0\n")
	missingHook := filepath.Join(stubsDir, "hook-missing.sh")
	baseCtx := testkit.PiContextSpec{Cwd: env.Root, SessionID: "sid-1"}

	if res := testkit.NewPiExtensionRunner(t, okHook, env.SnapshotPath).RunToolCall(
		t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"}); res.Blocked {
		t.Fatalf("healthy allow hook unexpectedly blocked: %+v", res)
	}
	for _, stub := range []struct{ name, path string }{
		{"silent_exit_0", silentExit0Hook}, {"exit_1", failHook}, {"missing_hook", missingHook}, {"timeout_4s", slowHook},
	} {
		if res := testkit.NewPiExtensionRunner(t, stub.path, env.SnapshotPath).RunToolCall(
			t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"}); !res.Blocked {
			t.Fatalf("%s: expected fail-closed block, got %+v", stub.name, res)
		}
	}

	publishGate(wire.RecoveryGateActive, 25_000)
	slowOkHook := testkit.WriteStubHookScript(t, stubsDir, "hook-slow-ok.sh",
		"#!/bin/sh\nsleep 1\nprintf '%s' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}'\nexit 0\n")
	if res := testkit.NewPiExtensionRunner(t, slowOkHook, env.SnapshotPath).RunToolCall(
		t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"}); res.Blocked {
		t.Fatalf("25s timeout with 1s slow allow hook unexpectedly blocked: %+v", res)
	}

	publishGate(wire.RecoveryGateDisabled, 500)
	for _, stubPath := range []string{failHook, silentExit0Hook} {
		if res := testkit.NewPiExtensionRunner(t, stubPath, env.SnapshotPath).RunToolCall(
			t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"}); res.Blocked {
			t.Fatalf("disabled recovery unexpectedly blocked for %s: %+v", stubPath, res)
		}
	}

	publishGate(wire.RecoveryGateActive, 500)
	realRunner := testkit.NewPiExtensionRunner(t, realHook, env.SnapshotPath)
	budgetSteps := []testkit.PiEventStep{
		{Event: "tool_call", Payload: map[string]any{"toolName": "bash", "toolCallId": "tc-bs",
			"input": map[string]any{"command": `git reset --hard && printf '` + strings.Repeat(`\`, 40_000) + `'`}}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "bash", "toolCallId": "tc-huge",
			"input": map[string]any{"command": "echo " + strings.Repeat("a", 270_000)}}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "bash", "toolCallId": "tc-over",
			"input": map[string]any{"command": "echo " + strings.Repeat("x", 70_000) + " && git reset --hard"}}},
	}
	bsCtx := testkit.PiContextSpec{Cwd: env.Root, SessionID: "sid-bs"}
	activeRes := realRunner.Run(t, bsCtx, budgetSteps)
	if len(activeRes.Steps) != 3 {
		t.Fatalf("expected 3 budget outcomes, got %d", len(activeRes.Steps))
	}
	r1, r2, r3 := string(activeRes.Steps[0].Result), string(activeRes.Steps[1].Result), string(activeRes.Steps[2].Result)
	if !strings.Contains(r1, `"block":true`) {
		t.Fatalf("r1 (40k backslashes) expected block:true, got %s", r1)
	}
	if !strings.Contains(r2, `"block":true`) || !strings.Contains(r2, "exceeds preflight size limit") {
		t.Fatalf("r2 (>256 KiB) expected preflight size limit block, got %s", r2)
	}
	if !strings.Contains(r3, `"block":true`) || !strings.Contains(r3, "exceeds classifier budget") || !strings.Contains(r3, "command_too_large") {
		t.Fatalf("r3 (70 KiB > 64 KiB classifier) expected command_too_large block, got %s", r3)
	}

	publishGate(wire.RecoveryGateDisabled, 500)
	for i, s := range realRunner.Run(t, bsCtx, budgetSteps).Steps {
		if string(s.Result) != "null" {
			t.Fatalf("disabled mode step %d unexpectedly blocked: %s", i, string(s.Result))
		}
	}

	publishGate(wire.RecoveryGateActive, 500)
	logFile := filepath.Join(env.Root, "fresh-events.log")
	logHook := testkit.WriteStubHookScript(t, stubsDir, "hook-log.sh",
		fmt.Sprintf("#!/bin/sh\ncat >> %q\nprintf '\\n' >> %q\nexit 0\n", logFile, logFile))
	lazySession := filepath.Join(env.Root, "2026-10-18T12-34-56-789Z_019d0000-0000-7000-8000-00000000f901.jsonl")
	freshCtx := testkit.PiContextSpec{
		Cwd: env.Root, SessionID: "019d0000-0000-7000-8000-00000000f901", SessionFile: lazySession,
	}
	freshRes := testkit.NewPiExtensionRunner(t, logHook, env.SnapshotPath).Run(t, freshCtx, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "startup"}},
		{Event: "before_agent_start", Payload: map[string]any{"messageType": "user", "prompt": "hi"}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "create_file", FilePath: lazySession, FileContent: "{\"type\":\"session\",\"version\":3}\n"},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-ro", "input": map[string]any{"path": "a.rs"}}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "deploy_patch", "toolCallId": "tc-c", "input": map[string]any{"path": "a.rs"}}},
		{Event: "tool_result", Payload: map[string]any{
			"toolName": "deploy_patch", "toolCallId": "tc-c", "content": []map[string]any{{"type": "text", "text": "huge"}},
		}},
	})
	if len(freshRes.Steps) != 9 || string(freshRes.Steps[6].Result) != "null" ||
		!strings.Contains(string(freshRes.Steps[7].Result), `"block":true`) {
		t.Fatalf("unexpected fresh-session steps: %+v", freshRes.Steps)
	}

	loggedBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read fresh-events.log: %v", err)
	}
	logged := string(loggedBytes)
	sessionStarts := 0
	var postCustomLine string
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		if strings.Contains(line, `"hook_event_name":"SessionStart"`) {
			sessionStarts++
		}
		if strings.Contains(line, `"hook_event_name":"PostToolUse"`) && strings.Contains(line, `"tool_name":"deploy_patch"`) {
			postCustomLine = line
		}
	}
	if sessionStarts != 2 || strings.Contains(logged, `"tool_name":"read"`) ||
		postCustomLine == "" || strings.Contains(postCustomLine, "huge") {
		t.Fatalf("unexpected logged hook calls (sessionStarts=%d):\n%s", sessionStarts, logged)
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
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
		t.Fatalf("daemon did not publish valid ETRUN001 v4 snapshot: %v", err)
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

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation: 2, RecoveryGate: wire.RecoveryGateActive,
		RecoveryAdapterManifestID: "native-hook-v1-generation-2", RecoveryPreflightTimeoutMs: 500,
	})
	overRes := runner.RunToolCall(t, ctxSpec, "bash", "tc-over-real", map[string]any{
		"command": "echo " + strings.Repeat("z", 70_000) + " && git reset --hard",
	})
	if !overRes.Blocked || !strings.Contains(overRes.Reason, "command_too_large") {
		t.Fatalf("expected Active barrier command_too_large deny, got %+v", overRes)
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiExtensionDeniesEvertraceMCPOnPermissionDecisionDenyAndOversized(t *testing.T) {
	realHook := testkit.BuildBinaries(t).Require(t, "evertrace-hook")
	env := testkit.NewEnv(t)
	ctxSpec := testkit.PiContextSpec{Cwd: env.Root, SessionID: "sid-pi-mcp-deny"}
	realRunner := testkit.NewPiExtensionRunner(t, realHook, env.SnapshotPath)

	for _, tc := range []struct {
		name     string
		gate     wire.RecoveryGateMode
		manifest string
		padBytes int
	}{
		{"disabled_1MiB_plus", wire.RecoveryGateDisabled, "", wire.MaxCaptureHookInput + 1024},
		{"active_2MiB_epipe", wire.RecoveryGateActive, "native-hook-v1-generation-1", 2 * wire.MaxCaptureHookInput},
	} {
		env.PublishSnapshot(t, testkit.SnapshotOptions{
			Generation: 1, RecoveryGate: tc.gate, RecoveryAdapterManifestID: tc.manifest, RecoveryPreflightTimeoutMs: 500,
		})
		res := realRunner.RunToolCall(t, ctxSpec, wire.EvertraceToolName, "tc-mcp-"+tc.name, map[string]any{
			"action": "search", "workspace": "@active", "input": strings.Repeat("Z", tc.padBytes), "refs": []string{},
		})
		if !res.Blocked || !strings.Contains(res.Reason, "exceeded size limit") || res.MutatedInput["workspace"] != "@active" {
			t.Fatalf("%s: unexpected oversized MCP result: %+v", tc.name, res)
		}
	}

	offlineRes := realRunner.RunToolCall(t, ctxSpec, wire.EvertraceToolName, "tc-mcp-offline", map[string]any{
		"action": "search", "workspace": "@active", "input": "needle", "refs": []string{},
	})
	if offlineRes.Blocked || offlineRes.MutatedInput["workspace"] != "@active" {
		t.Fatalf("offline normal-sized MCP call unexpected: %+v", offlineRes)
	}

	stubsDir := filepath.Join(env.Root, "stubs")
	const boundTok = "@bound:v1:01234567890123456789012345678901"
	denyWithReason := testkit.WriteStubHookScript(t, stubsDir, "hook-mcp-deny-reason.sh",
		"#!/bin/sh\nprintf '%s' '"+
			`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",`+
			`"permissionDecisionReason":"Blocked by policy","updatedInput":{"workspace":"`+boundTok+`"}}}`+"'\nexit 0\n")
	denyNoReason := testkit.WriteStubHookScript(t, stubsDir, "hook-mcp-deny-default.sh",
		"#!/bin/sh\nprintf '%s' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\"}}'\nexit 0\n")
	allowRewrite := testkit.WriteStubHookScript(t, stubsDir, "hook-mcp-allow-rewrite.sh",
		"#!/bin/sh\nprintf '%s' '"+
			`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",`+
			`"updatedInput":{"workspace":"`+boundTok+`"}}}`+"'\nexit 0\n")
	missingHook := filepath.Join(stubsDir, "hook-missing.sh")

	for _, tc := range []struct {
		name, hook, input, wantReason, wantWS string
		wantBlocked                           bool
	}{
		{"deny-reason", denyWithReason, "needle", "Blocked by policy", "@active", true},
		{"deny-default", denyNoReason, "needle", "", "@active", true},
		{"missing-oversized", missingHook, strings.Repeat("Q", wire.MaxCaptureHookInput+1024), "exceeded size limit", "@active", true},
		{"allow-rewrite", allowRewrite, "needle", "", boundTok, false},
	} {
		res := testkit.NewPiExtensionRunner(t, tc.hook, env.SnapshotPath).RunToolCall(
			t, ctxSpec, wire.EvertraceToolName, "tc-mcp-"+tc.name, map[string]any{
				"action": "search", "workspace": "@active", "input": tc.input, "refs": []string{},
			})
		if res.Blocked != tc.wantBlocked || res.MutatedInput["workspace"] != tc.wantWS {
			t.Fatalf("%s unexpected: %+v", tc.name, res)
		}
		if tc.wantBlocked && res.Reason == "" {
			t.Fatalf("%s expected non-empty reason: %+v", tc.name, res)
		}
		if tc.wantReason != "" && !strings.Contains(res.Reason, tc.wantReason) {
			t.Fatalf("%s reason=%q want %q", tc.name, res.Reason, tc.wantReason)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiExtensionOversizedFileMutationPreflightPreservesPath(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	admittedRepo := filepath.Join(env.Root, "admitted-repo")
	unadmittedDir := filepath.Join(env.Root, "unadmitted-dir")
	testkit.Mkdir700(t, unadmittedDir)

	testkit.InitGitRepo(t, admittedRepo).CommitFile(t, "main.go", []byte("package main\n"), "init")
	testkit.WriteFile600(t, filepath.Join(admittedRepo, "main.go"), []byte("package main\n// dirty before write\n"))

	var gitStat syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(admittedRepo, ".git"), &gitStat); err != nil {
		t.Fatalf("lstat .git: %v", err)
	}
	repoID, wtID, nowUS := model.NewRepositoryID(), model.NewWorktreeID(), time.Now().UnixMicro()
	e2eWithStore(t, env.DataDir, func(tx *store.Tx) error {
		if err := e2eSeedRepo(tx, repoID.String(), admittedRepo, int64(gitStat.Dev), int64(gitStat.Ino), nowUS, `{}`); err != nil {
			return err
		}
		return e2eSeedWorktree(tx, wtID.String(), repoID.String(), "main", admittedRepo, nowUS, `{}`)
	})

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation: 1, RecoveryGate: wire.RecoveryGateActive,
		RecoveryAdapterManifestID: "pi_local_v1", RecoveryPreflightTimeoutMs: 5000,
	})
	piRoot := testkit.NewPiFixtureRoot(t, env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{admittedRepo: testkit.BoolPtr(true)})
	testkit.StartDaemon(t, env, testkit.DaemonOptions{Env: []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir}})

	if snap, err := wire.LoadRuntimeSnapshot(env.SnapshotPath); err != nil || snap.RecoveryGate != wire.RecoveryGateActive {
		t.Fatalf("expected daemon to keep RecoveryGateActive, got snap=%+v err=%v", snap, err)
	}

	dbPath := filepath.Join(env.StoreDir, "evertrace.sqlite")
	countCompleteBundles := func() int {
		t.Helper()
		c, ok := e2eQueryInt64(dbPath, `SELECT COUNT(*) FROM recovery_bundles WHERE worktree_id = ? AND status = 'complete'`, wtID.String())
		if !ok {
			t.Fatalf("query bundle count failed")
		}
		return int(c)
	}
	if got := countCompleteBundles(); got != 0 {
		t.Fatalf("expected 0 initial recovery bundles, got %d", got)
	}

	runner := testkit.NewPiExtensionRunner(t, bins.Require(t, "evertrace-hook"), env.SnapshotPath)
	bigContent := strings.Repeat("W", 24*1024)
	admittedBigFile := filepath.Join(admittedRepo, "big.txt")

	fromOutsideCtx := testkit.PiContextSpec{Cwd: unadmittedDir, SessionID: "sid-pi-big-write"}
	writeRes := runner.RunToolCall(t, fromOutsideCtx, "write", "tc-write-24k", map[string]any{
		"path": admittedBigFile, "content": bigContent,
	})
	if writeRes.Blocked || len(writeRes.MutatedInput["content"].(string)) != len(bigContent) {
		t.Fatalf("24 KiB write to admitted repo unexpected: %+v", writeRes)
	}
	afterWriteBundles := countCompleteBundles()
	if afterWriteBundles < 1 {
		t.Fatalf("expected >= 1 complete recovery bundle captured for 24 KiB write, got %d", afterWriteBundles)
	}

	fromAdmittedCtx := testkit.PiContextSpec{Cwd: admittedRepo, SessionID: "sid-pi-big-write"}
	if res := runner.RunToolCall(t, fromAdmittedCtx, "write", "tc-write-unadmitted-24k", map[string]any{
		"path": filepath.Join(unadmittedDir, "big.txt"), "content": bigContent,
	}); res.Blocked {
		t.Fatalf("24 KiB write to unadmitted dir unexpectedly blocked: %+v", res)
	}
	if got := countCompleteBundles(); got != afterWriteBundles {
		t.Fatalf("write to unadmitted dir captured unexpected bundle: got=%d want=%d", got, afterWriteBundles)
	}

	for _, tc := range []struct {
		name, toolName string
		input          map[string]any
		wantBlock      bool
	}{
		{"edit_old_new_over_16k", "edit", map[string]any{
			"path": filepath.Join(admittedRepo, "main.go"), "oldText": strings.Repeat("O", 20*1024), "newText": strings.Repeat("N", 20*1024),
		}, false},
		{"write_file_Path_over_16k", "write_file", map[string]any{
			"Path": filepath.Join(admittedRepo, "big2.txt"), "Content": bigContent,
		}, false},
		{"edit_file_file_path_over_16k", "edit_file", map[string]any{
			"file_path": filepath.Join(admittedRepo, "main.go"), "new_str": bigContent,
		}, false},
		{"write_target_path_over_16k", "write", map[string]any{
			"target_path": filepath.Join(admittedRepo, "big3.txt"), "content": bigContent,
		}, false},
		{"write_missing_path_over_16k", "write", map[string]any{"content": bigContent}, true},
		{"write_empty_path_over_16k", "write", map[string]any{"path": "", "content": bigContent}, true},
		{"write_path_itself_over_16k", "write", map[string]any{"path": "/" + strings.Repeat("p", 20*1024), "content": "small"}, true},
		{"custom_tool_over_16k", "deploy_patch", map[string]any{"path": admittedBigFile, "blob": bigContent}, true},
	} {
		res := runner.RunToolCall(t, fromAdmittedCtx, tc.toolName, "tc-"+tc.name, tc.input)
		if tc.wantBlock {
			if !res.Blocked || !strings.Contains(res.Reason, "missing or truncated tool input") {
				t.Fatalf("%s: expected fail-closed truncated block, got %+v", tc.name, res)
			}
		} else if res.Blocked {
			t.Fatalf("%s unexpectedly blocked: %+v", tc.name, res)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiExtensionPendingFreshForkAndRetryOnHookFailure(t *testing.T) {
	env := testkit.NewEnv(t)
	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation: 1, RecoveryGate: wire.RecoveryGateDisabled, RecoveryPreflightTimeoutMs: 500,
	})

	type loggedHookEvent struct {
		HookEventName  string `json:"hook_event_name"`
		Source         string `json:"source"`
		SessionID      string `json:"session_id"`
		TranscriptPath string `json:"transcript_path"`
	}
	readLoggedEvents := func(path string) []loggedHookEvent {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read log %s: %v", path, err)
		}
		var out []loggedHookEvent
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var ev loggedHookEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("unmarshal logged hook line %q: %v", line, err)
			}
			out = append(out, ev)
		}
		return out
	}

	stubsDir := filepath.Join(env.Root, "stubs")
	lazyLog, lazyCount := filepath.Join(env.Root, "fork-lazy.log"), filepath.Join(env.Root, "fork-lazy.count")
	flakyConfirmHook := writeFlakyHookScript(t, stubsDir, "hook-fork-flaky-confirm.sh", lazyCount, lazyLog, 2)

	forkSessionID := "019d0000-0000-7000-8000-00000000f938"
	lazyForkFile := filepath.Join(env.Root, fmt.Sprintf("2026-12-26T00-00-00-000Z_%s.jsonl", forkSessionID))
	lazyRes := testkit.NewPiExtensionRunner(t, flakyConfirmHook, env.SnapshotPath).Run(t, testkit.PiContextSpec{
		Cwd: env.Root, SessionID: forkSessionID, SessionFile: lazyForkFile,
	}, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "fork"}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "create_file", FilePath: lazyForkFile, FileContent: fmt.Sprintf(`{"type":"session","version":3,"id":%q}`+"\n", forkSessionID)},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-retry-1", "input": map[string]any{"path": "a.go"}}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-after-ok", "input": map[string]any{"path": "b.go"}}},
	})
	if len(lazyRes.Steps) != 7 || string(lazyRes.Steps[4].Result) != "null" || string(lazyRes.Steps[6].Result) != "null" {
		t.Fatalf("unexpected lazyRes steps: %+v", lazyRes.Steps)
	}
	events := readLoggedEvents(lazyLog)
	if len(events) != 3 {
		t.Fatalf("expected 3 SessionStart calls, got %d: %+v", len(events), events)
	}
	for i, ev := range events {
		if ev.HookEventName != "SessionStart" || ev.Source != "fork" || ev.SessionID != forkSessionID || ev.TranscriptPath != lazyForkFile {
			t.Fatalf("event[%d] mismatch: got %+v", i, ev)
		}
	}

	initFailLog, initFailCount := filepath.Join(env.Root, "fork-init-fail.log"), filepath.Join(env.Root, "fork-init-fail.count")
	flakyInitHook := writeFlakyHookScript(t, stubsDir, "hook-fork-flaky-init.sh", initFailCount, initFailLog, 1)
	forkSessionID2 := "019d0000-0000-7000-8000-00000000f939"
	existingForkFile := filepath.Join(env.Root, fmt.Sprintf("2026-12-26T00-01-00-000Z_%s.jsonl", forkSessionID2))
	testkit.WriteFile600(t, existingForkFile, []byte(fmt.Sprintf(`{"type":"session","version":3,"id":%q}`+"\n", forkSessionID2)))

	testkit.NewPiExtensionRunner(t, flakyInitHook, env.SnapshotPath).Run(t, testkit.PiContextSpec{
		Cwd: env.Root, SessionID: forkSessionID2, SessionFile: existingForkFile,
	}, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "fork"}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-done", "input": map[string]any{"path": "c.go"}}},
	})
	events2 := readLoggedEvents(initFailLog)
	if len(events2) != 2 {
		t.Fatalf("expected 2 SessionStart calls, got %d: %+v", len(events2), events2)
	}
	for i, ev := range events2 {
		if ev.HookEventName != "SessionStart" || ev.Source != "fork" || ev.SessionID != forkSessionID2 {
			t.Fatalf("init-fail event[%d] mismatch: got %+v", i, ev)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, env)
}
