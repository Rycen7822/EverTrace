//go:build linux

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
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
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

func hookBindAssertZeroSpoolAndCASFiles(t testing.TB, env *testkit.TestEnv) {
	t.Helper()
	for _, labelDir := range []struct {
		label string
		dir   string
	}{
		{"spool", env.SpoolDir},
		{"cas", env.CasDir},
	} {
		var files []string
		err := filepath.WalkDir(labelDir.dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				if os.IsNotExist(walkErr) {
					return nil
				}
				return walkErr
			}
			if !d.IsDir() {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s dir (%s): %v", labelDir.label, labelDir.dir, err)
		}
		if len(files) != 0 {
			t.Fatalf("expected 0 %s files created by native hooks, found %d: %v", labelDir.label, len(files), files)
		}
	}
}

func TestHookNativeStableLauncherPreToolUseUDSIssueAndExactRewrite(t *testing.T) {
	env := testkit.NewEnv(t)
	snap := env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecoveryGate:               wire.RecoveryGateDisabled,
		RecoveryPreflightTimeoutMs: 250,
		RecallCueGate:              wire.RecallCueGateDisabled,
	})
	if limits, err := snap.SpoolLimits(); err != nil ||
		limits.HighWatermarkBytes != 256*1024 ||
		limits.LowWatermarkBytes != 64*1024 ||
		limits.MaxMainFiles != 8 ||
		limits.EmergencySlots != 2 {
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
			if issue.SessionID != "session-native" ||
				issue.AgentID == nil || *issue.AgentID != "agent-native" ||
				issue.OriginalInput.Workspace != "@active" ||
				issue.OriginalInput.Input != "needle" ||
				len(issue.OriginalInput.Refs) != 1 || issue.OriginalInput.Refs[0] != "atom:a" {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("unexpected issue: %+v", issue))
			}
			mu.Lock()
			callCount++
			mu.Unlock()
			return ipc.Response{
				Kind: ipc.ResponseMcpBindingIssued,
				McpBindingIssued: &ipc.McpBindingIssuedResponse{
					BoundWorkspace: boundToken,
					ExpiresAtUS:    1,
				},
			}, nil
		},
	})

	harness := testkit.NewHookHarness(t, env)
	native := fmt.Sprintf(
		`{"agent_id":"agent-native","cwd":"/workspace/project","hook_event_name":"PreToolUse","model":"gpt-5","permission_mode":"default","session_id":"session-native","tool_input":{"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},"tool_name":%q,"tool_use_id":"tool-native","transcript_path":null,"turn_id":"turn-native"}`,
		wire.EvertraceToolName,
	)

	res := harness.Invoke(context.Background(), []byte(native))
	if res.Err != nil || res.ExitCode != 0 || res.Stderr != "" {
		t.Fatalf("native PreToolUse binding failed: %+v", res)
	}
	wantStdout := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"action":"search","workspace":"@bound:v1:01234567890123456789012345678901","input":"needle","refs":["atom:a"]}}}`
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
		out := harness.Invoke(context.Background(), []byte(unchanged))
		if out.Err != nil || out.ExitCode != 0 || out.Stdout != "" || out.Stderr != "" {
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

	var needHash wire.Digest32
	for i := range needHash {
		needHash[i] = 8
	}
	cue := wire.RecallCueSnapshot{
		SessionID:             sessionID,
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           "lane:pi",
		AdapterManifestID:     "native-hook-v1-generation-1",
		RuntimeGeneration:     1,
		RecallNeedHash:        needHash,
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           math.MaxInt64,
	}
	cue.Seal()

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecoveryGate:               wire.RecoveryGateDisabled,
		RecoveryPreflightTimeoutMs: 250,
		RecallCueGate:              wire.RecallCueGateActive,
		RecallCueAdapterManifestID: "native-hook-v1-generation-1",
		RecallCues:                 []wire.RecallCueSnapshot{cue},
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
				if cmd.Kind != ipc.CommandObserveSessionSource || cmd.ObserveSessionSource == nil {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("step %d: expected ObserveSessionSource, got %s", cur, cmd.Kind))
				}
				obs := cmd.ObserveSessionSource
				if obs.SessionID != sessionID || obs.TranscriptPath != transcript {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("step %d: unexpected observe %+v", cur, obs))
				}
				return ipc.Response{
					Kind:                  ipc.ResponseSessionSourceObserved,
					SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: cur == 0},
				}, nil
			case 2:
				if cmd.Kind != ipc.CommandIssueMcpBinding || cmd.IssueMcpBinding == nil {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("step 2: expected IssueMcpBinding, got %s", cmd.Kind))
				}
				issue := cmd.IssueMcpBinding
				if issue.SessionID != sessionID ||
					issue.ToolUseID != "call_1/0" ||
					issue.TranscriptPath == nil || *issue.TranscriptPath != transcript ||
					issue.OriginalInput.Workspace != "@active" {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("step 2: unexpected issue %+v", issue))
				}
				return ipc.Response{
					Kind: ipc.ResponseMcpBindingIssued,
					McpBindingIssued: &ipc.McpBindingIssuedResponse{
						BoundWorkspace: "@bound:v1:01234567890123456789012345678901",
						ExpiresAtUS:    1,
					},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("unexpected extra step %d: %s", cur, cmd.Kind))
			}
		},
	})

	harness := testkit.NewHookHarness(t, env)
	invoke := func(payload string) string {
		t.Helper()
		res := harness.Invoke(context.Background(), []byte(payload))
		if res.Err != nil || res.ExitCode != 0 || res.Stderr != "" {
			t.Fatalf("hook invocation failed: %+v", res)
		}
		return res.Stdout
	}

	sessionStart := fmt.Sprintf(
		`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"SessionStart","model":"claude-sonnet-4-5","permission_mode":"default","session_id":%q,"source":"fork","transcript_path":%q}`,
		sessionID, transcript,
	)
	if out := invoke(sessionStart); out != "" {
		t.Fatalf("SessionStart expected empty stdout, got %q", out)
	}

	userPrompt := fmt.Sprintf(
		`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"UserPromptSubmit","model":"claude-sonnet-4-5","permission_mode":"default","session_id":%q,"turn_id":"turn-1","transcript_path":%q,"prompt":"check memory"}`,
		sessionID, transcript,
	)
	if out := invoke(userPrompt); out != "" {
		t.Fatalf("Pi UserPromptSubmit must skip recall cue injection (empty stdout), got %q", out)
	}

	preEvertrace := fmt.Sprintf(
		`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"PreToolUse","model":"claude-sonnet-4-5","permission_mode":"default","session_id":%q,"tool_input":{"action":"search","workspace":"@active","input":"needle","refs":[]},"tool_name":%q,"tool_use_id":"call_1/0","transcript_path":%q,"turn_id":"turn-1"}`,
		sessionID, wire.EvertraceToolName, transcript,
	)
	wantBound := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"action":"search","workspace":"@bound:v1:01234567890123456789012345678901","input":"needle","refs":[]}}}`
	if out := invoke(preEvertrace); out != wantBound {
		t.Fatalf("PreToolUse evertrace stdout=%q, want %q", out, wantBound)
	}

	preBash := fmt.Sprintf(
		`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"PreToolUse","model":"claude-sonnet-4-5","permission_mode":"default","session_id":%q,"tool_input":{"command":"echo ok"},"tool_name":"bash","tool_use_id":"call_1/0","transcript_path":%q,"turn_id":"turn-1"}`,
		sessionID, transcript,
	)
	if out := invoke(preBash); out != "" {
		t.Fatalf("PreToolUse bash expected empty stdout, got %q", out)
	}

	postBash := fmt.Sprintf(
		`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"PostToolUse","model":"claude-sonnet-4-5","permission_mode":"default","session_id":%q,"tool_input":{"command":"echo ok"},"tool_response":{"output":"ok"},"tool_name":"bash","tool_use_id":"call_1/0","transcript_path":%q,"turn_id":"turn-1"}`,
		sessionID, transcript,
	)
	if out := invoke(postBash); out != "" {
		t.Fatalf("PostToolUse bash expected empty stdout, got %q", out)
	}

	stopEv := fmt.Sprintf(
		`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"Stop","model":"claude-sonnet-4-5","permission_mode":"default","session_id":%q,"turn_id":"turn-1","transcript_path":%q,"reason":"agent_end"}`,
		sessionID, transcript,
	)
	if out := invoke(stopEv); out != "" {
		t.Fatalf("Stop expected empty stdout, got %q", out)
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
		Generation:                 1,
		RecoveryGate:               wire.RecoveryGateActive,
		RecoveryAdapterManifestID:  "native-hook-v1-generation-1",
		RecoveryPreflightTimeoutMs: 1_000,
		RecallCueGate:              wire.RecallCueGateDisabled,
		ConfigHashByte:             2,
	})

	var (
		mu   sync.Mutex
		step int
	)
	srv := env.StartMockUDS(t, "pi-recovery-hook-test", ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientHook {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "hook client required")
			}
			if cmd.Kind != ipc.CommandRecoveryBarrier || cmd.RecoveryBarrier == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, fmt.Sprintf("expected RecoveryBarrier, got %s", cmd.Kind))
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
				return ipc.Response{
					Kind: ipc.ResponseRecoveryTerminal,
					RecoveryTerminal: &ipc.RecoveryTerminalResponse{
						RecoveryCaptureRequestID: loc.RecoveryCaptureRequestID,
						PendingRevisionID:        loc.PendingRevisionID,
						TerminalRevisionID:       model.NewRevisionID(),
						Status:                   ipc.RecoveryRequestComplete,
						RecoveryBundleID:         &bid,
						DurableTerminalProven:    true,
					},
				}, nil
			case 1:
				return ipc.Response{
					Kind: ipc.ResponseRecoveryTerminal,
					RecoveryTerminal: &ipc.RecoveryTerminalResponse{
						RecoveryCaptureRequestID: loc.RecoveryCaptureRequestID,
						PendingRevisionID:        loc.PendingRevisionID,
						TerminalRevisionID:       model.NewRevisionID(),
						Status:                   ipc.RecoveryRequestFailed,
						RecoveryBundleID:         nil,
						DurableTerminalProven:    true,
					},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInternal, fmt.Sprintf("unexpected extra barrier step %d", cur))
			}
		},
	})

	harness := testkit.NewHookHarness(t, env)
	invokeBashAt := func(cwd, toolUseID, command string) string {
		t.Helper()
		res := harness.InvokeJSON(context.Background(), map[string]any{
			"host_kind":       "pi",
			"cwd":             cwd,
			"hook_event_name": "PreToolUse",
			"model":           "claude-sonnet-4-5",
			"permission_mode": "default",
			"session_id":      "pi-recovery-sess",
			"tool_input":      map[string]any{"command": command},
			"tool_name":       "bash",
			"tool_use_id":     toolUseID,
			"transcript_path": nil,
			"turn_id":         "turn-1",
		})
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

	customPayload := map[string]any{
		"host_kind":       "pi",
		"cwd":             worktree,
		"hook_event_name": "PreToolUse",
		"model":           "claude-sonnet-4-5",
		"permission_mode": "default",
		"session_id":      "pi-recovery-sess",
		"tool_input":      map[string]any{"target": "a.rs"},
		"tool_name":       "deploy_patch",
		"tool_use_id":     "call_custom_1",
		"transcript_path": nil,
		"turn_id":         "turn-1",
	}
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

	truncRes := harness.InvokeJSON(context.Background(), map[string]any{
		"host_kind":       "pi",
		"cwd":             worktree,
		"hook_event_name": "PreToolUse",
		"model":           "claude-sonnet-4-5",
		"permission_mode": "default",
		"session_id":      "pi-recovery-sess",
		"tool_input":      map[string]any{"_truncated": true},
		"tool_name":       "bash",
		"tool_use_id":     "call_trunc",
		"transcript_path": nil,
		"turn_id":         "turn-1",
	})
	if !strings.Contains(truncRes.Stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("truncated bash expected fail-closed deny, got %+v", truncRes)
	}

	for _, tc := range []struct {
		id  string
		cmd string
	}{
		{"call_3", "rm -rf $VAR"},
		{"call_3b", "echo $VAR && git reset --hard"},
		{"call_4", "cat a | rm tracked.txt"},
	} {
		if out := invokeBashAt(worktree, tc.id, tc.cmd); !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Fatalf("complex shell %q expected allow, got %q", tc.cmd, out)
		}
	}

	for _, tc := range []struct {
		cwd string
		id  string
		cmd string
	}{
		{worktree, "call_5", "rm tracked.txt && cargo test"},
		{worktree, "call_6", "git reset --hard && cargo test 2>&1 | tail -n 20"},
		{sub, "call_7", fmt.Sprintf("cd %s && git reset --hard", worktree)},
	} {
		if out := invokeBashAt(tc.cwd, tc.id, tc.cmd); !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Fatalf("offline destructive %q expected fail-closed deny, got %q", tc.cmd, out)
		}
	}

	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiExtensionNodeJSRespectsSnapshotTimeoutFailClosedAndBudgets(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	realHook := bins.Require(t, "evertrace-hook")
	env := testkit.NewEnv(t)

	publishGate := func(gate wire.RecoveryGateMode, timeoutMs uint32) {
		t.Helper()
		manifest := ""
		if gate == wire.RecoveryGateActive {
			manifest = "native-hook-v1-generation-1"
		}
		env.PublishSnapshot(t, testkit.SnapshotOptions{
			Generation:                 1,
			RecoveryGate:               gate,
			RecoveryAdapterManifestID:  manifest,
			RecoveryPreflightTimeoutMs: timeoutMs,
			RecallCueGate:              wire.RecallCueGateDisabled,
			ConfigHashByte:             3,
		})
	}
	publishGate(wire.RecoveryGateActive, 500)

	allowJSON := `#!/bin/sh
printf '%s' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}'
exit 0
`
	stubsDir := filepath.Join(env.Root, "stubs")
	okHook := testkit.WriteStubHookScript(t, stubsDir, "hook-ok.sh", allowJSON)
	silentExit0Hook := testkit.WriteStubHookScript(t, stubsDir, "hook-silent-zero.sh", "#!/bin/sh\nexit 0\n")
	failHook := testkit.WriteStubHookScript(t, stubsDir, "hook-fail.sh", "#!/bin/sh\nexit 1\n")
	slowHook := testkit.WriteStubHookScript(t, stubsDir, "hook-slow.sh", "#!/bin/sh\nsleep 4\nexit 0\n")
	missingHook := filepath.Join(stubsDir, "hook-missing.sh")

	baseCtx := testkit.PiContextSpec{
		Cwd:       env.Root,
		SessionID: "sid-1",
	}

	okRunner := testkit.NewPiExtensionRunner(t, okHook, env.SnapshotPath)
	if res := okRunner.RunToolCall(t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"}); res.Blocked {
		t.Fatalf("healthy allow hook unexpectedly blocked: %+v", res)
	}

	for _, stub := range []struct {
		name string
		path string
	}{
		{"silent_exit_0", silentExit0Hook},
		{"exit_1", failHook},
		{"missing_hook", missingHook},
		{"timeout_4s", slowHook},
	} {
		runner := testkit.NewPiExtensionRunner(t, stub.path, env.SnapshotPath)
		res := runner.RunToolCall(t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"})
		if !res.Blocked {
			t.Fatalf("%s: expected fail-closed block, got %+v", stub.name, res)
		}
	}

	publishGate(wire.RecoveryGateActive, 25_000)
	slowOkHook := testkit.WriteStubHookScript(t, stubsDir, "hook-slow-ok.sh",
		"#!/bin/sh\nsleep 1\nprintf '%s' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}'\nexit 0\n")
	slowOkRunner := testkit.NewPiExtensionRunner(t, slowOkHook, env.SnapshotPath)
	if res := slowOkRunner.RunToolCall(t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"}); res.Blocked {
		t.Fatalf("25s timeout with 1s slow allow hook unexpectedly blocked: %+v", res)
	}

	publishGate(wire.RecoveryGateDisabled, 500)
	for _, stubPath := range []string{failHook, silentExit0Hook} {
		runner := testkit.NewPiExtensionRunner(t, stubPath, env.SnapshotPath)
		if res := runner.RunToolCall(t, baseCtx, "bash", "tc1", map[string]any{"command": "git reset --hard"}); res.Blocked {
			t.Fatalf("disabled recovery unexpectedly blocked for %s: %+v", stubPath, res)
		}
	}

	publishGate(wire.RecoveryGateActive, 500)
	realRunner := testkit.NewPiExtensionRunner(t, realHook, env.SnapshotPath)
	escapedCmd := `git reset --hard && printf '` + strings.Repeat(`\`, 40_000) + `'`
	hugeCmd := "echo " + strings.Repeat("a", 270_000)
	overClassifierCmd := "echo " + strings.Repeat("x", 70_000) + " && git reset --hard"

	budgetSteps := []testkit.PiEventStep{
		{Event: "tool_call", Payload: map[string]any{"toolName": "bash", "toolCallId": "tc-bs", "input": map[string]any{"command": escapedCmd}}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "bash", "toolCallId": "tc-huge", "input": map[string]any{"command": hugeCmd}}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "bash", "toolCallId": "tc-over", "input": map[string]any{"command": overClassifierCmd}}},
	}
	bsCtx := testkit.PiContextSpec{Cwd: env.Root, SessionID: "sid-bs"}
	activeRes := realRunner.Run(t, bsCtx, budgetSteps)
	if len(activeRes.Steps) != 3 {
		t.Fatalf("expected 3 budget outcomes, got %d", len(activeRes.Steps))
	}
	r1 := string(activeRes.Steps[0].Result)
	r2 := string(activeRes.Steps[1].Result)
	r3 := string(activeRes.Steps[2].Result)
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
	disabledRes := realRunner.Run(t, bsCtx, budgetSteps)
	for i, s := range disabledRes.Steps {
		if string(s.Result) != "null" {
			t.Fatalf("disabled mode step %d unexpectedly blocked: %s", i, string(s.Result))
		}
	}

	publishGate(wire.RecoveryGateActive, 500)
	logFile := filepath.Join(env.Root, "fresh-events.log")
	logHook := testkit.WriteStubHookScript(t, stubsDir, "hook-log.sh", fmt.Sprintf(
		"#!/bin/sh\ncat >> %q\nprintf '\\n' >> %q\nexit 0\n",
		logFile, logFile,
	))
	logRunner := testkit.NewPiExtensionRunner(t, logHook, env.SnapshotPath)
	lazySession := filepath.Join(env.Root, "2026-10-18T12-34-56-789Z_019d0000-0000-7000-8000-00000000f901.jsonl")
	freshCtx := testkit.PiContextSpec{
		Cwd:         env.Root,
		SessionID:   "019d0000-0000-7000-8000-00000000f901",
		SessionFile: lazySession,
	}
	freshRes := logRunner.Run(t, freshCtx, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "startup"}},
		{Event: "before_agent_start", Payload: map[string]any{"messageType": "user", "prompt": "hi"}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "create_file", FilePath: lazySession, FileContent: "{\"type\":\"session\",\"version\":3}\n"},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-ro", "input": map[string]any{"path": "a.rs"}}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "deploy_patch", "toolCallId": "tc-c", "input": map[string]any{"path": "a.rs"}}},
		{Event: "tool_result", Payload: map[string]any{"toolName": "deploy_patch", "toolCallId": "tc-c", "content": []map[string]any{{"type": "text", "text": "huge"}}}},
	})
	if len(freshRes.Steps) != 9 {
		t.Fatalf("expected 9 fresh-session steps, got %d", len(freshRes.Steps))
	}
	if string(freshRes.Steps[6].Result) != "null" {
		t.Fatalf("read-only tool `read` expected null (allowed without hook), got %s", string(freshRes.Steps[6].Result))
	}
	if !strings.Contains(string(freshRes.Steps[7].Result), `"block":true`) {
		t.Fatalf("custom tool `deploy_patch` expected fail-closed block when hook omits allow, got %s", string(freshRes.Steps[7].Result))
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
	if sessionStarts != 2 {
		t.Fatalf("expected 2 SessionStart calls (initial + 1 message_start confirmation), got %d:\n%s", sessionStarts, logged)
	}
	if strings.Contains(logged, `"tool_name":"read"`) {
		t.Fatalf("read-only tool `read` must NOT spawn evertrace-hook:\n%s", logged)
	}
	if postCustomLine == "" {
		t.Fatalf("missing lightweight PostToolUse refresh for deploy_patch:\n%s", logged)
	}
	if strings.Contains(postCustomLine, "huge") {
		t.Fatalf("lightweight PostToolUse refresh must not copy tool_response body:\n%s", postCustomLine)
	}

	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativeNodeJSPiExtensionEndToEndWithRealCompiledDaemon(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoDir := filepath.Join(env.Root, "pi-ws")
	gitRepo := testkit.InitGitRepo(t, repoDir)
	gitRepo.CommitFile(t, "main.go", []byte("package main\n"), "init")

	piRoot := testkit.NewPiFixtureRoot(t, env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{repoDir: testkit.BoolPtr(true)})

	daemonProc := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Env: []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir},
	})
	defer func() { _ = daemonProc.Stop(3 * time.Second) }()

	if _, err := wire.LoadRuntimeSnapshot(env.SnapshotPath); err != nil {
		t.Fatalf("daemon did not publish valid ETRUN001 v4 snapshot: %v", err)
	}

	sessionID := testkit.NewLowerUUIDv7(t)
	encodedDir := filepath.Join(piRoot.SessionsDir, testkit.EncodePiCwdDir(repoDir))
	testkit.Mkdir700(t, encodedDir)
	lazySession := filepath.Join(encodedDir, fmt.Sprintf("2026-12-25T15-00-00-000Z_%s.jsonl", sessionID))
	headerLine := fmt.Sprintf(
		`{"type":"session","version":3,"id":%q,"timestamp":"2026-12-25T15:00:00.000Z","cwd":%q}`+"\n"+
			`{"type":"message","id":"u1","timestamp":"2026-12-25T15:00:01.000Z","message":{"role":"user","content":"hello pi e2e","timestamp":1798210801000}}`+"\n",
		sessionID, repoDir,
	)

	runner := testkit.NewPiExtensionRunner(t, bins.Require(t, "evertrace-hook"), env.SnapshotPath)
	ctxSpec := testkit.PiContextSpec{
		Cwd:           repoDir,
		SessionID:     sessionID,
		SessionFile:   lazySession,
		ModelProvider: "anthropic",
		ModelID:       "claude-sonnet-4-5",
	}

	runRes := runner.Run(t, ctxSpec, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "startup"}},
		{Event: "before_agent_start", Payload: map[string]any{"messageType": "user", "prompt": "hello pi e2e"}},
		{Event: "create_file", FilePath: lazySession, FileContent: headerLine},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{
			"toolName":   wire.EvertraceToolName,
			"toolCallId": "pi-call-1",
			"input": map[string]any{
				"action":    "search",
				"workspace": "@active",
				"input":     "pi_e2e_probe",
				"refs":      []string{},
			},
		}},
		{Event: "agent_end", Payload: map[string]any{}},
	})
	if len(runRes.Steps) != 6 {
		t.Fatalf("expected 6 steps, got %d", len(runRes.Steps))
	}

	var mutated map[string]any
	if err := json.Unmarshal(runRes.Steps[4].MutatedInput, &mutated); err != nil {
		t.Fatalf("unmarshal mutated_input (%s): %v", string(runRes.Steps[4].MutatedInput), err)
	}
	boundWS, _ := mutated["workspace"].(string)
	if !strings.HasPrefix(boundWS, wire.BoundWorkspacePrefix) {
		t.Fatalf("expected Node Pi extension to rewrite workspace to @bound:v1:, got %q (mutated=%v)", boundWS, mutated)
	}

	mcpDrv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{
		Binary:     bins.Require(t, "evertrace-mcp"),
		ConfigPath: env.ConfigPath,
		Cwd:        repoDir,
		Env:        []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir},
	})
	if _, err := mcpDrv.Initialize("2025-11-25"); err != nil {
		t.Fatalf("mcp Initialize: %v", err)
	}
	callResp, err := mcpDrv.CallTool(2, model.McpToolInput{
		Action:    model.McpActionSearch,
		Workspace: boundWS,
		Input:     "pi_e2e_probe",
		Refs:      codec.NonNilSlice[string]{},
	})
	if err != nil || callResp.Error != nil {
		t.Fatalf("mcp tools/call with Node-rewritten @bound:v1: failed: resp=%+v err=%v", callResp, err)
	}
	var callResult struct {
		StructuredContent ipc.McpResultEnvelope `json:"structuredContent"`
		IsError           bool                  `json:"isError"`
	}
	if err := json.Unmarshal(callResp.Result, &callResult); err != nil {
		t.Fatalf("unmarshal call result: %v", err)
	}
	if callResult.IsError || (callResult.StructuredContent.Status != ipc.McpStatusOk && callResult.StructuredContent.Status != ipc.McpStatusNoMatch) {
		t.Fatalf("unexpected MCP search result for @bound:v1: token: %+v", callResult.StructuredContent)
	}
	if err := mcpDrv.Close(); err != nil {
		t.Fatalf("mcp Close: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	observedInSQLite := false
	for time.Now().Before(deadline) {
		conn, err := sqlite.OpenReadOnlyNoFollow(filepath.Join(env.StoreDir, "evertrace.sqlite"), 500)
		if err == nil {
			stmt, _, pErr := conn.Prepare(`SELECT COUNT(*) FROM sessions WHERE session_id = ?`)
			if pErr == nil {
				stmt.BindText(1, sessionID)
				if stmt.Step() && stmt.ColumnInt64(0) > 0 {
					observedInSQLite = true
				}
				_ = stmt.Close()
			}
			_ = conn.Close()
		}
		if observedInSQLite {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !observedInSQLite {
		t.Fatalf("expected real evertraced to record lazy Turn-1 Pi session %s in SQLite sessions table", sessionID)
	}

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 2,
		RecoveryGate:               wire.RecoveryGateActive,
		RecoveryAdapterManifestID:  "native-hook-v1-generation-2",
		RecoveryPreflightTimeoutMs: 500,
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
	bins := testkit.BuildBinaries(t)
	realHook := bins.Require(t, "evertrace-hook")
	env := testkit.NewEnv(t)

	ctxSpec := testkit.PiContextSpec{
		Cwd:       env.Root,
		SessionID: "sid-pi-mcp-deny",
	}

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
			Generation:                 1,
			RecoveryGate:               tc.gate,
			RecoveryAdapterManifestID:  tc.manifest,
			RecoveryPreflightTimeoutMs: 500,
			RecallCueGate:              wire.RecallCueGateDisabled,
		})
		res := realRunner.RunToolCall(t, ctxSpec, wire.EvertraceToolName, "tc-mcp-"+tc.name, map[string]any{
			"action":    "search",
			"workspace": "@active",
			"input":     strings.Repeat("Z", tc.padBytes),
			"refs":      []string{},
		})
		if !res.Blocked || !strings.Contains(res.Reason, "exceeded size limit") {
			t.Fatalf("%s: expected oversized MCP call to be blocked with size limit reason, got %+v", tc.name, res)
		}
		if gotWS, _ := res.MutatedInput["workspace"].(string); gotWS != "@active" {
			t.Fatalf("%s: denied MCP call must not mutate workspace, got %q", tc.name, gotWS)
		}
	}

	offlineRes := realRunner.RunToolCall(t, ctxSpec, wire.EvertraceToolName, "tc-mcp-offline", map[string]any{
		"action":    "search",
		"workspace": "@active",
		"input":     "needle",
		"refs":      []string{},
	})
	if offlineRes.Blocked {
		t.Fatalf("offline normal-sized MCP call unexpectedly blocked: %+v", offlineRes)
	}
	if gotWS, _ := offlineRes.MutatedInput["workspace"].(string); gotWS != "@active" {
		t.Fatalf("offline normal-sized MCP call mutated workspace: %q", gotWS)
	}

	stubsDir := filepath.Join(env.Root, "stubs")
	denyWithReason := testkit.WriteStubHookScript(t, stubsDir, "hook-mcp-deny-reason.sh",
		"#!/bin/sh\nprintf '%s' '"+
			`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",`+
			`"permissionDecisionReason":"Blocked by policy",`+
			`"updatedInput":{"workspace":"@bound:v1:01234567890123456789012345678901"}}}`+
			"'\nexit 0\n")
	denyNoReason := testkit.WriteStubHookScript(t, stubsDir, "hook-mcp-deny-default.sh",
		`#!/bin/sh
printf '%s' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}'
exit 0
`)
	allowRewrite := testkit.WriteStubHookScript(t, stubsDir, "hook-mcp-allow-rewrite.sh",
		"#!/bin/sh\nprintf '%s' '"+
			`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",`+
			`"updatedInput":{"workspace":"@bound:v1:01234567890123456789012345678901"}}}`+
			"'\nexit 0\n")
	missingHook := filepath.Join(stubsDir, "hook-missing.sh")

	denyRes := testkit.NewPiExtensionRunner(t, denyWithReason, env.SnapshotPath).RunToolCall(
		t, ctxSpec, wire.EvertraceToolName, "tc-mcp-deny-reason", map[string]any{
			"action": "search", "workspace": "@active", "input": "needle", "refs": []string{},
		},
	)
	if !denyRes.Blocked || denyRes.Reason != "Blocked by policy" {
		t.Fatalf("expected deny with custom reason, got %+v", denyRes)
	}
	if gotWS, _ := denyRes.MutatedInput["workspace"].(string); gotWS != "@active" {
		t.Fatalf("denied MCP call must not apply updatedInput.workspace, got %q", gotWS)
	}

	denyDefRes := testkit.NewPiExtensionRunner(t, denyNoReason, env.SnapshotPath).RunToolCall(
		t, ctxSpec, wire.EvertraceToolName, "tc-mcp-deny-default", map[string]any{
			"action": "search", "workspace": "@active", "input": "needle", "refs": []string{},
		},
	)
	if !denyDefRes.Blocked || denyDefRes.Reason == "" {
		t.Fatalf("expected deny with fallback reason, got %+v", denyDefRes)
	}

	missingOverRes := testkit.NewPiExtensionRunner(t, missingHook, env.SnapshotPath).RunToolCall(
		t, ctxSpec, wire.EvertraceToolName, "tc-mcp-missing-oversized", map[string]any{
			"action": "search", "workspace": "@active", "input": strings.Repeat("Q", wire.MaxCaptureHookInput+1024), "refs": []string{},
		},
	)
	if !missingOverRes.Blocked || !strings.Contains(missingOverRes.Reason, "exceeded size limit") {
		t.Fatalf("oversized MCP call with missing hook expected fail-closed block, got %+v", missingOverRes)
	}

	allowRes := testkit.NewPiExtensionRunner(t, allowRewrite, env.SnapshotPath).RunToolCall(
		t, ctxSpec, wire.EvertraceToolName, "tc-mcp-allow-rewrite", map[string]any{
			"action": "search", "workspace": "@active", "input": "needle", "refs": []string{},
		},
	)
	if allowRes.Blocked {
		t.Fatalf("allowed MCP call unexpectedly blocked: %+v", allowRes)
	}
	if gotWS, _ := allowRes.MutatedInput["workspace"].(string); gotWS != "@bound:v1:01234567890123456789012345678901" {
		t.Fatalf("expected allowed MCP call to rewrite workspace, got %q", gotWS)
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

	gitRepo := testkit.InitGitRepo(t, admittedRepo)
	gitRepo.CommitFile(t, "main.go", []byte("package main\n"), "init")
	testkit.WriteFile600(t, filepath.Join(admittedRepo, "main.go"), []byte("package main\n// dirty before write\n"))

	var gitStat syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(admittedRepo, ".git"), &gitStat); err != nil {
		t.Fatalf("lstat .git: %v", err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	nowUS := time.Now().UnixMicro()
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("store.OpenWriter: %v", err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       int64(gitStat.Dev),
			CommonDirIno:       int64(gitStat.Ino),
			CurrentPath:        admittedRepo,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID.String(),
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &admittedRepo,
			RecordedAtUS:     nowUS,
			PayloadJSON:      `{}`,
		})
	}); err != nil {
		_ = st.Close()
		t.Fatalf("admit worktree: %v", err)
	}
	_ = st.Close()

	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecoveryGate:               wire.RecoveryGateActive,
		RecoveryAdapterManifestID:  "pi_local_v1",
		RecoveryPreflightTimeoutMs: 5000,
		RecallCueGate:              wire.RecallCueGateDisabled,
	})

	piRoot := testkit.NewPiFixtureRoot(t, env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{admittedRepo: testkit.BoolPtr(true)})
	daemonProc := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Env: []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir},
	})
	defer func() { _ = daemonProc.Stop(3 * time.Second) }()

	snap, err := wire.LoadRuntimeSnapshot(env.SnapshotPath)
	if err != nil || snap.RecoveryGate != wire.RecoveryGateActive {
		t.Fatalf("expected daemon to keep RecoveryGateActive, got snap=%+v err=%v", snap, err)
	}

	countCompleteBundles := func() int {
		t.Helper()
		conn, err := sqlite.OpenReadOnlyNoFollow(filepath.Join(env.StoreDir, "evertrace.sqlite"), 500)
		if err != nil {
			t.Fatalf("open sqlite readonly: %v", err)
		}
		defer conn.Close()
		stmt, _, err := conn.Prepare(`SELECT COUNT(*) FROM recovery_bundles WHERE worktree_id = ? AND status = 'complete'`)
		if err != nil {
			t.Fatalf("prepare bundle count: %v", err)
		}
		defer stmt.Close()
		stmt.BindText(1, wtID.String())
		if !stmt.Step() {
			t.Fatalf("step bundle count: %v", stmt.Err())
		}
		return int(stmt.ColumnInt64(0))
	}

	if got := countCompleteBundles(); got != 0 {
		t.Fatalf("expected 0 initial recovery bundles, got %d", got)
	}

	runner := testkit.NewPiExtensionRunner(t, bins.Require(t, "evertrace-hook"), env.SnapshotPath)
	bigContent := strings.Repeat("W", 24*1024)
	admittedBigFile := filepath.Join(admittedRepo, "big.txt")

	fromOutsideCtx := testkit.PiContextSpec{Cwd: unadmittedDir, SessionID: "sid-pi-big-write"}
	writeRes := runner.RunToolCall(t, fromOutsideCtx, "write", "tc-write-24k", map[string]any{
		"path":    admittedBigFile,
		"content": bigContent,
	})
	if writeRes.Blocked {
		t.Fatalf("24 KiB write to admitted repo unexpectedly blocked: %+v", writeRes)
	}
	if gotContent, _ := writeRes.MutatedInput["content"].(string); len(gotContent) != len(bigContent) {
		t.Fatalf("24 KiB write input content altered: len=%d want=%d", len(gotContent), len(bigContent))
	}
	afterWriteBundles := countCompleteBundles()
	if afterWriteBundles < 1 {
		t.Fatalf("expected >= 1 complete recovery bundle captured for 24 KiB write, got %d", afterWriteBundles)
	}

	fromAdmittedCtx := testkit.PiContextSpec{Cwd: admittedRepo, SessionID: "sid-pi-big-write"}
	unadmittedRes := runner.RunToolCall(t, fromAdmittedCtx, "write", "tc-write-unadmitted-24k", map[string]any{
		"path":    filepath.Join(unadmittedDir, "big.txt"),
		"content": bigContent,
	})
	if unadmittedRes.Blocked {
		t.Fatalf("24 KiB write to unadmitted dir unexpectedly blocked: %+v", unadmittedRes)
	}
	if got := countCompleteBundles(); got != afterWriteBundles {
		t.Fatalf("write to unadmitted dir captured unexpected bundle on admitted repo: got=%d want=%d", got, afterWriteBundles)
	}

	for _, tc := range []struct {
		name     string
		toolName string
		input    map[string]any
	}{
		{
			name:     "edit_old_new_over_16k",
			toolName: "edit",
			input: map[string]any{
				"path":    filepath.Join(admittedRepo, "main.go"),
				"oldText": strings.Repeat("O", 20*1024),
				"newText": strings.Repeat("N", 20*1024),
			},
		},
		{
			name:     "write_file_Path_over_16k",
			toolName: "write_file",
			input: map[string]any{
				"Path":    filepath.Join(admittedRepo, "big2.txt"),
				"Content": bigContent,
			},
		},
		{
			name:     "edit_file_file_path_over_16k",
			toolName: "edit_file",
			input: map[string]any{
				"file_path": filepath.Join(admittedRepo, "main.go"),
				"new_str":   bigContent,
			},
		},
		{
			name:     "write_target_path_over_16k",
			toolName: "write",
			input: map[string]any{
				"target_path": filepath.Join(admittedRepo, "big3.txt"),
				"content":     bigContent,
			},
		},
	} {
		res := runner.RunToolCall(t, fromAdmittedCtx, tc.toolName, "tc-"+tc.name, tc.input)
		if res.Blocked {
			t.Fatalf("%s unexpectedly blocked: %+v", tc.name, res)
		}
	}

	for _, tc := range []struct {
		name     string
		toolName string
		input    map[string]any
	}{
		{
			name:     "write_missing_path_over_16k",
			toolName: "write",
			input:    map[string]any{"content": bigContent},
		},
		{
			name:     "write_empty_path_over_16k",
			toolName: "write",
			input:    map[string]any{"path": "", "content": bigContent},
		},
		{
			name:     "write_path_itself_over_16k",
			toolName: "write",
			input:    map[string]any{"path": "/" + strings.Repeat("p", 20*1024), "content": "small"},
		},
		{
			name:     "custom_tool_over_16k",
			toolName: "deploy_patch",
			input:    map[string]any{"path": admittedBigFile, "blob": bigContent},
		},
	} {
		res := runner.RunToolCall(t, fromAdmittedCtx, tc.toolName, "tc-"+tc.name, tc.input)
		if !res.Blocked || !strings.Contains(res.Reason, "missing or truncated tool input") {
			t.Fatalf("%s: expected fail-closed truncated block, got %+v", tc.name, res)
		}
	}

	hookBindAssertZeroSpoolAndCASFiles(t, env)
}

func TestHookNativePiExtensionPendingFreshForkAndRetryOnHookFailure(t *testing.T) {
	env := testkit.NewEnv(t)
	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:                 1,
		RecoveryGate:               wire.RecoveryGateDisabled,
		RecoveryPreflightTimeoutMs: 500,
		RecallCueGate:              wire.RecallCueGateDisabled,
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

	lazyLog := filepath.Join(env.Root, "fork-lazy.log")
	lazyCount := filepath.Join(env.Root, "fork-lazy.count")
	flakyConfirmHook := testkit.WriteStubHookScript(t, stubsDir, "hook-fork-flaky-confirm.sh", fmt.Sprintf(
		"#!/bin/sh\n"+
			"n=0\n"+
			"if [ -f %q ]; then n=$(cat %q); fi\n"+
			"n=$((n + 1))\n"+
			"printf '%%s' \"$n\" > %q\n"+
			"cat >> %q\n"+
			"printf '\\n' >> %q\n"+
			"if [ \"$n\" -eq 2 ]; then exit 1; fi\n"+
			"exit 0\n",
		lazyCount, lazyCount, lazyCount, lazyLog, lazyLog,
	))

	forkSessionID := "019d0000-0000-7000-8000-00000000f938"
	lazyForkFile := filepath.Join(env.Root, fmt.Sprintf("2026-12-26T00-00-00-000Z_%s.jsonl", forkSessionID))
	forkCtx := testkit.PiContextSpec{
		Cwd:         env.Root,
		SessionID:   forkSessionID,
		SessionFile: lazyForkFile,
	}

	lazyRunner := testkit.NewPiExtensionRunner(t, flakyConfirmHook, env.SnapshotPath)
	lazyRes := lazyRunner.Run(t, forkCtx, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "fork"}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "create_file", FilePath: lazyForkFile, FileContent: fmt.Sprintf(`{"type":"session","version":3,"id":%q}`+"\n", forkSessionID)},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-retry-1", "input": map[string]any{"path": "a.go"}}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-after-ok", "input": map[string]any{"path": "b.go"}}},
	})
	if len(lazyRes.Steps) != 7 {
		t.Fatalf("expected 7 steps, got %d", len(lazyRes.Steps))
	}
	if string(lazyRes.Steps[4].Result) != "null" || string(lazyRes.Steps[6].Result) != "null" {
		t.Fatalf("read tool_calls must remain unblocked: step4=%s step6=%s", lazyRes.Steps[4].Result, lazyRes.Steps[6].Result)
	}

	events := readLoggedEvents(lazyLog)
	if len(events) != 3 {
		t.Fatalf("expected 3 SessionStart calls (initial + failed confirm + retry confirm), got %d: %+v", len(events), events)
	}
	for i, ev := range events {
		if ev.HookEventName != "SessionStart" || ev.Source != "fork" || ev.SessionID != forkSessionID || ev.TranscriptPath != lazyForkFile {
			t.Fatalf("event[%d] mismatch: got %+v", i, ev)
		}
	}

	initFailLog := filepath.Join(env.Root, "fork-init-fail.log")
	initFailCount := filepath.Join(env.Root, "fork-init-fail.count")
	flakyInitHook := testkit.WriteStubHookScript(t, stubsDir, "hook-fork-flaky-init.sh", fmt.Sprintf(
		"#!/bin/sh\n"+
			"n=0\n"+
			"if [ -f %q ]; then n=$(cat %q); fi\n"+
			"n=$((n + 1))\n"+
			"printf '%%s' \"$n\" > %q\n"+
			"cat >> %q\n"+
			"printf '\\n' >> %q\n"+
			"if [ \"$n\" -eq 1 ]; then exit 1; fi\n"+
			"exit 0\n",
		initFailCount, initFailCount, initFailCount, initFailLog, initFailLog,
	))

	forkSessionID2 := "019d0000-0000-7000-8000-00000000f939"
	existingForkFile := filepath.Join(env.Root, fmt.Sprintf("2026-12-26T00-01-00-000Z_%s.jsonl", forkSessionID2))
	testkit.WriteFile600(t, existingForkFile, []byte(fmt.Sprintf(`{"type":"session","version":3,"id":%q}`+"\n", forkSessionID2)))

	initFailRunner := testkit.NewPiExtensionRunner(t, flakyInitHook, env.SnapshotPath)
	initFailRunner.Run(t, testkit.PiContextSpec{
		Cwd:         env.Root,
		SessionID:   forkSessionID2,
		SessionFile: existingForkFile,
	}, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "fork"}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "message_start", Payload: map[string]any{}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-done", "input": map[string]any{"path": "c.go"}}},
	})

	events2 := readLoggedEvents(initFailLog)
	if len(events2) != 2 {
		t.Fatalf("expected 2 SessionStart calls (failed initial + 1 retry), got %d: %+v", len(events2), events2)
	}
	for i, ev := range events2 {
		if ev.HookEventName != "SessionStart" || ev.Source != "fork" || ev.SessionID != forkSessionID2 {
			t.Fatalf("init-fail event[%d] mismatch: got %+v", i, ev)
		}
	}

	hookBindAssertZeroSpoolAndCASFiles(t, env)
}
