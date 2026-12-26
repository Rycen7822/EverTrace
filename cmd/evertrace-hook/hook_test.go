//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/pi"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

const (
	testConvID     = "1ef42da6-2578-4c43-856c-b2f85c301c23"
	testBoundToken = "@bound:v1:01234567890123456789012345678901"
	testManifestID = "native-hook-v1-generation-1"
)

var (
	hookBinOnce sync.Once
	hookBinDir  string
	hookBinPath string
	hookBinErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if hookBinDir != "" {
		_ = os.RemoveAll(hookBinDir)
	}
	os.Exit(code)
}

func compiledHookBinary(t *testing.T) string {
	t.Helper()
	hookBinOnce.Do(func() {
		dir, err := os.MkdirTemp("/tmp", "et-hook-bin-*")
		if err != nil {
			hookBinErr = err
			return
		}
		hookBinDir = dir
		bin := filepath.Join(dir, "evertrace-hook")
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, ".")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			hookBinErr = fmt.Errorf("build evertrace-hook: %v\n%s", err, out)
			return
		}
		hookBinPath = bin
	})
	if hookBinErr != nil {
		t.Fatalf("compile evertrace-hook: %v", hookBinErr)
	}
	return hookBinPath
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "et-h-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func buildTestSnapshot(
	t *testing.T,
	dataDir string,
	gen uint64,
	manifest string,
	recGate hostwire.RecoveryGateMode,
	cueGate hostwire.RecallCueGateMode,
	timeoutMs uint32,
) *hostwire.RuntimeSnapshot {
	t.Helper()
	if timeoutMs == 0 {
		timeoutMs = 1_000
	}
	recManifest := ""
	if recGate == hostwire.RecoveryGateActive {
		recManifest = manifest
	}
	cueManifest := ""
	if cueGate == hostwire.RecallCueGateActive {
		cueManifest = manifest
	}
	var cfgHash [32]byte
	for i := range cfgHash {
		cfgHash[i] = 7
	}
	snap, err := hostwire.ForDataDir(
		dataDir,
		gen,
		hostwire.SpoolLimits{
			HighWatermarkBytes: 1024 * 1024,
			LowWatermarkBytes:  512 * 1024,
			MaxMainFiles:       4,
			EmergencySlots:     2,
		},
		hostwire.RecoverySnapshotSettings{
			Gate:                       recGate,
			PreflightTimeoutMs:         timeoutMs,
			EffectiveConfigHash:        cfgHash,
			AdapterManifestID:          recManifest,
			ClassifierRevision:         1,
			MaxBundleBytes:             4 << 20,
			MaxUntrackedFileBytes:      1 << 20,
			MaxUntrackedTotalBytes:     2 << 20,
			RecallCueGate:              cueGate,
			RecallCueAdapterManifestID: cueManifest,
		},
	)
	if err != nil {
		t.Fatalf("ForDataDir: %v", err)
	}
	return snap
}

func makeTestRecallCue(sessionID, laneKey, manifest string, gen uint64, hashByte byte, expiresUS int64) hostwire.RecallCueSnapshot {
	var needHash hostwire.Digest32
	for i := range needHash {
		needHash[i] = hashByte
	}
	cue := hostwire.RecallCueSnapshot{
		SessionID:             sessionID,
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           laneKey,
		AdapterManifestID:     manifest,
		RuntimeGeneration:     gen,
		RecallNeedHash:        needHash,
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           expiresUS,
	}
	cue.Seal()
	return cue
}

func startMockHookDaemon(t *testing.T, dataDir string, handler ipc.CommandHandler) *ipc.LocalServer {
	t.Helper()
	srv, err := ipc.BindServer(dataDir, ipc.DefaultServerOptions("hook-test-daemon"))
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx, handler)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("mock daemon did not shut down in time")
		}
	})
	return srv
}

func invokeHookBinary(t *testing.T, snapPath string, stdinPayload []byte) (string, string) {
	t.Helper()
	bin := compiledHookBinary(t)
	cmd := exec.Command(bin, "--runtime-snapshot", snapPath)
	cmd.Stdin = bytes.NewReader(stdinPayload)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("evertrace-hook must always exit 0, got err=%v stderr=%s", err, errBuf.String())
	}
	return out.String(), errBuf.String()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func parseJSONObj(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("json.Unmarshal(%q): %v", raw, err)
	}
	return m
}

func assertNoSpoolCASKeysCreated(t *testing.T, dataDir string) {
	t.Helper()
	for _, sub := range []string{"spool", "cas", "keys"} {
		if _, err := os.Stat(filepath.Join(dataDir, sub)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s directory created on normal hook path (err=%v)", sub, err)
		}
	}
}

func TestHookVersionAndSilentInvalidArgs(t *testing.T) {
	bin := compiledHookBinary(t)

	// --version prints exact "evertrace-hook <Version>\n".
	cmd := exec.Command(bin, "--version")
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	want := "evertrace-hook " + buildinfo.Version + "\n"
	if out.String() != want || errBuf.Len() != 0 {
		t.Fatalf("--version stdout=%q stderr=%q want=%q", out.String(), errBuf.String(), want)
	}

	// Missing, unknown, or extra args must exit 0 silently with empty stdout & stderr.
	for _, args := range [][]string{
		{},
		{"--unknown"},
		{"--runtime-snapshot"},
		{"--runtime-snapshot", "/nonexistent", "--extra"},
	} {
		c := exec.Command(bin, args...)
		var o, e bytes.Buffer
		c.Stdout = &o
		c.Stderr = &e
		if err := c.Run(); err != nil {
			t.Fatalf("args=%v expected exit 0, got %v", args, err)
		}
		if o.Len() != 0 || e.Len() != 0 {
			t.Fatalf("args=%v expected silent output, got stdout=%q stderr=%q", args, o.String(), e.String())
		}
	}
}

func TestProbeRouteAndAdversarialDispatch(t *testing.T) {
	dataDir := shortTempDir(t)
	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 500)

	run := func(raw []byte, oversized bool) (error, string) {
		var buf bytes.Buffer
		err := dispatchTo(snap, raw, oversized, time.Now(), passthroughWriter{&buf})
		return err, buf.String()
	}

	// 1. \u0068ookEventName escaped key falls back safely to AGY parser.
	escapedAgy := `{"\u0068ookEventName":"PreToolUse","conversationId":"c1","cwd":"/tmp","stepIdx":1,"toolCall":{"id":"t1","name":"read_file","args":{}}}`
	if hostwire.ProbeHookPayloadRoute([]byte(escapedAgy)) != hostwire.RouteFallback {
		t.Fatal("escaped AGY key must probe as RouteFallback")
	}
	if err, out := run([]byte(escapedAgy), false); err != nil || out != `{"decision":"allow"}` {
		t.Fatalf("escaped AGY = (%v, %q)", err, out)
	}

	// 2. Nested hook_event_name inside unknown object must not route as native hook.
	nestedUnknown := []byte(`{"payload":{"hook_event_name":"PreToolUse","toolCall":{"id":"1"}}}`)
	if hostwire.ProbeHookPayloadRoute(nestedUnknown) != hostwire.RouteFallback {
		t.Fatal("nested unknown must probe as RouteFallback")
	}
	if err, _ := run(nestedUnknown, false); err == nil {
		t.Fatal("nested unknown must fail")
	}

	// 3. Nested hook_event_name inside AGY toolCall.args routes as AGY.
	nestedInAgy := `{"hookEventName":"PreToolUse","conversationId":"c1","cwd":"/tmp","stepIdx":1,"toolCall":{"id":"t1","name":"read_file","args":{"hook_event_name":"Stop"}}}`
	if hostwire.ProbeHookPayloadRoute([]byte(nestedInAgy)) != hostwire.RouteAgy {
		t.Fatal("nestedInAgy must probe as RouteAgy")
	}
	if err, out := run([]byte(nestedInAgy), false); err != nil || out != `{"decision":"allow"}` {
		t.Fatalf("nestedInAgy = (%v, %q)", err, out)
	}

	// 4. UTF-8 BOM fails closed, while leading/trailing ASCII whitespace routes cleanly.
	bomAgy := "\ufeff" + `{"hookEventName":"PreToolUse","conversationId":"c1","cwd":"/tmp","stepIdx":1,"toolCall":{"id":"t1","name":"read_file","args":{}}}`
	if err, _ := run([]byte(bomAgy), false); err == nil {
		t.Fatal("UTF-8 BOM AGY must fail closed")
	}
	wsStop := "  \n\t " + `{"hookEventName":"Stop","conversationId":"c1","cwd":"/tmp","executionNum":0}` + " \n"
	if err, out := run([]byte(wsStop), false); err != nil || out != `{"decision":""}` {
		t.Fatalf("whitespace Stop = (%v, %q)", err, out)
	}

	// 5. Conflicting AGY + native keys route to AGY cleanly.
	conflict := `{"hookEventName":"PreToolUse","hook_event_name":"Stop","conversationId":"c1","cwd":"/tmp","stepIdx":1,"toolCall":{"id":"t1","name":"read_file","args":{}}}`
	if hostwire.ProbeHookPayloadRoute([]byte(conflict)) != hostwire.RouteAgy {
		t.Fatal("conflict must route to AGY")
	}
	if err, out := run([]byte(conflict), false); err != nil || out != `{"decision":"allow"}` {
		t.Fatalf("conflict = (%v, %q)", err, out)
	}

	// 6. Oversized & non-object JSON.
	oversizedPre := fmt.Sprintf(`{"hookEventName":"PreToolUse","extra":%q}`, strings.Repeat("A", 4096))
	if err, out := run([]byte(oversizedPre), true); err != nil || out != `{"decision":"allow"}` {
		t.Fatalf("oversizedPre disabled = (%v, %q)", err, out)
	}
	if err, _ := run([]byte(`[1, 2, 3]`), false); err == nil {
		t.Fatal("array payload must fail")
	}
}

func TestCodexNativeHotPathsBindingRewriteAndFailOpen(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var (
		mu   sync.Mutex
		cmds []ipc.Command
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientHook {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "hook only")
			}
			mu.Lock()
			cmds = append(cmds, cmd)
			mu.Unlock()
			switch cmd.Kind {
			case ipc.CommandIssueMcpBinding:
				return ipc.Response{
					Kind: ipc.ResponseMcpBindingIssued,
					McpBindingIssued: &ipc.McpBindingIssuedResponse{
						BoundWorkspace: testBoundToken,
						ExpiresAtUS:    math.MaxInt64,
					},
				}, nil
			case ipc.CommandObserveSessionSource:
				return ipc.Response{
					Kind:                  ipc.ResponseSessionSourceObserved,
					SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: true},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	})

	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 500)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatalf("Publish snapshot: %v", err)
	}

	sid := "019d0000-0000-7000-8000-000000000099"
	tr := fmt.Sprintf("/tmp/sessions/--workspace-project--/2026-12-04T08-00-00-000Z_%s.jsonl", sid)

	// 1. Non-EverTrace Codex PreToolUse -> 0 IPC, empty stdout!
	nonEtPre := mustJSON(t, map[string]any{
		"host_kind": "codex", "cwd": "/workspace/project", "hook_event_name": "PreToolUse",
		"model": "gpt-5", "permission_mode": "default", "session_id": sid,
		"tool_input": map[string]any{"path": "/workspace/project/README.md"},
		"tool_name":  "read_file", "tool_use_id": "call-ro", "transcript_path": tr, "turn_id": "turn-1",
	})
	out, stderr := invokeHookBinary(t, snapPath, nonEtPre)
	if out != "" || stderr != "" {
		t.Fatalf("non-EverTrace PreToolUse expected silent output, got out=%q err=%q", out, stderr)
	}
	mu.Lock()
	if len(cmds) != 0 {
		t.Fatalf("non-EverTrace Codex PreToolUse MUST make 0 IPC calls, got %d", len(cmds))
	}
	mu.Unlock()

	// 2. Codex & Pi EverTrace MCP PreToolUse -> exact rewrite JSON!
	mcpCodex := fmt.Sprintf(
		`{"agent_id":"agent-native","cwd":"/workspace/project","hook_event_name":"PreToolUse","model":"gpt-5","permission_mode":"default","session_id":"session-native","tool_input":{"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},"tool_name":"%s","tool_use_id":"tool-native","transcript_path":null,"turn_id":"turn-native"}`,
		hostwire.EvertraceToolName,
	)
	out, stderr = invokeHookBinary(t, snapPath, []byte(mcpCodex))
	wantRewrite := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"action":"search","workspace":"@bound:v1:01234567890123456789012345678901","input":"needle","refs":["atom:a"]}}}`
	if out != wantRewrite || stderr != "" {
		t.Fatalf("MCP rewrite:\ngot:  %q\nwant: %q\nstderr=%q", out, wantRewrite, stderr)
	}

	// Non-matching tool & unknown field fail-open silently.
	for _, unchanged := range []string{
		strings.ReplaceAll(mcpCodex, hostwire.EvertraceToolName, "mcp__other__evertrace"),
		strings.Replace(mcpCodex, "{", `{"unknown":true,`, 1),
	} {
		o, e := invokeHookBinary(t, snapPath, []byte(unchanged))
		if o != "" || e != "" {
			t.Fatalf("expected fail-open silent for %s, got out=%q err=%q", unchanged, o, e)
		}
	}

	// 3. PostToolUse + Stop -> ObserveSessionSource, empty stdout.
	postRich := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": "/workspace/project", "hook_event_name": "PostToolUse",
		"model": "claude-sonnet-4-5", "permission_mode": "default", "session_id": sid,
		"tool_input": map[string]any{"command": "go test"}, "tool_response": map[string]any{"ok": true},
		"tool_name": "bash", "tool_use_id": "call_1/0", "transcript_path": tr, "turn_id": "turn-1",
	})
	if o, e := invokeHookBinary(t, snapPath, postRich); o != "" || e != "" {
		t.Fatalf("PostToolUse got out=%q err=%q", o, e)
	}
	stopPayload := mustJSON(t, map[string]any{
		"host_kind": "codex", "cwd": "/workspace/project", "hook_event_name": "Stop",
		"model": "gpt-5", "permission_mode": "default", "session_id": sid,
		"transcript_path": tr, "turn_id": "turn-1", "reason": "completed",
	})
	if o, e := invokeHookBinary(t, snapPath, stopPayload); o != "" || e != "" {
		t.Fatalf("Stop got out=%q err=%q", o, e)
	}

	// 4. Oversized (> 1 MiB) PostToolUse salvages session_id/transcript_path and calls ObserveSessionSource.
	oversizedPost := fmt.Sprintf(
		`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"PostToolUse","model":"claude","permission_mode":"default","session_id":%q,"transcript_path":%q,"turn_id":"turn-1","tool_use_id":"call-big","tool_name":"bash","tool_input":{"command":"cat"},"tool_response":{"output":"%s"}}`,
		sid, tr, strings.Repeat("X", hostwire.MaxCaptureHookInput+256),
	)
	if o, e := invokeHookBinary(t, snapPath, []byte(oversizedPost)); o != "" || e != "" {
		t.Fatalf("oversized PostToolUse got out=%q err=%q", o, e)
	}

	// 5. Oversized EverTrace MCP PreToolUse -> explicit deny.
	oversizedMCP := fmt.Sprintf(
		`{"host_kind":"codex","cwd":"/workspace/project","hook_event_name":"PreToolUse","session_id":%q,"tool_name":%q,"tool_input":{"input":"%s"}}`,
		sid, hostwire.EvertraceToolName, strings.Repeat("Z", hostwire.MaxCaptureHookInput+64),
	)
	o, e := invokeHookBinary(t, snapPath, []byte(oversizedMCP))
	if e != "" || !strings.Contains(o, `"permissionDecision":"deny"`) {
		t.Fatalf("oversized MCP expected deny, got out=%q err=%q", o, e)
	}

	mu.Lock()
	bindingCount, observeCount := 0, 0
	for _, c := range cmds {
		switch c.Kind {
		case ipc.CommandIssueMcpBinding:
			bindingCount++
		case ipc.CommandObserveSessionSource:
			observeCount++
		}
	}
	mu.Unlock()
	if bindingCount != 1 || observeCount != 3 {
		t.Fatalf("expected 1 IssueMcpBinding + 3 ObserveSessionSource, got binding=%d observe=%d", bindingCount, observeCount)
	}

	// Zero spool/CAS/DeviceKey I/O!
	assertNoSpoolCASKeysCreated(t, dataDir)

	// 6. Codex offline daemon -> 100% fail-open silent exit 0!
	offlineData := filepath.Join(shortTempDir(t), "data")
	if err := os.Mkdir(offlineData, 0o700); err != nil {
		t.Fatal(err)
	}
	offlineSnap := buildTestSnapshot(t, offlineData, 1, testManifestID, hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 500)
	offlineSnapPath := hostwire.SnapshotPath(offlineData)
	if err := offlineSnap.Publish(offlineSnapPath); err != nil {
		t.Fatal(err)
	}
	if o, e := invokeHookBinary(t, offlineSnapPath, []byte(mcpCodex)); o != "" || e != "" {
		t.Fatalf("offline Codex MCP must fail-open silently, got out=%q err=%q", o, e)
	}
	assertNoSpoolCASKeysCreated(t, offlineData)
}

func TestPiActiveRecoveryBarrierFailClosedAndNotAdmitted(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	worktree := filepath.Join(root, "repo")
	sub := filepath.Join(worktree, "sub")
	for _, d := range []string{dataDir, worktree, sub} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var (
		mu   sync.Mutex
		step int
	)
	srv := startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandRecoveryBarrier {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "expected recovery_barrier")
			}
			mu.Lock()
			cur := step
			step++
			mu.Unlock()

			switch cur {
			case 0, 4: // Complete -> allow
				bundleID := model.NewRecoveryBundleID()
				return ipc.Response{
					Kind: ipc.ResponseRecoveryTerminal,
					RecoveryTerminal: &ipc.RecoveryTerminalResponse{
						RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
						PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
						TerminalRevisionID:       model.NewRevisionID(),
						Status:                   ipc.RecoveryRequestComplete,
						RecoveryBundleID:         &bundleID,
						DurableTerminalProven:    true,
					},
				}, nil
			case 1: // Failed -> deny
				return ipc.Response{
					Kind: ipc.ResponseRecoveryTerminal,
					RecoveryTerminal: &ipc.RecoveryTerminalResponse{
						RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
						PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
						TerminalRevisionID:       model.NewRevisionID(),
						Status:                   ipc.RecoveryRequestFailed,
						DurableTerminalProven:    true,
					},
				}, nil
			case 2: // Untrusted -> NotAdmitted -> allow
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "untracked benign")
			case 3: // Internal error -> deny (NOT allow)
				return ipc.Response{}, model.NewError(model.ErrorInternal, "probe error")
			default:
				return ipc.Response{}, model.NewError(model.ErrorInternal, "unexpected step")
			}
		},
	})

	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 1_000)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	invokeBashAt := func(cwd, toolUseID, cmdStr string) string {
		payload := mustJSON(t, map[string]any{
			"host_kind": "pi", "cwd": cwd, "hook_event_name": "PreToolUse",
			"model": "claude-sonnet-4-5", "permission_mode": "default",
			"session_id": "pi-recovery-sess", "tool_input": map[string]any{"command": cmdStr},
			"tool_name": "bash", "tool_use_id": toolUseID, "transcript_path": nil, "turn_id": "turn-1",
		})
		o, e := invokeHookBinary(t, snapPath, payload)
		if e != "" {
			t.Fatalf("unexpected stderr: %q", e)
		}
		return o
	}

	// Read-only Pi tool -> instant explicit allow (0 IPC!).
	roPayload := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": worktree, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "pi-recovery-sess",
		"tool_input": map[string]any{"path": "a.go"}, "tool_name": "read",
		"tool_use_id": "call_ro", "transcript_path": nil, "turn_id": "turn-1",
	})
	if out, _ := invokeHookBinary(t, snapPath, roPayload); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("read-only tool = %q", out)
	}

	// Step 0: git reset --hard + Complete -> allow.
	if out := invokeBashAt(worktree, "call_1", "git reset --hard"); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("step 0 expected allow, got %q", out)
	}
	// Step 1: cd sub && git reset --hard + Failed -> deny.
	if out := invokeBashAt(worktree, "call_2", "cd sub && git reset --hard"); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("step 1 expected deny, got %q", out)
	}
	// Step 2: rm untracked.txt + NotAdmitted -> allow.
	if out := invokeBashAt(worktree, "call_2b", "rm untracked.txt"); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("step 2 NotAdmitted expected allow, got %q", out)
	}
	// Step 3: git reset --hard + Internal -> fail-closed deny!
	if out := invokeBashAt(worktree, "call_2c", "git reset --hard"); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("step 3 Internal expected deny, got %q", out)
	}
	// Step 4: non-read-only Pi custom tool + Complete -> allow.
	customPayload := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": worktree, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "pi-recovery-sess",
		"tool_input": map[string]any{"target": "a.go"}, "tool_name": "deploy_patch",
		"tool_use_id": "call_custom_1", "transcript_path": nil, "turn_id": "turn-1",
	})
	if out, _ := invokeHookBinary(t, snapPath, customPayload); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("step 4 custom tool expected allow, got %q", out)
	}

	// Close mock daemon so socket is offline -> verify fail-closed deny!
	_ = srv.Close()

	if out, _ := invokeHookBinary(t, snapPath, customPayload); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("offline custom tool expected deny, got %q", out)
	}

	// Truncated bash AND truncated custom tool -> explicit fail-closed deny!
	for _, toolName := range []string{"bash", "deploy_patch"} {
		truncPayload := mustJSON(t, map[string]any{
			"host_kind": "pi", "cwd": worktree, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "pi-recovery-sess",
			"tool_input": map[string]any{"_truncated": true}, "tool_name": toolName,
			"tool_use_id": "call_trunc_" + toolName, "transcript_path": nil, "turn_id": "turn-1",
		})
		if out, _ := invokeHookBinary(t, snapPath, truncPayload); !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Fatalf("truncated %s expected deny, got %q", toolName, out)
		}
	}

	// 70 KiB bash command (> 64 KiB classifier cap) -> explicit deny (command_too_large)!
	overCap := "echo " + strings.Repeat("x", 70_000) + " && git reset --hard"
	if out := invokeBashAt(worktree, "call_over", overCap); !strings.Contains(out, `"permissionDecision":"deny"`) ||
		!strings.Contains(out, "command_too_large") || !strings.Contains(out, "exceeds classifier budget") {
		t.Fatalf("over-64KiB bash expected command_too_large deny, got %q", out)
	}

	// Complex shells remain Unknown -> explicit allow without barrier RPC!
	for _, cmdStr := range []string{"rm -rf $VAR", "echo $VAR && git reset --hard", "cat a | rm tracked.txt"} {
		if out := invokeBashAt(worktree, "call_cx", cmdStr); !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Fatalf("complex shell %q expected allow, got %q", cmdStr, out)
		}
	}

	// Matched destructive commands (trailing pipe, parent-dir cd) offline -> explicit deny!
	for _, tc := range []struct {
		cwd, cmd string
	}{
		{worktree, "rm tracked.txt && cargo test"},
		{worktree, "git reset --hard && cargo test 2>&1 | tail -n 20"},
		{sub, fmt.Sprintf("cd %s && git reset --hard", worktree)},
	} {
		if out := invokeBashAt(tc.cwd, "call_off", tc.cmd); !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Fatalf("offline matched %q expected deny, got %q", tc.cmd, out)
		}
	}

	// Oversized Pi Active write -> deny; oversized Pi Active read -> allow; invalid oversized read -> fail-closed empty stdout.
	overPiWrite := fmt.Sprintf(
		`{"host_kind":"pi","cwd":%q,"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"write","tool_input":{"content":"%s"}}`,
		worktree, strings.Repeat("Z", hostwire.MaxCaptureHookInput+64),
	)
	if out, _ := invokeHookBinary(t, snapPath, []byte(overPiWrite)); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("oversized Pi write = %q", out)
	}
	overPiRead := fmt.Sprintf(
		`{"host_kind":"pi","cwd":%q,"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"read","tool_input":{"extra":"%s"}}`,
		worktree, strings.Repeat("Z", hostwire.MaxCaptureHookInput+64),
	)
	if out, _ := invokeHookBinary(t, snapPath, []byte(overPiRead)); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("oversized Pi read = %q", out)
	}

	// Timeout under Active mode -> fail-closed deny!
	slowRoot := shortTempDir(t)
	slowData := filepath.Join(slowRoot, "data")
	if err := os.Mkdir(slowData, 0o700); err != nil {
		t.Fatal(err)
	}
	slowUnblock := make(chan struct{})
	defer close(slowUnblock)
	slowSrv := startMockHookDaemon(t, slowData, ipc.Handlers{
		Handle: func(ctx context.Context, _ *ipc.ConnContext, _ model.RequestID, _ ipc.Command) (ipc.Response, error) {
			select {
			case <-slowUnblock:
			case <-ctx.Done():
			case <-time.After(500 * time.Millisecond):
			}
			return ipc.Response{}, model.NewError(model.ErrorInternal, "slow")
		},
	})
	slowSnap := buildTestSnapshot(t, slowData, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 120)
	slowSnapPath := hostwire.SnapshotPath(slowData)
	if err := slowSnap.Publish(slowSnapPath); err != nil {
		t.Fatal(err)
	}
	slowReset := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": worktree, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "pi-slow",
		"tool_input": map[string]any{"command": "git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_slow", "transcript_path": nil, "turn_id": "turn-1",
	})
	if out, _ := invokeHookBinary(t, slowSnapPath, slowReset); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("timeout under Active mode expected deny, got %q", out)
	}

	// Unreadable / permissive socket (0644) under Active mode -> fail-closed deny!
	if err := os.Chmod(slowSrv.SocketPath(), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, _ := invokeHookBinary(t, slowSnapPath, slowReset); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("permissive socket under Active mode expected deny, got %q", out)
	}
	_ = os.Chmod(slowSrv.SocketPath(), 0o600)

	assertNoSpoolCASKeysCreated(t, dataDir)
}

func TestAgyHooksBindingRecoveryRecallCueAndStop(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var (
		mu              sync.Mutex
		recorded        []ipc.Command
		barrierMode     = "complete"
		rejectedAttempt model.PresentationAttemptID
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			mu.Lock()
			recorded = append(recorded, cmd)
			mode := barrierMode
			rej := rejectedAttempt
			mu.Unlock()

			switch cmd.Kind {
			case ipc.CommandIssueMcpBinding:
				return ipc.Response{
					Kind: ipc.ResponseMcpBindingIssued,
					McpBindingIssued: &ipc.McpBindingIssuedResponse{
						BoundWorkspace: testBoundToken,
						ExpiresAtUS:    math.MaxInt64,
					},
				}, nil
			case ipc.CommandObserveSessionSource:
				return ipc.Response{
					Kind:                  ipc.ResponseSessionSourceObserved,
					SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: true},
				}, nil
			case ipc.CommandRecoveryBarrier:
				switch mode {
				case "complete":
					bid := model.NewRecoveryBundleID()
					return ipc.Response{
						Kind: ipc.ResponseRecoveryTerminal,
						RecoveryTerminal: &ipc.RecoveryTerminalResponse{
							RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
							PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
							TerminalRevisionID:       model.NewRevisionID(),
							Status:                   ipc.RecoveryRequestComplete,
							RecoveryBundleID:         &bid,
							DurableTerminalProven:    true,
						},
					}, nil
				case "failed":
					return ipc.Response{
						Kind: ipc.ResponseRecoveryTerminal,
						RecoveryTerminal: &ipc.RecoveryTerminalResponse{
							RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
							PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
							TerminalRevisionID:       model.NewRevisionID(),
							Status:                   ipc.RecoveryRequestFailed,
							DurableTerminalProven:    true,
						},
					}, nil
				case "not_admitted":
					return ipc.Response{}, model.NewError(model.ErrorUntrusted, "not admitted")
				default:
					return ipc.Response{}, model.NewError(model.ErrorStoreCorrupt, "corrupt")
				}
			case ipc.CommandRecallCue:
				if cmd.RecallCue.Action == ipc.RecallCueAuthorize {
					if rej != "" && cmd.RecallCue.Snapshot.PresentationAttemptID == rej {
						return ipc.Response{}, model.NewError(model.ErrorConflict, "already claimed")
					}
					return ipc.Response{
						Kind:      ipc.ResponseRecallCue,
						RecallCue: &ipc.RecallCueResponse{Status: ipc.RecallCueStatusAuthorized},
					}, nil
				}
				return ipc.Response{
					Kind:      ipc.ResponseRecallCue,
					RecallCue: &ipc.RecallCueResponse{Status: ipc.RecallCueStatusOutcomeAccepted},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	})

	snap := buildTestSnapshot(t, dataDir, 7, "native-hook-v1-generation-7", hostwire.RecoveryGateActive, hostwire.RecallCueGateActive, 1_000)
	earlierCue := makeTestRecallCue(testConvID, "lane:agy-2", "native-hook-v1-generation-7", 7, 10, math.MaxInt64-1)
	laterCue := makeTestRecallCue(testConvID, "lane:agy", "native-hook-v1-generation-7", 7, 9, math.MaxInt64)
	// Store cues sorted by (SessionID, ExecutionLaneID, PresentationAttemptID) as required by ETRUN001 v4.
	cues := []hostwire.RecallCueSnapshot{earlierCue, laterCue}
	if cues[0].ExecutionLaneID > cues[1].ExecutionLaneID {
		cues[0], cues[1] = cues[1], cues[0]
	}
	snap.RecallCues = cues
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatalf("Publish AGY snapshot: %v", err)
	}

	fullTx := fmt.Sprintf("/home/u/.gemini/antigravity/brain/%s/.system_generated/logs/transcript_full.jsonl", testConvID)
	canonTx := fmt.Sprintf("/home/u/.gemini/antigravity/brain/%s/.system_generated/logs/transcript.jsonl", testConvID)

	// 1. Lazy + Eager MCP binding rewrite with bound_cwd & transcript_full canonicalization.
	lazy := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": "/work/repo-a",
		"stepIdx": 2, "transcriptPath": fullTx,
		"toolCall": map[string]any{
			"id": "call_lazy", "name": "call_mcp_tool",
			"args": map[string]any{
				"ServerName": "evertrace_memory", "ToolName": "evertrace",
				"Arguments": map[string]any{"action": "search", "workspace": "@active", "input": "hello"},
			},
		},
	})
	lazyOut := parseJSONObj(t, func() string { o, _ := invokeHookBinary(t, snapPath, lazy); return o }())
	if lazyOut["decision"] != "allow" ||
		lazyOut["overwrite"].(map[string]any)["Arguments"].(map[string]any)["workspace"] != testBoundToken {
		t.Fatalf("lazy AGY rewrite = %#v", lazyOut)
	}

	eager := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": "/work/repo-b",
		"stepIdx": 3, "transcriptPath": fullTx,
		"toolCall": map[string]any{
			"id": "call_eager", "name": "mcp_evertrace_memory_evertrace",
			"args": map[string]any{
				"action": "search", "workspace": "@active", "input": "world", "toolSummary": "Search EverTrace",
			},
		},
	})
	eagerOutStr, _ := invokeHookBinary(t, snapPath, eager)
	if eagerOutStr != `{"decision":"allow","overwrite":{"workspace":"@bound:v1:01234567890123456789012345678901"}}` {
		t.Fatalf("eager AGY rewrite = %q", eagerOutStr)
	}

	// Verify IssueMcpBinding carried bound_cwd & canonical transcript.jsonl!
	mu.Lock()
	if len(recorded) != 2 ||
		recorded[0].IssueMcpBinding == nil ||
		*recorded[0].IssueMcpBinding.BoundCwd != "/work/repo-a" ||
		*recorded[0].IssueMcpBinding.TranscriptPath != canonTx ||
		*recorded[1].IssueMcpBinding.BoundCwd != "/work/repo-b" {
		t.Fatalf("unexpected AGY binding commands: %#v", recorded)
	}
	mu.Unlock()

	// 2. AGY Active recovery: read_file & safe git status -> allow (0 IPC); bad run_command / >64KiB -> deny; Complete / NotAdmitted -> allow; Failed / StoreCorrupt -> deny.
	agyPre := func(name string, args map[string]any) map[string]any {
		payload := mustJSON(t, map[string]any{
			"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": "/work/repo",
			"stepIdx": 4, "toolCall": map[string]any{"id": "c1", "name": name, "args": args},
		})
		o, e := invokeHookBinary(t, snapPath, payload)
		if e != "" {
			t.Fatalf("unexpected stderr: %q", e)
		}
		return parseJSONObj(t, o)
	}
	if out := agyPre("read_file", map[string]any{"Path": "/work/repo/a.go"}); out["decision"] != "allow" {
		t.Fatalf("read_file = %#v", out)
	}
	if out := agyPre("run_command", map[string]any{"CommandLine": "git status"}); out["decision"] != "allow" {
		t.Fatalf("safe git status = %#v", out)
	}
	if out := agyPre("run_command", map[string]any{}); out["decision"] != "deny" {
		t.Fatalf("missing CommandLine = %#v", out)
	}
	if out := agyPre("run_command", map[string]any{"CommandLine": "echo " + strings.Repeat("a", 70_000)}); out["decision"] != "deny" ||
		!strings.Contains(out["reason"].(string), "command_too_large") {
		t.Fatalf(">64KiB CommandLine = %#v", out)
	}
	if out := agyPre("run_command", map[string]any{"CommandLine": "git reset --hard HEAD~1"}); out["decision"] != "allow" {
		t.Fatalf("git reset Complete = %#v", out)
	}
	if out := agyPre("edit_file", map[string]any{"Path": "/work/repo/src/lib.go"}); out["decision"] != "allow" {
		t.Fatalf("edit_file Complete = %#v", out)
	}

	mu.Lock()
	barrierMode = "not_admitted"
	mu.Unlock()
	if out := agyPre("run_command", map[string]any{"CommandLine": "git reset --hard"}); out["decision"] != "allow" {
		t.Fatalf("NotAdmitted = %#v", out)
	}

	mu.Lock()
	barrierMode = "failed"
	mu.Unlock()
	if out := agyPre("run_command", map[string]any{"CommandLine": "git reset --hard"}); out["decision"] != "deny" {
		t.Fatalf("Failed = %#v", out)
	}

	mu.Lock()
	barrierMode = "corrupt"
	mu.Unlock()
	if out := agyPre("run_command", map[string]any{"CommandLine": "git reset --hard"}); out["decision"] != "deny" {
		t.Fatalf("StoreCorrupt = %#v", out)
	}

	// 3. AGY PreInvocation(0) cue conflict retry -> emits 2nd cue! PreInvocation(1) -> {}!
	rejID, _ := model.ParsePresentationAttemptID(earlierCue.PresentationAttemptID)
	mu.Lock()
	rejectedAttempt = rejID
	mu.Unlock()
	preInv0 := mustJSON(t, map[string]any{
		"hookEventName": "PreInvocation", "conversationId": testConvID, "cwd": "/work/repo",
		"transcriptPath": fullTx, "invocationNum": 0, "initialNumSteps": 1,
	})
	o, _ := invokeHookBinary(t, snapPath, preInv0)
	if !strings.Contains(o, `"injectSteps"`) || !strings.Contains(o, hostwire.RecallCueMessage) {
		t.Fatalf("PreInvocation(0) recall cue = %q", o)
	}
	preInv1 := mustJSON(t, map[string]any{
		"hookEventName": "PreInvocation", "conversationId": testConvID, "cwd": "/work/repo",
		"transcriptPath": fullTx, "invocationNum": 1, "initialNumSteps": 2,
	})
	if o, _ := invokeHookBinary(t, snapPath, preInv1); o != "{}" {
		t.Fatalf("PreInvocation(1) = %q, want {}", o)
	}

	// 4. AGY SessionStart (rootConversationId child flag), PostToolUse, PostInvocation, Stop -> exact {"decision":""}!
	childID := "0eeec7e3-7e58-4cd5-aaac-1a656aafcd4e"
	childTx := fmt.Sprintf("/home/u/.gemini/antigravity/brain/%s/.system_generated/logs/transcript.jsonl", childID)
	ssChild := mustJSON(t, map[string]any{
		"hookEventName": "SessionStart", "conversationId": childID, "rootConversationId": testConvID,
		"cwd": "/work/repo", "transcriptPath": childTx,
	})
	if o, _ := invokeHookBinary(t, snapPath, ssChild); o != "{}" {
		t.Fatalf("SessionStart = %q, want {}", o)
	}
	stopAgy := mustJSON(t, map[string]any{
		"hookEventName": "Stop", "conversationId": testConvID, "cwd": "/work/repo",
		"transcriptPath": fullTx, "executionNum": 0, "terminationReason": "NO_TOOL_CALL", "fullyIdle": true,
	})
	if o, _ := invokeHookBinary(t, snapPath, stopAgy); o != `{"decision":""}` {
		t.Fatalf("AGY Stop = %q, want {\"decision\":\"\"}", o)
	}

	// 5. AGY offline @active MCP MUST deny; offline explicit path_hint MUST allow!
	offData := filepath.Join(shortTempDir(t), "data")
	if err := os.Mkdir(offData, 0o700); err != nil {
		t.Fatal(err)
	}
	offSnap := buildTestSnapshot(t, offData, 7, "native-hook-v1-generation-7", hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 500)
	offPath := hostwire.SnapshotPath(offData)
	if err := offSnap.Publish(offPath); err != nil {
		t.Fatal(err)
	}
	offActive := parseJSONObj(t, func() string { o, _ := invokeHookBinary(t, offPath, lazy); return o }())
	if offActive["decision"] != "deny" || !strings.Contains(offActive["reason"].(string), "@active") {
		t.Fatalf("offline AGY @active = %#v", offActive)
	}
	explicitWS := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": "/work/repo-a",
		"stepIdx": 2,
		"toolCall": map[string]any{
			"id": "call_lazy", "name": "call_mcp_tool",
			"args": map[string]any{
				"ServerName": "evertrace_memory", "ToolName": "evertrace",
				"Arguments": map[string]any{"action": "search", "workspace": "path_hint:/work/repo-a", "input": "hello"},
			},
		},
	})
	if o, _ := invokeHookBinary(t, offPath, explicitWS); o != `{"decision":"allow"}` {
		t.Fatalf("offline AGY explicit workspace = %q", o)
	}

	// 6. AGY invalid/oversized fallback preserves Stop {"decision":""} and Active PreToolUse deny.
	invalidStop := mustJSON(t, map[string]any{
		"hookEventName": "Stop", "conversationId": testConvID, "cwd": "relative/not-abs",
	})
	if o, _ := invokeHookBinary(t, snapPath, invalidStop); o != `{"decision":""}` {
		t.Fatalf("invalid AGY Stop = %q, want {\"decision\":\"\"}", o)
	}
	invalidPre := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": "relative/not-abs",
		"toolCall": map[string]any{"id": "c1", "name": "write_file", "args": map[string]any{}},
	})
	if out := parseJSONObj(t, func() string { o, _ := invokeHookBinary(t, snapPath, invalidPre); return o }()); out["decision"] != "deny" {
		t.Fatalf("invalid AGY Active PreToolUse = %#v", out)
	}

	assertNoSpoolCASKeysCreated(t, dataDir)
}

func TestRealNodeJSPiExtensionWithCompiledGoHookBinary(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available in PATH")
	}

	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	activeSnap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 1_000)
	disabledSnap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 1_000)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := activeSnap.Publish(snapPath); err != nil {
		t.Fatalf("Publish active snapshot: %v", err)
	}

	goHookBin := compiledHookBinary(t)
	renderedExt, err := pi.RenderManagedExtension(goHookBin, snapPath)
	if err != nil {
		t.Fatalf("RenderManagedExtension: %v", err)
	}
	extFile := filepath.Join(root, "ext.ts")
	if err := os.WriteFile(extFile, renderedExt, 0o600); err != nil {
		t.Fatal(err)
	}

	// Phase 1 (Daemon OFFLINE): verify 40k-backslash (<=256KiB), >256KiB transport, and >64KiB classifier cap!
	bsDriver := fmt.Sprintf(`
import ext from %q;
const handlers: Record<string, any> = {};
ext({ on(ev, fn) { handlers[ev] = fn; } });
const ctx = { cwd: %q, sessionManager: { getSessionId: () => 'sid-bs', getSessionFile: () => undefined } };
const escapedCmd = "git reset --hard && printf '" + "\\".repeat(40000) + "'";
const r1 = handlers.tool_call({ toolName: 'bash', toolCallId: 'tc-bs', input: { command: escapedCmd } }, ctx);
const hugeCmd = "echo " + "a".repeat(270000);
const r2 = handlers.tool_call({ toolName: 'bash', toolCallId: 'tc-huge', input: { command: hugeCmd } }, ctx);
const overClassifierCmd = "echo " + "x".repeat(70000) + " && git reset --hard";
const r3 = handlers.tool_call({ toolName: 'bash', toolCallId: 'tc-over', input: { command: overClassifierCmd } }, ctx);
const rRead = handlers.tool_call({ toolName: 'read', toolCallId: 'tc-ro', input: { path: 'a.go' } }, ctx);
process.stdout.write(JSON.stringify({ r1: r1 ?? null, r2: r2 ?? null, r3: r3 ?? null, rRead: rRead ?? null }));
`, extFile, root)

	bsDriverFile := filepath.Join(root, "driver-bs.mts")
	if err := os.WriteFile(bsDriverFile, []byte(bsDriver), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", bsDriverFile)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node backslash driver failed: %v\n%s", err, outBytes)
	}
	outText := string(outBytes)
	if !strings.Contains(outText, `"r1":{"block":true`) ||
		!strings.Contains(outText, `"r2":{"block":true`) ||
		!strings.Contains(outText, "exceeds preflight size limit") ||
		!strings.Contains(outText, `"r3":{"block":true`) ||
		!strings.Contains(outText, "exceeds classifier budget") ||
		!strings.Contains(outText, "command_too_large") ||
		!strings.Contains(outText, `"rRead":null`) {
		t.Fatalf("Active mode Node.js + Go evertrace-hook assertions failed, got: %s", outText)
	}

	// Disabled snapshot MUST NOT block any of r1/r2/r3.
	if err := disabledSnap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}
	disOut, err := exec.Command("node", bsDriverFile).CombinedOutput()
	if err != nil {
		t.Fatalf("node disabled driver failed: %v\n%s", err, disOut)
	}
	if string(disOut) != `{"r1":null,"r2":null,"r3":null,"rRead":null}` {
		t.Fatalf("Disabled mode must allow all, got: %s", disOut)
	}

	// Phase 2 (Live mock UDS daemon + Active snapshot):
	// Verify Turn-1 pendingFresh -> confirmFresh, MCP @bound:v1: in-place rewrite, and Active git reset Complete -> allow!
	if err := activeSnap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}
	var (
		mu       sync.Mutex
		seenCmds []ipc.CommandKind
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			mu.Lock()
			seenCmds = append(seenCmds, cmd.Kind)
			mu.Unlock()
			switch cmd.Kind {
			case ipc.CommandObserveSessionSource:
				return ipc.Response{
					Kind:                  ipc.ResponseSessionSourceObserved,
					SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: true},
				}, nil
			case ipc.CommandIssueMcpBinding:
				return ipc.Response{
					Kind: ipc.ResponseMcpBindingIssued,
					McpBindingIssued: &ipc.McpBindingIssuedResponse{
						BoundWorkspace: testBoundToken,
						ExpiresAtUS:    math.MaxInt64,
					},
				}, nil
			case ipc.CommandRecoveryBarrier:
				bid := model.NewRecoveryBundleID()
				return ipc.Response{
					Kind: ipc.ResponseRecoveryTerminal,
					RecoveryTerminal: &ipc.RecoveryTerminalResponse{
						RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
						PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
						TerminalRevisionID:       model.NewRevisionID(),
						Status:                   ipc.RecoveryRequestComplete,
						RecoveryBundleID:         &bid,
						DurableTerminalProven:    true,
					},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	})

	lazySession := filepath.Join(root, "2026-10-18T12-34-56-789Z_019d0000-0000-7000-8000-00000000f901.jsonl")
	liveDriver := fmt.Sprintf(`
import { writeFileSync } from 'node:fs';
import ext from %q;
const handlers: Record<string, any> = {};
ext({ on(ev, fn) { handlers[ev] = fn; } });
const ctx = { cwd: %q, sessionManager: { getSessionId: () => '019d0000-0000-7000-8000-00000000f901', getSessionFile: () => %q } };
handlers.session_start({ reason: 'startup' }, ctx);
const prePrompt = handlers.before_agent_start({ messageType: 'user', prompt: 'hi' }, ctx);
handlers.message_start({}, ctx);
writeFileSync(%q, '{"type":"session","version":3}\n');
handlers.message_start({}, ctx);
handlers.message_start({}, ctx);
const mcpInput: Record<string, unknown> = { action: 'search', workspace: '@active', input: 'needle', refs: [] };
handlers.tool_call({ toolName: 'mcp__evertrace__evertrace', toolCallId: 'tc-mcp/0', input: mcpInput }, ctx);
const resetRes = handlers.tool_call({ toolName: 'bash', toolCallId: 'tc-reset', input: { command: 'git reset --hard' } }, ctx);
handlers.tool_result({ toolName: 'bash', toolCallId: 'tc-reset', content: [{ type: 'text', text: 'ok' }] }, ctx);
handlers.agent_end({}, ctx);
process.stdout.write(JSON.stringify({ prePrompt: prePrompt ?? null, boundWs: mcpInput.workspace, resetRes: resetRes ?? null }));
`, extFile, root, lazySession, lazySession)

	liveDriverFile := filepath.Join(root, "driver-live.mts")
	if err := os.WriteFile(liveDriverFile, []byte(liveDriver), 0o600); err != nil {
		t.Fatal(err)
	}
	liveOut, err := exec.Command("node", liveDriverFile).CombinedOutput()
	if err != nil {
		t.Fatalf("node live driver failed: %v\n%s", err, liveOut)
	}
	liveParsed := parseJSONObj(t, string(liveOut))
	if liveParsed["prePrompt"] != nil {
		t.Fatalf("D4 violation: before_agent_start must return undefined, got %#v", liveParsed["prePrompt"])
	}
	if liveParsed["boundWs"] != testBoundToken {
		t.Fatalf("expected MCP workspace rewritten to %q, got %#v", testBoundToken, liveParsed["boundWs"])
	}
	if liveParsed["resetRes"] != nil {
		t.Fatalf("expected git reset Complete to allow (null), got %#v", liveParsed["resetRes"])
	}

	mu.Lock()
	defer mu.Unlock()
	obsCnt, bindCnt, recCnt := 0, 0, 0
	for _, k := range seenCmds {
		switch k {
		case ipc.CommandObserveSessionSource:
			obsCnt++
		case ipc.CommandIssueMcpBinding:
			bindCnt++
		case ipc.CommandRecoveryBarrier:
			recCnt++
		}
	}
	// SessionStart(initial) + UserPromptSubmit + SessionStart(confirmFresh) + PostToolUse + Stop = 5 observations,
	// 1 IssueMcpBinding, 1 RecoveryBarrier.
	if obsCnt != 5 || bindCnt != 1 || recCnt != 1 {
		t.Fatalf("unexpected live UDS calls: observe=%d bind=%d recovery=%d (all=%v)", obsCnt, bindCnt, recCnt, seenCmds)
	}
	assertNoSpoolCASKeysCreated(t, dataDir)
}

type probeWriter struct {
	firstWrite int
	failFlush  bool
	calls      int
}

func (p *probeWriter) Write(b []byte) (int, error) {
	p.calls++
	if p.calls == 1 {
		n := p.firstWrite
		if n > len(b) {
			n = len(b)
		}
		if n == 0 {
			return 0, io.ErrShortWrite
		}
		return n, nil
	}
	return 0, errors.New("probe")
}

func (p *probeWriter) Flush() error {
	if p.failFlush {
		return errors.New("flush err")
	}
	return nil
}

func TestCodexRecallCueEmitStatesAndLiveSession(t *testing.T) {
	cueBytes, err := hostwire.RenderRecallCueContext()
	if err != nil {
		t.Fatal(err)
	}
	wantCue := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"EverTrace recall is due. Call evertrace with action=search and input=@due before continuing."}}`
	if string(cueBytes) != wantCue {
		t.Fatalf("RenderRecallCueContext = %q, want %q", cueBytes, wantCue)
	}

	// Verify emitRecallBytes state mapping.
	if st := emitRecallBytes(&probeWriter{firstWrite: 0}, cueBytes); st != ipc.PresentationFailedPreEmit {
		t.Fatalf("0-byte write = %s, want failed_pre_emit", st)
	}
	if st := emitRecallBytes(&probeWriter{firstWrite: 1}, cueBytes); st != ipc.PresentationPresentationUnknown {
		t.Fatalf("partial write = %s, want presentation_unknown", st)
	}
	if st := emitRecallBytes(&probeWriter{firstWrite: len(cueBytes), failFlush: true}, cueBytes); st != ipc.PresentationPresentationUnknown {
		t.Fatalf("flush failure = %s, want presentation_unknown", st)
	}

	// Verify live 2-phase RecallCueSession over UDS for Codex v5 capture input.
	dataDir := filepath.Join(shortTempDir(t), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var (
		mu       sync.Mutex
		outcomes []ipc.PresentationAttemptState
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandRecallCue {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			if cmd.RecallCue.Action == ipc.RecallCueAuthorize {
				return ipc.Response{
					Kind:      ipc.ResponseRecallCue,
					RecallCue: &ipc.RecallCueResponse{Status: ipc.RecallCueStatusAuthorized},
				}, nil
			}
			mu.Lock()
			outcomes = append(outcomes, cmd.RecallCue.Outcome)
			mu.Unlock()
			return ipc.Response{
				Kind:      ipc.ResponseRecallCue,
				RecallCue: &ipc.RecallCueResponse{Status: ipc.RecallCueStatusOutcomeAccepted},
			}, nil
		},
	})

	snap := buildTestSnapshot(t, dataDir, 3, "manifest:a", hostwire.RecoveryGateDisabled, hostwire.RecallCueGateActive, 500)
	snap.RecallCues = []hostwire.RecallCueSnapshot{
		makeTestRecallCue("session:a", "lane:a", "manifest:a", 3, 8, math.MaxInt64),
	}
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	v5Payload := mustJSON(t, map[string]any{
		"input_version": 5, "source_kind": "codex_hook", "adapter_manifest_ref": "manifest:a",
		"session_id": "session:a", "event_kind": "pre_tool_use",
		"lifecycle": map[string]any{"host_lane_key": "lane:a"},
		"payload":   "{}",
	})
	out, stderr := invokeHookBinary(t, snapPath, v5Payload)
	if out != wantCue || stderr != "" {
		t.Fatalf("Codex recall cue out=%q err=%q", out, stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(outcomes) != 1 || outcomes[0] != ipc.PresentationEmitted {
		t.Fatalf("recall outcomes = %v, want [emitted]", outcomes)
	}
}

type zeroAllocRepeatReader struct {
	b         byte
	remaining int64
	readTotal int64
}

func (r *zeroAllocRepeatReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = r.b
	}
	r.remaining -= int64(n)
	r.readTotal += int64(n)
	return n, nil
}

func TestOversizedPreToolUseKeyOrderAndBoundedMemory(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		observed []ipc.ObserveSessionSourceCommand
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandObserveSessionSource || cmd.ObserveSessionSource == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			mu.Lock()
			observed = append(observed, *cmd.ObserveSessionSource)
			mu.Unlock()
			return ipc.Response{
				Kind:                  ipc.ResponseSessionSourceObserved,
				SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: true},
			}, nil
		},
	})

	disabledSnap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 500)
	disabledSnapPath := hostwire.SnapshotPath(dataDir)
	if err := disabledSnap.Publish(disabledSnapPath); err != nil {
		t.Fatal(err)
	}

	activeDir := filepath.Join(shortTempDir(t), "active-data")
	if err := os.Mkdir(activeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	activeSnap := buildTestSnapshot(t, activeDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 500)
	activeSnapPath := hostwire.SnapshotPath(activeDir)
	if err := activeSnap.Publish(activeSnapPath); err != nil {
		t.Fatal(err)
	}

	sid := "019d0000-0000-7000-8000-000000000199"
	tr := fmt.Sprintf("/tmp/sessions/--workspace-project--/2026-12-04T08-00-00-000Z_%s.jsonl", sid)
	bigPad := strings.Repeat("Z", hostwire.MaxCaptureHookInput+256)

	// 1. Alphabetical JSON (tool_input BEFORE tool_name) targeting mcp__evertrace__evertrace -> MUST deny.
	alphaMCP := mustJSON(t, map[string]any{
		"cwd":             "/workspace/project",
		"hook_event_name": "PreToolUse",
		"model":           "gpt-5",
		"permission_mode": "default",
		"session_id":      sid,
		"tool_input": map[string]any{
			"action":    "add",
			"workspace": "@active",
			"input":     bigPad,
			"tool_name": "read_file", // nested distractor must be ignored
		},
		"tool_name":       hostwire.EvertraceToolName,
		"tool_use_id":     "call-alpha-mcp",
		"transcript_path": tr,
		"turn_id":         "turn-1",
	})
	if bytes.Index(alphaMCP, []byte(`"tool_input"`)) > bytes.Index(alphaMCP, []byte(`"tool_name":"mcp__evertrace__evertrace"`)) {
		t.Fatal("test fixture must place tool_input before tool_name")
	}
	out, stderr := invokeHookBinary(t, disabledSnapPath, alphaMCP)
	if stderr != "" || !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, denyReasonOversizedMCP) {
		t.Fatalf("alphabetical oversized Codex MCP must deny, got out=%q err=%q", out, stderr)
	}

	// Also verify NativeToolUse struct marshaling directly (matches BUG-003 exact shape).
	structMCP := mustJSON(t, hostwire.NativeToolUse{
		Cwd:            "/workspace/project",
		HookEventName:  hostwire.EventPreToolUse,
		Model:          "gpt-5",
		PermissionMode: hostwire.PermissionDefault,
		SessionID:      sid,
		ToolInput:      json.RawMessage(fmt.Sprintf(`{"action":"search","workspace":"@active","input":%q}`, bigPad)),
		ToolName:       hostwire.EvertraceToolName,
		ToolUseID:      "call-struct-mcp",
		TranscriptPath: &tr,
		TurnID:         "turn-1",
	})
	out, stderr = invokeHookBinary(t, disabledSnapPath, structMCP)
	if stderr != "" || !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, denyReasonOversizedMCP) {
		t.Fatalf("struct-marshaled oversized Codex MCP must deny, got out=%q err=%q", out, stderr)
	}

	// 2. Reverse order (tool_input FIRST, before cwd/hook_event_name/session_id/tool_name) -> MUST deny MCP and allow non-ET.
	revMCP := fmt.Sprintf(
		`{"tool_input":{"action":"add","workspace":"@active","input":%q},`+
			`"tool_name":%q,"hook_event_name":"PreToolUse","cwd":"/workspace/project","session_id":%q}`,
		bigPad, hostwire.EvertraceToolName, sid,
	)
	if o, e := invokeHookBinary(t, disabledSnapPath, []byte(revMCP)); e != "" || !strings.Contains(o, `"permissionDecision":"deny"`) {
		t.Fatalf("reverse-order oversized Codex MCP must deny, got out=%q err=%q", o, e)
	}

	// 3. Alphabetical oversized Codex non-EverTrace PreToolUse -> fast-exit allow (empty stdout).
	alphaNonET := mustJSON(t, map[string]any{
		"cwd":             "/workspace/project",
		"hook_event_name": "PreToolUse",
		"model":           "gpt-5",
		"permission_mode": "default",
		"session_id":      sid,
		"tool_input":      map[string]any{"content": bigPad},
		"tool_name":       "write_file",
		"tool_use_id":     "call-alpha-write",
		"transcript_path": tr,
		"turn_id":         "turn-1",
	})
	if o, e := invokeHookBinary(t, disabledSnapPath, alphaNonET); o != "" || e != "" {
		t.Fatalf("alphabetical oversized non-EverTrace Codex PreToolUse expected silent allow, got out=%q err=%q", o, e)
	}

	// 4. Alphabetical oversized Pi PreToolUse (Active and Disabled gates).
	alphaPiMCP := mustJSON(t, map[string]any{
		"cwd": "/workspace/project", "hook_event_name": "PreToolUse", "host_kind": "pi",
		"session_id": sid, "tool_input": map[string]any{"input": bigPad}, "tool_name": hostwire.EvertraceToolName,
	})
	if o, e := invokeHookBinary(t, disabledSnapPath, alphaPiMCP); e != "" || !strings.Contains(o, `"permissionDecision":"deny"`) {
		t.Fatalf("alphabetical oversized Pi Disabled MCP must deny, got out=%q err=%q", o, e)
	}
	if o, e := invokeHookBinary(t, activeSnapPath, alphaPiMCP); e != "" ||
		!strings.Contains(o, `"permissionDecision":"deny"`) || !strings.Contains(o, denyReasonOversizedMCP) {
		t.Fatalf("alphabetical oversized Pi Active MCP must deny, got out=%q err=%q", o, e)
	}
	alphaPiRead := mustJSON(t, map[string]any{
		"cwd": "/workspace/project", "hook_event_name": "PreToolUse", "host_kind": "pi",
		"session_id": sid, "tool_input": map[string]any{"extra": bigPad}, "tool_name": "read",
	})
	if o, e := invokeHookBinary(t, activeSnapPath, alphaPiRead); e != "" || !strings.Contains(o, `"permissionDecision":"allow"`) {
		t.Fatalf("alphabetical oversized Pi Active read must allow, got out=%q err=%q", o, e)
	}
	alphaPiWrite := mustJSON(t, map[string]any{
		"cwd": "/workspace/project", "hook_event_name": "PreToolUse", "host_kind": "pi",
		"session_id": sid, "tool_input": map[string]any{"content": bigPad}, "tool_name": "write",
	})
	if o, e := invokeHookBinary(t, activeSnapPath, alphaPiWrite); e != "" ||
		!strings.Contains(o, `"permissionDecision":"deny"`) || !strings.Contains(o, denyReasonOversizedPi) {
		t.Fatalf("alphabetical oversized Pi Active write must deny, got out=%q err=%q", o, e)
	}

	// 5. Alphabetical oversized PostToolUse with >1 MiB tool_response BEFORE transcript_path salvages transcript_path.
	alphaPost := mustJSON(t, map[string]any{
		"cwd": "/workspace/project", "hook_event_name": "PostToolUse", "host_kind": "codex",
		"model": "gpt-5", "permission_mode": "default", "session_id": sid,
		"tool_input": map[string]any{"action": "search"}, "tool_name": hostwire.EvertraceToolName,
		"tool_response": map[string]any{"output": bigPad}, "tool_use_id": "call-post-big",
		"transcript_path": tr, "turn_id": "turn-1",
	})
	if o, e := invokeHookBinary(t, disabledSnapPath, alphaPost); o != "" || e != "" {
		t.Fatalf("alphabetical oversized PostToolUse expected silent exit, got out=%q err=%q", o, e)
	}
	mu.Lock()
	obsCount := len(observed)
	var gotTx string
	if obsCount > 0 {
		gotTx = observed[0].TranscriptPath
	}
	mu.Unlock()
	if obsCount != 1 || gotTx != tr {
		t.Fatalf("alphabetical oversized PostToolUse expected ObserveSessionSource(transcript=%q), got count=%d tx=%q", tr, obsCount, gotTx)
	}

	// 6. Truncated oversized PreToolUse (cut off inside tool_input before tool_name) MUST fail closed (deny).
	truncBeforeToolName := []byte(fmt.Sprintf(
		`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","session_id":%q,"tool_input":{"input":"%s`,
		sid, strings.Repeat("A", 4096),
	))
	var truncOut bytes.Buffer
	if err := dispatchTo(disabledSnap, truncBeforeToolName, true, time.Now(), passthroughWriter{&truncOut}); err != nil {
		t.Fatalf("truncated oversized PreToolUse expected deny emit without error, got %v", err)
	}
	if !strings.Contains(truncOut.String(), `"permissionDecision":"deny"`) {
		t.Fatalf("truncated oversized PreToolUse without tool_name must fail closed with deny, got %q", truncOut.String())
	}

	// 7. Duplicate tool_name smuggling (read_file before >1 MiB tool_input, EverTrace after) MUST deny.
	dupSmuggle := fmt.Sprintf(
		`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","session_id":%q,"tool_name":"read_file","tool_input":{"x":%q},"tool_name":%q}`,
		sid, bigPad, hostwire.EvertraceToolName,
	)
	if o, e := invokeHookBinary(t, disabledSnapPath, []byte(dupSmuggle)); e != "" || !strings.Contains(o, `"permissionDecision":"deny"`) {
		t.Fatalf("duplicate tool_name smuggle must deny, got out=%q err=%q", o, e)
	}

	// 8. Malformed oversized payload (missing comma) must reject cleanly with empty stdout.
	malformedOversized := fmt.Sprintf(
		`{"cwd":"/workspace/project" "hook_event_name":"PreToolUse","session_id":%q,"tool_input":{"x":%q},"tool_name":%q}`,
		sid, bigPad, hostwire.EvertraceToolName,
	)
	if o, e := invokeHookBinary(t, disabledSnapPath, []byte(malformedOversized)); o != "" || e != "" {
		t.Fatalf("malformed oversized payload expected silent exit, got out=%q err=%q", o, e)
	}

	// 9. 100 MiB streaming payloads: MUST NOT OOM, MUST cap bytes read, and MUST fail closed (deny).
	for _, tc := range []struct {
		name   string
		prefix string
		suffix string
	}{
		{
			name:   "100MiB_alpha_tool_input_before_tool_name",
			prefix: fmt.Sprintf(`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","session_id":%q,"tool_input":{"input":"`, sid),
			suffix: fmt.Sprintf(`"},"tool_name":%q}`, hostwire.EvertraceToolName),
		},
		{
			name:   "100MiB_tool_input_first_before_event_name",
			prefix: `{"tool_input":{"input":"`,
			suffix: fmt.Sprintf(
				`"},"hook_event_name":"PreToolUse","cwd":"/workspace/project","session_id":%q,"tool_name":%q}`,
				sid,
				hostwire.EvertraceToolName,
			),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hugeBody := &zeroAllocRepeatReader{b: 'X', remaining: 100 << 20}
			stdin := io.MultiReader(strings.NewReader(tc.prefix), hugeBody, strings.NewReader(tc.suffix))
			var outBuf bytes.Buffer
			if err := runHook([]string{"--runtime-snapshot", disabledSnapPath}, stdin, passthroughWriter{&outBuf}); err != nil {
				t.Fatalf("runHook(%s) returned error: %v", tc.name, err)
			}
			if !strings.Contains(outBuf.String(), `"permissionDecision":"deny"`) {
				t.Fatalf("runHook(%s) must fail closed with deny, got %q", tc.name, outBuf.String())
			}
			if hugeBody.readTotal > hostwire.MaxOversizedScanBytes {
				t.Fatalf("runHook(%s) read %d bytes from 100 MiB body, exceeding cap %d", tc.name, hugeBody.readTotal, hostwire.MaxOversizedScanBytes)
			}
		})
	}
}

func TestV5CaptureHookInputActiveRecoveryFailClosedAndCwd(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	otherRepo := filepath.Join(root, "other-repo")
	for _, d := range []string{dataDir, otherRepo} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var (
		mu           sync.Mutex
		barrierCalls int
	)
	srv := startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandRecoveryBarrier {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			mu.Lock()
			barrierCalls++
			mu.Unlock()
			bid := model.NewRecoveryBundleID()
			return ipc.Response{
				Kind: ipc.ResponseRecoveryTerminal,
				RecoveryTerminal: &ipc.RecoveryTerminalResponse{
					RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
					PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
					TerminalRevisionID:       model.NewRevisionID(),
					Status:                   ipc.RecoveryRequestComplete,
					RecoveryBundleID:         &bid,
					DurableTerminalProven:    true,
				},
			}, nil
		},
	})

	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 1_000)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	makeV5 := func(sourceKind, payload string) []byte {
		return mustJSON(t, map[string]any{
			"input_version":        hostwire.CaptureHookInputVersion,
			"source_kind":          sourceKind,
			"adapter_manifest_ref": testManifestID,
			"session_id":           "v5-sess-1",
			"event_kind":           "pre_tool_use",
			"payload":              payload,
		})
	}

	// 1. Malformed / truncated / missing-command Pi v5 payloads MUST fail closed (deny) under Active gate.
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"malformed_json", "{not-json"},
		{"empty_string", ""},
		{"empty_object", "{}"},
		{"bash_missing_command", `{"tool_name":"bash","cwd":"` + otherRepo + `","tool_input":{}}`},
		{"bash_truncated", `{"tool_name":"bash","cwd":"` + otherRepo + `","tool_input":{"_truncated":true}}`},
		{"custom_truncated", `{"tool_name":"deploy_patch","cwd":"` + otherRepo + `","tool_input":{"_truncated":true}}`},
		{"bash_over_64k", `{"tool_name":"bash","cwd":"` + otherRepo + `","tool_input":{"command":"echo ` + strings.Repeat("a", 70_000) + `"}}`},
		{"invalid_relative_cwd", `{"tool_name":"bash","cwd":"relative/repo","tool_input":{"command":"git status"}}`},
		{"invalid_null_cwd", `{"tool_name":"bash","cwd":null,"tool_input":{"command":"git status"}}`},
		{"invalid_cwd_on_readonly", `{"tool_name":"read","cwd":"relative/repo","tool_input":{"path":"a.go"}}`},
	} {
		out, stderr := invokeHookBinary(t, snapPath, makeV5("pi_hook", tc.payload))
		if stderr != "" || !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Fatalf("Pi v5 %s under Active gate must deny, got out=%q err=%q", tc.name, out, stderr)
		}
	}

	// 2. Malformed / truncated / untargeted AGY v5 payloads MUST fail closed (deny) under Active gate.
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"malformed_json", "{not-json"},
		{"empty_object", "{}"},
		{"run_command_missing_cmd", `{"cwd":"` + otherRepo + `","toolCall":{"name":"run_command","args":{}}}`},
		{"edit_file_missing_path", `{"cwd":"` + otherRepo + `","toolCall":{"name":"edit_file","args":{}}}`},
		{"edit_file_relative_path", `{"cwd":"` + otherRepo + `","toolCall":{"name":"edit_file","args":{"Path":"rel/a.go"}}}`},
		{"custom_truncated_args", `{"cwd":"` + otherRepo + `","toolCall":{"name":"custom_mutator","args":{"_truncated":true}}}`},
		{
			"run_command_over_64k",
			`{"cwd":"` + otherRepo + `","toolCall":{"name":"run_command","args":{"CommandLine":"echo ` +
				strings.Repeat("a", 70_000) + `"}}}`,
		},
		{"invalid_relative_cwd", `{"cwd":"relative/repo","toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}`},
	} {
		out, stderr := invokeHookBinary(t, snapPath, makeV5("agy_hook", tc.payload))
		if stderr != "" || !strings.Contains(out, `"decision":"deny"`) {
			t.Fatalf("AGY v5 %s under Active gate must deny, got out=%q err=%q", tc.name, out, stderr)
		}
	}

	// 3. Valid read-only & benign v5 payloads STILL allow without invoking barrier.
	if out, _ := invokeHookBinary(
		t, snapPath, makeV5("pi_hook", `{"tool_name":"read","cwd":"`+otherRepo+`","tool_input":{"path":"a.go"}}`),
	); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi v5 read must allow, got %q", out)
	}
	if out, _ := invokeHookBinary(
		t, snapPath, makeV5("pi_hook", `{"tool_name":"bash","cwd":"`+otherRepo+`","tool_input":{"command":"git status"}}`),
	); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi v5 benign git status must allow, got %q", out)
	}
	if out, _ := invokeHookBinary(
		t, snapPath, makeV5("agy_hook", `{"cwd":"`+otherRepo+`","toolCall":{"name":"read_file","args":{"Path":"`+otherRepo+`/a.go"}}}`),
	); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY v5 read_file must allow, got %q", out)
	}
	if out, _ := invokeHookBinary(
		t, snapPath, makeV5("agy_hook", `{"cwd":"`+otherRepo+`","toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}`),
	); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY v5 benign git status must allow, got %q", out)
	}
	mu.Lock()
	if barrierCalls != 0 {
		t.Fatalf("read-only/benign/invalid checks should not invoke recovery barrier, got %d calls", barrierCalls)
	}
	mu.Unlock()

	// 4. Destructive v5 payloads with payload cwd != os.Getwd() MUST match and invoke recovery barrier (never silently allow via host_cwd_mismatch!).
	piDestructive := `{"tool_name":"bash","cwd":"` + otherRepo + `","tool_input":{"command":"git reset --hard"}}`
	if out, _ := invokeHookBinary(t, snapPath, makeV5("pi_hook", piDestructive)); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Pi v5 destructive with online barrier Complete expected allow, got %q", out)
	}
	agyDestructive := `{"cwd":"` + otherRepo + `","toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"}}}`
	if out, _ := invokeHookBinary(t, snapPath, makeV5("agy_hook", agyDestructive)); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("AGY v5 destructive with online barrier Complete expected allow, got %q", out)
	}
	mu.Lock()
	gotCalls := barrierCalls
	mu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("expected 2 recovery barrier calls when payload cwd (%q) != os.Getwd(), got %d", otherRepo, gotCalls)
	}

	// Shut down daemon: same destructive v5 payloads with payload cwd != os.Getwd() MUST fail closed (deny)!
	_ = srv.Close()
	if out, _ := invokeHookBinary(t, snapPath, makeV5("pi_hook", piDestructive)); !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("offline Pi v5 destructive with payload cwd != os.Getwd() must deny, got %q", out)
	}
	if out, _ := invokeHookBinary(t, snapPath, makeV5("agy_hook", agyDestructive)); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("offline AGY v5 destructive with payload cwd != os.Getwd() must deny, got %q", out)
	}
}

func TestRecoveryBarrierLocatorTargetPathExtraction(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	parentDir := filepath.Join(root, "parent")
	repoA := filepath.Join(parentDir, "repo-a")
	repoB := filepath.Join(parentDir, "repo-b")
	for _, d := range []string{dataDir, repoA, repoB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var (
		mu   sync.Mutex
		locs []ipc.RecoveryBarrierLocator
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandRecoveryBarrier || cmd.RecoveryBarrier == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			mu.Lock()
			locs = append(locs, *cmd.RecoveryBarrier)
			mu.Unlock()
			bid := model.NewRecoveryBundleID()
			return ipc.Response{
				Kind: ipc.ResponseRecoveryTerminal,
				RecoveryTerminal: &ipc.RecoveryTerminalResponse{
					RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
					PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
					TerminalRevisionID:       model.NewRevisionID(),
					Status:                   ipc.RecoveryRequestComplete,
					RecoveryBundleID:         &bid,
					DurableTerminalProven:    true,
				},
			}, nil
		},
	})

	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 1_000)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	runInParent := func(payload []byte) string {
		t.Helper()
		cmd := exec.Command(compiledHookBinary(t), "--runtime-snapshot", snapPath)
		cmd.Dir = parentDir
		cmd.Stdin = bytes.NewReader(payload)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("hook exec failed: %v stderr=%q", err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		return stdout.String()
	}

	// 1. Pi native PreToolUse bash with payload cwd=repoA while process cwd=parentDir.
	piReset := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": repoA, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "sess-cwd",
		"tool_input": map[string]any{"command": "git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_1", "transcript_path": nil, "turn_id": "turn-1",
	})
	if out := runInParent(piReset); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("pi reset out = %q", out)
	}

	// 2. Pi native PreToolUse bash `cd repo-a && git reset --hard` from parentDir.
	piCdReset := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": parentDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "sess-cwd",
		"tool_input": map[string]any{"command": "cd repo-a && git reset --hard"}, "tool_name": "bash",
		"tool_use_id": "call_2", "transcript_path": nil, "turn_id": "turn-1",
	})
	if out := runInParent(piCdReset); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("pi cd reset out = %q", out)
	}

	// 3. Pi native PreToolUse `edit` with relative path into repo-a from parentDir.
	piEdit := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": parentDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "sess-cwd",
		"tool_input": map[string]any{"path": "repo-a/hello.txt"}, "tool_name": "edit",
		"tool_use_id": "call_3", "transcript_path": nil, "turn_id": "turn-1",
	})
	if out := runInParent(piEdit); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("pi edit out = %q", out)
	}

	// 4. Pi native PreToolUse multi-repo bash carries both targets in TargetPaths.
	piMulti := mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": parentDir, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": "sess-cwd",
		"tool_input": map[string]any{"command": "cd repo-a && git reset --hard && cd ../repo-b && git clean -fd"},
		"tool_name":  "bash", "tool_use_id": "call_4", "transcript_path": nil, "turn_id": "turn-1",
	})
	if out := runInParent(piMulti); !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("pi multi out = %q", out)
	}

	// 5. AGY PreToolUse edit_file targeting repo-a/hello.txt with cwd=parentDir.
	agyEdit := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": parentDir, "stepIdx": 1,
		"toolCall": map[string]any{
			"id": "agy_1", "name": "edit_file",
			"args": map[string]any{"Path": filepath.Join(repoA, "hello.txt")},
		},
	})
	if out := runInParent(agyEdit); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("agy edit_file out = %q", out)
	}

	// 6. AGY PreToolUse run_command with args.Cwd=repoA while payload cwd=parentDir.
	agyRunCwd := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": parentDir, "stepIdx": 2,
		"toolCall": map[string]any{
			"id": "agy_2", "name": "run_command",
			"args": map[string]any{"CommandLine": "git reset --hard", "Cwd": repoA},
		},
	})
	if out := runInParent(agyRunCwd); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("agy run_command Cwd out = %q", out)
	}

	// 7. AGY PreToolUse run_command `cd repo-a && git reset --hard` from parentDir.
	agyRunCd := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": parentDir, "stepIdx": 3,
		"toolCall": map[string]any{
			"id": "agy_3", "name": "run_command",
			"args": map[string]any{"CommandLine": "cd repo-a && git reset --hard"},
		},
	})
	if out := runInParent(agyRunCd); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("agy run_command cd out = %q", out)
	}

	// 8. AGY PreToolUse write_file targeting brand-new file in repo-a.
	agyWrite := mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": parentDir, "stepIdx": 4,
		"toolCall": map[string]any{
			"id": "agy_4", "name": "write_file",
			"args": map[string]any{"Path": filepath.Join(repoA, "brand-new.txt")},
		},
	})
	if out := runInParent(agyWrite); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("agy write_file out = %q", out)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(locs) != 8 {
		t.Fatalf("expected 8 barrier locators, got %d: %+v", len(locs), locs)
	}
	wantSingle := []struct {
		idx       int
		path      string
		toolName  string
		protected []string
	}{
		{0, repoA, "bash", nil},
		{1, repoA, "bash", nil},
		{2, filepath.Join(repoA, "hello.txt"), "edit", []string{filepath.Join(repoA, "hello.txt")}},
		{4, filepath.Join(repoA, "hello.txt"), "edit_file", []string{filepath.Join(repoA, "hello.txt")}},
		{5, repoA, "run_command", nil},
		{6, repoA, "run_command", nil},
		{7, filepath.Join(repoA, "brand-new.txt"), "write_file", []string{filepath.Join(repoA, "brand-new.txt")}},
	}
	for _, tc := range wantSingle {
		got := locs[tc.idx]
		if got.TargetPath != tc.path || len(got.TargetPaths) != 0 || got.ToolName != tc.toolName ||
			len(got.ProtectedTargets) != len(tc.protected) ||
			(len(tc.protected) == 1 && got.ProtectedTargets[0] != tc.protected[0]) {
			t.Errorf("locs[%d] = (TargetPath=%q, TargetPaths=%v, ToolName=%q, Protected=%v), want (%q, nil, %q, %v)",
				tc.idx, got.TargetPath, got.TargetPaths, got.ToolName, got.ProtectedTargets, tc.path, tc.toolName, tc.protected)
		}
	}
	if locs[3].TargetPath != repoA || len(locs[3].TargetPaths) != 2 ||
		locs[3].TargetPaths[0] != repoA || locs[3].TargetPaths[1] != repoB ||
		locs[3].ToolName != "bash" || len(locs[3].ProtectedTargets) != 0 {
		t.Errorf("locs[3] multi = (TargetPath=%q, TargetPaths=%v, ToolName=%q, Protected=%v), want (%q, [%q, %q], bash, nil)",
			locs[3].TargetPath, locs[3].TargetPaths, locs[3].ToolName, locs[3].ProtectedTargets, repoA, repoA, repoB)
	}
}

func TestOversizedAgyLateKeyOrderAndBoundedMemory(t *testing.T) {
	activeDir := filepath.Join(shortTempDir(t), "active-data")
	disabledDir := filepath.Join(shortTempDir(t), "disabled-data")
	for _, d := range []string{activeDir, disabledDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	activeSnap := buildTestSnapshot(t, activeDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 500)
	activeSnapPath := hostwire.SnapshotPath(activeDir)
	if err := activeSnap.Publish(activeSnapPath); err != nil {
		t.Fatal(err)
	}
	disabledSnap := buildTestSnapshot(t, disabledDir, 1, testManifestID, hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 500)
	disabledSnapPath := hostwire.SnapshotPath(disabledDir)
	if err := disabledSnap.Publish(disabledSnapPath); err != nil {
		t.Fatal(err)
	}

	bigPad := strings.Repeat("A", hostwire.MaxCaptureHookInput+512*1024)

	// 1. Oversized AGY PostToolUse with >1 MiB toolCall BEFORE hookEventName/result -> MUST emit {}.
	postLateToolCall := fmt.Sprintf(
		`{"toolCall":{"id":"call_post","name":"write_file","args":{"Path":"/work/a.go","Content":%q}},`+
			`"hookEventName":"PostToolUse","result":"ok","conversationId":%q,"cwd":"/work"}`,
		bigPad, testConvID,
	)
	for _, tc := range []struct {
		name     string
		snapPath string
	}{
		{"active", activeSnapPath},
		{"disabled", disabledSnapPath},
	} {
		if o, e := invokeHookBinary(t, tc.snapPath, []byte(postLateToolCall)); e != "" || o != `{}` {
			t.Fatalf("oversized AGY PostToolUse late keys (%s) got out=%q err=%q, want {}", tc.name, o, e)
		}
	}

	// Also cover >1 MiB leading result and >1 MiB leading error before hookEventName on PostToolUse.
	postLateResult := fmt.Sprintf(
		`{"result":%q,"toolCall":{"id":"c2","name":"write_file","args":{}},"hookEventName":"PostToolUse","conversationId":%q,"cwd":"/work"}`,
		bigPad, testConvID,
	)
	if o, e := invokeHookBinary(t, activeSnapPath, []byte(postLateResult)); e != "" || o != `{}` {
		t.Fatalf("oversized AGY PostToolUse leading result got out=%q err=%q, want {}", o, e)
	}
	postLateError := fmt.Sprintf(
		`{"error":%q,"toolCall":{"id":"c3","name":"write_file","args":{}},"hookEventName":"PostToolUse","conversationId":%q,"cwd":"/work"}`,
		bigPad, testConvID,
	)
	if o, e := invokeHookBinary(t, activeSnapPath, []byte(postLateError)); e != "" || o != `{}` {
		t.Fatalf("oversized AGY PostToolUse leading error got out=%q err=%q, want {}", o, e)
	}

	// 2. Oversized AGY Stop with >1 MiB lastUserInput BEFORE hookEventName -> MUST emit {"decision":""}.
	stopLate := fmt.Sprintf(
		`{"lastUserInput":%q,"hookEventName":"Stop","conversationId":%q,"cwd":"/work"}`,
		bigPad, testConvID,
	)
	for _, tc := range []struct {
		name     string
		snapPath string
	}{
		{"active", activeSnapPath},
		{"disabled", disabledSnapPath},
	} {
		if o, e := invokeHookBinary(t, tc.snapPath, []byte(stopLate)); e != "" || o != `{"decision":""}` {
			t.Fatalf("oversized AGY Stop late keys (%s) got out=%q err=%q, want {\"decision\":\"\"}", tc.name, o, e)
		}
	}

	// 3. Oversized AGY PreToolUse / Stop / PostToolUse with >1 MiB non-marker leading field (+ invalid cwd)
	// before hookEventName/toolCall MUST follow exact AGY JSON contract (never fall through to empty stdout).
	preLeadingCustom := fmt.Sprintf(
		`{"padding":%q,"cwd":null,"hookEventName":"PreToolUse","conversationId":%q,`+
			`"toolCall":{"id":"call_pre","name":"write_file","args":{"Path":"/work/a.go"}}}`,
		bigPad, testConvID,
	)
	if o, e := invokeHookBinary(t, activeSnapPath, []byte(preLeadingCustom)); e != "" ||
		!strings.Contains(o, `"decision":"deny"`) || !strings.Contains(o, agy.OversizedDenyReason) {
		t.Fatalf("oversized AGY PreToolUse leading field (active) got out=%q err=%q, want deny", o, e)
	}
	if o, e := invokeHookBinary(t, disabledSnapPath, []byte(preLeadingCustom)); e != "" || o != `{"decision":"allow"}` {
		t.Fatalf("oversized AGY PreToolUse leading field (disabled) got out=%q err=%q, want allow", o, e)
	}

	stopLeadingCustom := fmt.Sprintf(
		`{"padding":%q,"cwd":null,"hookEventName":"Stop","conversationId":%q}`,
		bigPad, testConvID,
	)
	if o, e := invokeHookBinary(t, activeSnapPath, []byte(stopLeadingCustom)); e != "" || o != `{"decision":""}` {
		t.Fatalf("oversized AGY Stop leading field got out=%q err=%q, want {\"decision\":\"\"}", o, e)
	}

	postLeadingCustom := fmt.Sprintf(
		`{"padding":%q,"hookEventName":"PostToolUse","conversationId":%q,"toolCall":{"id":"c4","name":"write_file","args":{}},"result":"ok"}`,
		bigPad, testConvID,
	)
	if o, e := invokeHookBinary(t, activeSnapPath, []byte(postLeadingCustom)); e != "" || o != `{}` {
		t.Fatalf("oversized AGY PostToolUse leading field got out=%q err=%q, want {}", o, e)
	}

	// 4. Oversized Codex payload with >1 MiB leading non-marker field BEFORE all native snake_case keys
	// proves the single-pass stream never double-consumes stdin tail.
	codexLeadingPad := fmt.Sprintf(
		`{"padding":%q,"tool_input":{"action":"add","workspace":"@active","input":"x"},`+
			`"tool_name":%q,"hook_event_name":"PreToolUse","cwd":"/workspace/project","session_id":"sess-single-pass"}`,
		bigPad, hostwire.EvertraceToolName,
	)
	if o, e := invokeHookBinary(t, disabledSnapPath, []byte(codexLeadingPad)); e != "" ||
		!strings.Contains(o, `"permissionDecision":"deny"`) || !strings.Contains(o, denyReasonOversizedMCP) {
		t.Fatalf("oversized Codex leading padding must deny without double-consuming tail, got out=%q err=%q", o, e)
	}

	// 5. 100 MiB AGY streaming payloads MUST cap reads at MaxOversizedScanBytes in O(1) memory.
	for _, tc := range []struct {
		name           string
		snapPath       string
		prefix         string
		suffix         string
		wantOut        string
		wantExactMatch bool
	}{
		{
			name:     "100MiB_agy_toolCall_active_deny",
			snapPath: activeSnapPath,
			prefix:   `{"toolCall":{"id":"c1","name":"write_file","args":{"Content":"`,
			suffix:   `"}},"hookEventName":"PreToolUse"}`,
			wantOut:  `"decision":"deny"`,
		},
		{
			name:           "100MiB_agy_toolCall_disabled_allow",
			snapPath:       disabledSnapPath,
			prefix:         `{"toolCall":{"id":"c1","name":"write_file","args":{"Content":"`,
			suffix:         `"}},"hookEventName":"PreToolUse"}`,
			wantOut:        `{"decision":"allow"}`,
			wantExactMatch: true,
		},
		{
			name:           "100MiB_agy_stop_executionNum_prefix",
			snapPath:       activeSnapPath,
			prefix:         `{"executionNum":2,"lastUserInput":"`,
			suffix:         `","hookEventName":"Stop"}`,
			wantOut:        `{"decision":""}`,
			wantExactMatch: true,
		},
		{
			name:           "100MiB_agy_postToolUse_prefix",
			snapPath:       activeSnapPath,
			prefix:         `{"hookEventName":"PostToolUse","toolCall":{"id":"c1","name":"write_file","args":{"Content":"`,
			suffix:         `"}},"result":"ok"}`,
			wantOut:        `{}`,
			wantExactMatch: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hugeBody := &zeroAllocRepeatReader{b: 'X', remaining: 100 << 20}
			stdin := io.MultiReader(strings.NewReader(tc.prefix), hugeBody, strings.NewReader(tc.suffix))
			var outBuf bytes.Buffer
			if err := runHook([]string{"--runtime-snapshot", tc.snapPath}, stdin, passthroughWriter{&outBuf}); err != nil {
				t.Fatalf("runHook(%s) returned error: %v", tc.name, err)
			}
			if tc.wantExactMatch {
				if outBuf.String() != tc.wantOut {
					t.Fatalf("runHook(%s) out=%q, want %q", tc.name, outBuf.String(), tc.wantOut)
				}
			} else if !strings.Contains(outBuf.String(), tc.wantOut) {
				t.Fatalf("runHook(%s) out=%q, want substring %q", tc.name, outBuf.String(), tc.wantOut)
			}
			if hugeBody.readTotal > hostwire.MaxOversizedScanBytes {
				t.Fatalf("runHook(%s) read %d bytes, exceeding cap %d", tc.name, hugeBody.readTotal, hostwire.MaxOversizedScanBytes)
			}
		})
	}
}

func TestPiSessionStartForkSetsFreshCwd(t *testing.T) {
	dataDir := filepath.Join(shortTempDir(t), "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		observed []ipc.ObserveSessionSourceCommand
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandObserveSessionSource || cmd.ObserveSessionSource == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			mu.Lock()
			observed = append(observed, *cmd.ObserveSessionSource)
			mu.Unlock()
			return ipc.Response{
				Kind:                  ipc.ResponseSessionSourceObserved,
				SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: true},
			}, nil
		},
	})

	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateDisabled, hostwire.RecallCueGateDisabled, 500)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	cwd := "/workspace/pi-fork-repo"
	trFork := "/tmp/pi-sessions/fork-1.jsonl"
	trResume := "/tmp/pi-sessions/resume-1.jsonl"

	forkPayload := mustJSON(t, map[string]any{
		"host_kind": "pi", "hook_event_name": "SessionStart", "source": "fork",
		"session_id": "pi-fork-sess", "cwd": cwd, "model": "claude",
		"permission_mode": "default", "transcript_path": trFork,
	})
	if o, e := invokeHookBinary(t, snapPath, forkPayload); o != "" || e != "" {
		t.Fatalf("Pi SessionStart fork out=%q err=%q", o, e)
	}

	resumePayload := mustJSON(t, map[string]any{
		"host_kind": "pi", "hook_event_name": "SessionStart", "source": "resume",
		"session_id": "pi-resume-sess", "cwd": cwd, "model": "claude",
		"permission_mode": "default", "transcript_path": trResume,
	})
	if o, e := invokeHookBinary(t, snapPath, resumePayload); o != "" || e != "" {
		t.Fatalf("Pi SessionStart resume out=%q err=%q", o, e)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(observed) != 2 {
		t.Fatalf("expected 2 ObserveSessionSource calls, got %d: %+v", len(observed), observed)
	}
	if observed[0].SessionID != "pi-fork-sess" || observed[0].FreshSessionCwd == nil || *observed[0].FreshSessionCwd != cwd {
		t.Fatalf("Pi SessionStart fork FreshSessionCwd = %v, want %q", observed[0].FreshSessionCwd, cwd)
	}
	if observed[1].SessionID != "pi-resume-sess" || observed[1].FreshSessionCwd != nil {
		t.Fatalf("Pi SessionStart resume FreshSessionCwd = %v, want nil", observed[1].FreshSessionCwd)
	}
}

func TestShellTargetHintComplexChainsAndUnknownCwd(t *testing.T) {
	// Repro 1: unadmitted /tmp cwd targeting /admitted-repo via complex shell or non-strict rm.
	for _, cmd := range []string{
		"cd /admitted-repo && env git reset --hard",
		"cd /admitted-repo && rm -rf *.go",
		"cd /admitted-repo && git reset --hard | cat",
		"cd /admitted-repo && (git reset --hard)",
		"git -C /admitted-repo reset --hard",
	} {
		hint, ok := shellTargetHint(cmd, "/tmp")
		if !ok || hint.targetPath != "/admitted-repo" || len(hint.targetPaths) != 0 {
			t.Errorf("shellTargetHint(%q, /tmp) = (%+v, %v), want (/admitted-repo, true)", cmd, hint, ok)
		}
	}
	if hint, ok := shellTargetHint("rm /admitted-repo/sub/../a.txt", "/tmp"); !ok ||
		hint.targetPath != "/admitted-repo/a.txt" {
		t.Errorf("shellTargetHint(rm dotdot, /tmp) = (%+v, %v), want targetPath=/admitted-repo/a.txt", hint, ok)
	} else {
		for _, p := range hint.targetPaths {
			if !hostwire.PathHasPrefix(p, "/admitted-repo") {
				t.Errorf("shellTargetHint(rm dotdot, /tmp) path %q outside /admitted-repo", p)
			}
		}
	}

	// Repro 2: admitted /repoA cwd targeting /repoB must hint /repoB (NEVER /repoA).
	for _, cmd := range []string{
		"cd /repoB && env git reset --hard",
		"cd /repoB && rm -rf *.go",
		"cd /repoB && git reset --hard | cat",
		"cd /repoB && (git reset --hard)",
		"git -C /repoB reset --hard",
	} {
		hint, ok := shellTargetHint(cmd, "/repoA")
		if !ok || hint.targetPath != "/repoB" || len(hint.targetPaths) != 0 {
			t.Errorf("shellTargetHint(%q, /repoA) = (%+v, %v), want (/repoB, true)", cmd, hint, ok)
		}
	}
	if hint, ok := shellTargetHint("rm /repoB/sub/../a.txt", "/repoA"); !ok ||
		hint.targetPath != "/repoB/a.txt" {
		t.Errorf("shellTargetHint(rm dotdot, /repoA) = (%+v, %v), want targetPath=/repoB/a.txt", hint, ok)
	}

	// Multi-worktree chain carries BOTH targets so daemon rejects cross-worktree scope.
	multi, ok := shellTargetHint("rm /repoA/x && cd /repoB && env git reset --hard", "/repoA")
	if !ok || len(multi.targetPaths) != 2 ||
		multi.targetPaths[0] != "/repoA/x" || multi.targetPaths[1] != "/repoB" {
		t.Fatalf("shellTargetHint(multi) = (%+v, %v), want [/repoA/x, /repoB]", multi, ok)
	}

	// Unknown-CWD chains (pushd/command cd/cd -) must fail closed (ok=false).
	for _, tc := range []struct{ cmd, cwd string }{
		{"pushd /admitted-repo && rm a.txt", "/tmp"},
		{"rm /tmp/x && pushd /admitted-repo && rm a.txt", "/tmp"},
		{"pushd /repoB && git reset --hard", "/repoA"},
		{"command cd /repoB && git reset --hard", "/repoA"},
		{"cd - && git reset --hard", "/repoA"},
	} {
		if hint, ok := shellTargetHint(tc.cmd, tc.cwd); ok {
			t.Errorf("shellTargetHint(%q, %s) = (%+v, true), want fail-closed ok=false", tc.cmd, tc.cwd, hint)
		}
	}

	// End-to-end hook binary check: matched chain + trailing complex cd / pushd sends target or denies.
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	parentDir := filepath.Join(root, "parent")
	repoA := filepath.Join(parentDir, "repo-a")
	repoB := filepath.Join(parentDir, "repo-b")
	for _, d := range []string{dataDir, repoA, repoB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var (
		mu   sync.Mutex
		locs []ipc.RecoveryBarrierLocator
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandRecoveryBarrier || cmd.RecoveryBarrier == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			mu.Lock()
			locs = append(locs, *cmd.RecoveryBarrier)
			mu.Unlock()
			bid := model.NewRecoveryBundleID()
			return ipc.Response{
				Kind: ipc.ResponseRecoveryTerminal,
				RecoveryTerminal: &ipc.RecoveryTerminalResponse{
					RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
					PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
					TerminalRevisionID:       model.NewRevisionID(),
					Status:                   ipc.RecoveryRequestComplete,
					RecoveryBundleID:         &bid,
					DurableTerminalProven:    true,
				},
			}, nil
		},
	})
	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 1_000)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	piBash := func(cwd, command string) string {
		t.Helper()
		payload := mustJSON(t, map[string]any{
			"host_kind": "pi", "cwd": cwd, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "sess-r3",
			"tool_input": map[string]any{"command": command}, "tool_name": "bash",
			"tool_use_id": "call_r3", "transcript_path": nil, "turn_id": "turn-1",
		})
		o, e := invokeHookBinary(t, snapPath, payload)
		if e != "" {
			t.Fatalf("unexpected stderr: %q", e)
		}
		return o
	}

	out := piBash(parentDir, "rm /tmp/scratch && cd "+repoA+" && env git reset --hard")
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("trailing complex cd expected allow after barrier RPC, got %q", out)
	}
	out = piBash(repoA, "rm a.txt && cd "+repoB+" && rm -rf *.go")
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("cross-repo trailing glob expected allow after mock barrier RPC, got %q", out)
	}
	out = piBash(parentDir, "rm /tmp/scratch && pushd "+repoA+" && rm a.txt")
	if !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("trailing pushd unknown-CWD chain must fail closed (deny), got %q", out)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(locs) != 2 {
		t.Fatalf("expected 2 barrier RPCs (pushd must deny before RPC), got %d: %+v", len(locs), locs)
	}
	if len(locs[0].TargetPaths) != 2 || locs[0].TargetPaths[0] != "/tmp/scratch" || locs[0].TargetPaths[1] != repoA {
		t.Errorf("locs[0].TargetPaths = %v, want [/tmp/scratch %s]", locs[0].TargetPaths, repoA)
	}
	wantA := filepath.Join(repoA, "a.txt")
	if len(locs[1].TargetPaths) != 2 || locs[1].TargetPaths[0] != wantA || locs[1].TargetPaths[1] != repoB {
		t.Errorf("locs[1].TargetPaths = %v, want [%s %s]", locs[1].TargetPaths, wantA, repoB)
	}
}

func TestPiFileMutationTargetPathAndMalformedPathFailClosed(t *testing.T) {
	// R3-BUG-011: Pi write_file/edit_file with target_path (<16 KiB and >16 KiB) from an
	// unadmitted cwd MUST route TargetPath to the admitted repo (never falling back to cwd),
	// and malformed explicit path keys MUST fail closed with permissionDecision:"deny".
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	outsideDir := filepath.Join(root, "outside")
	admittedRepo := filepath.Join(root, "admitted-repo")
	for _, d := range []string{dataDir, outsideDir, admittedRepo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var (
		mu   sync.Mutex
		locs []ipc.RecoveryBarrierLocator
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandRecoveryBarrier || cmd.RecoveryBarrier == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			mu.Lock()
			locs = append(locs, *cmd.RecoveryBarrier)
			mu.Unlock()
			bid := model.NewRecoveryBundleID()
			return ipc.Response{
				Kind: ipc.ResponseRecoveryTerminal,
				RecoveryTerminal: &ipc.RecoveryTerminalResponse{
					RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
					PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
					TerminalRevisionID:       model.NewRevisionID(),
					Status:                   ipc.RecoveryRequestComplete,
					RecoveryBundleID:         &bid,
					DurableTerminalProven:    true,
				},
			}, nil
		},
	})

	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 1_000)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	runPiTool := func(toolName string, toolInput any) string {
		t.Helper()
		payload := mustJSON(t, map[string]any{
			"host_kind": "pi", "cwd": outsideDir, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "sess-r3-bug011",
			"tool_input": toolInput, "tool_name": toolName,
			"tool_use_id": "call_r3_bug011", "transcript_path": nil, "turn_id": "turn-1",
		})
		cmd := exec.Command(compiledHookBinary(t), "--runtime-snapshot", snapPath)
		cmd.Dir = outsideDir
		cmd.Stdin = bytes.NewReader(payload)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("hook exec %s failed: %v stderr=%q", toolName, err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		return stdout.String()
	}

	bigContent := strings.Repeat("Z", 20*1024)
	tpSmall := filepath.Join(admittedRepo, "tp_small.txt")
	tpBig := filepath.Join(admittedRepo, "tp_big.txt")
	tpEditSmall := filepath.Join(admittedRepo, "tp_edit_small.txt")
	tpEditBig := filepath.Join(admittedRepo, "tp_edit_big.txt")
	tpProjected := filepath.Join(admittedRepo, "tp_projected.txt")
	relTarget := filepath.Join("..", "admitted-repo", "tp_rel.txt")
	wantRel := filepath.Join(admittedRepo, "tp_rel.txt")

	for _, tc := range []struct {
		name     string
		toolName string
		input    map[string]any
		wantPath string
	}{
		{"write_file_small", "write_file", map[string]any{"target_path": tpSmall, "content": "small"}, tpSmall},
		{"write_file_over_16k", "write_file", map[string]any{"target_path": tpBig, "content": bigContent}, tpBig},
		{"edit_file_small", "edit_file", map[string]any{"target_path": tpEditSmall, "new_str": "x"}, tpEditSmall},
		{"edit_file_over_16k", "edit_file", map[string]any{"target_path": tpEditBig, "new_str": bigContent}, tpEditBig},
		{"write_file_projected", "write_file", map[string]any{"target_path": tpProjected}, tpProjected},
		{"edit_file_rel_target_path", "edit_file", map[string]any{"target_path": relTarget, "new_str": "y"}, wantRel},
	} {
		out := runPiTool(tc.toolName, tc.input)
		if !strings.Contains(out, `"permissionDecision":"allow"`) {
			t.Fatalf("%s expected allow after barrier capture, got %q", tc.name, out)
		}
	}

	// Decoy path + admitted target_path MUST carry BOTH targets in TargetPaths.
	decoyPath := filepath.Join(outsideDir, "decoy.txt")
	decoyOut := runPiTool("write_file", map[string]any{"path": decoyPath, "target_path": tpSmall})
	if !strings.Contains(decoyOut, `"permissionDecision":"allow"`) {
		t.Fatalf("decoy+target_path expected allow after mock barrier RPC, got %q", decoyOut)
	}

	// Malformed explicit path keys MUST fail closed with deny (0 extra barrier RPCs).
	for _, tc := range []struct {
		name     string
		toolName string
		input    any
	}{
		{"empty_target_path", "write_file", map[string]any{"target_path": "", "content": "x"}},
		{"empty_path", "edit_file", map[string]any{"path": "", "new_str": "x"}},
		{"non_string_target_path", "write_file", map[string]any{"target_path": 123, "content": "x"}},
		{"null_path", "write", map[string]any{"path": nil, "content": "x"}},
		{"array_file_path", "edit_file", map[string]any{"file_path": []string{"a.txt"}}},
		{"nul_in_target_path", "write_file", map[string]any{"target_path": admittedRepo + "/bad\x00.txt"}},
		{"escape_root_target_path", "edit_file", map[string]any{"target_path": "/../../escape.txt"}},
		{"malformed_path_with_valid_target_path", "write_file", map[string]any{"path": 42, "target_path": tpSmall}},
		{"non_object_tool_input", "write_file", "not-an-object"},
	} {
		out := runPiTool(tc.toolName, tc.input)
		if !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("%s expected fail-closed deny, got %q", tc.name, out)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(locs) != 7 {
		t.Fatalf("expected 7 barrier RPCs (malformed cases must deny before RPC), got %d: %+v", len(locs), locs)
	}
	wantSingles := []string{tpSmall, tpBig, tpEditSmall, tpEditBig, tpProjected, wantRel}
	for i, want := range wantSingles {
		if locs[i].TargetPath != want || len(locs[i].TargetPaths) != 0 {
			t.Errorf("locs[%d] = (TargetPath=%q, TargetPaths=%v), want (%q, nil)",
				i, locs[i].TargetPath, locs[i].TargetPaths, want)
		}
	}
	if locs[6].TargetPath != decoyPath || len(locs[6].TargetPaths) != 2 ||
		locs[6].TargetPaths[0] != decoyPath || locs[6].TargetPaths[1] != tpSmall {
		t.Errorf("locs[6] multi = (TargetPath=%q, TargetPaths=%v), want (%q, [%q %q])",
			locs[6].TargetPath, locs[6].TargetPaths, decoyPath, decoyPath, tpSmall)
	}
}

func TestR3Bug022ShellTargetHintAndLiveHookBarrier(t *testing.T) {
	// Repro 1: nested/env-prefixed chdir wrappers MUST fail closed (ok=false).
	for _, tc := range []struct{ cmd, cwd string }{
		{"FOO=1 env -C /admitted-repo git reset --hard", "/tmp"},
		{"FOO=1 sudo -D /admitted-repo git reset --hard", "/tmp"},
		{"nice env -C /admitted-repo git reset --hard", "/tmp"},
		{"timeout 5 env -C /admitted-repo git reset --hard", "/tmp"},
		{"command env -C /admitted-repo git reset --hard", "/tmp"},
		{"exec env -C /admitted-repo git reset --hard", "/tmp"},
		{"sudo env -C /admitted-repo git reset --hard", "/tmp"},
		{"rm /tmp/x && FOO=1 env -C /admitted-repo git reset --hard", "/tmp"},
		{"rm /repoA/x && timeout 5 env -C /repoB git reset --hard", "/repoA"},
		{"rm /repoA/x && FOO=1 sudo --chdir=/repoB git reset --hard", "/repoA"},
	} {
		if hint, ok := shellTargetHint(tc.cmd, tc.cwd); ok {
			t.Errorf("Repro1 shellTargetHint(%q, %s) = (%+v, true), want fail-closed ok=false", tc.cmd, tc.cwd, hint)
		}
	}

	// Repro 2 & 3: trailing complex segments MUST include the external target (never narrowing).
	for _, tc := range []struct {
		suffix string
		wantB  string
	}{
		{"env git -C /repoB reset --hard", "/repoB"},
		{"FOO=1 git -C /repoB reset --hard", "/repoB"},
		{"env rm -rf /repoB/a.txt", "/repoB/a.txt"},
		{"rm -rf /repoB/*.go", "/repoB"},
		{"rm /repoB/a.txt | cat", "/repoB/a.txt"},
		{"(rm /repoB/a.txt)", "/repoB/a.txt"},
	} {
		cmdTmp := "rm /tmp/x && " + tc.suffix
		hTmp, ok := shellTargetHint(cmdTmp, "/tmp")
		if !ok || len(hTmp.targetPaths) != 2 || hTmp.targetPaths[0] != "/tmp/x" || hTmp.targetPaths[1] != tc.wantB {
			t.Errorf("Repro2 shellTargetHint(%q, /tmp) = (%+v, %v), want [/tmp/x %s]", cmdTmp, hTmp, ok, tc.wantB)
		}
		cmdA := "rm /repoA/x && " + tc.suffix
		hA, ok := shellTargetHint(cmdA, "/repoA")
		if !ok || len(hA.targetPaths) != 2 || hA.targetPaths[0] != "/repoA/x" || hA.targetPaths[1] != tc.wantB {
			t.Errorf("Repro3 shellTargetHint(%q, /repoA) = (%+v, %v), want [/repoA/x %s]", cmdA, hA, ok, tc.wantB)
		}
	}

	// Benign controls MUST stay single-worktree /repoA without extra targets.
	for _, cmd := range []string{
		"git reset --hard && cargo test | tail -n 20",
		"git reset --hard && cargo test 2>&1 | tail -n 20",
	} {
		hint, ok := shellTargetHint(cmd, "/repoA")
		if !ok || hint.targetPath != "/repoA" || len(hint.targetPaths) != 0 {
			t.Errorf("benign shellTargetHint(%q, /repoA) = (%+v, %v), want (/repoA, true)", cmd, hint, ok)
		}
	}

	// Live hook binary check: verify TargetPaths sent to daemon and fail-closed deny behavior.
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	outsideDir := filepath.Join(root, "outside")
	repoA := filepath.Join(root, "repo-a")
	repoB := filepath.Join(root, "repo-b")
	for _, d := range []string{dataDir, outsideDir, repoA, repoB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var (
		mu   sync.Mutex
		locs []ipc.RecoveryBarrierLocator
	)
	startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandRecoveryBarrier || cmd.RecoveryBarrier == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			mu.Lock()
			locs = append(locs, *cmd.RecoveryBarrier)
			mu.Unlock()
			var hitsA, hitsB bool
			paths := cmd.RecoveryBarrier.TargetPaths
			if len(paths) == 0 && cmd.RecoveryBarrier.TargetPath != "" {
				paths = []string{cmd.RecoveryBarrier.TargetPath}
			}
			for _, p := range paths {
				if hostwire.PathHasPrefix(p, repoA) {
					hitsA = true
				}
				if hostwire.PathHasPrefix(p, repoB) {
					hitsB = true
				}
			}
			if hitsA && hitsB {
				return ipc.Response{}, model.NewError(model.ErrorScopeUnresolved, "spans multiple worktrees")
			}
			bid := model.NewRecoveryBundleID()
			return ipc.Response{
				Kind: ipc.ResponseRecoveryTerminal,
				RecoveryTerminal: &ipc.RecoveryTerminalResponse{
					RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
					PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
					TerminalRevisionID:       model.NewRevisionID(),
					Status:                   ipc.RecoveryRequestComplete,
					RecoveryBundleID:         &bid,
					DurableTerminalProven:    true,
				},
			}, nil
		},
	})

	snap := buildTestSnapshot(t, dataDir, 1, testManifestID, hostwire.RecoveryGateActive, hostwire.RecallCueGateDisabled, 1_000)
	snapPath := hostwire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}

	piBash := func(cwd, command string) string {
		t.Helper()
		payload := mustJSON(t, map[string]any{
			"host_kind": "pi", "cwd": cwd, "hook_event_name": "PreToolUse",
			"model": "claude", "permission_mode": "default", "session_id": "sess-r3-022",
			"tool_input": map[string]any{"command": command}, "tool_name": "bash",
			"tool_use_id": "call_r3_022", "transcript_path": nil, "turn_id": "turn-1",
		})
		o, e := invokeHookBinary(t, snapPath, payload)
		if e != "" {
			t.Fatalf("unexpected stderr: %q", e)
		}
		return o
	}

	// Repro 1 live: nested chdir wrapper after matched rm denies before RPC.
	for _, tc := range []struct{ cwd, cmd string }{
		{outsideDir, "rm /tmp/x && FOO=1 env -C " + repoA + " git reset --hard"},
		{repoA, "rm " + repoA + "/x && timeout 5 env -C " + repoB + " git reset --hard"},
	} {
		out := piBash(tc.cwd, tc.cmd)
		if !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("Repro1 live (%q) = %q, want deny", tc.cmd, out)
		}
	}

	// Repro 2 live: trailing complex targeting repoA from outsideDir routes repoA to daemon.
	out := piBash(outsideDir, "rm /tmp/x && env git -C "+repoA+" reset --hard")
	if !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("Repro2 live expected allow after repoA capture, got %q", out)
	}

	// Repro 3 live: trailing complex targeting repoB from repoA sends both -> daemon rejects -> deny!
	for _, suffix := range []string{
		"env git -C " + repoB + " reset --hard",
		"FOO=1 git -C " + repoB + " reset --hard",
		"env rm -rf " + repoB + "/a.txt",
		"rm -rf " + repoB + "/*.go",
		"rm " + repoB + "/a.txt | cat",
		"(rm " + repoB + "/a.txt)",
	} {
		cmd := "rm " + repoA + "/x && " + suffix
		out := piBash(repoA, cmd)
		if !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("Repro3 live (%q) = %q, want fail-closed deny", cmd, out)
		}
	}

	// Benign live control from repoA: single targetPath=repoA -> allow!
	benignOut := piBash(repoA, "git reset --hard && cargo test 2>&1 | tail -n 20")
	if !strings.Contains(benignOut, `"permissionDecision":"allow"`) {
		t.Fatalf("benign live expected allow, got %q", benignOut)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(locs) != 8 {
		t.Fatalf("expected 8 barrier RPCs (1 Repro2 + 6 Repro3 + 1 benign; 0 for Repro1), got %d: %+v", len(locs), locs)
	}
	if len(locs[0].TargetPaths) != 2 || locs[0].TargetPaths[0] != "/tmp/x" || locs[0].TargetPaths[1] != repoA {
		t.Errorf("locs[0] Repro2 = %+v, want [/tmp/x %s]", locs[0].TargetPaths, repoA)
	}
	if locs[7].TargetPath != repoA || len(locs[7].TargetPaths) != 0 {
		t.Errorf("locs[7] benign = (%q, %v), want (%q, nil)", locs[7].TargetPath, locs[7].TargetPaths, repoA)
	}
}
