//go:build linux

package hook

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

	"evertrace/core/buildinfo"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/edge/wire/pi"
)

const (
	testConvID     = "1ef42da6-2578-4c43-856c-b2f85c301c23"
	testBoundToken = "@bound:v1:01234567890123456789012345678901"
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
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, "../../cmd/evertrace-hook")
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

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func buildTestSnapshot(t *testing.T, dataDir string, gen uint64) *wire.RuntimeSnapshot {
	t.Helper()
	var cfgHash [32]byte
	for i := range cfgHash {
		cfgHash[i] = 7
	}
	snap, err := wire.ForDataDir(dataDir, gen, cfgHash)
	if err != nil {
		t.Fatalf("ForDataDir: %v", err)
	}
	return snap
}

func newDataDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(shortTempDir(t), "data")
	mkdirs(t, d)
	return d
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

func publishSnap(t *testing.T, dataDir string, gen uint64) (*wire.RuntimeSnapshot, string) {
	t.Helper()
	mkdirs(t, dataDir)
	snap := buildTestSnapshot(t, dataDir, gen)
	snapPath := wire.SnapshotPath(dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatalf("Publish snapshot: %v", err)
	}
	return snap, snapPath
}

type mockHookDaemon struct {
	srv      *ipc.LocalServer
	mu       sync.Mutex
	cmds     []ipc.Command
	observed []ipc.ObserveSessionSourceCommand
}

type mockDaemonOpts struct {
	requireHookClient bool
}

func startStandardMockDaemon(t *testing.T, dataDir string, opts mockDaemonOpts) *mockHookDaemon {
	t.Helper()
	d := &mockHookDaemon{}
	d.srv = startMockHookDaemon(t, dataDir, ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if opts.requireHookClient && cc.ClientKind != ipc.ClientHook {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "hook only")
			}
			d.mu.Lock()
			d.cmds = append(d.cmds, cmd)
			if cmd.ObserveSessionSource != nil {
				d.observed = append(d.observed, *cmd.ObserveSessionSource)
			}
			d.mu.Unlock()
			switch cmd.Kind {
			case ipc.CommandIssueMcpBinding:
				return ipc.Response{
					Kind:             ipc.ResponseMcpBindingIssued,
					McpBindingIssued: &ipc.McpBindingIssuedResponse{BoundWorkspace: testBoundToken, ExpiresAtUS: math.MaxInt64},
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
	return d
}

func (d *mockHookDaemon) cmdCount(kind ipc.CommandKind) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.cmds {
		if c.Kind == kind {
			n++
		}
	}
	return n
}

func (d *mockHookDaemon) allCmds() []ipc.Command {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]ipc.Command(nil), d.cmds...)
}

func (d *mockHookDaemon) allObserved() []ipc.ObserveSessionSourceCommand {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]ipc.ObserveSessionSourceCommand(nil), d.observed...)
}

func invokeHookOut(t *testing.T, snapPath, dir string, stdinPayload []byte) string {
	t.Helper()
	cmd := exec.Command(compiledHookBinary(t), "--runtime-snapshot", snapPath)
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(stdinPayload)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("evertrace-hook must always exit 0, got err=%v stderr=%s", err, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", errBuf.String())
	}
	return out.String()
}

type hookCase struct {
	name     string
	snapPath string
	dir      string
	payload  []byte
	exact    bool
	wantOut  string
	wants    []string
}

func runHookCases(t *testing.T, defaultSnap, defaultDir string, cases []hookCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp, dir := tc.snapPath, tc.dir
			if sp == "" {
				sp = defaultSnap
			}
			if dir == "" {
				dir = defaultDir
			}
			out := invokeHookOut(t, sp, dir, tc.payload)
			if tc.exact {
				if out != tc.wantOut {
					t.Fatalf("got out=%q, want %q", out, tc.wantOut)
				}
				return
			}
			for _, w := range tc.wants {
				if !strings.Contains(out, w) {
					t.Fatalf("got out=%q, missing %q", out, w)
				}
			}
		})
	}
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

func agyPrePayload(t *testing.T, cwd string, step int, callID, name, tx string, args map[string]any) []byte {
	t.Helper()
	m := map[string]any{
		"hookEventName": "PreToolUse", "conversationId": testConvID, "cwd": cwd, "stepIdx": step,
		"toolCall": map[string]any{"id": callID, "name": name, "args": args},
	}
	if tx != "" {
		m["transcriptPath"] = tx
	}
	return mustJSON(t, m)
}

func assertNoSpoolCASKeysCreated(t *testing.T, dataDir string) {
	t.Helper()
	for _, sub := range []string{"spool", "cas", "keys"} {
		if _, err := os.Stat(filepath.Join(dataDir, sub)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s directory created on normal hook path (err=%v)", sub, err)
		}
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

func assertBoundedOversizedFailOpen(t *testing.T, snapPath, prefix, suffix, wantOut string) {
	t.Helper()
	hugeBody := &zeroAllocRepeatReader{b: 'X', remaining: 100 << 20}
	stdin := io.MultiReader(strings.NewReader(prefix), hugeBody, strings.NewReader(suffix))
	var outBuf bytes.Buffer
	if err := runHook([]string{"--runtime-snapshot", snapPath}, stdin, passthroughWriter{&outBuf}); err != nil {
		t.Fatalf("runHook returned error: %v", err)
	}
	if outBuf.String() != wantOut {
		t.Fatalf("runHook out=%q, want %q", outBuf.String(), wantOut)
	}
	if hugeBody.readTotal > int64(wire.MaxCaptureHookInput)+1 {
		t.Fatalf("runHook read %d bytes from 100 MiB body, exceeding 1 MiB guard", hugeBody.readTotal)
	}
}

func TestHookVersionAndSilentInvalidArgs(t *testing.T) {
	bin := compiledHookBinary(t)
	run := func(args ...string) (string, string) {
		t.Helper()
		c := exec.Command(bin, args...)
		var o, e bytes.Buffer
		c.Stdout, c.Stderr = &o, &e
		if err := c.Run(); err != nil {
			t.Fatalf("args=%v expected exit 0, got %v", args, err)
		}
		return o.String(), e.String()
	}

	want := "evertrace-hook " + buildinfo.Version + "\n"
	if out, errOut := run("--version"); out != want || errOut != "" {
		t.Fatalf("--version stdout=%q stderr=%q want=%q", out, errOut, want)
	}
	for _, args := range [][]string{
		{}, {"--unknown"}, {"--runtime-snapshot"}, {"--runtime-snapshot", "/nonexistent", "--extra"},
	} {
		if out, errOut := run(args...); out != "" || errOut != "" {
			t.Fatalf("args=%v expected silent output, got stdout=%q stderr=%q", args, out, errOut)
		}
	}
}

func TestProbeRouteAndAdversarialDispatch(t *testing.T) {
	snap := buildTestSnapshot(t, shortTempDir(t), 1)
	baseTool := `"conversationId":"c1","cwd":"/tmp","stepIdx":1,"toolCall":{"id":"t1","name":"read_file","args":{}}`

	for _, tc := range []struct {
		name       string
		raw        string
		oversized  bool
		checkRoute bool
		wantRoute  wire.HookPayloadRoute
		wantErr    bool
		wantOut    string
	}{
		{"escaped_agy", `{"\u0068ookEventName":"PreToolUse",` + baseTool + `}`, false, true, wire.RouteFallback, false, `{"decision":"allow"}`},
		{"nested_unknown", `{"payload":{"hook_event_name":"PreToolUse","toolCall":{"id":"1"}}}`, false, true, wire.RouteFallback, true, ""},
		{
			"nested_in_agy",
			`{"hookEventName":"PreToolUse","conversationId":"c1","cwd":"/tmp","stepIdx":1,` +
				`"toolCall":{"id":"t1","name":"read_file","args":{"hook_event_name":"Stop"}}}`,
			false, true, wire.RouteAgy, false, `{"decision":"allow"}`,
		},
		{"bom_agy", "\ufeff" + `{"hookEventName":"PreToolUse",` + baseTool + `}`, false, false, 0, true, ""},
		{
			"ws_stop",
			"  \n\t " + `{"hookEventName":"Stop","conversationId":"c1","cwd":"/tmp","executionNum":0}` + " \n",
			false, false, 0, false, `{"decision":""}`,
		},
		{"conflict", `{"hookEventName":"PreToolUse","hook_event_name":"Stop",` + baseTool + `}`, false, true, wire.RouteAgy, false, `{"decision":"allow"}`},
		{
			"oversized_pre",
			fmt.Sprintf(`{"hookEventName":"PreToolUse","extra":%q}`, strings.Repeat("A", 4096)),
			true, false, 0, false, `{"decision":"allow"}`,
		},
		{"array_payload", `[1, 2, 3]`, false, false, 0, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			if tc.checkRoute && wire.ProbeHookPayloadRoute(raw) != tc.wantRoute {
				t.Fatalf("probe route = %v, want %v", wire.ProbeHookPayloadRoute(raw), tc.wantRoute)
			}
			var buf bytes.Buffer
			err := dispatchTo(snap, raw, tc.oversized, time.Now(), passthroughWriter{&buf})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (out=%q)", buf.String())
				}
				return
			}
			if err != nil || buf.String() != tc.wantOut {
				t.Fatalf("dispatchTo = (%v, %q), want (nil, %q)", err, buf.String(), tc.wantOut)
			}
		})
	}
}

func TestCodexNativeHotPathsBindingRewriteAndFailOpen(t *testing.T) {
	dataDir := newDataDir(t)
	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{requireHookClient: true})
	_, snapPath := publishSnap(t, dataDir, 1)
	sid := "019d0000-0000-7000-8000-000000000099"
	tr := fmt.Sprintf("/tmp/sessions/--workspace-project--/2026-12-04T08-00-00-000Z_%s.jsonl", sid)

	nonEtPre := mustJSON(t, map[string]any{
		"host_kind": "codex", "cwd": "/workspace/project", "hook_event_name": "PreToolUse",
		"model": "gpt-5", "permission_mode": "default", "session_id": sid,
		"tool_input": map[string]any{"path": "/workspace/project/README.md"},
		"tool_name":  "read_file", "tool_use_id": "call-ro", "transcript_path": tr, "turn_id": "turn-1",
	})
	if out := invokeHookOut(t, snapPath, "", nonEtPre); out != "" {
		t.Fatalf("non-EverTrace PreToolUse expected silent output, got out=%q", out)
	}
	if n := len(daemon.allCmds()); n != 0 {
		t.Fatalf("non-EverTrace Codex PreToolUse MUST make 0 IPC calls, got %d", n)
	}

	mcpCodex := fmt.Sprintf(
		`{"agent_id":"agent-native","cwd":"/workspace/project","hook_event_name":"PreToolUse",`+
			`"model":"gpt-5","permission_mode":"default","session_id":"session-native",`+
			`"tool_input":{"action":"search","workspace":"@active","input":"needle","refs":["atom:a"]},`+
			`"tool_name":"%s","tool_use_id":"tool-native","transcript_path":null,"turn_id":"turn-native"}`,
		wire.EvertraceToolName,
	)
	wantRewrite := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",` +
		`"updatedInput":{"action":"search","workspace":"` + testBoundToken + `","input":"needle","refs":["atom:a"]}}}`

	offlineData := filepath.Join(shortTempDir(t), "data")
	_, offlineSnapPath := publishSnap(t, offlineData, 1)

	runHookCases(t, snapPath, "", []hookCase{
		{name: "mcp_rewrite", payload: []byte(mcpCodex), exact: true, wantOut: wantRewrite},
		{name: "other_mcp_tool", payload: []byte(strings.ReplaceAll(mcpCodex, wire.EvertraceToolName, "mcp__other__evertrace")), exact: true},
		{name: "unknown_field", payload: []byte(strings.Replace(mcpCodex, "{", `{"unknown":true,`, 1)), exact: true},
		{
			name: "post_rich", exact: true,
			payload: mustJSON(t, map[string]any{
				"host_kind": "pi", "cwd": "/workspace/project", "hook_event_name": "PostToolUse",
				"model": "claude-sonnet-4-5", "permission_mode": "default", "session_id": sid,
				"tool_input": map[string]any{"command": "go test"}, "tool_response": map[string]any{"ok": true},
				"tool_name": "bash", "tool_use_id": "call_1/0", "transcript_path": tr, "turn_id": "turn-1",
			}),
		},
		{
			name: "stop", exact: true,
			payload: mustJSON(t, map[string]any{
				"host_kind": "codex", "cwd": "/workspace/project", "hook_event_name": "Stop",
				"model": "gpt-5", "permission_mode": "default", "session_id": sid,
				"transcript_path": tr, "turn_id": "turn-1", "reason": "completed",
			}),
		},
		{name: "offline_fail_open", snapPath: offlineSnapPath, payload: []byte(mcpCodex), exact: true},
	})

	if daemon.cmdCount(ipc.CommandIssueMcpBinding) != 1 || daemon.cmdCount(ipc.CommandObserveSessionSource) != 2 {
		t.Fatalf("expected 1 IssueMcpBinding + 2 ObserveSessionSource, got binding=%d observe=%d",
			daemon.cmdCount(ipc.CommandIssueMcpBinding), daemon.cmdCount(ipc.CommandObserveSessionSource))
	}
	assertNoSpoolCASKeysCreated(t, dataDir)
	assertNoSpoolCASKeysCreated(t, offlineData)
}

func TestAgyHooksBindingAndStop(t *testing.T) {
	dataDir := newDataDir(t)
	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})

	_, snapPath := publishSnap(t, dataDir, 7)
	fullTx := fmt.Sprintf("/home/u/.gemini/antigravity/brain/%s/.system_generated/logs/transcript_full.jsonl", testConvID)
	canonTx := fmt.Sprintf("/home/u/.gemini/antigravity/brain/%s/.system_generated/logs/transcript.jsonl", testConvID)

	lazy := agyPrePayload(t, "/work/repo-a", 2, "call_lazy", "call_mcp_tool", fullTx, map[string]any{
		"ServerName": "evertrace_memory", "ToolName": "evertrace",
		"Arguments": map[string]any{"action": "search", "workspace": "@active", "input": "hello"},
	})
	lazyOut := parseJSONObj(t, invokeHookOut(t, snapPath, "", lazy))
	if lazyOut["decision"] != "allow" ||
		lazyOut["overwrite"].(map[string]any)["Arguments"].(map[string]any)["workspace"] != testBoundToken {
		t.Fatalf("lazy AGY rewrite = %#v", lazyOut)
	}

	eager := agyPrePayload(t, "/work/repo-b", 3, "call_eager", "mcp_evertrace_memory_evertrace", fullTx, map[string]any{
		"action": "search", "workspace": "@active", "input": "world", "toolSummary": "Search EverTrace",
	})
	if out := invokeHookOut(t, snapPath, "", eager); out != `{"decision":"allow","overwrite":{"workspace":"`+testBoundToken+`"}}` {
		t.Fatalf("eager AGY rewrite = %q", out)
	}

	recorded := daemon.allCmds()
	if len(recorded) != 2 || recorded[0].IssueMcpBinding == nil ||
		*recorded[0].IssueMcpBinding.BoundCwd != "/work/repo-a" ||
		*recorded[0].IssueMcpBinding.TranscriptPath != canonTx ||
		*recorded[1].IssueMcpBinding.BoundCwd != "/work/repo-b" {
		t.Fatalf("unexpected AGY binding commands: %#v", recorded)
	}

	for _, tc := range []struct {
		name, tool string
		args       map[string]any
	}{
		{"read_file", "read_file", map[string]any{"Path": "/work/repo/a.go"}},
		{"run_command", "run_command", map[string]any{"CommandLine": "git reset --hard HEAD~1"}},
		{"edit_file", "edit_file", map[string]any{"Path": "/work/repo/src/lib.go"}},
	} {
		out := parseJSONObj(t, invokeHookOut(t, snapPath, "", agyPrePayload(t, "/work/repo", 4, "c1", tc.tool, "", tc.args)))
		if out["decision"] != "allow" {
			t.Fatalf("%s = %#v, want decision=allow", tc.name, out)
		}
	}

	childID := "0eeec7e3-7e58-4cd5-aaac-1a656aafcd4e"
	childTx := fmt.Sprintf("/home/u/.gemini/antigravity/brain/%s/.system_generated/logs/transcript.jsonl", childID)
	_, offPath := publishSnap(t, filepath.Join(shortTempDir(t), "data"), 7)
	explicitWS := agyPrePayload(t, "/work/repo-a", 2, "call_lazy", "call_mcp_tool", "", map[string]any{
		"ServerName": "evertrace_memory", "ToolName": "evertrace",
		"Arguments": map[string]any{"action": "search", "workspace": "path_hint:/work/repo-a", "input": "hello"},
	})
	invalidPre := agyPrePayload(t, "relative/not-abs", 0, "c1", "write_file", "", map[string]any{})

	agyEv := func(event, convID, cwd string, extra map[string]any) []byte {
		m := map[string]any{"hookEventName": event, "conversationId": convID, "cwd": cwd}
		for k, v := range extra {
			m[k] = v
		}
		return mustJSON(t, m)
	}
	runHookCases(t, snapPath, "", []hookCase{
		{
			name: "pre_inv_0", exact: true, wantOut: "{}",
			payload: agyEv("PreInvocation", testConvID, "/work/repo", map[string]any{"transcriptPath": fullTx, "invocationNum": 0, "initialNumSteps": 1}),
		},
		{
			name: "pre_inv_1", exact: true, wantOut: "{}",
			payload: agyEv("PreInvocation", testConvID, "/work/repo", map[string]any{"transcriptPath": fullTx, "invocationNum": 1, "initialNumSteps": 2}),
		},
		{
			name: "session_start_child", exact: true, wantOut: "{}",
			payload: agyEv("SessionStart", childID, "/work/repo", map[string]any{"rootConversationId": testConvID, "transcriptPath": childTx}),
		},
		{
			name: "stop_agy", exact: true, wantOut: `{"decision":""}`,
			payload: agyEv("Stop", testConvID, "/work/repo", map[string]any{
				"transcriptPath": fullTx, "executionNum": 0, "terminationReason": "NO_TOOL_CALL", "fullyIdle": true,
			}),
		},
		{name: "invalid_stop", exact: true, wantOut: `{"decision":""}`, payload: agyEv("Stop", testConvID, "relative/not-abs", nil)},
		{name: "offline_explicit_ws", snapPath: offPath, payload: explicitWS, exact: true, wantOut: `{"decision":"allow"}`},
		{name: "offline_active_deny", snapPath: offPath, payload: lazy, wants: []string{`"decision":"deny"`, "@active"}},
		{name: "invalid_pre_allow", payload: invalidPre, exact: true, wantOut: `{"decision":"allow"}`},
	})

	assertNoSpoolCASKeysCreated(t, dataDir)
}

func TestRealNodeJSPiExtensionWithCompiledGoHookBinary(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available in PATH")
	}

	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	_, snapPath := publishSnap(t, dataDir, 1)

	renderedExt, err := pi.RenderManagedExtension(compiledHookBinary(t), snapPath)
	if err != nil {
		t.Fatalf("RenderManagedExtension: %v", err)
	}
	extFile := filepath.Join(root, "ext.ts")
	if err := os.WriteFile(extFile, renderedExt, 0o600); err != nil {
		t.Fatal(err)
	}
	runNode := func(name, src string) string {
		t.Helper()
		f := filepath.Join(root, name)
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("node", f).CombinedOutput()
		if err != nil {
			t.Fatalf("node %s failed: %v\n%s", name, err, out)
		}
		return string(out)
	}

	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})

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

	liveParsed := parseJSONObj(t, runNode("driver-live.mts", liveDriver))
	if liveParsed["prePrompt"] != nil || liveParsed["boundWs"] != testBoundToken || liveParsed["resetRes"] != nil {
		t.Fatalf("unexpected live driver result: %#v", liveParsed)
	}

	if daemon.cmdCount(ipc.CommandObserveSessionSource) != 5 ||
		daemon.cmdCount(ipc.CommandIssueMcpBinding) != 1 {
		t.Fatalf("unexpected live UDS calls: observe=%d bind=%d",
			daemon.cmdCount(ipc.CommandObserveSessionSource),
			daemon.cmdCount(ipc.CommandIssueMcpBinding))
	}
	assertNoSpoolCASKeysCreated(t, dataDir)
}

func TestOversizedPayloadFailOpenGuard(t *testing.T) {
	_, snapPath := publishSnap(t, filepath.Join(shortTempDir(t), "data"), 1)
	for _, tc := range []struct {
		name, prefix, suffix, wantOut string
	}{
		{"native_100MiB_silent_fail_open", `{"hook_event_name":"PreToolUse","tool_input":{"input":"`, `"}}`, ""},
		{
			"agy_pre_100MiB_allow_fallback",
			`{"hookEventName":"PreToolUse","toolCall":{"id":"c1","name":"write_file","args":{"Content":"`,
			`"}}}`,
			`{"decision":"allow"}`,
		},
		{"agy_stop_100MiB_stop_fallback", `{"hookEventName":"Stop","lastUserInput":"`, `"}`, `{"decision":""}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBoundedOversizedFailOpen(t, snapPath, tc.prefix, tc.suffix, tc.wantOut)
		})
	}
}

func TestPiSessionStartForkSetsFreshCwd(t *testing.T) {
	dataDir := newDataDir(t)
	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})
	_, snapPath := publishSnap(t, dataDir, 1)

	cwd := "/workspace/pi-fork-repo"
	for _, tc := range []struct{ source, sid, tr string }{
		{"fork", "pi-fork-sess", "/tmp/pi-sessions/fork-1.jsonl"},
		{"resume", "pi-resume-sess", "/tmp/pi-sessions/resume-1.jsonl"},
	} {
		payload := mustJSON(t, map[string]any{
			"host_kind": "pi", "hook_event_name": "SessionStart", "source": tc.source,
			"session_id": tc.sid, "cwd": cwd, "model": "claude",
			"permission_mode": "default", "transcript_path": tc.tr,
		})
		if o := invokeHookOut(t, snapPath, "", payload); o != "" {
			t.Fatalf("Pi SessionStart %s out=%q", tc.source, o)
		}
	}

	observed := daemon.allObserved()
	if len(observed) != 2 ||
		observed[0].SessionID != "pi-fork-sess" || observed[0].FreshSessionCwd == nil || *observed[0].FreshSessionCwd != cwd ||
		observed[1].SessionID != "pi-resume-sess" || observed[1].FreshSessionCwd != nil {
		t.Fatalf("unexpected SessionStart observations: %+v", observed)
	}
}
