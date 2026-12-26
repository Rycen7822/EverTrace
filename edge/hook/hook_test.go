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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/core/buildinfo"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/edge/wire/agy"
	"evertrace/edge/wire/pi"
)

const (
	testConvID     = "1ef42da6-2578-4c43-856c-b2f85c301c23"
	testBoundToken = "@bound:v1:01234567890123456789012345678901"
	testManifestID = "native-hook-v1-generation-1"
	piAllowStr     = `"permissionDecision":"allow"`
	piDenyStr      = `"permissionDecision":"deny"`
	agyAllowStr    = `"decision":"allow"`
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

func buildTestSnapshot(
	t *testing.T, dataDir string, gen uint64, manifest string, recGate wire.RecoveryGateMode, timeoutMs uint32,
) *wire.RuntimeSnapshot {
	t.Helper()
	if timeoutMs == 0 {
		timeoutMs = 1_000
	}
	recManifest := ""
	if recGate == wire.RecoveryGateActive {
		recManifest = manifest
	}
	var cfgHash [32]byte
	for i := range cfgHash {
		cfgHash[i] = 7
	}
	snap, err := wire.ForDataDir(
		dataDir, gen,
		wire.SpoolLimits{HighWatermarkBytes: 1 << 20, LowWatermarkBytes: 512 << 10, MaxMainFiles: 4, EmergencySlots: 2},
		wire.RecoverySnapshotSettings{
			Gate: recGate, PreflightTimeoutMs: timeoutMs, EffectiveConfigHash: cfgHash,
			AdapterManifestID: recManifest, ClassifierRevision: 1,
			MaxBundleBytes: 4 << 20, MaxUntrackedFileBytes: 1 << 20, MaxUntrackedTotalBytes: 2 << 20,
		},
	)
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

func publishDefaultSnap(t *testing.T, dataDir string, gate wire.RecoveryGateMode) (*wire.RuntimeSnapshot, string) {
	t.Helper()
	return publishSnap(t, dataDir, 1, testManifestID, gate, 1_000)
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

func recoveryTerminalResp(req *ipc.RecoveryBarrierLocator, status ipc.RecoveryRequestStatus) ipc.Response {
	var bid *model.RecoveryBundleID
	if status == ipc.RecoveryRequestComplete {
		id := model.NewRecoveryBundleID()
		bid = &id
	}
	return ipc.Response{
		Kind: ipc.ResponseRecoveryTerminal,
		RecoveryTerminal: &ipc.RecoveryTerminalResponse{
			RecoveryCaptureRequestID: req.RecoveryCaptureRequestID, PendingRevisionID: req.PendingRevisionID,
			TerminalRevisionID: model.NewRevisionID(), Status: status,
			RecoveryBundleID: bid, DurableTerminalProven: true,
		},
	}
}

func publishSnap(
	t *testing.T, dataDir string, gen uint64, manifest string, recGate wire.RecoveryGateMode, timeoutMs uint32,
) (*wire.RuntimeSnapshot, string) {
	t.Helper()
	mkdirs(t, dataDir)
	snap := buildTestSnapshot(t, dataDir, gen, manifest, recGate, timeoutMs)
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
	barriers []ipc.RecoveryBarrierLocator
	observed []ipc.ObserveSessionSourceCommand
}

type mockDaemonOpts struct {
	requireHookClient bool
	onBarrier         func(*ipc.RecoveryBarrierLocator) (ipc.Response, error)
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
			if cmd.RecoveryBarrier != nil {
				d.barriers = append(d.barriers, *cmd.RecoveryBarrier)
			}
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
			case ipc.CommandRecoveryBarrier:
				if cmd.RecoveryBarrier == nil {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "missing barrier")
				}
				if opts.onBarrier != nil {
					return opts.onBarrier(cmd.RecoveryBarrier)
				}
				return recoveryTerminalResp(cmd.RecoveryBarrier, ipc.RecoveryRequestComplete), nil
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

func (d *mockHookDaemon) allBarriers() []ipc.RecoveryBarrierLocator {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]ipc.RecoveryBarrierLocator(nil), d.barriers...)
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

func piPrePayload(t *testing.T, cwd, sid, tool, callID string, input any) []byte {
	t.Helper()
	return mustJSON(t, map[string]any{
		"host_kind": "pi", "cwd": cwd, "hook_event_name": "PreToolUse",
		"model": "claude", "permission_mode": "default", "session_id": sid,
		"tool_input": input, "tool_name": tool,
		"tool_use_id": callID, "transcript_path": nil, "turn_id": "turn-1",
	})
}

func piBashPayload(t *testing.T, cwd, sid, callID, command string) []byte {
	t.Helper()
	return piPrePayload(t, cwd, sid, "bash", callID, map[string]any{"command": command})
}

func piBashCase(t *testing.T, name, cwd, sid, callID, cmd, want string) hookCase {
	t.Helper()
	return hookCase{name: name, payload: piBashPayload(t, cwd, sid, callID, cmd), wants: []string{want}}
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

func assertBoundedOversizedRun(t *testing.T, snapPath, prefix, suffix, wantOut string, exact bool) {
	t.Helper()
	hugeBody := &zeroAllocRepeatReader{b: 'X', remaining: 100 << 20}
	stdin := io.MultiReader(strings.NewReader(prefix), hugeBody, strings.NewReader(suffix))
	var outBuf bytes.Buffer
	if err := runHook([]string{"--runtime-snapshot", snapPath}, stdin, passthroughWriter{&outBuf}); err != nil {
		t.Fatalf("runHook returned error: %v", err)
	}
	if exact {
		if outBuf.String() != wantOut {
			t.Fatalf("runHook out=%q, want %q", outBuf.String(), wantOut)
		}
	} else if !strings.Contains(outBuf.String(), wantOut) {
		t.Fatalf("runHook out=%q, want substring %q", outBuf.String(), wantOut)
	}
	if hugeBody.readTotal > wire.MaxOversizedScanBytes {
		t.Fatalf("runHook read %d bytes from 100 MiB body, exceeding cap %d", hugeBody.readTotal, wire.MaxOversizedScanBytes)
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
	snap := buildTestSnapshot(t, shortTempDir(t), 1, testManifestID, wire.RecoveryGateDisabled, 500)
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
	_, snapPath := publishSnap(t, dataDir, 1, testManifestID, wire.RecoveryGateDisabled, 500)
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
	_, offlineSnapPath := publishSnap(t, offlineData, 1, testManifestID, wire.RecoveryGateDisabled, 500)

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
		{
			name: "oversized_post", exact: true,
			payload: []byte(fmt.Sprintf(
				`{"host_kind":"pi","cwd":"/workspace/project","hook_event_name":"PostToolUse","model":"claude",`+
					`"permission_mode":"default","session_id":%q,"transcript_path":%q,"turn_id":"turn-1",`+
					`"tool_use_id":"call-big","tool_name":"bash","tool_input":{"command":"cat"},`+
					`"tool_response":{"output":"%s"}}`,
				sid, tr, strings.Repeat("X", wire.MaxCaptureHookInput+256),
			)),
		},
		{
			name: "oversized_mcp", wants: []string{piDenyStr},
			payload: []byte(fmt.Sprintf(
				`{"host_kind":"codex","cwd":"/workspace/project","hook_event_name":"PreToolUse",`+
					`"session_id":%q,"tool_name":%q,"tool_input":{"input":"%s"}}`,
				sid, wire.EvertraceToolName, strings.Repeat("Z", wire.MaxCaptureHookInput+64),
			)),
		},
		{name: "offline_fail_open", snapPath: offlineSnapPath, payload: []byte(mcpCodex), exact: true},
	})

	if daemon.cmdCount(ipc.CommandIssueMcpBinding) != 1 || daemon.cmdCount(ipc.CommandObserveSessionSource) != 3 {
		t.Fatalf("expected 1 IssueMcpBinding + 3 ObserveSessionSource, got binding=%d observe=%d",
			daemon.cmdCount(ipc.CommandIssueMcpBinding), daemon.cmdCount(ipc.CommandObserveSessionSource))
	}
	assertNoSpoolCASKeysCreated(t, dataDir)
	assertNoSpoolCASKeysCreated(t, offlineData)
}

func TestPiActiveRecoveryBarrierFailClosedAndNotAdmitted(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	worktree := filepath.Join(root, "repo")
	sub := filepath.Join(worktree, "sub")
	mkdirs(t, dataDir, worktree, sub)

	var (
		mu   sync.Mutex
		step int
	)
	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{
		onBarrier: func(loc *ipc.RecoveryBarrierLocator) (ipc.Response, error) {
			mu.Lock()
			cur := step
			step++
			mu.Unlock()
			switch cur {
			case 0, 4:
				return recoveryTerminalResp(loc, ipc.RecoveryRequestComplete), nil
			case 1:
				return recoveryTerminalResp(loc, ipc.RecoveryRequestFailed), nil
			case 2:
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "untracked benign")
			default:
				return ipc.Response{}, model.NewError(model.ErrorInternal, "probe error")
			}
		},
	})
	srv := daemon.srv
	_, snapPath := publishDefaultSnap(t, dataDir, wire.RecoveryGateActive)

	sid := "pi-recovery-sess"
	piBash := func(cwd, callID, cmdStr string) []byte { return piBashPayload(t, cwd, sid, callID, cmdStr) }
	customPayload := piPrePayload(t, worktree, sid, "deploy_patch", "call_custom_1", map[string]any{"target": "a.go"})

	runHookCases(t, snapPath, "", []hookCase{
		{name: "read_only", payload: piPrePayload(t, worktree, sid, "read", "call_ro", map[string]any{"path": "a.go"}), wants: []string{piAllowStr}},
		{name: "step0_complete", payload: piBash(worktree, "call_1", "git reset --hard"), wants: []string{piAllowStr}},
		{name: "step1_failed", payload: piBash(worktree, "call_2", "cd sub && git reset --hard"), wants: []string{piDenyStr}},
		{name: "step2_not_admitted", payload: piBash(worktree, "call_2b", "rm untracked.txt"), wants: []string{piAllowStr}},
		{name: "step3_internal", payload: piBash(worktree, "call_2c", "git reset --hard"), wants: []string{piDenyStr}},
		{name: "step4_custom_allow", payload: customPayload, wants: []string{piAllowStr}},
	})

	_ = srv.Close()

	overPad := strings.Repeat("Z", wire.MaxCaptureHookInput+64)
	overPi := func(tool, field string) []byte {
		return []byte(fmt.Sprintf(
			`{"host_kind":"pi","cwd":%q,"hook_event_name":"PreToolUse","session_id":"s1","tool_name":%q,"tool_input":{%q:%q}}`,
			worktree, tool, field, overPad,
		))
	}
	truncIn := map[string]any{"_truncated": true}
	runHookCases(t, snapPath, "", []hookCase{
		{name: "offline_custom", payload: customPayload, wants: []string{piDenyStr}},
		{name: "trunc_bash", payload: piPrePayload(t, worktree, sid, "bash", "call_trunc_bash", truncIn), wants: []string{piDenyStr}},
		{name: "trunc_custom", payload: piPrePayload(t, worktree, sid, "deploy_patch", "call_trunc_deploy_patch", truncIn), wants: []string{piDenyStr}},
		{
			name:    "over_64k_bash",
			payload: piBash(worktree, "call_over", "echo "+strings.Repeat("x", 70_000)+" && git reset --hard"),
			wants:   []string{piDenyStr, "command_too_large", "exceeds classifier budget"},
		},
		{name: "complex_var_rm", payload: piBash(worktree, "call_cx", "rm -rf $VAR"), wants: []string{piAllowStr}},
		{name: "complex_var_chain", payload: piBash(worktree, "call_cx", "echo $VAR && git reset --hard"), wants: []string{piAllowStr}},
		{name: "complex_pipe", payload: piBash(worktree, "call_cx", "cat a | rm tracked.txt"), wants: []string{piAllowStr}},
		{name: "offline_rm_chain", payload: piBash(worktree, "call_off", "rm tracked.txt && cargo test"), wants: []string{piDenyStr}},
		{name: "offline_reset_pipe", payload: piBash(worktree, "call_off", "git reset --hard && cargo test 2>&1 | tail -n 20"), wants: []string{piDenyStr}},
		{name: "offline_sub_cd", payload: piBash(sub, "call_off", fmt.Sprintf("cd %s && git reset --hard", worktree)), wants: []string{piDenyStr}},
		{name: "oversized_pi_write", payload: overPi("write", "content"), wants: []string{piDenyStr}},
		{name: "oversized_pi_read", payload: overPi("read", "extra"), wants: []string{piAllowStr}},
	})

	slowData := filepath.Join(shortTempDir(t), "data")
	mkdirs(t, slowData)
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
	_, slowSnapPath := publishSnap(t, slowData, 1, testManifestID, wire.RecoveryGateActive, 120)
	slowReset := piBashPayload(t, worktree, "pi-slow", "call_slow", "git reset --hard")
	if out := invokeHookOut(t, slowSnapPath, "", slowReset); !strings.Contains(out, piDenyStr) {
		t.Fatalf("timeout under Active mode expected deny, got %q", out)
	}
	if err := os.Chmod(slowSrv.SocketPath(), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := invokeHookOut(t, slowSnapPath, "", slowReset); !strings.Contains(out, piDenyStr) {
		t.Fatalf("permissive socket under Active mode expected deny, got %q", out)
	}
	_ = os.Chmod(slowSrv.SocketPath(), 0o600)

	assertNoSpoolCASKeysCreated(t, dataDir)
}

func TestAgyHooksBindingRecoveryRecallCueAndStop(t *testing.T) {
	dataDir := newDataDir(t)
	var (
		mu          sync.Mutex
		barrierMode = "complete"
	)
	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{
		onBarrier: func(loc *ipc.RecoveryBarrierLocator) (ipc.Response, error) {
			mu.Lock()
			mode := barrierMode
			mu.Unlock()
			switch mode {
			case "complete":
				return recoveryTerminalResp(loc, ipc.RecoveryRequestComplete), nil
			case "failed":
				return recoveryTerminalResp(loc, ipc.RecoveryRequestFailed), nil
			case "not_admitted":
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "not admitted")
			default:
				return ipc.Response{}, model.NewError(model.ErrorStoreCorrupt, "corrupt")
			}
		},
	})

	_, snapPath := publishSnap(t, dataDir, 7, "native-hook-v1-generation-7", wire.RecoveryGateActive, 1_000)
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
		name, mode, tool, wantDec, wantReason string
		args                                  map[string]any
	}{
		{"read_file", "complete", "read_file", "allow", "", map[string]any{"Path": "/work/repo/a.go"}},
		{"git_status", "complete", "run_command", "allow", "", map[string]any{"CommandLine": "git status"}},
		{"missing_cmd", "complete", "run_command", "deny", "", map[string]any{}},
		{"over_64k", "complete", "run_command", "deny", "command_too_large", map[string]any{"CommandLine": "echo " + strings.Repeat("a", 70_000)}},
		{"reset_complete", "complete", "run_command", "allow", "", map[string]any{"CommandLine": "git reset --hard HEAD~1"}},
		{"edit_complete", "complete", "edit_file", "allow", "", map[string]any{"Path": "/work/repo/src/lib.go"}},
		{"not_admitted", "not_admitted", "run_command", "allow", "", map[string]any{"CommandLine": "git reset --hard"}},
		{"failed", "failed", "run_command", "deny", "", map[string]any{"CommandLine": "git reset --hard"}},
		{"corrupt", "corrupt", "run_command", "deny", "", map[string]any{"CommandLine": "git reset --hard"}},
	} {
		mu.Lock()
		barrierMode = tc.mode
		mu.Unlock()
		out := parseJSONObj(t, invokeHookOut(t, snapPath, "", agyPrePayload(t, "/work/repo", 4, "c1", tc.tool, "", tc.args)))
		if out["decision"] != tc.wantDec || (tc.wantReason != "" && !strings.Contains(out["reason"].(string), tc.wantReason)) {
			t.Fatalf("%s = %#v, want decision=%q reason~=%q", tc.name, out, tc.wantDec, tc.wantReason)
		}
	}

	childID := "0eeec7e3-7e58-4cd5-aaac-1a656aafcd4e"
	childTx := fmt.Sprintf("/home/u/.gemini/antigravity/brain/%s/.system_generated/logs/transcript.jsonl", childID)
	_, offPath := publishSnap(t, filepath.Join(shortTempDir(t), "data"), 7, "native-hook-v1-generation-7", wire.RecoveryGateDisabled, 500)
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
		{name: "invalid_active_pre", payload: invalidPre, wants: []string{`"decision":"deny"`}},
	})

	assertNoSpoolCASKeysCreated(t, dataDir)
}

func TestRealNodeJSPiExtensionWithCompiledGoHookBinary(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available in PATH")
	}

	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	activeSnap, snapPath := publishSnap(t, dataDir, 1, testManifestID, wire.RecoveryGateActive, 1_000)
	disabledSnap := buildTestSnapshot(t, dataDir, 1, testManifestID, wire.RecoveryGateDisabled, 1_000)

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
		if src != "" {
			if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command("node", f).CombinedOutput()
		if err != nil {
			t.Fatalf("node %s failed: %v\n%s", name, err, out)
		}
		return string(out)
	}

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

	outText := runNode("driver-bs.mts", bsDriver)
	for _, want := range []string{
		`"r1":{"block":true`, `"r2":{"block":true`, "exceeds preflight size limit",
		`"r3":{"block":true`, "exceeds classifier budget", "command_too_large", `"rRead":null`,
	} {
		if !strings.Contains(outText, want) {
			t.Fatalf("Active mode Node.js + Go evertrace-hook missing %q, got: %s", want, outText)
		}
	}

	if err := disabledSnap.Publish(snapPath); err != nil {
		t.Fatal(err)
	}
	if disOut := runNode("driver-bs.mts", ""); disOut != `{"r1":null,"r2":null,"r3":null,"rRead":null}` {
		t.Fatalf("Disabled mode must allow all, got: %s", disOut)
	}

	if err := activeSnap.Publish(snapPath); err != nil {
		t.Fatal(err)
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
		daemon.cmdCount(ipc.CommandIssueMcpBinding) != 1 ||
		daemon.cmdCount(ipc.CommandRecoveryBarrier) != 1 {
		t.Fatalf("unexpected live UDS calls: observe=%d bind=%d recovery=%d",
			daemon.cmdCount(ipc.CommandObserveSessionSource),
			daemon.cmdCount(ipc.CommandIssueMcpBinding),
			daemon.cmdCount(ipc.CommandRecoveryBarrier))
	}
	assertNoSpoolCASKeysCreated(t, dataDir)
}

func TestOversizedPreToolUseKeyOrderAndBoundedMemory(t *testing.T) {
	dataDir := newDataDir(t)
	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})
	disabledSnap, disabledSnapPath := publishSnap(t, dataDir, 1, testManifestID, wire.RecoveryGateDisabled, 500)
	_, activeSnapPath := publishSnap(t, newDataDir(t), 1, testManifestID, wire.RecoveryGateActive, 500)

	sid := "019d0000-0000-7000-8000-000000000199"
	tr := fmt.Sprintf("/tmp/sessions/--workspace-project--/2026-12-04T08-00-00-000Z_%s.jsonl", sid)
	bigPad := strings.Repeat("Z", wire.MaxCaptureHookInput+256)

	prePayload := func(host, tool string, input map[string]any, extra map[string]any) []byte {
		m := map[string]any{
			"cwd": "/workspace/project", "hook_event_name": "PreToolUse",
			"session_id": sid, "tool_input": input, "tool_name": tool,
		}
		if host != "" {
			m["host_kind"] = host
		}
		for k, v := range extra {
			m[k] = v
		}
		return mustJSON(t, m)
	}
	codexMeta := map[string]any{
		"model": "gpt-5", "permission_mode": "default", "transcript_path": tr, "turn_id": "turn-1",
	}

	alphaMCP := prePayload("", wire.EvertraceToolName,
		map[string]any{"action": "add", "workspace": "@active", "input": bigPad, "tool_name": "read_file"},
		codexMeta)
	if bytes.Index(alphaMCP, []byte(`"tool_input"`)) > bytes.Index(alphaMCP, []byte(`"tool_name":"mcp__evertrace__evertrace"`)) {
		t.Fatal("test fixture must place tool_input before tool_name")
	}
	alphaPiMCP := prePayload("pi", wire.EvertraceToolName, map[string]any{"input": bigPad}, nil)

	runHookCases(t, disabledSnapPath, "", []hookCase{
		{name: "alpha_mcp", payload: alphaMCP, wants: []string{piDenyStr, denyReasonOversizedMCP}},
		{
			name: "struct_mcp", wants: []string{piDenyStr, denyReasonOversizedMCP},
			payload: mustJSON(t, wire.NativeToolUse{
				Cwd: "/workspace/project", HookEventName: wire.EventPreToolUse, Model: "gpt-5",
				PermissionMode: wire.PermissionDefault, SessionID: sid,
				ToolInput: json.RawMessage(fmt.Sprintf(`{"action":"search","workspace":"@active","input":%q}`, bigPad)),
				ToolName:  wire.EvertraceToolName, ToolUseID: "call-struct-mcp", TranscriptPath: &tr, TurnID: "turn-1",
			}),
		},
		{
			name: "rev_mcp", wants: []string{piDenyStr},
			payload: []byte(fmt.Sprintf(
				`{"tool_input":{"action":"add","workspace":"@active","input":%q},`+
					`"tool_name":%q,"hook_event_name":"PreToolUse","cwd":"/workspace/project","session_id":%q}`,
				bigPad, wire.EvertraceToolName, sid,
			)),
		},
		{name: "alpha_non_et", payload: prePayload("", "write_file", map[string]any{"content": bigPad}, codexMeta), exact: true},
		{name: "alpha_pi_mcp_disabled", payload: alphaPiMCP, wants: []string{piDenyStr}},
		{name: "alpha_pi_mcp_active", snapPath: activeSnapPath, payload: alphaPiMCP, wants: []string{piDenyStr, denyReasonOversizedMCP}},
		{
			name: "alpha_pi_read_active", snapPath: activeSnapPath,
			payload: prePayload("pi", "read", map[string]any{"extra": bigPad}, nil), wants: []string{piAllowStr},
		},
		{
			name: "alpha_pi_write_active", snapPath: activeSnapPath,
			payload: prePayload("pi", "write", map[string]any{"content": bigPad}, nil), wants: []string{piDenyStr, denyReasonOversizedPi},
		},
		{
			name: "alpha_post", exact: true,
			payload: mustJSON(t, map[string]any{
				"cwd": "/workspace/project", "hook_event_name": "PostToolUse", "host_kind": "codex",
				"model": "gpt-5", "permission_mode": "default", "session_id": sid,
				"tool_input": map[string]any{"action": "search"}, "tool_name": wire.EvertraceToolName,
				"tool_response": map[string]any{"output": bigPad}, "tool_use_id": "call-post-big",
				"transcript_path": tr, "turn_id": "turn-1",
			}),
		},
		{
			name: "dup_smuggle", wants: []string{piDenyStr},
			payload: []byte(fmt.Sprintf(
				`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","session_id":%q,`+
					`"tool_name":"read_file","tool_input":{"x":%q},"tool_name":%q}`,
				sid, bigPad, wire.EvertraceToolName,
			)),
		},
		{
			name: "malformed_oversized", exact: true,
			payload: []byte(fmt.Sprintf(
				`{"cwd":"/workspace/project" "hook_event_name":"PreToolUse","session_id":%q,`+
					`"tool_input":{"x":%q},"tool_name":%q}`,
				sid, bigPad, wire.EvertraceToolName,
			)),
		},
	})

	if observed := daemon.allObserved(); len(observed) != 1 || observed[0].TranscriptPath != tr {
		t.Fatalf("alphabetical oversized PostToolUse expected ObserveSessionSource(%q), got %+v", tr, observed)
	}

	truncBeforeToolName := []byte(fmt.Sprintf(
		`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","session_id":%q,"tool_input":{"input":"%s`,
		sid, strings.Repeat("A", 4096),
	))
	var truncOut bytes.Buffer
	if err := dispatchTo(disabledSnap, truncBeforeToolName, true, time.Now(), passthroughWriter{&truncOut}); err != nil {
		t.Fatalf("truncated oversized PreToolUse expected deny emit without error, got %v", err)
	}
	if !strings.Contains(truncOut.String(), piDenyStr) {
		t.Fatalf("truncated oversized PreToolUse without tool_name must fail closed with deny, got %q", truncOut.String())
	}

	for _, tc := range []struct{ name, prefix, suffix string }{
		{
			"100MiB_alpha_tool_input_before_tool_name",
			fmt.Sprintf(`{"cwd":"/workspace/project","hook_event_name":"PreToolUse","session_id":%q,"tool_input":{"input":"`, sid),
			fmt.Sprintf(`"},"tool_name":%q}`, wire.EvertraceToolName),
		},
		{
			"100MiB_tool_input_first_before_event_name",
			`{"tool_input":{"input":"`,
			fmt.Sprintf(`"},"hook_event_name":"PreToolUse","cwd":"/workspace/project","session_id":%q,"tool_name":%q}`, sid, wire.EvertraceToolName),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBoundedOversizedRun(t, disabledSnapPath, tc.prefix, tc.suffix, piDenyStr, false)
		})
	}
}

func TestRecoveryBarrierLocatorTargetPathExtraction(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	parentDir := filepath.Join(root, "parent")
	repoA := filepath.Join(parentDir, "repo-a")
	repoB := filepath.Join(parentDir, "repo-b")
	mkdirs(t, dataDir, repoA, repoB)

	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})
	_, snapPath := publishDefaultSnap(t, dataDir, wire.RecoveryGateActive)

	helloA := filepath.Join(repoA, "hello.txt")
	newA := filepath.Join(repoA, "brand-new.txt")
	piBash := func(cwd, id, cmd string) []byte { return piBashPayload(t, cwd, "sess-cwd", id, cmd) }
	agyPre := func(step int, id, tool string, args map[string]any) []byte {
		return agyPrePayload(t, parentDir, step, id, tool, "", args)
	}

	cases := []struct {
		name, wantOut, wantPath, wantTool string
		payload                           []byte
		wantPaths, wantProtected          []string
	}{
		{"pi_reset", piAllowStr, repoA, "bash", piBash(repoA, "call_1", "git reset --hard"), nil, nil},
		{"pi_cd_reset", piAllowStr, repoA, "bash", piBash(parentDir, "call_2", "cd repo-a && git reset --hard"), nil, nil},
		{
			"pi_edit", piAllowStr, helloA, "edit",
			piPrePayload(t, parentDir, "sess-cwd", "edit", "call_3", map[string]any{"path": "repo-a/hello.txt"}),
			nil, []string{helloA},
		},
		{
			"pi_multi", piAllowStr, repoA, "bash",
			piBash(parentDir, "call_4", "cd repo-a && git reset --hard && cd ../repo-b && git clean -fd"),
			[]string{repoA, repoB}, nil,
		},
		{"agy_edit", agyAllowStr, helloA, "edit_file", agyPre(1, "agy_1", "edit_file", map[string]any{"Path": helloA}), nil, []string{helloA}},
		{
			"agy_run_cwd", agyAllowStr, repoA, "run_command",
			agyPre(2, "agy_2", "run_command", map[string]any{"CommandLine": "git reset --hard", "Cwd": repoA}), nil, nil,
		},
		{
			"agy_run_cd", agyAllowStr, repoA, "run_command",
			agyPre(3, "agy_3", "run_command", map[string]any{"CommandLine": "cd repo-a && git reset --hard"}), nil, nil,
		},
		{"agy_write", agyAllowStr, newA, "write_file", agyPre(4, "agy_4", "write_file", map[string]any{"Path": newA}), nil, []string{newA}},
	}
	for _, tc := range cases {
		if out := invokeHookOut(t, snapPath, parentDir, tc.payload); !strings.Contains(out, tc.wantOut) {
			t.Fatalf("%s out = %q, want %s", tc.name, out, tc.wantOut)
		}
	}

	locs := daemon.allBarriers()
	if len(locs) != len(cases) {
		t.Fatalf("expected %d barrier locators, got %d: %+v", len(cases), len(locs), locs)
	}
	for i, tc := range cases {
		got := locs[i]
		if got.TargetPath != tc.wantPath || !slices.Equal(got.TargetPaths, tc.wantPaths) ||
			got.ToolName != tc.wantTool || !slices.Equal(got.ProtectedTargets, tc.wantProtected) {
			t.Errorf("locs[%d] (%s) = (TargetPath=%q, TargetPaths=%v, ToolName=%q, Protected=%v), want (%q, %v, %q, %v)",
				i, tc.name, got.TargetPath, got.TargetPaths, got.ToolName, got.ProtectedTargets,
				tc.wantPath, tc.wantPaths, tc.wantTool, tc.wantProtected)
		}
	}
}

func TestOversizedAgyLateKeyOrderAndBoundedMemory(t *testing.T) {
	_, activeSnapPath := publishSnap(t, filepath.Join(shortTempDir(t), "active-data"), 1, testManifestID, wire.RecoveryGateActive, 500)
	_, disabledSnapPath := publishSnap(t, filepath.Join(shortTempDir(t), "disabled-data"), 1, testManifestID, wire.RecoveryGateDisabled, 500)
	bigPad := strings.Repeat("A", wire.MaxCaptureHookInput+512*1024)

	postLateToolCall := []byte(fmt.Sprintf(
		`{"toolCall":{"id":"call_post","name":"write_file","args":{"Path":"/work/a.go","Content":%q}},`+
			`"hookEventName":"PostToolUse","result":"ok","conversationId":%q,"cwd":"/work"}`,
		bigPad, testConvID,
	))
	stopLate := []byte(fmt.Sprintf(`{"lastUserInput":%q,"hookEventName":"Stop","conversationId":%q,"cwd":"/work"}`, bigPad, testConvID))
	preLeadingCustom := []byte(fmt.Sprintf(
		`{"padding":%q,"cwd":null,"hookEventName":"PreToolUse","conversationId":%q,`+
			`"toolCall":{"id":"call_pre","name":"write_file","args":{"Path":"/work/a.go"}}}`,
		bigPad, testConvID,
	))
	postLeadField := func(field, id string) []byte {
		return []byte(fmt.Sprintf(
			`{%q:%q,"toolCall":{"id":%q,"name":"write_file","args":{}},`+
				`"hookEventName":"PostToolUse","conversationId":%q,"cwd":"/work"}`,
			field, bigPad, id, testConvID,
		))
	}

	runHookCases(t, activeSnapPath, "", []hookCase{
		{name: "post_late_active", payload: postLateToolCall, exact: true, wantOut: `{}`},
		{name: "post_late_disabled", snapPath: disabledSnapPath, payload: postLateToolCall, exact: true, wantOut: `{}`},
		{name: "post_leading_result", payload: postLeadField("result", "c2"), exact: true, wantOut: `{}`},
		{name: "post_leading_error", payload: postLeadField("error", "c3"), exact: true, wantOut: `{}`},
		{name: "stop_late_active", payload: stopLate, exact: true, wantOut: `{"decision":""}`},
		{name: "stop_late_disabled", snapPath: disabledSnapPath, payload: stopLate, exact: true, wantOut: `{"decision":""}`},
		{name: "pre_leading_active", payload: preLeadingCustom, wants: []string{`"decision":"deny"`, agy.OversizedDenyReason}},
		{name: "pre_leading_disabled", snapPath: disabledSnapPath, payload: preLeadingCustom, exact: true, wantOut: `{"decision":"allow"}`},
		{
			name: "stop_leading_custom", exact: true, wantOut: `{"decision":""}`,
			payload: []byte(fmt.Sprintf(`{"padding":%q,"cwd":null,"hookEventName":"Stop","conversationId":%q}`, bigPad, testConvID)),
		},
		{
			name: "post_leading_custom", exact: true, wantOut: `{}`,
			payload: []byte(fmt.Sprintf(
				`{"padding":%q,"hookEventName":"PostToolUse","conversationId":%q,`+
					`"toolCall":{"id":"c4","name":"write_file","args":{}},"result":"ok"}`,
				bigPad, testConvID,
			)),
		},
		{
			name: "codex_leading_pad", snapPath: disabledSnapPath, wants: []string{piDenyStr, denyReasonOversizedMCP},
			payload: []byte(fmt.Sprintf(
				`{"padding":%q,"tool_input":{"action":"add","workspace":"@active","input":"x"},`+
					`"tool_name":%q,"hook_event_name":"PreToolUse","cwd":"/workspace/project","session_id":"sess-single-pass"}`,
				bigPad, wire.EvertraceToolName,
			)),
		},
	})

	prePrefix := `{"toolCall":{"id":"c1","name":"write_file","args":{"Content":"`
	preSuffix := `"}},"hookEventName":"PreToolUse"}`
	for _, tc := range []struct {
		name, snapPath, prefix, suffix, wantOut string
		exact                                   bool
	}{
		{"100MiB_agy_toolCall_active_deny", activeSnapPath, prePrefix, preSuffix, `"decision":"deny"`, false},
		{"100MiB_agy_toolCall_disabled_allow", disabledSnapPath, prePrefix, preSuffix, `{"decision":"allow"}`, true},
		{
			"100MiB_agy_stop_executionNum_prefix", activeSnapPath,
			`{"executionNum":2,"lastUserInput":"`, `","hookEventName":"Stop"}`, `{"decision":""}`, true,
		},
		{
			"100MiB_agy_postToolUse_prefix", activeSnapPath,
			`{"hookEventName":"PostToolUse","toolCall":{"id":"c1","name":"write_file","args":{"Content":"`,
			`"}},"result":"ok"}`, `{}`, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBoundedOversizedRun(t, tc.snapPath, tc.prefix, tc.suffix, tc.wantOut, tc.exact)
		})
	}
}

func TestPiSessionStartForkSetsFreshCwd(t *testing.T) {
	dataDir := newDataDir(t)
	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})
	_, snapPath := publishSnap(t, dataDir, 1, testManifestID, wire.RecoveryGateDisabled, 500)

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

func TestShellTargetHintComplexChainsAndUnknownCwd(t *testing.T) {
	for _, scope := range []struct{ cwd, target string }{{"/tmp", "/admitted-repo"}, {"/repoA", "/repoB"}} {
		for _, tmpl := range []string{
			"cd %s && env git reset --hard", "cd %s && rm -rf *.go",
			"cd %s && git reset --hard | cat", "cd %s && (git reset --hard)", "git -C %s reset --hard",
		} {
			cmd := fmt.Sprintf(tmpl, scope.target)
			hint, ok := shellTargetHint(cmd, scope.cwd)
			if !ok || hint.targetPath != scope.target || len(hint.targetPaths) != 0 {
				t.Errorf("shellTargetHint(%q, %s) = (%+v, %v), want (%s, true)", cmd, scope.cwd, hint, ok, scope.target)
			}
		}
		wantDotDot := scope.target + "/a.txt"
		if hint, ok := shellTargetHint("rm "+scope.target+"/sub/../a.txt", scope.cwd); !ok || hint.targetPath != wantDotDot {
			t.Errorf("shellTargetHint(rm dotdot, %s) = (%+v, %v), want %s", scope.cwd, hint, ok, wantDotDot)
		} else if scope.target == "/admitted-repo" {
			for _, p := range hint.targetPaths {
				if !wire.PathHasPrefix(p, "/admitted-repo") {
					t.Errorf("shellTargetHint(rm dotdot, /tmp) path %q outside /admitted-repo", p)
				}
			}
		}
	}

	multi, ok := shellTargetHint("rm /repoA/x && cd /repoB && env git reset --hard", "/repoA")
	if !ok || !slices.Equal(multi.targetPaths, []string{"/repoA/x", "/repoB"}) {
		t.Fatalf("shellTargetHint(multi) = (%+v, %v), want [/repoA/x, /repoB]", multi, ok)
	}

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

	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	parentDir := filepath.Join(root, "parent")
	repoA := filepath.Join(parentDir, "repo-a")
	repoB := filepath.Join(parentDir, "repo-b")
	mkdirs(t, dataDir, repoA, repoB)

	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})
	_, snapPath := publishDefaultSnap(t, dataDir, wire.RecoveryGateActive)

	runHookCases(t, snapPath, "", []hookCase{
		piBashCase(t, "trailing_complex_cd", parentDir, "sess-r3", "call_r3", "rm /tmp/scratch && cd "+repoA+" && env git reset --hard", piAllowStr),
		piBashCase(t, "cross_repo_glob", repoA, "sess-r3", "call_r3", "rm a.txt && cd "+repoB+" && rm -rf *.go", piAllowStr),
		piBashCase(t, "trailing_pushd", parentDir, "sess-r3", "call_r3", "rm /tmp/scratch && pushd "+repoA+" && rm a.txt", piDenyStr),
	})

	locs := daemon.allBarriers()
	if len(locs) != 2 {
		t.Fatalf("expected 2 barrier RPCs (pushd must deny before RPC), got %d: %+v", len(locs), locs)
	}
	if !slices.Equal(locs[0].TargetPaths, []string{"/tmp/scratch", repoA}) {
		t.Errorf("locs[0].TargetPaths = %v, want [/tmp/scratch %s]", locs[0].TargetPaths, repoA)
	}
	wantA := filepath.Join(repoA, "a.txt")
	if !slices.Equal(locs[1].TargetPaths, []string{wantA, repoB}) {
		t.Errorf("locs[1].TargetPaths = %v, want [%s %s]", locs[1].TargetPaths, wantA, repoB)
	}
}

func TestPiFileMutationTargetPathAndMalformedPathFailClosed(t *testing.T) {
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	outsideDir := filepath.Join(root, "outside")
	admittedRepo := filepath.Join(root, "admitted-repo")
	mkdirs(t, dataDir, outsideDir, admittedRepo)

	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{})
	_, snapPath := publishDefaultSnap(t, dataDir, wire.RecoveryGateActive)

	tp := func(name string) string { return filepath.Join(admittedRepo, name) }
	bigContent := strings.Repeat("Z", 20*1024)
	tpSmall, tpBig := tp("tp_small.txt"), tp("tp_big.txt")
	tpEditSmall, tpEditBig, tpProjected := tp("tp_edit_small.txt"), tp("tp_edit_big.txt"), tp("tp_projected.txt")
	relTarget, wantRel := filepath.Join("..", "admitted-repo", "tp_rel.txt"), tp("tp_rel.txt")
	decoyPath := filepath.Join(outsideDir, "decoy.txt")

	mutCase := func(name, tool string, in any, want string) hookCase {
		return hookCase{
			name:    name,
			payload: piPrePayload(t, outsideDir, "sess-r3-bug011", tool, "call_r3_bug011", in),
			wants:   []string{want},
		}
	}
	wantSingles := []string{tpSmall, tpBig, tpEditSmall, tpEditBig, tpProjected, wantRel}

	runHookCases(t, snapPath, outsideDir, []hookCase{
		mutCase("write_file_small", "write_file", map[string]any{"target_path": tpSmall, "content": "small"}, piAllowStr),
		mutCase("write_file_over_16k", "write_file", map[string]any{"target_path": tpBig, "content": bigContent}, piAllowStr),
		mutCase("edit_file_small", "edit_file", map[string]any{"target_path": tpEditSmall, "new_str": "x"}, piAllowStr),
		mutCase("edit_file_over_16k", "edit_file", map[string]any{"target_path": tpEditBig, "new_str": bigContent}, piAllowStr),
		mutCase("write_file_projected", "write_file", map[string]any{"target_path": tpProjected}, piAllowStr),
		mutCase("edit_file_rel", "edit_file", map[string]any{"target_path": relTarget, "new_str": "y"}, piAllowStr),
		mutCase("decoy_and_target", "write_file", map[string]any{"path": decoyPath, "target_path": tpSmall}, piAllowStr),
		mutCase("empty_target_path", "write_file", map[string]any{"target_path": "", "content": "x"}, piDenyStr),
		mutCase("empty_path", "edit_file", map[string]any{"path": "", "new_str": "x"}, piDenyStr),
		mutCase("non_string_target", "write_file", map[string]any{"target_path": 123, "content": "x"}, piDenyStr),
		mutCase("null_path", "write", map[string]any{"path": nil, "content": "x"}, piDenyStr),
		mutCase("array_file_path", "edit_file", map[string]any{"file_path": []string{"a.txt"}}, piDenyStr),
		mutCase("nul_in_target", "write_file", map[string]any{"target_path": admittedRepo + "/bad\x00.txt"}, piDenyStr),
		mutCase("escape_root", "edit_file", map[string]any{"target_path": "/../../escape.txt"}, piDenyStr),
		mutCase("malformed_plus_valid", "write_file", map[string]any{"path": 42, "target_path": tpSmall}, piDenyStr),
		mutCase("non_object_input", "write_file", "not-an-object", piDenyStr),
	})

	locs := daemon.allBarriers()
	if len(locs) != 7 {
		t.Fatalf("expected 7 barrier RPCs (malformed cases must deny before RPC), got %d: %+v", len(locs), locs)
	}
	for i, want := range wantSingles {
		if locs[i].TargetPath != want || len(locs[i].TargetPaths) != 0 {
			t.Errorf("locs[%d] = (TargetPath=%q, TargetPaths=%v), want (%q, nil)", i, locs[i].TargetPath, locs[i].TargetPaths, want)
		}
	}
	if locs[6].TargetPath != decoyPath || !slices.Equal(locs[6].TargetPaths, []string{decoyPath, tpSmall}) {
		t.Errorf("locs[6] multi = (TargetPath=%q, TargetPaths=%v), want (%q, [%q %q])",
			locs[6].TargetPath, locs[6].TargetPaths, decoyPath, decoyPath, tpSmall)
	}
}

func TestShellTargetHintAndLiveHookBarrier(t *testing.T) {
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

	for _, tc := range []struct{ suffix, wantB string }{
		{"env git -C /repoB reset --hard", "/repoB"},
		{"FOO=1 git -C /repoB reset --hard", "/repoB"},
		{"env rm -rf /repoB/a.txt", "/repoB/a.txt"},
		{"rm -rf /repoB/*.go", "/repoB"},
		{"rm /repoB/a.txt | cat", "/repoB/a.txt"},
		{"(rm /repoB/a.txt)", "/repoB/a.txt"},
	} {
		for _, base := range []struct{ cwd, first string }{{"/tmp", "/tmp/x"}, {"/repoA", "/repoA/x"}} {
			cmd := "rm " + base.first + " && " + tc.suffix
			h, ok := shellTargetHint(cmd, base.cwd)
			if !ok || !slices.Equal(h.targetPaths, []string{base.first, tc.wantB}) {
				t.Errorf("shellTargetHint(%q, %s) = (%+v, %v), want [%s %s]", cmd, base.cwd, h, ok, base.first, tc.wantB)
			}
		}
	}

	for _, cmd := range []string{
		"git reset --hard && cargo test | tail -n 20",
		"git reset --hard && cargo test 2>&1 | tail -n 20",
	} {
		if hint, ok := shellTargetHint(cmd, "/repoA"); !ok || hint.targetPath != "/repoA" || len(hint.targetPaths) != 0 {
			t.Errorf("benign shellTargetHint(%q, /repoA) = (%+v, %v), want (/repoA, true)", cmd, hint, ok)
		}
	}

	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	outsideDir := filepath.Join(root, "outside")
	repoA := filepath.Join(root, "repo-a")
	repoB := filepath.Join(root, "repo-b")
	mkdirs(t, dataDir, outsideDir, repoA, repoB)

	daemon := startStandardMockDaemon(t, dataDir, mockDaemonOpts{
		onBarrier: func(loc *ipc.RecoveryBarrierLocator) (ipc.Response, error) {
			paths := loc.TargetPaths
			if len(paths) == 0 && loc.TargetPath != "" {
				paths = []string{loc.TargetPath}
			}
			var hitsA, hitsB bool
			for _, p := range paths {
				hitsA = hitsA || wire.PathHasPrefix(p, repoA)
				hitsB = hitsB || wire.PathHasPrefix(p, repoB)
			}
			if hitsA && hitsB {
				return ipc.Response{}, model.NewError(model.ErrorScopeUnresolved, "spans multiple worktrees")
			}
			return recoveryTerminalResp(loc, ipc.RecoveryRequestComplete), nil
		},
	})
	_, snapPath := publishDefaultSnap(t, dataDir, wire.RecoveryGateActive)

	bashCase := func(name, cwd, cmd, want string) hookCase {
		return piBashCase(t, name, cwd, "sess-r3-022", "call_r3_022", cmd, want)
	}
	runHookCases(t, snapPath, "", []hookCase{
		bashCase("repro1_outside", outsideDir, "rm /tmp/x && FOO=1 env -C "+repoA+" git reset --hard", piDenyStr),
		bashCase("repro1_cross", repoA, "rm "+repoA+"/x && timeout 5 env -C "+repoB+" git reset --hard", piDenyStr),
		bashCase("repro2_allow", outsideDir, "rm /tmp/x && env git -C "+repoA+" reset --hard", piAllowStr),
		bashCase("repro3_env_git", repoA, "rm "+repoA+"/x && env git -C "+repoB+" reset --hard", piDenyStr),
		bashCase("repro3_assign_git", repoA, "rm "+repoA+"/x && FOO=1 git -C "+repoB+" reset --hard", piDenyStr),
		bashCase("repro3_env_rm", repoA, "rm "+repoA+"/x && env rm -rf "+repoB+"/a.txt", piDenyStr),
		bashCase("repro3_glob", repoA, "rm "+repoA+"/x && rm -rf "+repoB+"/*.go", piDenyStr),
		bashCase("repro3_pipe", repoA, "rm "+repoA+"/x && rm "+repoB+"/a.txt | cat", piDenyStr),
		bashCase("repro3_subshell", repoA, "rm "+repoA+"/x && (rm "+repoB+"/a.txt)", piDenyStr),
		bashCase("benign", repoA, "git reset --hard && cargo test 2>&1 | tail -n 20", piAllowStr),
	})

	locs := daemon.allBarriers()
	if len(locs) != 8 {
		t.Fatalf("expected 8 barrier RPCs (1 Repro2 + 6 Repro3 + 1 benign; 0 for Repro1), got %d: %+v", len(locs), locs)
	}
	if !slices.Equal(locs[0].TargetPaths, []string{"/tmp/x", repoA}) {
		t.Errorf("locs[0] Repro2 = %+v, want [/tmp/x %s]", locs[0].TargetPaths, repoA)
	}
	if locs[7].TargetPath != repoA || len(locs[7].TargetPaths) != 0 {
		t.Errorf("locs[7] benign = (%q, %v), want (%q, nil)", locs[7].TargetPath, locs[7].TargetPaths, repoA)
	}
}
