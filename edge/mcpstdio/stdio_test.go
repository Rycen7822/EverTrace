//go:build linux

package mcpstdio_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/core/buildinfo"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/mcpstdio"
)

const (
	testWS   = "repo:019c0000-0000-7000-8000-000000000001"
	testRev1 = "019c0000-0000-7000-8000-000000000001"
	testRev2 = "019c0000-0000-7000-8000-000000000002"
)

var (
	mcpBinOnce sync.Once
	mcpBinDir  string
	mcpBinPath string
	mcpBinErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if mcpBinDir != "" {
		_ = os.RemoveAll(mcpBinDir)
	}
	os.Exit(code)
}

func compiledMCPBinary(t *testing.T) string {
	t.Helper()
	mcpBinOnce.Do(func() {
		dir, err := os.MkdirTemp("/tmp", "et-mcp-bin-*")
		if err != nil {
			mcpBinErr = err
			return
		}
		mcpBinDir = dir
		bin := filepath.Join(dir, "evertrace-mcp")
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, "../../cmd/evertrace-mcp")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			mcpBinErr = fmt.Errorf("build evertrace-mcp: %v\n%s", err, out)
			return
		}
		mcpBinPath = bin
	})
	if mcpBinErr != nil {
		t.Fatalf("compile evertrace-mcp: %v", mcpBinErr)
	}
	return mcpBinPath
}

type mcpHarness struct{ root, data, config string }

func newMCPHarness(t *testing.T) *mcpHarness {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "et-m-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		t.Fatalf("chmod root: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	data := filepath.Join(root, "data")
	cfg := filepath.Join(root, "config.toml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("config_version = 1\n[runtime]\ndata_dir = %q\n", data)), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return &mcpHarness{root: root, data: data, config: cfg}
}

func (h *mcpHarness) startUDS(t *testing.T, buildID string, handler ipc.CommandHandler) func() {
	t.Helper()
	srv, err := ipc.BindServer(h.data, ipc.DefaultServerOptions(buildID))
	if err != nil {
		t.Fatalf("BindServer(%s): %v", buildID, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx, handler)
		close(done)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Errorf("UDS server %s did not shut down in time", buildID)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func (h *mcpHarness) newServer() *mcpstdio.Server {
	return mcpstdio.NewServer(mcpstdio.Options{
		SocketPath:   filepath.Join(h.data, ipc.SocketRelPath),
		ClientCwd:    h.root,
		BuildVersion: buildinfo.Version,
		FrameTimeout: 2 * time.Second,
	})
}

func (h *mcpHarness) runBinaryStdio(t *testing.T, payload string) []any {
	t.Helper()
	cmd := exec.Command(compiledMCPBinary(t), "--config", h.config, "--mcp")
	cmd.Stdin = strings.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("evertrace-mcp failed: %v\nstderr=%s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on normal stdio run, got %q", stderr.String())
	}
	return parseJSONLines(t, stdout.String())
}

func (h *mcpHarness) runInProcStdioRaw(t *testing.T, payload string) []byte {
	t.Helper()
	srv := h.newServer()
	defer srv.Close()
	var stdout bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(payload), &stdout); err != nil {
		t.Fatalf("Server.Serve: %v", err)
	}
	return stdout.Bytes()
}

func (h *mcpHarness) runInProcStdio(t *testing.T, payload string) []any {
	t.Helper()
	return parseJSONLines(t, string(h.runInProcStdioRaw(t, payload)))
}

func parseJSONLines(t *testing.T, text string) []any {
	t.Helper()
	var out []any
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("stdout line is not valid JSON (%v): %q", err, line)
		}
		out = append(out, v)
	}
	return out
}

func formatLines(items ...any) string {
	var b strings.Builder
	for _, item := range items {
		raw, err := codec.MarshalCanonical(item)
		if err != nil {
			panic(err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String()
}

func jsonrpcReq(id any, method string, params any) map[string]any {
	m := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != nil {
		m["id"] = id
	}
	if params != nil {
		m["params"] = params
	}
	return m
}

func jsonrpcInit(version, client string) map[string]any {
	return jsonrpcReq(1, "initialize", map[string]any{
		"protocolVersion": version,
		"clientInfo":      map[string]any{"name": client, "version": "1"},
		"capabilities":    map[string]any{},
	})
}

func jsonrpcInitialized() map[string]any { return jsonrpcReq(nil, "notifications/initialized", nil) }

func jsonrpcToolCallArgs(id int, name string, args any) map[string]any {
	return jsonrpcReq(id, "tools/call", map[string]any{"name": name, "arguments": args})
}

func jsonrpcToolCall(id int, action, input string, refs []string) map[string]any {
	if refs == nil {
		refs = []string{}
	}
	return jsonrpcToolCallArgs(id, "evertrace", map[string]any{
		"action": action, "workspace": testWS, "input": input, "refs": refs,
	})
}

func revForInput(input string) string {
	if input == "second" {
		return testRev2
	}
	return testRev1
}

func procedureItem(rev, text string) ipc.McpItem {
	deferApp, authNone := "defer", "none"
	payload, err := json.Marshal(struct {
		Title        string `json:"title"`
		UsageTracked bool   `json:"usage_tracked"`
	}{Title: text, UsageTracked: true})
	if err != nil {
		panic(err)
	}
	body := string(payload)
	return ipc.McpItem{
		Kind: "procedure_revision", ObjectRevisionRef: &rev,
		Applicability: &deferApp, Authority: &authNone, Text: &body,
		ContentTrust: model.ContentTrustUntrustedSourceContent, InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func mcpOKEnvelope(reqID model.RequestID, scope string, procs, ev []ipc.McpItem) *ipc.McpResultEnvelope {
	if procs == nil {
		procs = []ipc.McpItem{}
	}
	if ev == nil {
		ev = []ipc.McpItem{}
	}
	return &ipc.McpResultEnvelope{
		SchemaVersion: 1, RequestID: reqID, Status: ipc.McpStatusOk, Scope: scope,
		Freshness: "current", Completeness: "complete",
		Items: ipc.McpItems{
			NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
			Procedures:           codec.NonNilSlice[ipc.McpItem](procs),
			Evidence:             codec.NonNilSlice[ipc.McpItem](ev),
			Warnings:             codec.NonNilSlice[ipc.McpItem]{},
		},
		Warnings: codec.NonNilSlice[string]{}, NextRefs: codec.NonNilSlice[string]{},
	}
}

func mcpOKResp(reqID model.RequestID, scope string, procs, ev []ipc.McpItem) ipc.Response {
	return ipc.Response{Kind: ipc.ResponseMcpResult, McpResult: mcpOKEnvelope(reqID, scope, procs, ev)}
}

func resultMap(t *testing.T, v any) map[string]any {
	t.Helper()
	return asMap(t, asMap(t, v)["result"])
}

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected object, got %T (%#v)", v, v)
	}
	return m
}

func asSlice(t *testing.T, v any) []any {
	t.Helper()
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("expected array, got %T (%#v)", v, v)
	}
	return s
}

func assertRPCError(t *testing.T, v any, wantCode float64, wantMsg string, wantNilID bool) {
	t.Helper()
	m := asMap(t, v)
	if _, hasResult := m["result"]; hasResult {
		t.Fatalf("unexpectedly succeeded: %#v", m)
	}
	if wantNilID && m["id"] != nil {
		t.Fatalf("id = %#v, want nil (full=%#v)", m["id"], m)
	}
	errObj := asMap(t, m["error"])
	if errObj["code"].(float64) != wantCode {
		t.Fatalf("error code = %v, want %v (full=%#v)", errObj["code"], wantCode, m)
	}
	if wantMsg != "" && errObj["message"] != wantMsg {
		t.Fatalf("error message = %q, want %q (full=%#v)", errObj["message"], wantMsg, m)
	}
}

func assertToolOK(t *testing.T, resp map[string]any) {
	t.Helper()
	if _, hasErr := resp["error"]; hasErr {
		t.Fatalf("tool call returned error: %#v", resp)
	}
	if res := asMap(t, resp["result"]); res["isError"] != false {
		t.Fatalf("tool call result unexpected: %#v", resp)
	}
}

func TestToolDefinitionClosedSingleAndUnder1KB(t *testing.T) {
	raw, err := mcpstdio.ToolDefinitionJSON()
	if err != nil {
		t.Fatalf("ToolDefinitionJSON: %v", err)
	}
	if len(raw) >= mcpstdio.MaxToolDefinitionBytes || bytes.Contains(raw, []byte(`\u003c`)) || bytes.Contains(raw, []byte(`\u0026`)) {
		t.Fatalf("invalid tool definition (len=%d): %s", len(raw), raw)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal tool def: %v", err)
	}
	if parsed["name"] != mcpstdio.ToolName || parsed["description"] != mcpstdio.ToolDescription {
		t.Fatalf("unexpected tool identity: %+v", parsed)
	}
	schema := asMap(t, parsed["inputSchema"])
	req := asSlice(t, schema["required"])
	if schema["additionalProperties"] != false || len(req) != 2 || req[0] != "action" || req[1] != "input" {
		t.Fatalf("schema mismatch: %+v", schema)
	}
	props := asMap(t, schema["properties"])
	if ws := asMap(t, props["workspace"]); ws["default"] != "@active" || ws["minLength"].(float64) != 1 || ws["maxLength"].(float64) != 4096 {
		t.Fatalf("workspace prop mismatch: %+v", ws)
	}
	if inp := asMap(t, props["input"]); inp["minLength"].(float64) != 1 || inp["maxLength"].(float64) != 4096 {
		t.Fatalf("input prop mismatch: %+v", inp)
	}
	refs := asMap(t, props["refs"])
	if ri := asMap(t, refs["items"]); refs["maxItems"].(float64) != 32 || ri["minLength"].(float64) != 1 || ri["maxLength"].(float64) != 512 {
		t.Fatalf("refs prop mismatch: %+v", refs)
	}

	var defaulted model.McpToolInput
	if err := codec.UnmarshalStrict([]byte(`{"action":"search","input":"x"}`), &defaulted); err != nil ||
		defaulted.Workspace != "@active" || defaulted.Validate() != nil {
		t.Fatalf("omitted workspace input = (%+v, %v)", defaulted, err)
	}
	for _, bad := range []string{
		`{"action":"forget","workspace":"@active","input":"x"}`,
		`{"action":"search","workspace":"@active","input":"x","admin":true}`,
		`{"action":"search","workspace":"@active","input":""}`,
	} {
		var tmp model.McpToolInput
		if err := codec.UnmarshalStrict([]byte(bad), &tmp); err == nil && tmp.Validate() == nil {
			t.Errorf("expected rejection for %s", bad)
		}
	}
}

func TestProtocolVersionNegotiationAndCLIArgs(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"2025-11-25", "2025-11-25"}, {"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"}, {"2024-11-05", "2024-11-05"}, {"1900-01-01", "2025-11-25"},
	} {
		if got := mcpstdio.NegotiateProtocolVersion(tc.in); got != tc.want {
			t.Fatalf("NegotiateProtocolVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, tc := range []struct {
		args                    []string
		wantVer                 bool
		wantCfg, wantExe, wantC string
	}{
		{[]string{"--version"}, true, "", "", ""},
		{[]string{"--mcp"}, false, "", "", ""},
		{[]string{"--config", "/tmp/c.toml", "--mcp"}, false, "/tmp/c.toml", "", ""},
		{
			[]string{"--config", "/tmp/c.toml", "--mcp", "--host-executable", "/usr/bin/codex", "--host-config", "/home/u/.codex/config.toml"},
			false, "/tmp/c.toml", "/usr/bin/codex", "/home/u/.codex/config.toml",
		},
	} {
		p, err := mcpstdio.ParseMCPArgs(tc.args)
		if err != nil || p.Version != tc.wantVer || p.ConfigPath != tc.wantCfg {
			t.Fatalf("ParseMCPArgs(%v) = (%+v, %v)", tc.args, p, err)
		}
		if (tc.wantExe == "" && p.HostLocator != nil) ||
			(tc.wantExe != "" && (p.HostLocator == nil || p.HostLocator.Executable != tc.wantExe || p.HostLocator.Config != tc.wantC)) {
			t.Fatalf("ParseMCPArgs(%v) HostLocator = %+v", tc.args, p.HostLocator)
		}
	}

	for _, bad := range [][]string{
		{}, {"--help"}, {"--daemon"}, {"--web"}, {"--config"},
		{"--config", "--mcp"}, {"--config", "/tmp/c.toml"},
		{"--config", "/tmp/c.toml", "--version"}, {"--mcp", "--extra"},
		{"--mcp", "--host-executable", "rel/codex", "--host-config", "/abs/c.toml"},
		{"--mcp", "--host-executable", "/abs/codex", "--host-config", "rel/c.toml"},
		{"--mcp", "--host-executable", "/abs/codex"},
	} {
		if got, err := mcpstdio.ParseMCPArgs(bad); !errors.Is(err, mcpstdio.ErrInvalidArgs) {
			t.Errorf("ParseMCPArgs(%v) = (%+v, %v), want ErrInvalidArgs", bad, got, err)
		}
	}

	for _, tc := range []struct {
		name, explicit, want string
		env                  map[string]string
		wantErr              error
		anyErr               bool
	}{
		{"explicit", "/explicit/c.toml", "/explicit/c.toml", map[string]string{"EVERTRACE_CONFIG": "/env/c.toml", "HOME": "/home/u"}, nil, false},
		{"env", "", "/env/c.toml", map[string]string{"EVERTRACE_CONFIG": "/env/c.toml", "HOME": "/home/u"}, nil, false},
		{"empty_env", "", "", map[string]string{"EVERTRACE_CONFIG": "", "HOME": "/home/u"}, config.ErrConfigEnvEmpty, false},
		{"home", "", "/home/u/.evertrace/config.toml", map[string]string{"HOME": "/home/u"}, nil, false},
		{"unset", "", "", map[string]string{}, nil, true},
	} {
		lookup := func(k string) (string, bool) { v, ok := tc.env[k]; return v, ok }
		got, err := mcpstdio.ResolveConfigPath(tc.explicit, lookup)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: err=%v, want %v", tc.name, err, tc.wantErr)
			}
		} else if tc.anyErr {
			if err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
		} else if err != nil || got != tc.want {
			t.Fatalf("%s: got (%q, %v), want %q", tc.name, got, err, tc.want)
		}
	}

	tmpDir := t.TempDir()
	realCfg := filepath.Join(tmpDir, "real.toml")
	if err := os.WriteFile(realCfg, []byte("config_version = 1\n[runtime]\ndata_dir = \""+tmpDir+"\"\n"), 0o600); err != nil {
		t.Fatalf("write real config: %v", err)
	}
	linkCfg := filepath.Join(tmpDir, "link.toml")
	if err := os.Symlink(realCfg, linkCfg); err != nil {
		t.Fatalf("symlink config: %v", err)
	}
	if _, err := mcpstdio.ResolveSocketPath(linkCfg); err == nil {
		t.Fatal("ResolveSocketPath accepted symlink config file; expected confined load error")
	}
	if sock, err := mcpstdio.ResolveSocketPath(realCfg); err != nil || sock != filepath.Join(tmpDir, ipc.SocketRelPath) {
		t.Fatalf("ResolveSocketPath(realCfg) = (%q, %v)", sock, err)
	}
}

func TestEvertraceMCPBinaryFlagsVersionAndExitCodes(t *testing.T) {
	bin := compiledMCPBinary(t)
	runBin := func(stdin string, args ...string) (string, string, error) {
		c := exec.Command(bin, args...)
		if stdin != "" {
			c.Stdin = strings.NewReader(stdin)
		}
		var o, e bytes.Buffer
		c.Stdout, c.Stderr = &o, &e
		err := c.Run()
		return o.String(), e.String(), err
	}

	wantVer := "evertrace-mcp " + buildinfo.Version + "\n"
	if out, errOut, err := runBin("", "--version"); err != nil || out != wantVer || errOut != "" {
		t.Fatalf("--version err=%v stdout=%q stderr=%q want=%q", err, out, errOut, wantVer)
	}
	for _, args := range [][]string{{}, {"--help"}, {"--daemon"}, {"--mcp", "--bogus"}} {
		out, errOut, err := runBin("", args...)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 || out != "" || !strings.Contains(errOut, mcpstdio.OnlyMCPModeMessage) {
			t.Fatalf("args=%v got err=%v stdout=%q stderr=%q", args, err, out, errOut)
		}
	}

	h := newMCPHarness(t)
	stdin := formatLines(jsonrpcInit("2025-11-25", "codex"), jsonrpcInitialized(), jsonrpcReq("str-1", "ping", nil))
	out, errOut, err := runBin(stdin, "--config", h.config, "--mcp",
		"--host-executable", "/usr/bin/true", "--host-config", "/tmp/host-config.toml")
	if err != nil || errOut != "" {
		t.Fatalf("host-locator run failed: err=%v stderr=%q", err, errOut)
	}
	if locMsgs := parseJSONLines(t, out); len(locMsgs) != 2 || asMap(t, locMsgs[1])["id"] != "str-1" {
		t.Fatalf("host-locator msgs = %#v", locMsgs)
	}
}

func TestStdioMCPErrorCodesCRLFDefaultWorkspaceAndDaemonUnavailable(t *testing.T) {
	h := newMCPHarness(t)
	initOK := `{"jsonrpc":"2.0","id":1,"method":"initialize",` +
		`"params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"c","version":"1"},"capabilities":{}}}`
	rawPayload := strings.Join([]string{
		"", "   ", "{not-json", "123",
		`{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":123}}`,
		initOK,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"other","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"evertrace"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"evertrace","arguments":{"action":"search","input":"q","extra":1}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"evertrace","arguments":{"action":"search","input":"q"}}}`,
		"",
	}, "\r\n")

	msgs := h.runBinaryStdio(t, rawPayload)
	if len(msgs) != 9 {
		t.Fatalf("got %d msgs, want 9: %#v", len(msgs), msgs)
	}
	for _, tc := range []struct {
		idx  int
		code float64
	}{{0, -32700}, {1, -32700}, {2, -32600}, {3, -32602}, {5, -32602}, {6, -32602}, {7, -32602}, {8, -32603}} {
		assertRPCError(t, msgs[tc.idx], tc.code, "", false)
	}

	var seenWS string
	h.startUDS(t, "ws-default", ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			seenWS = cmd.McpCall.Input.Workspace
			return mcpOKResp(reqID, seenWS, nil, nil), nil
		},
	})
	wsPayload := formatLines(
		jsonrpcInit("2025-11-25", "codex"),
		jsonrpcInitialized(),
		jsonrpcToolCallArgs(9, "evertrace", map[string]any{"action": "search", "input": "hello"}),
	)
	if wsMsgs := h.runBinaryStdio(t, wsPayload); len(wsMsgs) != 2 || seenWS != "@active" {
		t.Fatalf("omitted workspace: seenWS=%q msgs=%#v", seenWS, wsMsgs)
	}
}

func TestStdioMCPLifecycleSingleToolAndNegotiation(t *testing.T) {
	h := newMCPHarness(t)
	payload := formatLines(
		jsonrpcReq(0, "tools/list", nil),
		jsonrpcInit("1900-01-01", "test"),
		jsonrpcReq(11, "tools/list", nil),
		jsonrpcReq(nil, "unknown/notification", nil),
		jsonrpcInitialized(),
		jsonrpcReq(12, "initialize", map[string]any{}),
		jsonrpcReq(2, "tools/list", nil),
		jsonrpcReq(3, "resources/list", nil),
	)

	for _, run := range []func(*testing.T, string) []any{h.runInProcStdio, h.runBinaryStdio} {
		msgs := run(t, payload)
		if len(msgs) != 6 {
			t.Fatalf("got %d messages, want 6: %#v", len(msgs), msgs)
		}
		assertRPCError(t, msgs[0], -32002, "", false)
		if initRes := resultMap(t, msgs[1]); initRes["protocolVersion"] != "2025-11-25" || initRes["instructions"] != mcpstdio.StaticInstructions {
			t.Fatalf("initRes = %#v", initRes)
		}
		assertRPCError(t, msgs[2], -32002, "", false)
		assertRPCError(t, msgs[3], -32600, "", false)
		if tools := asSlice(t, resultMap(t, msgs[4])["tools"]); len(tools) != 1 || asMap(t, tools[0])["name"] != "evertrace" {
			t.Fatalf("tools/list = %#v", tools)
		}
		assertRPCError(t, msgs[5], -32601, "", false)
	}

	msgs := h.runBinaryStdio(t, formatLines(jsonrpcInit("2025-06-18", "agy")))
	if len(msgs) != 1 || resultMap(t, msgs[0])["protocolVersion"] != "2025-06-18" {
		t.Fatalf("negotiated 2025-06-18 = %#v", msgs)
	}
}

func TestStdioMCP2025_03_26BatchesAndOverflow(t *testing.T) {
	h := newMCPHarness(t)
	overflowBatch := make([]any, 0, mcpstdio.MaxBatchItems+3)
	for i := 0; i < mcpstdio.MaxBatchItems+2; i++ {
		overflowBatch = append(overflowBatch, jsonrpcReq(i, "ping", nil))
	}
	overflowBatch = append(overflowBatch, jsonrpcReq(nil, "notifications/ping", nil))

	payload := formatLines(
		jsonrpcInit("2025-03-26", "agy"),
		[]any{jsonrpcInitialized()},
		[]any{jsonrpcReq(2, "tools/list", nil), jsonrpcReq(3, "ping", nil)},
		[]any{},
		jsonrpcReq(4, "ping", nil),
		overflowBatch,
	)

	msgs := h.runBinaryStdio(t, payload)
	if len(msgs) != 5 {
		t.Fatalf("got %d lines, want 5", len(msgs))
	}
	if resultMap(t, msgs[0])["protocolVersion"] != "2025-03-26" {
		t.Fatalf("init = %#v", msgs[0])
	}
	batch := asSlice(t, msgs[1])
	if len(batch) != 2 || asMap(t, batch[0])["id"].(float64) != 2 || asMap(t, batch[1])["id"].(float64) != 3 {
		t.Fatalf("batch = %#v", batch)
	}
	assertRPCError(t, msgs[2], -32600, "", true)
	if asMap(t, msgs[3])["id"].(float64) != 4 {
		t.Fatalf("ping after empty batch = %#v", msgs[3])
	}
	ov := asSlice(t, msgs[4])
	if len(ov) != mcpstdio.MaxBatchItems+2 {
		t.Fatalf("overflow batch len = %d, want %d", len(ov), mcpstdio.MaxBatchItems+2)
	}
	for i := 0; i < mcpstdio.MaxBatchItems; i++ {
		if _, ok := asMap(t, ov[i])["result"]; !ok {
			t.Fatalf("ov[%d] expected result, got %#v", i, ov[i])
		}
	}
	for off := 0; off < 2; off++ {
		idx := mcpstdio.MaxBatchItems + off
		if asMap(t, ov[idx])["id"].(float64) != float64(idx) {
			t.Fatalf("ov[%d] id mismatch: %#v", idx, ov[idx])
		}
		assertRPCError(t, ov[idx], -32600, "", false)
	}
}

func TestStdioToolCallPersistentConnDualContentAndBrokenPipe(t *testing.T) {
	h := newMCPHarness(t)
	var (
		mu      sync.Mutex
		connIDs []uint64
	)
	h.startUDS(t, "s20-test", ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientMCP {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "mcp only")
			}
			if cmd.Kind != ipc.CommandMcpCall || !filepath.IsAbs(cmd.McpCall.ClientCwd) {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "invalid mcp call")
			}
			mu.Lock()
			connIDs = append(connIDs, cc.ConnID)
			mu.Unlock()

			procs := []ipc.McpItem{procedureItem(revForInput(cmd.McpCall.Input.Input), "DEFER: insufficient context")}
			if cmd.McpCall.Input.Input != "second" {
				procs = append(procs, procedureItem(testRev2, "DEFER: insufficient context"))
			}
			atomRef, evText := "atom:test", strings.Repeat(cmd.McpCall.Input.Input, 500)
			ev := []ipc.McpItem{{
				Kind: "evidence", ObjectRef: &atomRef, Text: &evText,
				ContentTrust: model.ContentTrustUntrustedSourceContent, InstructionAuthority: model.InstructionAuthorityNone,
			}}
			return mcpOKResp(reqID, cmd.McpCall.Input.Workspace, procs, ev), nil
		},
	})

	payload := formatLines(
		jsonrpcInit("2025-11-25", "test"),
		jsonrpcInitialized(),
		jsonrpcToolCall(2, "search", "needle", nil),
		jsonrpcToolCall(3, "search", "second", nil),
		jsonrpcToolCall(4, "search", "second", nil),
	)
	msgs := h.runBinaryStdio(t, payload)
	if len(msgs) != 4 {
		t.Fatalf("got %d msgs, want 4", len(msgs))
	}
	for _, tc := range []struct {
		idx  int
		word string
	}{{1, "needle"}, {2, "second"}} {
		res := resultMap(t, msgs[tc.idx])
		sc := asMap(t, res["structuredContent"])
		if asMap(t, asSlice(t, asMap(t, sc["items"])["evidence"])[0])["text"] != strings.Repeat(tc.word, 500) {
			t.Fatalf("msg[%d] evidence mismatch", tc.idx)
		}
		var decodedText map[string]any
		textStr := asMap(t, asSlice(t, res["content"])[0])["text"].(string)
		if err := json.Unmarshal([]byte(textStr), &decodedText); err != nil {
			t.Fatalf("decode content[0].text: %v", err)
		}
		b1, _ := codec.MarshalCanonical(decodedText)
		b2, _ := codec.MarshalCanonical(sc)
		if !bytes.Equal(b1, b2) {
			t.Fatalf("content[0].text != structuredContent:\ntext: %s\nsc:   %s", b1, b2)
		}
	}

	mu.Lock()
	if len(connIDs) != 3 || connIDs[0] != connIDs[1] || connIDs[1] != connIDs[2] {
		t.Fatalf("expected 3 calls on 1 persistent connection, got connIDs=%v", connIDs)
	}
	mu.Unlock()

	child := exec.Command(compiledMCPBinary(t), "--config", h.config, "--mcp")
	stdinPipe, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = &bytes.Buffer{}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(stdinPipe, formatLines(jsonrpcInit("2025-11-25", "test"))); err != nil {
		t.Fatal(err)
	}
	if initResp, err := bufio.NewReader(stdoutPipe).ReadString('\n'); err != nil || initResp == "" {
		t.Fatalf("read init response: %q err=%v", initResp, err)
	}
	_ = stdoutPipe.Close()
	_, _ = io.WriteString(stdinPipe, formatLines(jsonrpcInitialized(), jsonrpcToolCall(2, "search", "needle", nil)))
	_ = stdinPipe.Close()
	if err := child.Wait(); err == nil {
		t.Fatal("expected broken-pipe child to exit non-zero")
	}

	mu.Lock()
	if len(connIDs) != 4 {
		t.Fatalf("expected 4th McpCall to have reached daemon before stdout failure, got %d", len(connIDs))
	}
	mu.Unlock()
}

func TestStdioMCPRejectsInvalidIDTypesAndPreservesStdoutPurity(t *testing.T) {
	h := newMCPHarness(t)
	lines := []string{
		strings.TrimSuffix(formatLines(jsonrpcInit("2025-11-25", "codex")), "\n"),
		strings.TrimSuffix(formatLines(jsonrpcInitialized()), "\n"),
		`{"jsonrpc":"2.0","id":{"bad":1},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":[1,2],"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":false,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1e309,"method":"ping"}`,
		"{\"jsonrpc\":\"2.0\",\"id\":{\"a\":\r1},\"method\":\"ping\"}",
		"{\"jsonrpc\":\"2.0\",\"id\":[1,\r2],\"method\":\"ping\"}",
		`{"jsonrpc":"1.0","id":{"bad":1},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"a\r\nb","method":"ping"}`,
		`{"jsonrpc":"2.0","id":"\u0061","method":"ping"}`,
		"{\"jsonrpc\":\"2.0\",\"id\":\r42\r,\"method\":\"ping\"}",
		`{"jsonrpc":"2.0","id":-7,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`[{"jsonrpc":"2.0","id":{"bad":1},"method":"ping"},` +
			`{"jsonrpc":"2.0","id":[1,2],"method":"ping"},` +
			`{"jsonrpc":"2.0","id":true,"method":"ping"},` +
			`{"jsonrpc":"2.0","id":99,"method":"ping"}]`,
	}

	rawOut := h.runInProcStdioRaw(t, strings.Join(lines, "\n")+"\n")
	if bytes.ContainsRune(rawOut, '\r') {
		t.Fatalf("stdout contains raw CR byte: %q", string(rawOut))
	}
	msgs := parseJSONLines(t, string(rawOut))
	if len(msgs) != 16 || bytes.Count(rawOut, []byte{'\n'}) != 16 {
		t.Fatalf("got %d stdout lines (%d LF), want 16:\n%s", len(msgs), bytes.Count(rawOut, []byte{'\n'}), string(rawOut))
	}
	for i := 1; i <= 8; i++ {
		assertRPCError(t, msgs[i], -32600, "invalid request", true)
	}
	for off, wantID := range []any{"a\r\nb", "a", float64(42), float64(-7), float64(1.5), nil} {
		m := asMap(t, msgs[9+off])
		if _, hasErr := m["error"]; hasErr || m["id"] != wantID || m["result"] == nil {
			t.Fatalf("valid msg[%d] = %#v, want id=%#v with result", 9+off, m, wantID)
		}
	}

	batch := asSlice(t, msgs[15])
	if len(batch) != 4 {
		t.Fatalf("batch len = %d, want 4: %#v", len(batch), batch)
	}
	for i := 0; i < 3; i++ {
		assertRPCError(t, batch[i], -32600, "", true)
	}
	if last := asMap(t, batch[3]); last["id"].(float64) != 99 || last["result"] == nil {
		t.Fatalf("batch[3] = %#v, want id=99 result", last)
	}
}

func TestStdioMCPRejectsExplicitNullToolArguments(t *testing.T) {
	h := newMCPHarness(t)
	var (
		mu          sync.Mutex
		daemonCalls int
		lastWS      string
		lastRefs    []string
	)
	h.startUDS(t, "null-args", ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			mu.Lock()
			daemonCalls++
			lastWS = cmd.McpCall.Input.Workspace
			lastRefs = append([]string(nil), cmd.McpCall.Input.Refs...)
			mu.Unlock()
			return mcpOKResp(reqID, cmd.McpCall.Input.Workspace, nil, nil), nil
		},
	})

	items := []any{jsonrpcInit("2025-11-25", "codex"), jsonrpcInitialized()}
	for i, args := range []any{
		map[string]any{"action": "search", "workspace": nil, "input": "hello"},
		map[string]any{"action": "search", "refs": nil, "input": "hello"},
		map[string]any{"action": "search", "refs": []any{"atom:1", nil}, "input": "hello"},
		map[string]any{"action": nil, "input": "hello"},
		map[string]any{"action": "search", "input": nil},
		nil,
		map[string]any{"action": "search", "input": "hello"},
	} {
		items = append(items, jsonrpcToolCallArgs(10+i, "evertrace", args))
	}

	msgs := h.runInProcStdio(t, formatLines(items...))
	if len(msgs) != 8 {
		t.Fatalf("got %d msgs, want 8: %#v", len(msgs), msgs)
	}
	for i := 1; i <= 6; i++ {
		assertRPCError(t, msgs[i], -32602, "invalid arguments", false)
	}
	okMsg := asMap(t, msgs[7])
	if okMsg["id"].(float64) != 16 {
		t.Fatalf("control call id = %#v, want 16", okMsg["id"])
	}
	assertToolOK(t, okMsg)

	mu.Lock()
	defer mu.Unlock()
	if daemonCalls != 1 || lastWS != "@active" || len(lastRefs) != 0 {
		t.Fatalf("daemonCalls=%d lastWS=%q lastRefs=%v, want 1 / @active / []", daemonCalls, lastWS, lastRefs)
	}
}

type interactiveMCP struct {
	t      *testing.T
	inW    *io.PipeWriter
	lines  chan string
	errs   chan error
	done   chan error
	closed bool
}

func startInteractiveMCP(t *testing.T, h *mcpHarness) *interactiveMCP {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := h.newServer()
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), inR, outW)
		_ = srv.Close()
		_ = outW.Close()
		done <- err
	}()

	lines, errs := make(chan string, 16), make(chan error, 1)
	go func() {
		br := bufio.NewReader(outR)
		for {
			line, err := br.ReadString('\n')
			if len(line) > 0 {
				lines <- line
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					errs <- err
				}
				close(lines)
				return
			}
		}
	}()

	c := &interactiveMCP{t: t, inW: inW, lines: lines, errs: errs, done: done}
	t.Cleanup(c.Close)
	return c
}

func (c *interactiveMCP) sendNoReply(msg any) {
	c.t.Helper()
	if _, err := io.WriteString(c.inW, formatLines(msg)); err != nil {
		c.t.Fatalf("write stdin: %v", err)
	}
}

func (c *interactiveMCP) roundTrip(msg any) map[string]any {
	c.t.Helper()
	c.sendNoReply(msg)
	select {
	case line, ok := <-c.lines:
		if !ok {
			c.t.Fatal("mcp stdout closed before response")
		}
		var decoded any
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			c.t.Fatalf("decode stdout line %q: %v", line, err)
		}
		return asMap(c.t, decoded)
	case err := <-c.errs:
		c.t.Fatalf("read stdout: %v", err)
	case <-time.After(5 * time.Second):
		c.t.Fatal("timed out waiting for mcp response")
	}
	return nil
}

func (c *interactiveMCP) initSession() {
	c.t.Helper()
	if resp := c.roundTrip(jsonrpcInit("2025-11-25", "test")); resp["result"] == nil {
		c.t.Fatalf("initialize failed: %#v", resp)
	}
	c.sendNoReply(jsonrpcInitialized())
}

func (c *interactiveMCP) Close() {
	if c.closed {
		return
	}
	c.closed = true
	_ = c.inW.Close()
	select {
	case err := <-c.done:
		if err != nil {
			c.t.Errorf("Server.Serve exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		c.t.Errorf("Server.Serve did not exit after stdin EOF")
	}
}

func TestStdioMCPTransparentlyReconnectsAfterCleanDaemonRestart(t *testing.T) {
	h := newMCPHarness(t)

	type callRecord struct {
		server string
		connID uint64
		action model.McpAction
		input  string
	}
	var (
		mu    sync.Mutex
		calls []callRecord
	)
	makeHandler := func(tag string) ipc.Handlers {
		return ipc.Handlers{
			Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected cmd")
				}
				mu.Lock()
				calls = append(calls, callRecord{
					server: tag, connID: cc.ConnID, action: cmd.McpCall.Input.Action, input: cmd.McpCall.Input.Input,
				})
				mu.Unlock()
				var procs []ipc.McpItem
				if cmd.McpCall.Input.Action == model.McpActionSearch {
					procs = []ipc.McpItem{procedureItem(revForInput(cmd.McpCall.Input.Input), tag+":"+cmd.McpCall.Input.Input)}
				}
				return mcpOKResp(reqID, cmd.McpCall.Input.Workspace, procs, nil), nil
			},
		}
	}

	stop1 := h.startUDS(t, "restart-1", makeHandler("srv1"))
	session := startInteractiveMCP(t, h)
	session.initSession()
	assertToolOK(t, session.roundTrip(jsonrpcToolCall(2, "search", "first", nil)))

	stop1()
	stop2 := h.startUDS(t, "restart-2", makeHandler("srv2"))
	assertToolOK(t, session.roundTrip(jsonrpcToolCall(3, "search", "second", nil)))
	assertToolOK(t, session.roundTrip(jsonrpcToolCall(4, "get", "expand", []string{"atom:1"})))

	stop2()
	stop3 := h.startUDS(t, "restart-3", makeHandler("srv3"))
	assertToolOK(t, session.roundTrip(jsonrpcToolCall(5, "add", "remember restart fix", nil)))

	stop3()
	start := time.Now()
	assertRPCError(t, session.roundTrip(jsonrpcToolCall(6, "search", "while-down", nil)), -32603, "", false)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("call while daemon down took too long: %v", elapsed)
	}
	assertRPCError(t, session.roundTrip(jsonrpcToolCall(7, "search", "still-down", nil)), -32603, "", false)
	session.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 4 || calls[0].server != "srv1" || calls[1].server != "srv2" ||
		calls[2].server != "srv2" || calls[3].server != "srv3" {
		t.Fatalf("unexpected server sequence: %+v", calls)
	}
	if calls[1].connID != calls[2].connID {
		t.Fatalf("expected srv2 calls to reuse one persistent conn, got %+v", calls[1:3])
	}
}

func acceptRawMCPHandshake(ln *net.UnixListener, buildID string) (*net.UnixConn, error) {
	conn, err := ln.AcceptUnix()
	if err != nil {
		return nil, fmt.Errorf("AcceptUnix: %w", err)
	}
	var hs ipc.ClientEnvelope
	if err := ipc.ReadFrameDeadline(conn, ipc.MaxFrameBytes, 2*time.Second, &hs); err != nil ||
		hs.Kind != ipc.ClientEnvelopeHandshake || hs.Handshake == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("handshake read (err=%v): %#v", err, hs)
	}
	ack := ipc.ServerEnvelope{
		Kind:         ipc.ServerEnvelopeHandshakeAck,
		HandshakeAck: &ipc.HandshakeAck{ProtocolVersion: ipc.ProtocolVersion, BuildID: buildID, MaxFrame: ipc.MaxFrameBytes},
	}
	if err := ipc.WriteFrameDeadline(conn, ack, ipc.MaxFrameBytes, 2*time.Second); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("WriteFrame handshake ack: %w", err)
	}
	return conn, nil
}

func respondRawMcpOK(conn *net.UnixConn) (ipc.CommandEnvelope, error) {
	var msg ipc.ClientEnvelope
	if err := ipc.ReadFrameDeadline(conn, ipc.MaxFrameBytes, 2*time.Second, &msg); err != nil ||
		msg.Kind != ipc.ClientEnvelopeCommand || msg.Command == nil || msg.Command.Command.McpCall == nil {
		return ipc.CommandEnvelope{}, fmt.Errorf("command read (err=%v): %#v", err, msg)
	}
	resp := ipc.ServerEnvelope{
		Kind: ipc.ServerEnvelopeResponse,
		Response: &ipc.ResponseEnvelope{
			RequestID: msg.Command.RequestID,
			Response:  mcpOKResp(msg.Command.RequestID, msg.Command.Command.McpCall.Input.Workspace, nil, nil),
		},
	}
	if err := ipc.WriteFrameDeadline(conn, resp, ipc.MaxFrameBytes, 2*time.Second); err != nil {
		return ipc.CommandEnvelope{}, fmt.Errorf("WriteFrame response: %w", err)
	}
	return *msg.Command, nil
}

func acceptAndWarmRawMCP(ln *net.UnixListener, buildID string) (*net.UnixConn, ipc.CommandEnvelope, error) {
	c, err := acceptRawMCPHandshake(ln, buildID)
	if err != nil {
		return nil, ipc.CommandEnvelope{}, err
	}
	cmd, err := respondRawMcpOK(c)
	if err != nil {
		_ = c.Close()
		return nil, ipc.CommandEnvelope{}, err
	}
	return c, cmd, nil
}

func startRawTestServer(t *testing.T, h *mcpHarness, fn func(*net.UnixListener) error) (<-chan error, func()) {
	t.Helper()
	sockPath := filepath.Join(h.data, ipc.SocketRelPath)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	})
	srvErr := make(chan error, 1)
	go func() { srvErr <- fn(ln) }()
	return srvErr, func() {
		t.Helper()
		if err := <-srvErr; err != nil {
			t.Fatalf("raw server error: %v", err)
		}
	}
}

func TestStdioMCPReconnectGuardsStoppingWireErrorAndMidFlightDisconnect(t *testing.T) {
	t.Run("queued_server_stopping_retries_once", func(t *testing.T) {
		h := newMCPHarness(t)
		stoppingSent := make(chan struct{})
		releaseConn1 := make(chan struct{})
		conn2Done := make(chan ipc.CommandEnvelope, 1)

		srvErr, waitSrv := startRawTestServer(t, h, func(ln *net.UnixListener) error {
			c1, _, err := acceptAndWarmRawMCP(ln, "raw-1")
			if err != nil {
				return err
			}
			defer c1.Close()
			notif := ipc.ServerEnvelope{
				Kind:         ipc.ServerEnvelopeNotification,
				Notification: &ipc.NotificationEnvelope{Notification: ipc.NotificationServerStopping},
			}
			if err := ipc.WriteFrameDeadline(c1, notif, ipc.MaxFrameBytes, 2*time.Second); err != nil {
				return fmt.Errorf("write ServerStopping: %w", err)
			}
			close(stoppingSent)

			c2, cmd2, err := acceptAndWarmRawMCP(ln, "raw-2")
			if err != nil {
				return err
			}
			defer c2.Close()
			conn2Done <- cmd2
			<-releaseConn1
			return nil
		})

		session := startInteractiveMCP(t, h)
		session.initSession()
		assertToolOK(t, session.roundTrip(jsonrpcToolCall(2, "get", "warm", []string{"atom:1"})))

		select {
		case <-stoppingSent:
		case err := <-srvErr:
			t.Fatalf("raw server error before ServerStopping: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for ServerStopping")
		}

		r2 := session.roundTrip(jsonrpcToolCall(3, "add", "after-stopping", nil))
		close(releaseConn1)
		assertToolOK(t, r2)
		waitSrv()

		select {
		case cmd2 := <-conn2Done:
			if cmd2.Command.McpCall.Input.Action != model.McpActionAdd || cmd2.Command.McpCall.Input.Input != "after-stopping" {
				t.Fatalf("unexpected conn2 cmd: %+v", cmd2)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for conn2 command")
		}
	})

	t.Run("wire_error_not_retried_and_keeps_connection", func(t *testing.T) {
		h := newMCPHarness(t)
		var (
			mu      sync.Mutex
			connIDs []uint64
			errHits int
		)
		h.startUDS(t, "wire-err", ipc.Handlers{
			Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				mu.Lock()
				connIDs = append(connIDs, cc.ConnID)
				isErrCall := cmd.McpCall.Input.Input == "fail-wire"
				if isErrCall {
					errHits++
				}
				mu.Unlock()
				if isErrCall {
					return ipc.Response{}, model.NewError(model.ErrorInternal, "simulated wire error")
				}
				return mcpOKResp(reqID, cmd.McpCall.Input.Workspace, nil, nil), nil
			},
		})

		session := startInteractiveMCP(t, h)
		session.initSession()
		assertToolOK(t, session.roundTrip(jsonrpcToolCall(2, "get", "warm", []string{"atom:1"})))
		assertRPCError(t, session.roundTrip(jsonrpcToolCall(3, "search", "fail-wire", nil)), -32603, "", false)
		assertToolOK(t, session.roundTrip(jsonrpcToolCall(4, "get", "after-wire", []string{"atom:1"})))
		session.Close()

		mu.Lock()
		defer mu.Unlock()
		if errHits != 1 || len(connIDs) != 3 || connIDs[0] != connIDs[1] || connIDs[1] != connIDs[2] {
			t.Fatalf("errHits=%d connIDs=%v, want errHits=1 and 3 calls on 1 persistent conn", errHits, connIDs)
		}
	})

	t.Run("mid_flight_eof_retries_read_but_not_mutating_add", func(t *testing.T) {
		h := newMCPHarness(t)
		var (
			mu         sync.Mutex
			addSeen    int
			searchSeen int
		)
		_, waitSrv := startRawTestServer(t, h, func(ln *net.UnixListener) error {
			acceptWarmThenDrop := func(buildID string, counter *int) error {
				c, _, err := acceptAndWarmRawMCP(ln, buildID)
				if err != nil {
					return err
				}
				defer c.Close()
				var dropped ipc.ClientEnvelope
				if err := ipc.ReadFrameDeadline(c, ipc.MaxFrameBytes, 2*time.Second, &dropped); err != nil {
					return fmt.Errorf("read dropped frame on %s: %w", buildID, err)
				}
				mu.Lock()
				*counter++
				mu.Unlock()
				return nil
			}
			if err := acceptWarmThenDrop("mid-1", &addSeen); err != nil {
				return err
			}
			if err := acceptWarmThenDrop("mid-2", &searchSeen); err != nil {
				return err
			}
			c3, cmd3, err := acceptAndWarmRawMCP(ln, "mid-3")
			if err != nil {
				return err
			}
			defer c3.Close()
			if cmd3.Command.McpCall.Input.Action == model.McpActionSearch {
				mu.Lock()
				searchSeen++
				mu.Unlock()
			}
			return nil
		})

		session := startInteractiveMCP(t, h)
		session.initSession()
		assertToolOK(t, session.roundTrip(jsonrpcToolCall(2, "get", "warm-1", []string{"atom:1"})))
		assertRPCError(t, session.roundTrip(jsonrpcToolCall(3, "add", "do-not-duplicate", nil)), -32603, "", false)
		assertToolOK(t, session.roundTrip(jsonrpcToolCall(4, "get", "warm-2", []string{"atom:1"})))
		assertToolOK(t, session.roundTrip(jsonrpcToolCall(5, "search", "read-retry", nil)))
		session.Close()
		waitSrv()

		mu.Lock()
		defer mu.Unlock()
		if addSeen != 1 || searchSeen != 2 {
			t.Fatalf("addSeen=%d searchSeen=%d, want 1 and 2", addSeen, searchSeen)
		}
	})
}
