//go:build linux

package mcp_test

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

	"evertrace/internal/buildinfo"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/ipc"
	"evertrace/internal/mcp"
	"evertrace/internal/model"
)

const (
	testWS      = "repo:019c0000-0000-7000-8000-000000000001"
	testRev1    = "019c0000-0000-7000-8000-000000000001"
	testRev2    = "019c0000-0000-7000-8000-000000000002"
	testProcRef = "procedure:019c0000-0000-7000-8000-0000000000aa"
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

type mcpHarness struct {
	root   string
	data   string
	config string
}

func newMCPHarness(t *testing.T) *mcpHarness {
	t.Helper()
	// Keep path short under /tmp so runtime/evertraced-v1.sock stays well below UNIX_PATH_MAX (108B).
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
	tomlSrc := fmt.Sprintf("config_version = 1\n[runtime]\ndata_dir = %q\n", data)
	if err := os.WriteFile(cfg, []byte(tomlSrc), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return &mcpHarness{root: root, data: data, config: cfg}
}

func (h *mcpHarness) startUDS(t *testing.T, buildID string, handler ipc.CommandHandler) *ipc.LocalServer {
	t.Helper()
	srv, err := ipc.BindServer(h.data, ipc.DefaultServerOptions(buildID))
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
			t.Errorf("UDS server did not shut down in time")
		}
	})
	return srv
}

func (h *mcpHarness) runBinaryStdio(t *testing.T, payload string) []any {
	t.Helper()
	bin := compiledMCPBinary(t)
	cmd := exec.Command(bin, "--config", h.config, "--mcp")
	cmd.Stdin = strings.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("evertrace-mcp failed: %v\nstderr=%s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on normal stdio run, got %q", stderr.String())
	}
	return parseJSONLines(t, stdout.String())
}

func (h *mcpHarness) runInProcStdio(t *testing.T, payload string) []any {
	t.Helper()
	srv := mcp.NewServer(mcp.Options{
		SocketPath:   filepath.Join(h.data, ipc.SocketRelPath),
		ClientCwd:    h.root,
		BuildVersion: buildinfo.Version,
		FrameTimeout: 2 * time.Second,
	})
	defer srv.Close()
	var stdout bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(payload), &stdout); err != nil {
		t.Fatalf("Server.Serve: %v", err)
	}
	return parseJSONLines(t, stdout.String())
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

func jsonrpcInit(version, client string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": version,
			"clientInfo":      map[string]any{"name": client, "version": "1"},
			"capabilities":    map[string]any{},
		},
	}
}

func jsonrpcInitialized() map[string]any {
	return map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}
}

func jsonrpcToolCall(id int, action, input string, refs []string) map[string]any {
	if refs == nil {
		refs = []string{}
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "evertrace",
			"arguments": map[string]any{
				"action":    action,
				"workspace": testWS,
				"input":     input,
				"refs":      refs,
			},
		},
	}
}

func revForInput(input string) string {
	if input == "second" {
		return testRev2
	}
	return testRev1
}

func procedureItemWithTracking(objectRef *string, rev, text string, usageTracked bool) ipc.McpItem {
	deferApp := "defer"
	authNone := "none"
	payload, err := json.Marshal(struct {
		Title        string `json:"title"`
		UsageTracked bool   `json:"usage_tracked"`
	}{
		Title:        text,
		UsageTracked: usageTracked,
	})
	if err != nil {
		panic(err)
	}
	body := string(payload)
	return ipc.McpItem{
		Kind:                 "procedure_revision",
		ObjectRef:            objectRef,
		ObjectRevisionRef:    &rev,
		Applicability:        &deferApp,
		Authority:            &authNone,
		Text:                 &body,
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func procedureItem(objectRef *string, rev, text string) ipc.McpItem {
	return procedureItemWithTracking(objectRef, rev, text, true)
}

func mcpOKEnvelope(reqID model.RequestID, scope string, procs, ev []ipc.McpItem) *ipc.McpResultEnvelope {
	if procs == nil {
		procs = []ipc.McpItem{}
	}
	if ev == nil {
		ev = []ipc.McpItem{}
	}
	return &ipc.McpResultEnvelope{
		SchemaVersion: 1,
		RequestID:     reqID,
		Status:        ipc.McpStatusOk,
		Scope:         scope,
		Freshness:     "current",
		Completeness:  "complete",
		Items: ipc.McpItems{
			NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
			Procedures:           codec.NonNilSlice[ipc.McpItem](procs),
			Evidence:             codec.NonNilSlice[ipc.McpItem](ev),
			Warnings:             codec.NonNilSlice[ipc.McpItem]{},
		},
		Warnings: codec.NonNilSlice[string]{},
		NextRefs: codec.NonNilSlice[string]{},
	}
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

func TestToolDefinitionClosedSingleAndUnder1KB(t *testing.T) {
	raw, err := mcp.ToolDefinitionJSON()
	if err != nil {
		t.Fatalf("ToolDefinitionJSON: %v", err)
	}
	if len(raw) >= mcp.MaxToolDefinitionBytes {
		t.Fatalf("tool definition length = %d, must be < %d", len(raw), mcp.MaxToolDefinitionBytes)
	}
	// Must NOT HTML-escape <id> or &.
	if bytes.Contains(raw, []byte(`\u003c`)) || bytes.Contains(raw, []byte(`\u0026`)) {
		t.Fatalf("tool definition unexpectedly HTML-escaped: %s", raw)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal tool def: %v", err)
	}
	if parsed["name"] != mcp.ToolName || parsed["description"] != mcp.ToolDescription {
		t.Fatalf("unexpected tool identity: %+v", parsed)
	}
	schema := asMap(t, parsed["inputSchema"])
	if schema["additionalProperties"] != false {
		t.Fatalf("additionalProperties must be false, got %v", schema["additionalProperties"])
	}
	req := asSlice(t, schema["required"])
	if len(req) != 2 || req[0] != "action" || req[1] != "input" {
		t.Fatalf("required = %v, want [action input]", req)
	}
	props := asMap(t, schema["properties"])
	ws := asMap(t, props["workspace"])
	if ws["default"] != "@active" || ws["minLength"].(float64) != 1 || ws["maxLength"].(float64) != 4096 {
		t.Fatalf("workspace prop mismatch: %+v", ws)
	}
	inp := asMap(t, props["input"])
	if inp["minLength"].(float64) != 1 || inp["maxLength"].(float64) != 4096 {
		t.Fatalf("input prop mismatch: %+v", inp)
	}
	refs := asMap(t, props["refs"])
	refItems := asMap(t, refs["items"])
	if refs["maxItems"].(float64) != 32 || refItems["minLength"].(float64) != 1 || refItems["maxLength"].(float64) != 512 {
		t.Fatalf("refs prop mismatch: %+v", refs)
	}

	// Verify omitted workspace defaults to "@active", unknown action/field rejected.
	var defaulted model.McpToolInput
	if err := codec.UnmarshalStrict([]byte(`{"action":"search","input":"x"}`), &defaulted); err != nil {
		t.Fatalf("omitted workspace failed: %v", err)
	}
	if defaulted.Workspace != "@active" || defaulted.Validate() != nil {
		t.Fatalf("unexpected defaulted input: %+v", defaulted)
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
	for _, ver := range []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"} {
		if got := mcp.NegotiateProtocolVersion(ver); got != ver {
			t.Fatalf("NegotiateProtocolVersion(%q) = %q", ver, got)
		}
	}
	if got := mcp.NegotiateProtocolVersion("1900-01-01"); got != "2025-11-25" {
		t.Fatalf("fallback version = %q, want 2025-11-25", got)
	}

	// Valid CLI arg forms.
	if p, err := mcp.ParseMCPArgs([]string{"--version"}); err != nil || !p.Version {
		t.Fatalf("--version parse = (%+v, %v)", p, err)
	}
	if p, err := mcp.ParseMCPArgs([]string{"--mcp"}); err != nil || p.ConfigPath != "" || p.HostLocator != nil {
		t.Fatalf("--mcp parse = (%+v, %v)", p, err)
	}
	if p, err := mcp.ParseMCPArgs([]string{"--config", "/tmp/c.toml", "--mcp"}); err != nil || p.ConfigPath != "/tmp/c.toml" {
		t.Fatalf("--config --mcp parse = (%+v, %v)", p, err)
	}
	if p, err := mcp.ParseMCPArgs([]string{
		"--config", "/tmp/c.toml", "--mcp",
		"--host-executable", "/usr/bin/codex",
		"--host-config", "/home/u/.codex/config.toml",
	}); err != nil || p.HostLocator == nil || p.HostLocator.Executable != "/usr/bin/codex" || p.HostLocator.Config != "/home/u/.codex/config.toml" {
		t.Fatalf("host locator parse = (%+v, %v)", p, err)
	}

	// Rejected CLI arg forms.
	for _, bad := range [][]string{
		{},
		{"--help"},
		{"--daemon"},
		{"--web"},
		{"--config"},
		{"--config", "--mcp"},
		{"--config", "/tmp/c.toml"},
		{"--config", "/tmp/c.toml", "--version"},
		{"--mcp", "--extra"},
		{"--mcp", "--host-executable", "rel/codex", "--host-config", "/abs/c.toml"},
		{"--mcp", "--host-executable", "/abs/codex", "--host-config", "rel/c.toml"},
		{"--mcp", "--host-executable", "/abs/codex"},
	} {
		if got, err := mcp.ParseMCPArgs(bad); !errors.Is(err, mcp.ErrInvalidArgs) {
			t.Errorf("ParseMCPArgs(%v) = (%+v, %v), want ErrInvalidArgs", bad, got, err)
		}
	}

	// Config path precedence: explicit > EVERTRACE_CONFIG > $HOME/.evertrace/config.toml.
	env := map[string]string{"EVERTRACE_CONFIG": "/env/c.toml", "HOME": "/home/u"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	if p, err := mcp.ResolveConfigPath("/explicit/c.toml", lookup); err != nil || p != "/explicit/c.toml" {
		t.Fatalf("explicit config = (%q, %v)", p, err)
	}
	if p, err := mcp.ResolveConfigPath("", lookup); err != nil || p != "/env/c.toml" {
		t.Fatalf("env config = (%q, %v)", p, err)
	}
	env["EVERTRACE_CONFIG"] = ""
	if _, err := mcp.ResolveConfigPath("", lookup); !errors.Is(err, config.ErrConfigEnvEmpty) {
		t.Fatalf("empty EVERTRACE_CONFIG = %v, want config.ErrConfigEnvEmpty", err)
	}
	delete(env, "EVERTRACE_CONFIG")
	if p, err := mcp.ResolveConfigPath("", lookup); err != nil || p != "/home/u/.evertrace/config.toml" {
		t.Fatalf("home config = (%q, %v)", p, err)
	}
	delete(env, "HOME")
	if _, err := mcp.ResolveConfigPath("", lookup); err == nil {
		t.Fatal("expected error when HOME and EVERTRACE_CONFIG both unset")
	}

	// ResolveSocketPath uses confined config loading (rejecting symlink config files).
	tmpDir := t.TempDir()
	realCfg := filepath.Join(tmpDir, "real.toml")
	if err := os.WriteFile(realCfg, []byte("config_version = 1\n[runtime]\ndata_dir = \""+tmpDir+"\"\n"), 0o600); err != nil {
		t.Fatalf("write real config: %v", err)
	}
	linkCfg := filepath.Join(tmpDir, "link.toml")
	if err := os.Symlink(realCfg, linkCfg); err != nil {
		t.Fatalf("symlink config: %v", err)
	}
	if _, err := mcp.ResolveSocketPath(linkCfg); err == nil {
		t.Fatal("ResolveSocketPath accepted symlink config file; expected confined load error")
	}
	if sock, err := mcp.ResolveSocketPath(realCfg); err != nil || sock != filepath.Join(tmpDir, ipc.SocketRelPath) {
		t.Fatalf("ResolveSocketPath(realCfg) = (%q, %v)", sock, err)
	}
}

func TestEvertraceMCPBinaryFlagsVersionAndExitCodes(t *testing.T) {
	bin := compiledMCPBinary(t)

	// --version prints exact "evertrace-mcp <Version>\n" with exit 0 and empty stderr.
	cmd := exec.Command(bin, "--version")
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("--version failed: %v stderr=%s", err, errBuf.String())
	}
	wantVer := "evertrace-mcp " + buildinfo.Version + "\n"
	if out.String() != wantVer || errBuf.Len() != 0 {
		t.Fatalf("--version stdout=%q stderr=%q want=%q", out.String(), errBuf.String(), wantVer)
	}

	// Invalid flags exit with code 2, empty stdout, exact stderr message.
	for _, args := range [][]string{{}, {"--help"}, {"--daemon"}, {"--mcp", "--bogus"}} {
		c := exec.Command(bin, args...)
		var o, e bytes.Buffer
		c.Stdout = &o
		c.Stderr = &e
		err := c.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("args=%v expected exit code 2, got err=%v", args, err)
		}
		if o.Len() != 0 {
			t.Fatalf("args=%v wrote non-empty stdout %q", args, o.String())
		}
		if !strings.Contains(e.String(), mcp.OnlyMCPModeMessage) {
			t.Fatalf("args=%v stderr=%q missing expected message", args, e.String())
		}
	}

	// Host-locator flags (--host-executable / --host-config) are accepted and serve pure JSON-RPC.
	h := newMCPHarness(t)
	locCmd := exec.Command(bin, "--config", h.config, "--mcp",
		"--host-executable", "/usr/bin/true",
		"--host-config", "/tmp/host-config.toml")
	locCmd.Stdin = strings.NewReader(formatLines(
		jsonrpcInit("2025-11-25", "codex"),
		jsonrpcInitialized(),
		map[string]any{"jsonrpc": "2.0", "id": "str-1", "method": "ping"},
	))
	var locOut, locErr bytes.Buffer
	locCmd.Stdout = &locOut
	locCmd.Stderr = &locErr
	if err := locCmd.Run(); err != nil || locErr.Len() != 0 {
		t.Fatalf("host-locator run failed: err=%v stderr=%q", err, locErr.String())
	}
	locMsgs := parseJSONLines(t, locOut.String())
	if len(locMsgs) != 2 || asMap(t, locMsgs[1])["id"] != "str-1" {
		t.Fatalf("host-locator msgs = %#v", locMsgs)
	}
}

func TestStdioMCPErrorCodesCRLFDefaultWorkspaceAndDaemonUnavailable(t *testing.T) {
	h := newMCPHarness(t)
	// Test CRLF lines, blank lines, parse error (-32700), non-object (-32600),
	// invalid initialize params (-32602), unknown tool / missing args / invalid args (-32602),
	// omitted workspace defaulting to @active, and daemon unavailable (-32603).
	rawPayload := strings.Join([]string{
		"",
		"   ",
		"{not-json",
		"123",
		`{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":123}}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"c","version":"1"},"capabilities":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"other","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"evertrace"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"evertrace","arguments":{"action":"search","input":"q","extra":1}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"evertrace","arguments":{"action":"search","input":"q"}}}`,
		"",
	}, "\r\n")

	msgs := h.runBinaryStdio(t, rawPayload)
	// Empty lines "" are ignored; whitespace-only "   " is a -32700 parse error (matching Rust trim_end_matches(['\r','\n'])).
	if len(msgs) != 9 {
		t.Fatalf("got %d msgs, want 9: %#v", len(msgs), msgs)
	}
	wantCodes := []struct {
		idx  int
		code float64
	}{
		{0, -32700}, // whitespace-only line -> parse error
		{1, -32700}, // malformed JSON -> parse error
		{2, -32600}, // non-object invalid request
		{3, -32602}, // invalid initialize params
		{5, -32602}, // unknown tool
		{6, -32602}, // missing arguments
		{7, -32602}, // unknown argument field
		{8, -32603}, // daemon unavailable (omitted workspace validated as @active!)
	}
	for _, tc := range wantCodes {
		got := asMap(t, asMap(t, msgs[tc.idx])["error"])["code"].(float64)
		if got != tc.code {
			t.Fatalf("msg[%d] error code = %v, want %v (full=%#v)", tc.idx, got, tc.code, msgs[tc.idx])
		}
	}

	// Verify omitted workspace arrives at daemon as "@active".
	var seenWS string
	h.startUDS(t, "ws-default", ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			seenWS = cmd.McpCall.Input.Workspace
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpOKEnvelope(reqID, seenWS, nil, nil),
			}, nil
		},
	})
	wsPayload := formatLines(
		jsonrpcInit("2025-11-25", "codex"),
		jsonrpcInitialized(),
		map[string]any{
			"jsonrpc": "2.0", "id": 9, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": map[string]any{"action": "search", "input": "hello"},
			},
		},
	)
	wsMsgs := h.runBinaryStdio(t, wsPayload)
	if len(wsMsgs) != 2 || seenWS != "@active" {
		t.Fatalf("omitted workspace: seenWS=%q msgs=%#v", seenWS, wsMsgs)
	}
}

func TestStdioMCPLifecycleSingleToolAndNegotiation(t *testing.T) {
	h := newMCPHarness(t)
	payload := formatLines(
		map[string]any{"jsonrpc": "2.0", "id": 0, "method": "tools/list"},
		jsonrpcInit("1900-01-01", "test"),
		map[string]any{"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
		map[string]any{"jsonrpc": "2.0", "method": "unknown/notification"},
		jsonrpcInitialized(),
		map[string]any{"jsonrpc": "2.0", "id": 12, "method": "initialize", "params": map[string]any{}},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
		map[string]any{"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
	)

	for _, run := range []func(*testing.T, string) []any{h.runInProcStdio, h.runBinaryStdio} {
		msgs := run(t, payload)
		if len(msgs) != 6 {
			t.Fatalf("got %d messages, want 6: %#v", len(msgs), msgs)
		}
		if asMap(t, asMap(t, msgs[0])["error"])["code"].(float64) != -32002 {
			t.Fatalf("msg[0] = %#v", msgs[0])
		}
		initRes := asMap(t, asMap(t, msgs[1])["result"])
		if initRes["protocolVersion"] != "2025-11-25" || initRes["instructions"] != mcp.StaticInstructions {
			t.Fatalf("initRes = %#v", initRes)
		}
		if asMap(t, asMap(t, msgs[2])["error"])["code"].(float64) != -32002 {
			t.Fatalf("msg[2] = %#v", msgs[2])
		}
		if asMap(t, asMap(t, msgs[3])["error"])["code"].(float64) != -32600 {
			t.Fatalf("duplicate initialize msg[3] = %#v", msgs[3])
		}
		tools := asSlice(t, asMap(t, asMap(t, msgs[4])["result"])["tools"])
		if len(tools) != 1 || asMap(t, tools[0])["name"] != "evertrace" {
			t.Fatalf("tools/list = %#v", tools)
		}
		if asMap(t, asMap(t, msgs[5])["error"])["code"].(float64) != -32601 {
			t.Fatalf("unknown method msg[5] = %#v", msgs[5])
		}
	}

	// Exact supported protocol version negotiation (2025-06-18).
	msgs := h.runBinaryStdio(t, formatLines(jsonrpcInit("2025-06-18", "agy")))
	if len(msgs) != 1 || asMap(t, asMap(t, msgs[0])["result"])["protocolVersion"] != "2025-06-18" {
		t.Fatalf("negotiated 2025-06-18 = %#v", msgs)
	}
}

func TestStdioMCP2025_03_26BatchesAndOverflow(t *testing.T) {
	h := newMCPHarness(t)
	overflowBatch := make([]any, 0, mcp.MaxBatchItems+3)
	for i := 0; i < mcp.MaxBatchItems+2; i++ {
		overflowBatch = append(overflowBatch, map[string]any{"jsonrpc": "2.0", "id": i, "method": "ping"})
	}
	overflowBatch = append(overflowBatch, map[string]any{"jsonrpc": "2.0", "method": "notifications/ping"})

	payload := formatLines(
		jsonrpcInit("2025-03-26", "agy"),
		[]any{jsonrpcInitialized()},
		[]any{
			map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
			map[string]any{"jsonrpc": "2.0", "id": 3, "method": "ping"},
		},
		[]any{},
		map[string]any{"jsonrpc": "2.0", "id": 4, "method": "ping"},
		overflowBatch,
	)

	msgs := h.runBinaryStdio(t, payload)
	if len(msgs) != 5 {
		t.Fatalf("got %d lines, want 5", len(msgs))
	}
	if asMap(t, asMap(t, msgs[0])["result"])["protocolVersion"] != "2025-03-26" {
		t.Fatalf("init = %#v", msgs[0])
	}
	batch := asSlice(t, msgs[1])
	if len(batch) != 2 || asMap(t, batch[0])["id"].(float64) != 2 || asMap(t, batch[1])["id"].(float64) != 3 {
		t.Fatalf("batch = %#v", batch)
	}
	if asMap(t, msgs[2])["id"] != nil || asMap(t, asMap(t, msgs[2])["error"])["code"].(float64) != -32600 {
		t.Fatalf("empty batch = %#v", msgs[2])
	}
	if asMap(t, msgs[3])["id"].(float64) != 4 {
		t.Fatalf("ping after empty batch = %#v", msgs[3])
	}
	ov := asSlice(t, msgs[4])
	if len(ov) != mcp.MaxBatchItems+2 {
		t.Fatalf("overflow batch len = %d, want %d", len(ov), mcp.MaxBatchItems+2)
	}
	for i := 0; i < mcp.MaxBatchItems; i++ {
		if _, ok := asMap(t, ov[i])["result"]; !ok {
			t.Fatalf("ov[%d] expected result, got %#v", i, ov[i])
		}
	}
	for off := 0; off < 2; off++ {
		entry := asMap(t, ov[mcp.MaxBatchItems+off])
		if entry["id"].(float64) != float64(mcp.MaxBatchItems+off) ||
			asMap(t, entry["error"])["code"].(float64) != -32600 {
			t.Fatalf("ov[%d] = %#v", mcp.MaxBatchItems+off, entry)
		}
	}
}

func TestStdioToolCallPersistentConnDualContentAndBrokenPipeNoAck(t *testing.T) {
	// Ensure client cannot forge revisions in Command::McpReturned wire format.
	var forged ipc.Command
	forgedJSON := fmt.Sprintf(`{"mcp_returned":{"request_id":%q,"revisions":[]}}`, model.NewRequestID())
	if err := codec.UnmarshalStrict([]byte(forgedJSON), &forged); err == nil {
		t.Fatal("McpReturned must reject caller-supplied revisions field")
	}

	h := newMCPHarness(t)
	var (
		mu            sync.Mutex
		connIDs       []uint64
		confirmations []struct {
			connID uint64
			reqID  model.RequestID
		}
	)
	handler := ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cc.ClientKind != ipc.ClientMCP {
				return ipc.Response{}, model.NewError(model.ErrorUntrusted, "mcp only")
			}
			if cmd.Kind != ipc.CommandMcpCall {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected cmd")
			}
			if !filepath.IsAbs(cmd.McpCall.ClientCwd) {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "relative client_cwd")
			}
			mu.Lock()
			connIDs = append(connIDs, cc.ConnID)
			mu.Unlock()

			historical := cmd.McpCall.Input.Input == "second"
			procs := []ipc.McpItem{
				procedureItem(nil, revForInput(cmd.McpCall.Input.Input), "DEFER: insufficient context"),
			}
			if !historical {
				procs = append(procs, procedureItem(nil, testRev2, "DEFER: insufficient context"))
			}
			atomRef := "atom:test"
			evText := strings.Repeat(cmd.McpCall.Input.Input, 500)
			ev := []ipc.McpItem{{
				Kind:                 "evidence",
				ObjectRef:            &atomRef,
				Text:                 &evText,
				ContentTrust:         model.ContentTrustUntrustedSourceContent,
				InstructionAuthority: model.InstructionAuthorityNone,
			}}
			env := mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, procs, ev)
			return ipc.Response{Kind: ipc.ResponseMcpResult, McpResult: env}, nil
		},
		McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, origID model.RequestID, revs []model.RevisionID) error {
			if len(revs) < 1 || len(revs) > 2 {
				return model.NewError(model.ErrorInternal, "bad rev count")
			}
			allHist := true
			for _, r := range revs {
				if r.String() != testRev2 {
					allHist = false
				}
			}
			if allHist {
				return nil
			}
			mu.Lock()
			confirmations = append(confirmations, struct {
				connID uint64
				reqID  model.RequestID
			}{connID: cc.ConnID, reqID: origID})
			mu.Unlock()
			return nil
		},
	}
	srv := h.startUDS(t, "s20-test", handler)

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
		res := asMap(t, asMap(t, msgs[tc.idx])["result"])
		sc := asMap(t, res["structuredContent"])
		evList := asSlice(t, asMap(t, sc["items"])["evidence"])
		if asMap(t, evList[0])["text"] != strings.Repeat(tc.word, 500) {
			t.Fatalf("msg[%d] evidence mismatch", tc.idx)
		}
		content := asSlice(t, res["content"])
		textStr := asMap(t, content[0])["text"].(string)
		var decodedText map[string]any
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
	if len(confirmations) != 1 || confirmations[0].connID != connIDs[0] {
		t.Fatalf("expected 1 non-historical confirmation on same conn, got %+v", confirmations)
	}
	mu.Unlock()

	// Broken stdout pipe test: close stdout reader after initialize -> McpReturned MUST NOT fire!
	bin := compiledMCPBinary(t)
	child := exec.Command(bin, "--config", h.config, "--mcp")
	stdinPipe, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrBuf bytes.Buffer
	child.Stderr = &stderrBuf
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}

	initLine := formatLines(jsonrpcInit("2025-11-25", "test"))
	if _, err := io.WriteString(stdinPipe, initLine); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(stdoutPipe)
	initResp, err := br.ReadString('\n')
	if err != nil || initResp == "" {
		t.Fatalf("read init response: %q err=%v", initResp, err)
	}
	// Close stdout BEFORE tool call so child hits broken pipe on stdout.Flush().
	_ = stdoutPipe.Close()
	_, _ = io.WriteString(stdinPipe, formatLines(
		jsonrpcInitialized(),
		jsonrpcToolCall(2, "search", "needle", nil),
	))
	_ = stdinPipe.Close()
	if err := child.Wait(); err == nil {
		t.Fatal("expected broken-pipe child to exit non-zero")
	}

	mu.Lock()
	if len(connIDs) != 4 {
		t.Fatalf("expected 4th McpCall to have reached daemon before stdout failure, got %d", len(connIDs))
	}
	if len(confirmations) != 1 {
		t.Fatalf("McpReturned MUST NOT be sent when stdout flush fails! confirmations=%d", len(confirmations))
	}
	mu.Unlock()

	// Verify server-side receipt isolation (cross-conn, forged id, replay rejected).
	c1, err := ipc.Connect(context.Background(), srv.SocketPath(), "s25-return", ipc.ClientMCP, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	sentID := model.NewRequestID()
	if _, err := c1.Call(context.Background(), sentID, ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input:     model.McpToolInput{Action: model.McpActionSearch, Workspace: testWS, Input: "needle", Refs: codec.NonNilSlice[string]{}},
			ClientCwd: h.root,
		},
	}); err != nil {
		t.Fatal(err)
	}
	c2, err := ipc.Connect(context.Background(), srv.SocketPath(), "s25-return", ipc.ClientMCP, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpReturned, McpReturned: &ipc.McpReturnedCommand{RequestID: sentID},
	}); err == nil {
		t.Fatal("cross-connection McpReturned must fail")
	}
	if _, err := c1.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpReturned, McpReturned: &ipc.McpReturnedCommand{RequestID: model.NewRequestID()},
	}); err == nil {
		t.Fatal("unknown request_id McpReturned must fail")
	}
	if resp, err := c1.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpReturned, McpReturned: &ipc.McpReturnedCommand{RequestID: sentID},
	}); err != nil || resp.Kind != ipc.ResponseMcpReturned {
		t.Fatalf("valid McpReturned failed: %#v err=%v", resp, err)
	}
	if _, err := c1.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpReturned, McpReturned: &ipc.McpReturnedCommand{RequestID: sentID},
	}); err == nil {
		t.Fatal("duplicate replay McpReturned must fail")
	}
}

func runBatchConfirmCase(t *testing.T, label string, objRef *string, batch []any) []struct {
	connID uint64
	rev    string
} {
	t.Helper()
	h := newMCPHarness(t)
	var (
		mu       sync.Mutex
		confirms []struct {
			connID uint64
			rev    string
		}
	)
	h.startUDS(t, label, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "bad cmd")
			}
			var procs []ipc.McpItem
			if cmd.McpCall.Input.Action == model.McpActionSearch {
				procs = []ipc.McpItem{procedureItem(objRef, revForInput(cmd.McpCall.Input.Input), cmd.McpCall.Input.Input)}
			}
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, procs, nil),
			}, nil
		},
		McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, _ model.RequestID, revs []model.RevisionID) error {
			mu.Lock()
			confirms = append(confirms, struct {
				connID uint64
				rev    string
			}{connID: cc.ConnID, rev: revs[0].String()})
			mu.Unlock()
			return nil
		},
	})

	payload := formatLines(
		jsonrpcInit("2025-03-26", "agy"),
		jsonrpcInitialized(),
		batch,
	)
	lines := h.runBinaryStdio(t, payload)
	if len(lines) != 2 || len(asSlice(t, lines[1])) != len(batch) {
		t.Fatalf("unexpected batch output: %#v", lines)
	}
	mu.Lock()
	defer mu.Unlock()
	return append([]struct {
		connID uint64
		rev    string
	}(nil), confirms...)
}

func TestStdioMCPBatchConfirmsEveryProcedureBearingSearch(t *testing.T) {
	confirmed := runBatchConfirmCase(t, "batch-ack", nil, []any{
		jsonrpcToolCall(2, "search", "first", nil),
		jsonrpcToolCall(3, "get", "expand", []string{"atom:a"}),
		jsonrpcToolCall(4, "search", "second", nil),
	})
	if len(confirmed) != 2 || confirmed[0].rev != testRev1 || confirmed[1].rev != testRev2 {
		t.Fatalf("confirmed = %+v, want [%s, %s]", confirmed, testRev1, testRev2)
	}
}

func TestStdioMCPBatchConfirmsDuplicateProcedureDifferentRevisions(t *testing.T) {
	ref := testProcRef
	confirmed := runBatchConfirmCase(t, "batch-revs", &ref, []any{
		jsonrpcToolCall(2, "search", "first", nil),
		jsonrpcToolCall(3, "search", "second", nil),
	})
	if len(confirmed) != 2 || confirmed[0].connID != confirmed[1].connID ||
		confirmed[0].rev != testRev1 || confirmed[1].rev != testRev2 {
		t.Fatalf("confirmed = %+v", confirmed)
	}
}

func TestStdioMCPBatchBoundsSearchesAt64WithoutBlockingPingOrGet(t *testing.T) {
	h := newMCPHarness(t)
	var (
		mu          sync.Mutex
		searchCalls int
		getCalls    int
		confirms    int
	)
	h.startUDS(t, "batch-bound", ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "bad cmd")
			}
			var procs []ipc.McpItem
			mu.Lock()
			if cmd.McpCall.Input.Action == model.McpActionSearch {
				searchCalls++
				procs = []ipc.McpItem{procedureItem(nil, testRev1, cmd.McpCall.Input.Input)}
			} else {
				getCalls++
			}
			mu.Unlock()
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, procs, nil),
			}, nil
		},
		McpReturn: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, _ model.RequestID, _ []model.RevisionID) error {
			mu.Lock()
			confirms++
			mu.Unlock()
			return nil
		},
	})

	nonSearchBatch := make([]any, 0, mcp.MaxPendingReturns+5)
	for i := 0; i < mcp.MaxPendingReturns+5; i++ {
		if i%2 == 0 {
			nonSearchBatch = append(nonSearchBatch, map[string]any{"jsonrpc": "2.0", "id": 100 + i, "method": "ping"})
		} else {
			nonSearchBatch = append(nonSearchBatch, jsonrpcToolCall(100+i, "get", "item", []string{"atom:a"}))
		}
	}
	searchBatch := make([]any, 0, mcp.MaxPendingReturns+3)
	for i := 0; i < mcp.MaxPendingReturns+2; i++ {
		searchBatch = append(searchBatch, jsonrpcToolCall(200+i, "search", fmt.Sprintf("q-%d", i), nil))
	}
	searchBatch = append(searchBatch, jsonrpcToolCall(200+mcp.MaxPendingReturns+2, "get", "tail", []string{"atom:a"}))

	payload := formatLines(
		jsonrpcInit("2025-03-26", "agy"),
		jsonrpcInitialized(),
		[]any{},
		nonSearchBatch,
		searchBatch,
	)
	lines := h.runBinaryStdio(t, payload)
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4", len(lines))
	}
	if asMap(t, asMap(t, lines[1])["error"])["code"].(float64) != -32600 {
		t.Fatalf("empty batch line[1] = %#v", lines[1])
	}

	nsResp := asSlice(t, lines[2])
	if len(nsResp) != mcp.MaxPendingReturns+5 {
		t.Fatalf("non-search batch len = %d", len(nsResp))
	}
	for i, item := range nsResp {
		m := asMap(t, item)
		if m["id"].(float64) != float64(100+i) || m["result"] == nil {
			t.Fatalf("non-search[%d] = %#v", i, m)
		}
	}

	sResp := asSlice(t, lines[3])
	if len(sResp) != mcp.MaxPendingReturns+3 {
		t.Fatalf("search batch len = %d", len(sResp))
	}
	for i := 0; i < mcp.MaxPendingReturns; i++ {
		m := asMap(t, sResp[i])
		if m["id"].(float64) != float64(200+i) || asMap(t, m["result"])["isError"] != false {
			t.Fatalf("search[%d] = %#v", i, m)
		}
	}
	for off := 0; off < 2; off++ {
		m := asMap(t, sResp[mcp.MaxPendingReturns+off])
		if m["id"].(float64) != float64(200+mcp.MaxPendingReturns+off) ||
			asMap(t, m["error"])["code"].(float64) != -32600 {
			t.Fatalf("overflow search[%d] = %#v", off, m)
		}
	}
	tailGet := asMap(t, sResp[mcp.MaxPendingReturns+2])
	if tailGet["id"].(float64) != float64(200+mcp.MaxPendingReturns+2) || asMap(t, tailGet["result"])["isError"] != false {
		t.Fatalf("tail get = %#v", tailGet)
	}

	mu.Lock()
	defer mu.Unlock()
	if searchCalls != mcp.MaxPendingReturns || getCalls != (mcp.MaxPendingReturns+5)/2+1 || confirms != mcp.MaxPendingReturns {
		t.Fatalf("counts: search=%d get=%d confirms=%d", searchCalls, getCalls, confirms)
	}
}

func TestStdioMCPBatchWireErrorOnReturnKeepsConnectionAndConfirmsNext(t *testing.T) {
	h := newMCPHarness(t)
	var (
		mu       sync.Mutex
		calls    []uint64
		attempts []struct {
			conn uint64
			rev  string
		}
		confirms []struct {
			conn uint64
			rev  string
		}
	)
	ref := testProcRef
	h.startUDS(t, "batch-wire", ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "bad cmd")
			}
			mu.Lock()
			calls = append(calls, cc.ConnID)
			mu.Unlock()
			procs := []ipc.McpItem{procedureItem(&ref, revForInput(cmd.McpCall.Input.Input), cmd.McpCall.Input.Input)}
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, procs, nil),
			}, nil
		},
		McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, _ model.RequestID, revs []model.RevisionID) error {
			rev := revs[0].String()
			mu.Lock()
			attempts = append(attempts, struct {
				conn uint64
				rev  string
			}{conn: cc.ConnID, rev: rev})
			mu.Unlock()
			if rev == testRev1 {
				return model.NewError(model.ErrorInternal, "simulated wire error")
			}
			mu.Lock()
			confirms = append(confirms, struct {
				conn uint64
				rev  string
			}{conn: cc.ConnID, rev: rev})
			mu.Unlock()
			return nil
		},
	})

	payload := formatLines(
		jsonrpcInit("2025-03-26", "agy"),
		jsonrpcInitialized(),
		[]any{
			jsonrpcToolCall(2, "search", "first", nil),
			jsonrpcToolCall(3, "search", "second", nil),
		},
		jsonrpcToolCall(4, "search", "second", nil),
	)
	lines := h.runBinaryStdio(t, payload)
	if len(lines) != 3 || len(asSlice(t, lines[1])) != 2 || asMap(t, lines[2])["id"].(float64) != 4 {
		t.Fatalf("unexpected lines: %#v", lines)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 3 || calls[0] != calls[1] || calls[1] != calls[2] {
		t.Fatalf("expected all 3 calls on 1 persistent conn despite wire error, got calls=%v", calls)
	}
	cid := calls[0]
	if len(attempts) != 3 ||
		attempts[0].conn != cid || attempts[0].rev != testRev1 ||
		attempts[1].conn != cid || attempts[1].rev != testRev2 ||
		attempts[2].conn != cid || attempts[2].rev != testRev2 {
		t.Fatalf("attempts = %+v", attempts)
	}
	if len(confirms) != 2 ||
		confirms[0].conn != cid || confirms[0].rev != testRev2 ||
		confirms[1].conn != cid || confirms[1].rev != testRev2 {
		t.Fatalf("confirms = %+v", confirms)
	}
}

func TestStdioMCPRejectsInvalidIDTypesAndPreservesStdoutPurity(t *testing.T) {
	h := newMCPHarness(t)

	initLine, err := codec.MarshalCanonical(jsonrpcInit("2025-11-25", "codex"))
	if err != nil {
		t.Fatal(err)
	}
	initializedLine, err := codec.MarshalCanonical(jsonrpcInitialized())
	if err != nil {
		t.Fatal(err)
	}

	// Mix invalid id types (object, array, bools, non-finite number, raw CR inside
	// object/array, invalid id combined with bad jsonrpc version) with valid id types
	// (string with escaped CR/LF, unicode-escaped string, number with surrounding CR
	// whitespace, negative/float/large numbers, null) plus a mixed batch.
	lines := []string{
		string(initLine),
		string(initializedLine),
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
	payload := strings.Join(lines, "\n") + "\n"

	srv := mcp.NewServer(mcp.Options{
		SocketPath:   filepath.Join(h.data, ipc.SocketRelPath),
		ClientCwd:    h.root,
		BuildVersion: buildinfo.Version,
		FrameTimeout: 2 * time.Second,
	})
	defer srv.Close()
	var stdout bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(payload), &stdout); err != nil {
		t.Fatalf("Server.Serve: %v", err)
	}

	// Stdout purity: never emit raw '\r' anywhere, and every non-empty line must be
	// a single self-contained valid JSON frame.
	if bytes.ContainsRune(stdout.Bytes(), '\r') {
		t.Fatalf("stdout contains raw CR byte: %q", stdout.String())
	}

	msgs := parseJSONLines(t, stdout.String())
	// 1 init + 8 invalid id responses + 6 valid id responses + 1 batch = 16 lines.
	if len(msgs) != 16 || bytes.Count(stdout.Bytes(), []byte{'\n'}) != 16 {
		t.Fatalf("got %d stdout lines (%d LF), want 16:\n%s", len(msgs), bytes.Count(stdout.Bytes(), []byte{'\n'}), stdout.String())
	}

	// Indices 1..8 must all be -32600 "invalid request" with id: null (never echoing invalid id).
	for i := 1; i <= 8; i++ {
		m := asMap(t, msgs[i])
		if _, hasResult := m["result"]; hasResult {
			t.Fatalf("msg[%d] unexpectedly succeeded: %#v", i, m)
		}
		if m["id"] != nil {
			t.Fatalf("msg[%d] id = %#v, want nil", i, m["id"])
		}
		errObj := asMap(t, m["error"])
		if errObj["code"].(float64) != -32600 || errObj["message"] != "invalid request" {
			t.Fatalf("msg[%d] error = %#v, want -32600 invalid request", i, errObj)
		}
	}

	// Indices 9..14 must succeed and preserve the JSON-RPC id value.
	wantValidIDs := []any{"a\r\nb", "a", float64(42), float64(-7), float64(1.5), nil}
	for off, wantID := range wantValidIDs {
		m := asMap(t, msgs[9+off])
		if _, hasErr := m["error"]; hasErr {
			t.Fatalf("valid msg[%d] unexpectedly errored: %#v", 9+off, m)
		}
		if m["id"] != wantID {
			t.Fatalf("valid msg[%d] id = %#v (%T), want %#v (%T)", 9+off, m["id"], m["id"], wantID, wantID)
		}
		if _, hasResult := m["result"]; !hasResult {
			t.Fatalf("valid msg[%d] missing result: %#v", 9+off, m)
		}
	}

	// Index 15: mixed batch (3 invalid id items -> -32600 id:null; 1 valid id 99 -> result).
	batch := asSlice(t, msgs[15])
	if len(batch) != 4 {
		t.Fatalf("batch len = %d, want 4: %#v", len(batch), batch)
	}
	for i := 0; i < 3; i++ {
		item := asMap(t, batch[i])
		if item["id"] != nil || asMap(t, item["error"])["code"].(float64) != -32600 {
			t.Fatalf("batch[%d] = %#v, want -32600 with id:null", i, item)
		}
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
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, nil, nil),
			}, nil
		},
	})

	payload := formatLines(
		jsonrpcInit("2025-11-25", "codex"),
		jsonrpcInitialized(),
		map[string]any{
			"jsonrpc": "2.0", "id": 10, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": map[string]any{"action": "search", "workspace": nil, "input": "hello"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 11, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": map[string]any{"action": "search", "refs": nil, "input": "hello"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 12, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": map[string]any{"action": "search", "refs": []any{"atom:1", nil}, "input": "hello"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 13, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": map[string]any{"action": nil, "input": "hello"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 14, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": map[string]any{"action": "search", "input": nil},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 15, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": nil,
			},
		},
		// Control: omitted workspace and refs still default properly and reach daemon.
		map[string]any{
			"jsonrpc": "2.0", "id": 16, "method": "tools/call",
			"params": map[string]any{
				"name":      "evertrace",
				"arguments": map[string]any{"action": "search", "input": "hello"},
			},
		},
	)

	msgs := h.runInProcStdio(t, payload)
	if len(msgs) != 8 {
		t.Fatalf("got %d msgs, want 8: %#v", len(msgs), msgs)
	}
	for i := 1; i <= 6; i++ {
		m := asMap(t, msgs[i])
		if _, hasResult := m["result"]; hasResult {
			t.Fatalf("msg[%d] unexpectedly succeeded: %#v", i, m)
		}
		errObj := asMap(t, m["error"])
		if errObj["code"].(float64) != -32602 || errObj["message"] != "invalid arguments" {
			t.Fatalf("msg[%d] error = %#v, want -32602 invalid arguments", i, errObj)
		}
	}
	okMsg := asMap(t, msgs[7])
	if okMsg["id"].(float64) != 16 || asMap(t, okMsg["result"])["isError"] != false {
		t.Fatalf("control omitted-fields call failed: %#v", okMsg)
	}

	mu.Lock()
	defer mu.Unlock()
	if daemonCalls != 1 || lastWS != "@active" || len(lastRefs) != 0 {
		t.Fatalf("daemonCalls=%d lastWS=%q lastRefs=%v, want 1 / @active / []", daemonCalls, lastWS, lastRefs)
	}
}

func TestStdioUntrackedSkillSearchEmitsZeroMcpReturned(t *testing.T) {
	h := newMCPHarness(t)
	var (
		mu          sync.Mutex
		searchCalls int
		returnCalls [][]string
	)
	h.startUDS(t, "untracked-no-ack", ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "bad cmd")
			}
			mu.Lock()
			searchCalls++
			mu.Unlock()

			var procs []ipc.McpItem
			switch cmd.McpCall.Input.Input {
			case "untracked-only":
				procs = []ipc.McpItem{
					procedureItemWithTracking(nil, testRev1, "scope matched skill", false),
				}
			case "mixed":
				procs = []ipc.McpItem{
					procedureItemWithTracking(nil, testRev1, "scope matched skill", false),
					procedureItemWithTracking(nil, testRev2, "tracked procedure", true),
				}
			}
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, procs, nil),
			}, nil
		},
		McpReturn: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, _ model.RequestID, revs []model.RevisionID) error {
			got := make([]string, len(revs))
			for i, r := range revs {
				got[i] = r.String()
			}
			mu.Lock()
			returnCalls = append(returnCalls, got)
			mu.Unlock()
			return nil
		},
	})

	// 1. Untracked-only search must return the skill card and emit ZERO CommandMcpReturned!
	payloadUntracked := formatLines(
		jsonrpcInit("2025-11-25", "test"),
		jsonrpcInitialized(),
		jsonrpcToolCall(2, "search", "untracked-only", nil),
	)
	msgs := h.runBinaryStdio(t, payloadUntracked)
	if len(msgs) != 2 {
		t.Fatalf("untracked msgs len = %d, want 2: %#v", len(msgs), msgs)
	}
	res := asMap(t, asMap(t, msgs[1])["result"])
	sc := asMap(t, res["structuredContent"])
	procs := asSlice(t, asMap(t, sc["items"])["procedures"])
	if len(procs) != 1 {
		t.Fatalf("expected 1 untracked skill card in response, got %#v", procs)
	}
	mu.Lock()
	if searchCalls != 1 || len(returnCalls) != 0 {
		t.Fatalf("untracked search must emit 0 McpReturned, got searchCalls=%d returnCalls=%+v", searchCalls, returnCalls)
	}
	mu.Unlock()

	// 2. Mixed [untracked, tracked] search emits McpReturned ONLY for the tracked revision!
	payloadMixed := formatLines(
		jsonrpcInit("2025-11-25", "test"),
		jsonrpcInitialized(),
		jsonrpcToolCall(3, "search", "untracked-only", nil),
		jsonrpcToolCall(4, "search", "mixed", nil),
	)
	msgs = h.runBinaryStdio(t, payloadMixed)
	if len(msgs) != 3 {
		t.Fatalf("mixed msgs len = %d, want 3: %#v", len(msgs), msgs)
	}
	mu.Lock()
	defer mu.Unlock()
	if searchCalls != 3 {
		t.Fatalf("searchCalls = %d, want 3", searchCalls)
	}
	if len(returnCalls) != 1 || len(returnCalls[0]) != 1 || returnCalls[0][0] != testRev2 {
		t.Fatalf("returnCalls = %+v, want [[%s]]", returnCalls, testRev2)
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
	srv := mcp.NewServer(mcp.Options{
		SocketPath:   filepath.Join(h.data, ipc.SocketRelPath),
		ClientCwd:    h.root,
		BuildVersion: buildinfo.Version,
		FrameTimeout: 2 * time.Second,
	})
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), inR, outW)
		_ = srv.Close()
		_ = outW.Close()
		done <- err
	}()

	lines := make(chan string, 16)
	errs := make(chan error, 1)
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

	c := &interactiveMCP{
		t:     t,
		inW:   inW,
		lines: lines,
		errs:  errs,
		done:  done,
	}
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
	resp := c.roundTrip(jsonrpcInit("2025-11-25", "test"))
	if _, ok := resp["result"]; !ok {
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

func (h *mcpHarness) startStoppableUDS(t *testing.T, buildID string, handler ipc.CommandHandler) func() {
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

func TestStdioMCPTransparentlyReconnectsAfterCleanDaemonRestart(t *testing.T) {
	h := newMCPHarness(t)

	type callRecord struct {
		server string
		connID uint64
		action model.McpAction
		input  string
	}
	type ackRecord struct {
		server string
		connID uint64
		rev    string
	}
	var (
		mu    sync.Mutex
		calls []callRecord
		acks  []ackRecord
		ackCh = make(chan ackRecord, 8)
	)
	makeHandler := func(tag string) ipc.Handlers {
		return ipc.Handlers{
			Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected cmd")
				}
				mu.Lock()
				calls = append(calls, callRecord{
					server: tag,
					connID: cc.ConnID,
					action: cmd.McpCall.Input.Action,
					input:  cmd.McpCall.Input.Input,
				})
				mu.Unlock()

				var procs []ipc.McpItem
				if cmd.McpCall.Input.Action == model.McpActionSearch {
					procs = []ipc.McpItem{procedureItem(nil, revForInput(cmd.McpCall.Input.Input), tag+":"+cmd.McpCall.Input.Input)}
				}
				return ipc.Response{
					Kind:      ipc.ResponseMcpResult,
					McpResult: mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, procs, nil),
				}, nil
			},
			McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, _ model.RequestID, revs []model.RevisionID) error {
				rec := ackRecord{server: tag, connID: cc.ConnID, rev: revs[0].String()}
				mu.Lock()
				acks = append(acks, rec)
				mu.Unlock()
				ackCh <- rec
				return nil
			},
		}
	}

	waitAck := func(wantServer, wantRev string) {
		t.Helper()
		select {
		case got := <-ackCh:
			if got.server != wantServer || got.rev != wantRev {
				t.Fatalf("ack = %+v, want server=%s rev=%s", got, wantServer, wantRev)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for McpReturned ack on %s (%s)", wantServer, wantRev)
		}
	}

	stop1 := h.startStoppableUDS(t, "restart-1", makeHandler("srv1"))
	session := startInteractiveMCP(t, h)
	session.initSession()

	// 1. First search opens persistent UDS socket on srv1 and delivers McpReturned.
	r1 := session.roundTrip(jsonrpcToolCall(2, "search", "first", nil))
	if res := asMap(t, r1["result"]); res["isError"] != false {
		t.Fatalf("call 1 failed: %#v", r1)
	}
	waitAck("srv1", testRev1)

	// 2. Cleanly restart daemon on the exact same UDS path (srv1 -> srv2).
	stop1()
	stop2 := h.startStoppableUDS(t, "restart-2", makeHandler("srv2"))

	// 3. First tool call after restart must transparently reconnect and succeed (not -32603).
	r2 := session.roundTrip(jsonrpcToolCall(3, "search", "second", nil))
	if _, hasErr := r2["error"]; hasErr {
		t.Fatalf("call 2 after clean restart returned error instead of reconnecting: %#v", r2)
	}
	if res := asMap(t, r2["result"]); res["isError"] != false {
		t.Fatalf("call 2 result unexpected: %#v", r2)
	}
	waitAck("srv2", testRev2)

	// 4. Subsequent call reuses srv2's persistent connection.
	r3 := session.roundTrip(jsonrpcToolCall(4, "get", "expand", []string{"atom:1"}))
	if res := asMap(t, r3["result"]); res["isError"] != false {
		t.Fatalf("call 3 failed: %#v", r3)
	}

	// 5. Clean restart again (srv2 -> srv3) followed by mutating `add`: old socket
	// is dead before write, so reconnecting once is safe and succeeds.
	stop2()
	stop3 := h.startStoppableUDS(t, "restart-3", makeHandler("srv3"))
	r4 := session.roundTrip(jsonrpcToolCall(5, "add", "remember restart fix", nil))
	if _, hasErr := r4["error"]; hasErr {
		t.Fatalf("add call after clean restart returned error: %#v", r4)
	}
	if res := asMap(t, r4["result"]); res["isError"] != false {
		t.Fatalf("add call result unexpected: %#v", r4)
	}

	// 6. Stop daemon without restarting: tool calls must fail cleanly with -32603 and never hang.
	stop3()
	start := time.Now()
	r5 := session.roundTrip(jsonrpcToolCall(6, "search", "while-down", nil))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("call while daemon down took too long: %v", elapsed)
	}
	if errObj := asMap(t, r5["error"]); errObj["code"].(float64) != -32603 {
		t.Fatalf("call 5 error = %#v, want -32603", errObj)
	}

	r6 := session.roundTrip(jsonrpcToolCall(7, "search", "still-down", nil))
	if errObj := asMap(t, r6["error"]); errObj["code"].(float64) != -32603 {
		t.Fatalf("call 6 error = %#v, want -32603", errObj)
	}

	session.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 4 {
		t.Fatalf("calls = %+v, want 4 calls", calls)
	}
	if calls[0].server != "srv1" || calls[1].server != "srv2" || calls[2].server != "srv2" || calls[3].server != "srv3" {
		t.Fatalf("unexpected server sequence: %+v", calls)
	}
	if calls[1].connID != calls[2].connID {
		t.Fatalf("expected srv2 calls to reuse one persistent conn, got %+v", calls[1:3])
	}
	if len(acks) != 2 || acks[0].server != "srv1" || acks[0].rev != testRev1 || acks[1].server != "srv2" || acks[1].rev != testRev2 {
		t.Fatalf("unexpected McpReturned acks across restart: %+v", acks)
	}
}

func acceptRawMCPHandshake(ln *net.UnixListener, buildID string) (*net.UnixConn, error) {
	conn, err := ln.AcceptUnix()
	if err != nil {
		return nil, fmt.Errorf("AcceptUnix: %w", err)
	}
	var hs ipc.ClientEnvelope
	if err := ipc.ReadFrameDeadline(conn, ipc.MaxFrameBytes, 2*time.Second, &hs); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ReadFrame handshake: %w", err)
	}
	if hs.Kind != ipc.ClientEnvelopeHandshake || hs.Handshake == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("expected handshake, got %#v", hs)
	}
	ack := ipc.ServerEnvelope{
		Kind: ipc.ServerEnvelopeHandshakeAck,
		HandshakeAck: &ipc.HandshakeAck{
			ProtocolVersion: ipc.ProtocolVersion,
			BuildID:         buildID,
			MaxFrame:        ipc.MaxFrameBytes,
		},
	}
	if err := ipc.WriteFrameDeadline(conn, ack, ipc.MaxFrameBytes, 2*time.Second); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("WriteFrame handshake ack: %w", err)
	}
	return conn, nil
}

func respondRawMcpOK(conn *net.UnixConn) (ipc.CommandEnvelope, error) {
	var msg ipc.ClientEnvelope
	if err := ipc.ReadFrameDeadline(conn, ipc.MaxFrameBytes, 2*time.Second, &msg); err != nil {
		return ipc.CommandEnvelope{}, fmt.Errorf("ReadFrame command: %w", err)
	}
	if msg.Kind != ipc.ClientEnvelopeCommand || msg.Command == nil || msg.Command.Command.McpCall == nil {
		return ipc.CommandEnvelope{}, fmt.Errorf("expected McpCall command, got %#v", msg)
	}
	resp := ipc.ServerEnvelope{
		Kind: ipc.ServerEnvelopeResponse,
		Response: &ipc.ResponseEnvelope{
			RequestID: msg.Command.RequestID,
			Response: ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpOKEnvelope(msg.Command.RequestID, msg.Command.Command.McpCall.Input.Workspace, nil, nil),
			},
		},
	}
	if err := ipc.WriteFrameDeadline(conn, resp, ipc.MaxFrameBytes, 2*time.Second); err != nil {
		return ipc.CommandEnvelope{}, fmt.Errorf("WriteFrame response: %w", err)
	}
	return *msg.Command, nil
}

func listenRawTestSocket(t *testing.T, h *mcpHarness) *net.UnixListener {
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
	return ln
}

func TestStdioMCPReconnectGuardsStoppingWireErrorAndMidFlightDisconnect(t *testing.T) {
	t.Run("queued_server_stopping_retries_once", func(t *testing.T) {
		h := newMCPHarness(t)
		ln := listenRawTestSocket(t, h)

		stoppingSent := make(chan struct{})
		releaseConn1 := make(chan struct{})
		conn2Done := make(chan ipc.CommandEnvelope, 1)
		srvErr := make(chan error, 1)

		go func() {
			c1, err := acceptRawMCPHandshake(ln, "raw-1")
			if err != nil {
				srvErr <- err
				return
			}
			defer c1.Close()
			if _, err := respondRawMcpOK(c1); err != nil {
				srvErr <- err
				return
			}

			// Push NotificationServerStopping while keeping c1 open so client's write
			// succeeds and client's read receives ErrUnexpectedMessage.
			notif := ipc.ServerEnvelope{
				Kind:         ipc.ServerEnvelopeNotification,
				Notification: &ipc.NotificationEnvelope{Notification: ipc.NotificationServerStopping},
			}
			if err := ipc.WriteFrameDeadline(c1, notif, ipc.MaxFrameBytes, 2*time.Second); err != nil {
				srvErr <- fmt.Errorf("write ServerStopping: %w", err)
				return
			}
			close(stoppingSent)

			c2, err := acceptRawMCPHandshake(ln, "raw-2")
			if err != nil {
				srvErr <- err
				return
			}
			defer c2.Close()
			cmd2, err := respondRawMcpOK(c2)
			if err != nil {
				srvErr <- err
				return
			}
			conn2Done <- cmd2
			<-releaseConn1
			srvErr <- nil
		}()

		session := startInteractiveMCP(t, h)
		session.initSession()

		r1 := session.roundTrip(jsonrpcToolCall(2, "get", "warm", []string{"atom:1"}))
		if res := asMap(t, r1["result"]); res["isError"] != false {
			t.Fatalf("warm call failed: %#v", r1)
		}
		select {
		case <-stoppingSent:
		case err := <-srvErr:
			t.Fatalf("raw server error before ServerStopping: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for ServerStopping")
		}

		// Mutating `add` is safe to retry once on queued NotificationServerStopping
		// because the old daemon exited before reading it.
		r2 := session.roundTrip(jsonrpcToolCall(3, "add", "after-stopping", nil))
		close(releaseConn1)
		if _, hasErr := r2["error"]; hasErr {
			t.Fatalf("add after ServerStopping failed: %#v", r2)
		}
		if res := asMap(t, r2["result"]); res["isError"] != false {
			t.Fatalf("add result unexpected: %#v", r2)
		}

		if err := <-srvErr; err != nil {
			t.Fatalf("raw server error: %v", err)
		}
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
		h.startStoppableUDS(t, "wire-err", ipc.Handlers{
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
				return ipc.Response{
					Kind:      ipc.ResponseMcpResult,
					McpResult: mcpOKEnvelope(reqID, cmd.McpCall.Input.Workspace, nil, nil),
				}, nil
			},
		})

		session := startInteractiveMCP(t, h)
		session.initSession()

		r1 := session.roundTrip(jsonrpcToolCall(2, "get", "warm", []string{"atom:1"}))
		if res := asMap(t, r1["result"]); res["isError"] != false {
			t.Fatalf("warm call failed: %#v", r1)
		}
		r2 := session.roundTrip(jsonrpcToolCall(3, "search", "fail-wire", nil))
		if errObj := asMap(t, r2["error"]); errObj["code"].(float64) != -32603 {
			t.Fatalf("wire error call = %#v, want -32603", r2)
		}
		r3 := session.roundTrip(jsonrpcToolCall(4, "get", "after-wire", []string{"atom:1"}))
		if res := asMap(t, r3["result"]); res["isError"] != false {
			t.Fatalf("after-wire call failed: %#v", r3)
		}
		session.Close()

		mu.Lock()
		defer mu.Unlock()
		if errHits != 1 {
			t.Fatalf("wire error call was executed %d times, want 1 (no retry)", errHits)
		}
		if len(connIDs) != 3 || connIDs[0] != connIDs[1] || connIDs[1] != connIDs[2] {
			t.Fatalf("expected all 3 calls on 1 persistent conn, got %v", connIDs)
		}
	})

	t.Run("mid_flight_eof_retries_read_but_not_mutating_add", func(t *testing.T) {
		h := newMCPHarness(t)
		ln := listenRawTestSocket(t, h)

		var (
			mu         sync.Mutex
			addSeen    int
			searchSeen int
		)
		srvErr := make(chan error, 1)
		go func() {
			// Conn 1: warm get OK, then accept `add` and close mid-flight (EOF on read).
			c1, err := acceptRawMCPHandshake(ln, "mid-1")
			if err != nil {
				srvErr <- err
				return
			}
			if _, err := respondRawMcpOK(c1); err != nil {
				_ = c1.Close()
				srvErr <- err
				return
			}
			var addMsg ipc.ClientEnvelope
			if err := ipc.ReadFrameDeadline(c1, ipc.MaxFrameBytes, 2*time.Second, &addMsg); err != nil {
				_ = c1.Close()
				srvErr <- fmt.Errorf("read add on c1: %w", err)
				return
			}
			mu.Lock()
			addSeen++
			mu.Unlock()
			_ = c1.Close()

			// Conn 2: warm get OK, then accept `search` and close mid-flight (EOF on read).
			c2, err := acceptRawMCPHandshake(ln, "mid-2")
			if err != nil {
				srvErr <- err
				return
			}
			if _, err := respondRawMcpOK(c2); err != nil {
				_ = c2.Close()
				srvErr <- err
				return
			}
			var searchMsg ipc.ClientEnvelope
			if err := ipc.ReadFrameDeadline(c2, ipc.MaxFrameBytes, 2*time.Second, &searchMsg); err != nil {
				_ = c2.Close()
				srvErr <- fmt.Errorf("read search on c2: %w", err)
				return
			}
			mu.Lock()
			searchSeen++
			mu.Unlock()
			_ = c2.Close()

			// Conn 3: receives the single read-only retry for `search` and succeeds.
			c3, err := acceptRawMCPHandshake(ln, "mid-3")
			if err != nil {
				srvErr <- err
				return
			}
			defer c3.Close()
			cmd3, err := respondRawMcpOK(c3)
			if err != nil {
				srvErr <- err
				return
			}
			if cmd3.Command.McpCall.Input.Action == model.McpActionSearch {
				mu.Lock()
				searchSeen++
				mu.Unlock()
			}
			srvErr <- nil
		}()

		session := startInteractiveMCP(t, h)
		session.initSession()

		// Warm conn 1 -> mid-flight EOF on `add` must NOT retry (prevents duplicate write).
		r1 := session.roundTrip(jsonrpcToolCall(2, "get", "warm-1", []string{"atom:1"}))
		if res := asMap(t, r1["result"]); res["isError"] != false {
			t.Fatalf("warm-1 failed: %#v", r1)
		}
		rAdd := session.roundTrip(jsonrpcToolCall(3, "add", "do-not-duplicate", nil))
		if errObj := asMap(t, rAdd["error"]); errObj["code"].(float64) != -32603 {
			t.Fatalf("mid-flight EOF add = %#v, want -32603 without duplicate retry", rAdd)
		}

		// Warm conn 2 -> mid-flight EOF on `search` retries once on conn 3 and succeeds.
		r2 := session.roundTrip(jsonrpcToolCall(4, "get", "warm-2", []string{"atom:1"}))
		if res := asMap(t, r2["result"]); res["isError"] != false {
			t.Fatalf("warm-2 failed: %#v", r2)
		}
		rSearch := session.roundTrip(jsonrpcToolCall(5, "search", "read-retry", nil))
		if _, hasErr := rSearch["error"]; hasErr {
			t.Fatalf("mid-flight EOF search failed instead of retrying once: %#v", rSearch)
		}
		if res := asMap(t, rSearch["result"]); res["isError"] != false {
			t.Fatalf("mid-flight EOF search result unexpected: %#v", rSearch)
		}

		session.Close()
		if err := <-srvErr; err != nil {
			t.Fatalf("raw server error: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if addSeen != 1 {
			t.Fatalf("addSeen = %d, want 1 (mid-flight EOF on add must not duplicate)", addSeen)
		}
		if searchSeen != 2 {
			t.Fatalf("searchSeen = %d, want 2 (read-only search retries once)", searchSeen)
		}
	})
}
