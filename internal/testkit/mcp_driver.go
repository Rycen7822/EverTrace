//go:build linux

package testkit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

// McpDriverOptions configures a spawned `evertrace-mcp --mcp` subprocess.
type McpDriverOptions struct {
	// Binary overrides the executable path. Defaults to BuildBinaries(t).EvertraceMCP.
	Binary string
	// ConfigPath passes `--config <path>` before `--mcp`.
	ConfigPath string
	// HostExecutable and HostConfig pass optional `--host-executable`/`--host-config` after `--mcp`.
	HostExecutable string
	HostConfig     string
	// Cwd sets the working directory of the spawned MCP server.
	Cwd string
	// Env appends additional environment variables.
	Env []string
	// ReadTimeout sets the default per-line stdout read timeout (default 5s).
	ReadTimeout time.Duration
}

// McpJSONRPCError represents a JSON-RPC 2.0 error object.
type McpJSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// McpJSONRPCResponse represents one decoded JSON-RPC 2.0 response object.
type McpJSONRPCResponse struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      json.RawMessage  `json:"id"`
	Result  json.RawMessage  `json:"result,omitempty"`
	Error   *McpJSONRPCError `json:"error,omitempty"`
	Raw     string           `json:"-"`
}

type stdoutLineEvent struct {
	line string
	err  error
}

// McpStdioDriver drives a live `evertrace-mcp --mcp` subprocess over stdio,
// verifying pure JSON-RPC 2.0 stdout and supporting single, batch, and broken-pipe tests.
type McpStdioDriver struct {
	Cmd         *exec.Cmd
	ReadTimeout time.Duration

	stdin      io.WriteCloser
	stdoutPipe io.ReadCloser
	stderrBuf  *lockedBuffer

	linesCh   chan stdoutLineEvent
	waitDone  chan struct{}
	waitMu    sync.Mutex
	waitErr   error
	closeOnce sync.Once
}

// StartMcpStdioDriver spawns `evertrace-mcp [--config P] --mcp [...]` and
// registers clean teardown on t.Cleanup.
func StartMcpStdioDriver(t testing.TB, env *TestEnv, opts McpDriverOptions) *McpStdioDriver {
	t.Helper()

	bin := opts.Binary
	if bin == "" {
		bin = BuildBinaries(t).Require(t, "evertrace-mcp")
	}
	cfgPath := opts.ConfigPath
	if cfgPath == "" && env != nil {
		cfgPath = env.ConfigPath
	}
	readTimeout := opts.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 5 * time.Second
	}

	args := make([]string, 0, 7)
	if cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	args = append(args, "--mcp")
	if opts.HostExecutable != "" || opts.HostConfig != "" {
		args = append(args, "--host-executable", opts.HostExecutable, "--host-config", opts.HostConfig)
	}

	cmd := exec.Command(bin, args...)
	if opts.Cwd != "" {
		cmd.Dir = opts.Cwd
	} else if env != nil {
		cmd.Dir = env.Root
	}
	childEnv := append([]string(nil), os.Environ()...)
	if env != nil && env.HomeDir != "" {
		childEnv = replaceOrAppendEnv(childEnv, "HOME", env.HomeDir)
	}
	childEnv = append(childEnv, opts.Env...)
	cmd.Env = childEnv

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("testkit.StartMcpStdioDriver stdin pipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		t.Fatalf("testkit.StartMcpStdioDriver stdout pipe: %v", err)
	}
	stderrBuf := &lockedBuffer{}
	cmd.Stderr = stderrBuf

	procUmaskMu.RLock()
	startErr := cmd.Start()
	procUmaskMu.RUnlock()
	if startErr != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		t.Fatalf("testkit.StartMcpStdioDriver start %s %v: %v", bin, args, startErr)
	}

	drv := &McpStdioDriver{
		Cmd:         cmd,
		ReadTimeout: readTimeout,
		stdin:       stdinPipe,
		stdoutPipe:  stdoutPipe,
		stderrBuf:   stderrBuf,
		linesCh:     make(chan stdoutLineEvent, 64),
		waitDone:    make(chan struct{}),
	}

	go func() {
		defer close(drv.linesCh)
		reader := bufio.NewReaderSize(stdoutPipe, 64*1024)
		for {
			line, err := reader.ReadString('\n')
			if len(line) > 0 {
				trimmed := strings.TrimRight(line, "\r\n")
				drv.linesCh <- stdoutLineEvent{line: trimmed}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrClosed) {
					drv.linesCh <- stdoutLineEvent{err: err}
				}
				return
			}
		}
	}()

	go func() {
		err := cmd.Wait()
		drv.waitMu.Lock()
		drv.waitErr = err
		drv.waitMu.Unlock()
		close(drv.waitDone)
	}()

	t.Cleanup(func() {
		_ = drv.Close()
		if t.Failed() && drv.Stderr() != "" {
			t.Logf("testkit.McpStdioDriver stderr:\n%s", drv.Stderr())
		}
	})

	return drv
}

// SendRawLine writes one newline-terminated line to the MCP subprocess stdin.
func (d *McpStdioDriver) SendRawLine(line string) error {
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	_, err := io.WriteString(d.stdin, line)
	return err
}

// ReadRawLine reads the next stdout line within timeout (0 uses d.ReadTimeout)
// and verifies it is pure JSON with zero leading/trailing non-JSON noise.
func (d *McpStdioDriver) ReadRawLine(timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = d.ReadTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev, ok := <-d.linesCh:
		if !ok {
			return "", io.EOF
		}
		if ev.err != nil {
			return "", ev.err
		}
		if err := AssertPureJSONLine(ev.line); err != nil {
			return ev.line, err
		}
		return ev.line, nil
	case <-timer.C:
		return "", fmt.Errorf("testkit.McpStdioDriver: timed out after %s waiting for stdout line (stderr=%q)",
			timeout, d.Stderr())
	}
}

// AssertPureJSONLine verifies line is strictly one valid JSON object or array
// with zero leading/trailing noise or extra trailing tokens.
func AssertPureJSONLine(line string) error {
	raw := []byte(line)
	if len(raw) == 0 {
		return errors.New("mcp stdout emitted empty line")
	}
	if raw[0] != '{' && raw[0] != '[' {
		return fmt.Errorf("mcp stdout contains non-JSON noise prefix: %q", line)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("mcp stdout invalid JSON: %w (line=%q)", err, line)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("mcp stdout trailing non-JSON noise: %q", line)
	}
	return nil
}

// Call sends a single JSON-RPC 2.0 request and parses the pure JSON response line.
func (d *McpStdioDriver) Call(id any, method string, params any) (McpJSONRPCResponse, error) {
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		req["params"] = params
	}
	b, err := codec.MarshalCanonical(req)
	if err != nil {
		return McpJSONRPCResponse{}, err
	}
	if err := d.SendRawLine(string(b)); err != nil {
		return McpJSONRPCResponse{}, err
	}
	line, err := d.ReadRawLine(d.ReadTimeout)
	if err != nil {
		return McpJSONRPCResponse{}, err
	}
	return decodeJSONRPCResponse(line)
}

// Notify sends a JSON-RPC 2.0 notification (no `id` field, expects no response).
func (d *McpStdioDriver) Notify(method string, params any) error {
	req := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		req["params"] = params
	}
	b, err := codec.MarshalCanonical(req)
	if err != nil {
		return err
	}
	return d.SendRawLine(string(b))
}

// CallBatch sends a JSON-RPC 2.0 batch array and returns the raw stdout line
// plus decoded responses (a single error object for empty `[]`, or an array).
func (d *McpStdioDriver) CallBatch(items []any) (string, []McpJSONRPCResponse, error) {
	if items == nil {
		items = []any{}
	}
	b, err := codec.MarshalCanonical(items)
	if err != nil {
		return "", nil, err
	}
	if err := d.SendRawLine(string(b)); err != nil {
		return "", nil, err
	}
	line, err := d.ReadRawLine(d.ReadTimeout)
	if err != nil {
		return "", nil, err
	}
	if strings.HasPrefix(line, "{") {
		single, err := decodeJSONRPCResponse(line)
		if err != nil {
			return line, nil, err
		}
		return line, []McpJSONRPCResponse{single}, nil
	}
	var rawElems []json.RawMessage
	if err := json.Unmarshal([]byte(line), &rawElems); err != nil {
		return line, nil, fmt.Errorf("decode batch array: %w", err)
	}
	out := make([]McpJSONRPCResponse, 0, len(rawElems))
	for _, elem := range rawElems {
		resp, err := decodeJSONRPCResponse(string(elem))
		if err != nil {
			return line, nil, err
		}
		out = append(out, resp)
	}
	return line, out, nil
}

// Initialize performs the standard MCP `initialize` + `notifications/initialized`
// handshake and returns the `initialize` response.
func (d *McpStdioDriver) Initialize(protocolVersion string) (McpJSONRPCResponse, error) {
	if protocolVersion == "" {
		protocolVersion = "2025-11-25"
	}
	resp, err := d.Call(1, "initialize", map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "testkit-mcp-driver",
			"version": "1.0.0",
		},
	})
	if err != nil {
		return resp, err
	}
	if resp.Error != nil {
		return resp, fmt.Errorf("initialize failed: code=%d msg=%q", resp.Error.Code, resp.Error.Message)
	}
	if err := d.Notify("notifications/initialized", map[string]any{}); err != nil {
		return resp, err
	}
	return resp, nil
}

// ToolsList sends `tools/list` and returns its JSON-RPC response.
func (d *McpStdioDriver) ToolsList(id any) (McpJSONRPCResponse, error) {
	return d.Call(id, "tools/list", map[string]any{})
}

// CallTool invokes the sole `evertrace` MCP tool with args.
func (d *McpStdioDriver) CallTool(id any, args model.McpToolInput) (McpJSONRPCResponse, error) {
	return d.Call(id, "tools/call", map[string]any{
		"name":      "evertrace",
		"arguments": args,
	})
}

// CloseStdin closes stdin so `evertrace-mcp` exits cleanly on EOF.
func (d *McpStdioDriver) CloseStdin() error {
	return d.stdin.Close()
}

// BreakStdoutPipe closes the driver's read end of stdout immediately so the
// next write/flush from `evertrace-mcp` hits EPIPE (for testing post-stdout
// `McpReturned` suppression under broken pipe, T-39).
func (d *McpStdioDriver) BreakStdoutPipe() error {
	return d.stdoutPipe.Close()
}

// Wait blocks until the subprocess exits or timeout expires.
func (d *McpStdioDriver) Wait(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-d.waitDone:
		d.waitMu.Lock()
		defer d.waitMu.Unlock()
		return d.waitErr
	case <-timer.C:
		return fmt.Errorf("testkit.McpStdioDriver: process did not exit within %s", timeout)
	}
}

// Stderr returns all captured stderr bytes from the MCP subprocess.
func (d *McpStdioDriver) Stderr() string {
	return d.stderrBuf.String()
}

// Close closes stdin, waits briefly for clean exit, and kills the subprocess if needed.
func (d *McpStdioDriver) Close() error {
	var err error
	d.closeOnce.Do(func() {
		_ = d.stdin.Close()
		err = d.Wait(2 * time.Second)
		if err != nil && d.Cmd != nil && d.Cmd.Process != nil {
			_ = d.Cmd.Process.Kill()
			<-d.waitDone
		}
		_ = d.stdoutPipe.Close()
	})
	return err
}

func decodeJSONRPCResponse(line string) (McpJSONRPCResponse, error) {
	var resp McpJSONRPCResponse
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		return McpJSONRPCResponse{}, fmt.Errorf("decode JSON-RPC response: %w (line=%q)", err, line)
	}
	if resp.JSONRPC != "2.0" {
		return resp, fmt.Errorf("unexpected jsonrpc=%q (line=%q)", resp.JSONRPC, line)
	}
	resp.Raw = line
	return resp, nil
}
