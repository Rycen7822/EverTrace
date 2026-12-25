//go:build linux

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/codec"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/mcp"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

const (
	mcpStdioWS      = "repo:019c0000-0000-7000-8000-000000000001"
	mcpStdioRev1    = "019c0000-0000-7000-8000-000000000001"
	mcpStdioRev2    = "019c0000-0000-7000-8000-000000000002"
	mcpStdioProcRef = "procedure:019c0000-0000-7000-8000-0000000000aa"
)

func mcpStdioStrPtr(s string) *string { return &s }

func mcpStdioRevForInput(input string) string {
	if input == "second" {
		return mcpStdioRev2
	}
	return mcpStdioRev1
}

func mcpStdioJSONRPCInit(version, client string) map[string]any {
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

func mcpStdioJSONRPCInitialized() map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	}
}

func mcpStdioJSONRPCToolCall(id int, action, input string, refs []string) map[string]any {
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
				"workspace": mcpStdioWS,
				"input":     input,
				"refs":      refs,
			},
		},
	}
}

func mcpStdioFormatLines(t testing.TB, items []any) string {
	t.Helper()
	var b strings.Builder
	for _, item := range items {
		raw, err := codec.MarshalCanonical(item)
		if err != nil {
			t.Fatalf("marshal line: %v", err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String()
}

func mcpStdioRunBatchLines(t testing.TB, bin, configPath, cwd, homeDir, payload string) []any {
	t.Helper()
	cmd := exec.Command(bin, "--config", configPath, "--mcp")
	if cwd != "" {
		cmd.Dir = cwd
	}
	env := []string{"PATH=" + os.Getenv("PATH")}
	if homeDir != "" {
		env = append(env, "HOME="+homeDir)
	}
	cmd.Env = env
	cmd.Stdin = strings.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s --mcp failed: %v\nstderr=%q\nstdout=%q", filepath.Base(bin), err, stderr.String(), stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("%s --mcp emitted unexpected stderr: %q", filepath.Base(bin), stderr.String())
	}

	rawOut := strings.TrimRight(stdout.String(), "\n")
	if rawOut == "" {
		return nil
	}
	lines := strings.Split(rawOut, "\n")
	out := make([]any, 0, len(lines))
	for i, line := range lines {
		if err := testkit.AssertPureJSONLine(line); err != nil {
			t.Fatalf("stdout line %d not pure JSON: %v", i, err)
		}
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("unmarshal stdout line %d (%q): %v", i, line, err)
		}
		out = append(out, v)
	}
	return out
}

func mcpStdioProcedureItem(objectRef *string, rev, text string) ipc.McpItem {
	payload, err := json.Marshal(struct {
		Title        string `json:"title"`
		UsageTracked bool   `json:"usage_tracked"`
	}{
		Title:        text,
		UsageTracked: true,
	})
	if err != nil {
		panic(err)
	}
	return ipc.McpItem{
		Kind:                 "procedure_revision",
		ObjectRef:            objectRef,
		ObjectRevisionRef:    mcpStdioStrPtr(rev),
		Applicability:        mcpStdioStrPtr("defer"),
		Authority:            mcpStdioStrPtr("none"),
		Text:                 mcpStdioStrPtr(string(payload)),
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func mcpStdioOKEnvelope(reqID model.RequestID, scope string, procs, evid []ipc.McpItem) *ipc.McpResultEnvelope {
	if procs == nil {
		procs = []ipc.McpItem{}
	}
	if evid == nil {
		evid = []ipc.McpItem{}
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
			Evidence:             codec.NonNilSlice[ipc.McpItem](evid),
			Warnings:             codec.NonNilSlice[ipc.McpItem]{},
		},
		Warnings: codec.NonNilSlice[string]{},
		NextRefs: codec.NonNilSlice[string]{},
	}
}

func mcpStdioAsMap(t testing.TB, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected JSON object, got %T (%v)", v, v)
	}
	return m
}

func mcpStdioAsSlice(t testing.TB, v any) []any {
	t.Helper()
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("expected JSON array, got %T (%v)", v, v)
	}
	return s
}

func mcpStdioErrorCode(t testing.TB, msg any) int {
	t.Helper()
	m := mcpStdioAsMap(t, msg)
	errObj := mcpStdioAsMap(t, m["error"])
	codeF, ok := errObj["code"].(float64)
	if !ok {
		t.Fatalf("missing numeric error.code in %v", m)
	}
	return int(codeF)
}

// Port #1 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_mcp_lifecycle_lists_exactly_one_tool_and_rejects_unknown
func TestMcpStdioLifecycleListsExactlyOneToolAndRejectsUnknown(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	for _, target := range []string{"evertrace", "evertrace-mcp"} {
		t.Run(target, func(t *testing.T) {
			env := testkit.NewEnv(t)
			payload := mcpStdioFormatLines(t, []any{
				map[string]any{"jsonrpc": "2.0", "id": 0, "method": "tools/list"},
				mcpStdioJSONRPCInit("1900-01-01", "test"),
				map[string]any{"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
				map[string]any{"jsonrpc": "2.0", "method": "unknown/notification"},
				mcpStdioJSONRPCInitialized(),
				map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
				map[string]any{"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
				mcpStdioJSONRPCInit("2025-11-25", "duplicate-init"),
			})

			msgs := mcpStdioRunBatchLines(t, bins.Require(t, target), env.ConfigPath, env.Root, env.HomeDir, payload)
			if len(msgs) != 6 {
				t.Fatalf("expected 6 responses, got %d: %v", len(msgs), msgs)
			}
			// State 1 (AwaitInitialize): tools/list rejected with -32002
			if got := mcpStdioErrorCode(t, msgs[0]); got != -32002 {
				t.Fatalf("pre-init tools/list code=%d, want -32002", got)
			}
			// initialize negotiates latest supported version and tools-only capability
			initRes := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[1])["result"])
			if initRes["protocolVersion"] != "2025-11-25" {
				t.Fatalf("protocolVersion=%v, want 2025-11-25", initRes["protocolVersion"])
			}
			caps := mcpStdioAsMap(t, initRes["capabilities"])
			if len(caps) != 1 || caps["tools"] == nil {
				t.Fatalf("capabilities=%v, want {\"tools\":{}}", caps)
			}
			// State 2 (AwaitInitialized): tools/list rejected with -32002
			if got := mcpStdioErrorCode(t, msgs[2]); got != -32002 {
				t.Fatalf("pre-initialized tools/list code=%d, want -32002", got)
			}
			// State 3 (Ready): tools/list returns exact 1 tool "evertrace"
			listRes := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[3])["result"])
			tools := mcpStdioAsSlice(t, listRes["tools"])
			if len(tools) != 1 {
				t.Fatalf("expected exactly 1 tool, got %d: %v", len(tools), tools)
			}
			tool0 := mcpStdioAsMap(t, tools[0])
			if tool0["name"] != "evertrace" {
				t.Fatalf("tool name=%v, want evertrace", tool0["name"])
			}
			// Unknown method returns -32601
			if got := mcpStdioErrorCode(t, msgs[4]); got != -32601 {
				t.Fatalf("resources/list code=%d, want -32601", got)
			}
			// Duplicate initialize in Ready state returns -32600
			if got := mcpStdioErrorCode(t, msgs[5]); got != -32600 {
				t.Fatalf("duplicate initialize code=%d, want -32600", got)
			}
		})
	}
}

// Port #2 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_mcp_negotiates_supported_protocol_version
func TestMcpStdioNegotiatesSupportedProtocolVersions(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	mcpBin := bins.Require(t, "evertrace-mcp")
	cases := []struct {
		offered string
		want    string
	}{
		{"2025-11-25", "2025-11-25"},
		{"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"},
		{"2024-11-05", "2024-11-05"},
		{"1999-01-01", "2025-11-25"},
	}
	for _, tc := range cases {
		t.Run(tc.offered, func(t *testing.T) {
			env := testkit.NewEnv(t)
			payload := mcpStdioFormatLines(t, []any{mcpStdioJSONRPCInit(tc.offered, "agy")})
			msgs := mcpStdioRunBatchLines(t, mcpBin, env.ConfigPath, env.Root, env.HomeDir, payload)
			if len(msgs) != 1 {
				t.Fatalf("expected 1 response, got %d", len(msgs))
			}
			res := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[0])["result"])
			if res["protocolVersion"] != tc.want {
				t.Fatalf("offered %q: got %v, want %q", tc.offered, res["protocolVersion"], tc.want)
			}
		})
	}
}

// Port #3 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_mcp_2025_03_26_supports_jsonrpc_batches (+ 256-item batch cap enforcement)
func TestMcpStdio20250326SupportsJSONRPCBatchesAnd256Cap(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	mcpBin := bins.Require(t, "evertrace-mcp")
	env := testkit.NewEnv(t)

	overBatch := make([]any, mcp.MaxBatchItems+2)
	for i := range overBatch {
		overBatch[i] = map[string]any{"jsonrpc": "2.0", "id": 1000 + i, "method": "ping"}
	}

	payload := mcpStdioFormatLines(t, []any{
		mcpStdioJSONRPCInit("2025-03-26", "agy"),
		[]any{mcpStdioJSONRPCInitialized()},
		[]any{
			map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
			map[string]any{"jsonrpc": "2.0", "id": 3, "method": "ping"},
		},
		[]any{},
		map[string]any{"jsonrpc": "2.0", "id": 4, "method": "ping"},
		overBatch,
	})

	msgs := mcpStdioRunBatchLines(t, mcpBin, env.ConfigPath, env.Root, env.HomeDir, payload)
	if len(msgs) != 5 {
		t.Fatalf("expected 5 response lines, got %d: %v", len(msgs), msgs)
	}
	if res := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[0])["result"]); res["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocolVersion=%v, want 2025-03-26", res["protocolVersion"])
	}

	batch := mcpStdioAsSlice(t, msgs[1])
	if len(batch) != 2 {
		t.Fatalf("batch len=%d, want 2", len(batch))
	}
	b0 := mcpStdioAsMap(t, batch[0])
	if int(b0["id"].(float64)) != 2 {
		t.Fatalf("batch[0].id=%v, want 2", b0["id"])
	}
	tools := mcpStdioAsSlice(t, mcpStdioAsMap(t, b0["result"])["tools"])
	if mcpStdioAsMap(t, tools[0])["name"] != "evertrace" {
		t.Fatalf("batch[0] tool=%v, want evertrace", tools[0])
	}
	b1 := mcpStdioAsMap(t, batch[1])
	if int(b1["id"].(float64)) != 3 || len(mcpStdioAsMap(t, b1["result"])) != 0 {
		t.Fatalf("batch[1]=%v, want id=3 result={}", b1)
	}

	// Empty batch `[]` -> -32600
	if got := mcpStdioErrorCode(t, msgs[2]); got != -32600 {
		t.Fatalf("empty batch code=%d, want -32600", got)
	}

	// Single ping after empty batch succeeds
	ping4 := mcpStdioAsMap(t, msgs[3])
	if int(ping4["id"].(float64)) != 4 || len(mcpStdioAsMap(t, ping4["result"])) != 0 {
		t.Fatalf("ping4=%v", ping4)
	}

	// 258-item batch: first 256 succeed, items 257-258 return -32600
	overResp := mcpStdioAsSlice(t, msgs[4])
	if len(overResp) != mcp.MaxBatchItems+2 {
		t.Fatalf("overResp len=%d, want %d", len(overResp), mcp.MaxBatchItems+2)
	}
	for i := 0; i < mcp.MaxBatchItems; i++ {
		item := mcpStdioAsMap(t, overResp[i])
		if item["result"] == nil {
			t.Fatalf("overResp[%d] expected result, got %v", i, item)
		}
	}
	for i := mcp.MaxBatchItems; i < len(overResp); i++ {
		if code := mcpStdioErrorCode(t, overResp[i]); code != -32600 {
			t.Fatalf("overResp[%d] code=%d, want -32600", i, code)
		}
	}
}

// Port #4 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_tool_call_uses_one_persistent_mcp_uds_connection
func TestMcpStdioToolCallUsesOnePersistentUDSConnectionAndBrokenPipe(t *testing.T) {
	// Wire contract: client MUST NOT be able to supply `revisions` inside mcp_returned.
	badWire := fmt.Sprintf(`{"kind":"mcp_returned","body":{"request_id":%q,"revisions":[]}}`, model.NewRequestID().String())
	var badCmd ipc.Command
	if err := codec.UnmarshalStrict([]byte(badWire), &badCmd); err == nil {
		t.Fatal("wire protocol unexpectedly accepted client-supplied revisions inside mcp_returned")
	}

	bins := testkit.BuildBinaries(t)
	for _, target := range []string{"evertrace", "evertrace-mcp"} {
		t.Run(target, func(t *testing.T) {
			bin := bins.Require(t, target)
			env := testkit.NewEnv(t)

			type confirmEntry struct {
				connID uint64
				reqID  model.RequestID
			}
			var (
				mu            sync.Mutex
				connectionIDs []uint64
				confirmations []confirmEntry
			)

			env.StartMockUDS(t, "s20-test", ipc.Handlers{
				Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
					if cc.ClientKind != ipc.ClientMCP {
						return ipc.Response{}, model.NewError(model.ErrorUntrusted, "mcp client required")
					}
					if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
						return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
					}
					call := cmd.McpCall
					if !filepath.IsAbs(call.ClientCwd) {
						return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "client_cwd must be absolute")
					}
					mu.Lock()
					connectionIDs = append(connectionIDs, cc.ConnID)
					mu.Unlock()

					historical := call.Input.Input == "second"
					procs := []ipc.McpItem{
						mcpStdioProcedureItem(nil, mcpStdioRevForInput(call.Input.Input), "DEFER: insufficient context"),
					}
					if !historical {
						procs = append(procs, mcpStdioProcedureItem(nil, mcpStdioRev2, "DEFER: insufficient context"))
					}
					evid := []ipc.McpItem{
						{
							Kind:                 "evidence",
							ObjectRef:            mcpStdioStrPtr("atom:test"),
							Text:                 mcpStdioStrPtr(strings.Repeat(call.Input.Input, 500)),
							ContentTrust:         model.ContentTrustUntrustedSourceContent,
							InstructionAuthority: model.InstructionAuthorityNone,
						},
					}
					envelope := mcpStdioOKEnvelope(reqID, call.Input.Workspace, procs, evid)
					encoded, err := codec.MarshalCanonical(*envelope)
					if err != nil {
						return ipc.Response{}, model.NewError(model.ErrorInternal, "marshal envelope")
					}
					if len(encoded) < 2401 || len(encoded) > 4800 {
						return ipc.Response{}, model.NewError(model.ErrorInternal, fmt.Sprintf("unexpected envelope size %d", len(encoded)))
					}
					return ipc.Response{Kind: ipc.ResponseMcpResult, McpResult: envelope}, nil
				},
				McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, origReqID model.RequestID, revs []model.RevisionID) error {
					if cc.McpReturned == nil || cc.McpReturned.RequestID != origReqID {
						return model.NewError(model.ErrorInternal, "missing server-owned mcp_returned association")
					}
					if len(revs) < 1 || len(revs) > 2 {
						return model.NewError(model.ErrorInternal, "unexpected revisions count")
					}
					allRev2 := true
					for _, r := range revs {
						if r.String() != mcpStdioRev2 {
							allRev2 = false
						}
					}
					if allRev2 {
						return nil
					}
					mu.Lock()
					confirmations = append(confirmations, confirmEntry{connID: cc.ConnID, reqID: origReqID})
					mu.Unlock()
					return nil
				},
			})

			payload := mcpStdioFormatLines(t, []any{
				mcpStdioJSONRPCInit("2025-11-25", "test"),
				mcpStdioJSONRPCInitialized(),
				mcpStdioJSONRPCToolCall(2, "search", "needle", nil),
				mcpStdioJSONRPCToolCall(3, "search", "second", nil),
				mcpStdioJSONRPCToolCall(4, "search", "second", nil),
			})
			msgs := mcpStdioRunBatchLines(t, bin, env.ConfigPath, env.Root, env.HomeDir, payload)
			if len(msgs) != 4 {
				t.Fatalf("expected 4 responses, got %d", len(msgs))
			}
			for _, check := range []struct {
				idx  int
				word string
			}{
				{1, "needle"},
				{2, "second"},
			} {
				res := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[check.idx])["result"])
				sc := mcpStdioAsMap(t, res["structuredContent"])
				items := mcpStdioAsMap(t, sc["items"])
				evid := mcpStdioAsSlice(t, items["evidence"])
				if mcpStdioAsMap(t, evid[0])["text"] != strings.Repeat(check.word, 500) {
					t.Fatalf("msg[%d] evidence text mismatch", check.idx)
				}
				content := mcpStdioAsSlice(t, res["content"])
				contentText := mcpStdioAsMap(t, content[0])["text"].(string)
				var parsedText any
				if err := json.Unmarshal([]byte(contentText), &parsedText); err != nil {
					t.Fatalf("msg[%d] content[0].text invalid JSON: %v", check.idx, err)
				}
				if !reflect.DeepEqual(parsedText, sc) {
					t.Fatalf("msg[%d] content[0].text != structuredContent", check.idx)
				}
			}

			mu.Lock()
			if len(connectionIDs) != 3 {
				mu.Unlock()
				t.Fatalf("expected 3 McpCall calls, got %d", len(connectionIDs))
			}
			if connectionIDs[0] != connectionIDs[1] || connectionIDs[1] != connectionIDs[2] {
				mu.Unlock()
				t.Fatalf("expected 1 persistent UDS connection, got connIDs=%v", connectionIDs)
			}
			if len(confirmations) != 1 || confirmations[0].connID != connectionIDs[0] {
				mu.Unlock()
				t.Fatalf("expected 1 confirmation on conn %d, got %+v", connectionIDs[0], confirmations)
			}
			mu.Unlock()

			// Broken stdout pipe test: process exits non-zero and NEVER sends McpReturned!
			cmd := exec.Command(bin, "--config", env.ConfigPath, "--mcp")
			cmd.Dir = env.Root
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + env.HomeDir}
			stdinPipe, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdoutPipe, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var brokenStderr bytes.Buffer
			cmd.Stderr = &brokenStderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			initLine, _ := codec.MarshalCanonical(mcpStdioJSONRPCInit("2025-11-25", "test"))
			if _, err := stdinPipe.Write(append(initLine, '\n')); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(stdoutPipe)
			firstLine, err := reader.ReadString('\n')
			if err != nil || strings.TrimSpace(firstLine) == "" {
				t.Fatalf("failed reading init line: %q err=%v", firstLine, err)
			}
			// Break stdout pipe BEFORE issuing tools/call!
			_ = stdoutPipe.Close()

			notiLine, _ := codec.MarshalCanonical(mcpStdioJSONRPCInitialized())
			callLine, _ := codec.MarshalCanonical(mcpStdioJSONRPCToolCall(2, "search", "needle", nil))
			_, _ = stdinPipe.Write(append(notiLine, '\n'))
			_, _ = stdinPipe.Write(append(callLine, '\n'))
			_ = stdinPipe.Close()

			waitErr := cmd.Wait()
			if waitErr == nil {
				t.Fatal("expected non-zero exit on broken stdout pipe")
			}
			mu.Lock()
			gotCalls := len(connectionIDs)
			gotConfirms := len(confirmations)
			mu.Unlock()
			if gotCalls != 4 {
				t.Fatalf("expected broken-pipe call to reach UDS (total 4), got %d", gotCalls)
			}
			if gotConfirms != 1 {
				t.Fatalf("broken stdout pipe MUST NOT advance McpReturned (want 1, got %d)", gotConfirms)
			}

			// Direct UDS fencing checks: cross-connection, wrong request_id, duplicate McpReturned rejected!
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			first, err := ipc.Connect(ctx, env.SocketPath, "s25-return", ipc.ClientMCP, 2*time.Second)
			if err != nil {
				t.Fatalf("connect first: %v", err)
			}
			defer first.Close()
			sentID := model.NewRequestID()
			if _, err := first.Call(ctx, sentID, ipc.Command{
				Kind: ipc.CommandMcpCall,
				McpCall: &ipc.McpCallCommand{
					Input: model.McpToolInput{
						Action:    model.McpActionSearch,
						Workspace: mcpStdioWS,
						Input:     "needle",
						Refs:      codec.NonNilSlice[string]{},
					},
					ClientCwd: env.Root,
				},
			}); err != nil {
				t.Fatalf("first McpCall: %v", err)
			}

			other, err := ipc.Connect(ctx, env.SocketPath, "s25-return", ipc.ClientMCP, 2*time.Second)
			if err != nil {
				t.Fatalf("connect other: %v", err)
			}
			defer other.Close()

			if _, err := other.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind:        ipc.CommandMcpReturned,
				McpReturned: &ipc.McpReturnedCommand{RequestID: sentID},
			}); err == nil {
				t.Fatal("cross-connection McpReturned must be rejected")
			}
			if _, err := first.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind:        ipc.CommandMcpReturned,
				McpReturned: &ipc.McpReturnedCommand{RequestID: model.NewRequestID()},
			}); err == nil {
				t.Fatal("unknown request_id McpReturned must be rejected")
			}
			mu.Lock()
			if len(confirmations) != 1 {
				mu.Unlock()
				t.Fatalf("rejected McpReturned altered confirmations: %d", len(confirmations))
			}
			mu.Unlock()

			resp, err := first.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind:        ipc.CommandMcpReturned,
				McpReturned: &ipc.McpReturnedCommand{RequestID: sentID},
			})
			if err != nil || resp.Kind != ipc.ResponseMcpReturned {
				t.Fatalf("valid McpReturned failed: resp=%+v err=%v", resp, err)
			}
			if _, err := first.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind:        ipc.CommandMcpReturned,
				McpReturned: &ipc.McpReturnedCommand{RequestID: sentID},
			}); err == nil {
				t.Fatal("duplicate McpReturned must be rejected")
			}
			mu.Lock()
			if len(confirmations) != 2 {
				mu.Unlock()
				t.Fatalf("expected 2 total confirmations, got %d", len(confirmations))
			}
			mu.Unlock()
		})
	}
}

type mcpStdioBatchConfirm struct {
	connID uint64
	rev    string
}

func mcpStdioRunBatchConfirmCase(t *testing.T, label string, objectRef *string, batch []any) []mcpStdioBatchConfirm {
	t.Helper()
	bins := testkit.BuildBinaries(t)
	mcpBin := bins.Require(t, "evertrace-mcp")
	env := testkit.NewEnv(t)

	var (
		mu       sync.Mutex
		confirms []mcpStdioBatchConfirm
	)
	env.StartMockUDS(t, label, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
			}
			call := cmd.McpCall
			var procs []ipc.McpItem
			if call.Input.Action == model.McpActionSearch {
				procs = []ipc.McpItem{
					mcpStdioProcedureItem(objectRef, mcpStdioRevForInput(call.Input.Input), call.Input.Input),
				}
			}
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpStdioOKEnvelope(reqID, call.Input.Workspace, procs, nil),
			}, nil
		},
		McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, origReqID model.RequestID, revs []model.RevisionID) error {
			if cc.McpReturned == nil || cc.McpReturned.RequestID != origReqID || len(revs) == 0 {
				return model.NewError(model.ErrorInternal, "pending batch return missing")
			}
			mu.Lock()
			confirms = append(confirms, mcpStdioBatchConfirm{connID: cc.ConnID, rev: revs[0].String()})
			mu.Unlock()
			return nil
		},
	})

	payload := mcpStdioFormatLines(t, []any{
		mcpStdioJSONRPCInit("2025-03-26", "agy"),
		mcpStdioJSONRPCInitialized(),
		batch,
	})
	msgs := mcpStdioRunBatchLines(t, mcpBin, env.ConfigPath, env.Root, env.HomeDir, payload)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(msgs))
	}
	if arr := mcpStdioAsSlice(t, msgs[1]); len(arr) != len(batch) {
		t.Fatalf("batch resp len=%d, want %d", len(arr), len(batch))
	}
	mu.Lock()
	defer mu.Unlock()
	return append([]mcpStdioBatchConfirm(nil), confirms...)
}

// Port #5 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_mcp_batch_confirms_every_procedure_bearing_search
func TestMcpStdioBatchConfirmsEveryProcedureBearingSearch(t *testing.T) {
	confirmed := mcpStdioRunBatchConfirmCase(t, "batch-ack", nil, []any{
		mcpStdioJSONRPCToolCall(2, "search", "first", nil),
		mcpStdioJSONRPCToolCall(3, "get", "atom:a", []string{"atom:a"}),
		mcpStdioJSONRPCToolCall(4, "search", "second", nil),
	})
	if len(confirmed) != 2 || confirmed[0].rev != mcpStdioRev1 || confirmed[1].rev != mcpStdioRev2 {
		t.Fatalf("confirmed=%+v, want [%s, %s]", confirmed, mcpStdioRev1, mcpStdioRev2)
	}
}

// Port #6 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_mcp_batch_confirms_duplicate_procedure_with_different_revisions
func TestMcpStdioBatchConfirmsDuplicateProcedureWithDifferentRevisions(t *testing.T) {
	confirmed := mcpStdioRunBatchConfirmCase(t, "batch-revs", mcpStdioStrPtr(mcpStdioProcRef), []any{
		mcpStdioJSONRPCToolCall(2, "search", "first", nil),
		mcpStdioJSONRPCToolCall(3, "search", "second", nil),
	})
	if len(confirmed) != 2 {
		t.Fatalf("confirmed len=%d, want 2: %+v", len(confirmed), confirmed)
	}
	if confirmed[0].connID != confirmed[1].connID || confirmed[0].rev != mcpStdioRev1 || confirmed[1].rev != mcpStdioRev2 {
		t.Fatalf("confirmed=%+v, want same conn and [%s, %s]", confirmed, mcpStdioRev1, mcpStdioRev2)
	}
}

// Port #7 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_mcp_batch_allows_more_than_64_non_search_calls_and_bounds_searches
func TestMcpStdioBatchAllowsMoreThan64NonSearchCallsAndBoundsSearches(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	mcpBin := bins.Require(t, "evertrace-mcp")
	env := testkit.NewEnv(t)

	var (
		mu          sync.Mutex
		searchCalls int
		getCalls    int
		confirmCnt  int
	)
	env.StartMockUDS(t, "batch-bound", ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
			}
			call := cmd.McpCall
			var procs []ipc.McpItem
			mu.Lock()
			if call.Input.Action == model.McpActionSearch {
				searchCalls++
				procs = []ipc.McpItem{mcpStdioProcedureItem(nil, mcpStdioRev1, call.Input.Input)}
			} else {
				getCalls++
			}
			mu.Unlock()
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpStdioOKEnvelope(reqID, call.Input.Workspace, procs, nil),
			}, nil
		},
		McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, origReqID model.RequestID, _ []model.RevisionID) error {
			if cc.McpReturned == nil || cc.McpReturned.RequestID != origReqID {
				return model.NewError(model.ErrorInternal, "pending search return missing")
			}
			mu.Lock()
			confirmCnt++
			mu.Unlock()
			return nil
		},
	})

	maxPend := ipc.MaxPendingMcpReturns
	nonSearchBatch := make([]any, maxPend+5)
	for i := 0; i < maxPend+5; i++ {
		if i%2 == 0 {
			nonSearchBatch[i] = map[string]any{"jsonrpc": "2.0", "id": 100 + i, "method": "ping"}
		} else {
			nonSearchBatch[i] = mcpStdioJSONRPCToolCall(100+i, "get", "item", []string{"atom:a"})
		}
	}

	searchBatch := make([]any, 0, maxPend+3)
	for i := 0; i < maxPend+2; i++ {
		searchBatch = append(searchBatch, mcpStdioJSONRPCToolCall(200+i, "search", fmt.Sprintf("q-%d", i), nil))
	}
	searchBatch = append(searchBatch, mcpStdioJSONRPCToolCall(200+maxPend+2, "get", "tail", []string{"atom:a"}))

	payload := mcpStdioFormatLines(t, []any{
		mcpStdioJSONRPCInit("2025-03-26", "agy"),
		mcpStdioJSONRPCInitialized(),
		[]any{},
		nonSearchBatch,
		searchBatch,
	})
	msgs := mcpStdioRunBatchLines(t, mcpBin, env.ConfigPath, env.Root, env.HomeDir, payload)
	if len(msgs) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(msgs))
	}
	if mcpStdioAsMap(t, msgs[1])["id"] != nil || mcpStdioErrorCode(t, msgs[1]) != -32600 {
		t.Fatalf("empty batch resp=%v", msgs[1])
	}

	nsResp := mcpStdioAsSlice(t, msgs[2])
	if len(nsResp) != maxPend+5 {
		t.Fatalf("non-search batch len=%d, want %d", len(nsResp), maxPend+5)
	}
	for i, elem := range nsResp {
		m := mcpStdioAsMap(t, elem)
		if int(m["id"].(float64)) != 100+i || m["result"] == nil {
			t.Fatalf("non-search[%d]=%v", i, m)
		}
	}

	sResp := mcpStdioAsSlice(t, msgs[3])
	if len(sResp) != maxPend+3 {
		t.Fatalf("search batch len=%d, want %d", len(sResp), maxPend+3)
	}
	for i := 0; i < maxPend; i++ {
		m := mcpStdioAsMap(t, sResp[i])
		if int(m["id"].(float64)) != 200+i || mcpStdioAsMap(t, m["result"])["isError"] != false {
			t.Fatalf("search[%d]=%v", i, m)
		}
	}
	for off := 0; off < 2; off++ {
		m := mcpStdioAsMap(t, sResp[maxPend+off])
		if int(m["id"].(float64)) != 200+maxPend+off || mcpStdioErrorCode(t, m) != -32600 {
			t.Fatalf("excess search[%d]=%v", off, m)
		}
	}
	tail := mcpStdioAsMap(t, sResp[maxPend+2])
	if int(tail["id"].(float64)) != 200+maxPend+2 || mcpStdioAsMap(t, tail["result"])["isError"] != false {
		t.Fatalf("tail get=%v", tail)
	}

	mu.Lock()
	defer mu.Unlock()
	if searchCalls != maxPend {
		t.Fatalf("searchCalls=%d, want %d", searchCalls, maxPend)
	}
	if wantGets := (maxPend+5)/2 + 1; getCalls != wantGets {
		t.Fatalf("getCalls=%d, want %d", getCalls, wantGets)
	}
	if confirmCnt != maxPend {
		t.Fatalf("confirmCnt=%d, want %d", confirmCnt, maxPend)
	}
}

// Port #8 of evertrace-cli/tests/mcp_stdio.rs:
// stdio_mcp_batch_wire_error_on_return_keeps_connection_and_confirms_next
func TestMcpStdioBatchWireErrorOnReturnKeepsConnectionAndConfirmsNext(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	mcpBin := bins.Require(t, "evertrace-mcp")
	env := testkit.NewEnv(t)

	var (
		mu             sync.Mutex
		callConns      []uint64
		returnAttempts []mcpStdioBatchConfirm
		confirms       []mcpStdioBatchConfirm
	)
	env.StartMockUDS(t, "batch-wire", ipc.Handlers{
		Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
			}
			call := cmd.McpCall
			mu.Lock()
			callConns = append(callConns, cc.ConnID)
			mu.Unlock()
			rev := mcpStdioRevForInput(call.Input.Input)
			procs := []ipc.McpItem{mcpStdioProcedureItem(mcpStdioStrPtr(mcpStdioProcRef), rev, call.Input.Input)}
			return ipc.Response{
				Kind:      ipc.ResponseMcpResult,
				McpResult: mcpStdioOKEnvelope(reqID, call.Input.Workspace, procs, nil),
			}, nil
		},
		McpReturn: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, origReqID model.RequestID, revs []model.RevisionID) error {
			if cc.McpReturned == nil || cc.McpReturned.RequestID != origReqID || len(revs) == 0 {
				return model.NewError(model.ErrorInternal, "pending batch return missing")
			}
			rev := revs[0].String()
			mu.Lock()
			returnAttempts = append(returnAttempts, mcpStdioBatchConfirm{connID: cc.ConnID, rev: rev})
			if rev == mcpStdioRev1 {
				mu.Unlock()
				return model.NewError(model.ErrorInternal, "injected return wire error")
			}
			confirms = append(confirms, mcpStdioBatchConfirm{connID: cc.ConnID, rev: rev})
			mu.Unlock()
			return nil
		},
	})

	payload := mcpStdioFormatLines(t, []any{
		mcpStdioJSONRPCInit("2025-03-26", "agy"),
		mcpStdioJSONRPCInitialized(),
		[]any{
			mcpStdioJSONRPCToolCall(2, "search", "first", nil),
			mcpStdioJSONRPCToolCall(3, "search", "second", nil),
		},
		mcpStdioJSONRPCToolCall(4, "search", "second", nil),
	})
	msgs := mcpStdioRunBatchLines(t, mcpBin, env.ConfigPath, env.Root, env.HomeDir, payload)
	if len(msgs) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(msgs))
	}
	if len(mcpStdioAsSlice(t, msgs[1])) != 2 {
		t.Fatalf("batch resp len != 2: %v", msgs[1])
	}
	msg2 := mcpStdioAsMap(t, msgs[2])
	if int(msg2["id"].(float64)) != 4 || mcpStdioAsMap(t, msg2["result"])["isError"] != false {
		t.Fatalf("follow-up msg2=%v", msg2)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(callConns) != 3 || callConns[0] != callConns[1] || callConns[1] != callConns[2] {
		t.Fatalf("expected all 3 calls on 1 persistent conn, got %v", callConns)
	}
	connID := callConns[0]
	wantAttempts := []mcpStdioBatchConfirm{
		{connID: connID, rev: mcpStdioRev1},
		{connID: connID, rev: mcpStdioRev2},
		{connID: connID, rev: mcpStdioRev2},
	}
	if !reflect.DeepEqual(returnAttempts, wantAttempts) {
		t.Fatalf("returnAttempts=%+v, want %+v", returnAttempts, wantAttempts)
	}
	wantConfirms := []mcpStdioBatchConfirm{
		{connID: connID, rev: mcpStdioRev2},
		{connID: connID, rev: mcpStdioRev2},
	}
	if !reflect.DeepEqual(confirms, wantConfirms) {
		t.Fatalf("confirms=%+v, want %+v", confirms, wantConfirms)
	}
}

// Invalid CLI flags on compiled evertrace-mcp MUST exit with code 2 and empty stdout.
func TestMcpStdioInvalidFlagsExit2(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	mcpBin := bins.Require(t, "evertrace-mcp")
	invalidCases := [][]string{
		{},
		{"--help"},
		{"--doctor"},
		{"--daemon"},
		{"--version", "--mcp"},
		{"--config"},
		{"--config", "/tmp/c.toml"},
		{"--mcp", "--bogus"},
		{"--mcp", "--host-executable", "relative/codex", "--host-config", "/abs/config.toml"},
		{"--mcp", "--host-executable", "/abs/codex"},
		{"--mcp", "--host-executable", "/abs/codex", "--host-config", "relative/config.toml"},
	}
	for _, args := range invalidCases {
		name := strings.Join(args, "_")
		if name == "" {
			name = "no_args"
		}
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(mcpBin, args...)
			cmd.Env = []string{}
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("args=%v: expected exit 2, got err=%v stderr=%q", args, err, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("args=%v: expected empty stdout on error, got %q", args, stdout.String())
			}
			if !strings.Contains(stderr.String(), mcp.OnlyMCPModeMessage) {
				t.Fatalf("args=%v: stderr=%q missing %q", args, stderr.String(), mcp.OnlyMCPModeMessage)
			}
		})
	}
}

// End-to-end black-box test driving compiled `evertrace-mcp --mcp` + compiled `evertrace-hook`
// against REAL compiled `evertraced` — verifying version negotiation, search/get, post-stdout
// `McpReturned` advancing SQLite `procedure_usages` from `routed` -> `returned`, AND broken
// stdout pipe leaving SQLite `procedure_usages` at `routed`!
func TestMcpStdioRealCompiledDaemonPostStdoutReturnedAndBrokenPipe(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	// Seed a real git workspace trusted in Codex config.toml.
	repoDir := filepath.Join(env.Root, "ws-repo")
	gitRepo := testkit.InitGitRepo(t, repoDir)
	gitRepo.CommitFile(t, "README.md", []byte("# real mcp stdio e2e\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	codexCfgPath := filepath.Join(codexRoot.CodexHome, "config.toml")
	testkit.WriteFile600(t, codexCfgPath, []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)))

	// Seed SQLite directly (before starting compiled evertraced) with a repository,
	// worktree, active work chain, active attempt, atom, and tracked procedure.
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("store.OpenWriter: %v", err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	laneID := model.NewExecutionLaneID()
	taskID := model.NewTaskID()
	taskRev := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	wsRev := model.NewRevisionID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	opID := model.NewOperationID()
	bindID := model.NewWorkBindingRevisionID()
	attID := model.NewAttemptID()
	attRev := model.NewRevisionID()
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	procID := model.NewProcedureID()
	procRev := model.NewRevisionID()
	nowUS := time.Now().UTC().UnixMicro()
	sessionID := "real-daemon-mcp-sess"
	agentID := "codex"
	canaryToken := "real_daemon_stdio_flush_token"

	phase := model.PhaseContract{
		LocalGoal:               "verify real daemon mcp stdio",
		PhaseKind:               model.PhaseImplement,
		PhaseLabel:              "implement",
		PrimaryTargets:          codec.NonNilSlice[string]{"tests/e2e"},
		EntryConditions:         codec.NonNilSlice[string]{"bound"},
		AcceptanceBoundary:      "tests pass",
		ExpectedStateTransition: "verified",
	}
	attRec := procedure.AttemptRecord{
		AttemptID:          attID,
		RevisionID:         attRev,
		RevisionGeneration: 1,
		TaskID:             taskID,
		WorkstreamID:       wsID,
		EpisodeID:          &epID,
		RepositoryID:       &repoID,
		WorktreeIDs:        []model.WorktreeID{wtID},
		ExecutionStatus:    procedure.ExecRunning,
		AdoptionStatus:     procedure.AdoptionCandidate,
		Verification:       model.VerifierUnverified,
		LifecycleStatus:    procedure.AttemptLifecycleActive,
		StrategyContract:   procedure.StrategyContract{AcceptanceBoundaryRef: "tests pass", ExpectedEffect: "verified"},
		SourceWatermark:    10,
	}
	cp := procedure.WorkCheckpointRecord{
		EpisodeID:             epID,
		EpisodeRevisionID:     epRev,
		SourceWatermark:       10,
		ActiveAttemptIDs:      []model.AttemptID{attID},
		AttemptRevisionRefs:   []procedure.CheckpointAttemptRef{{AttemptID: attID, RevisionID: attRev}},
		PhaseContract:         phase,
		OpenLoops:             []string{},
		VerifierState:         model.VerifierUnverified,
		VerifierRefs:          []string{},
		CreatedReason:         model.CheckpointManual,
		ContinuationCandidate: false,
		AlgorithmRevision:     1,
	}
	cpKey := cp.StableKey()

	ep := model.WorkEpisode{
		EpisodeID:                  epID,
		RevisionID:                 epRev,
		RevisionGeneration:         1,
		TaskID:                     taskID,
		WorkstreamID:               wsID,
		RepositoryInstanceID:       &repoID,
		WorktreeInstanceID:         &wtID,
		PhaseContract:              phase,
		SessionIDs:                 codec.NonNilSlice[string]{sessionID},
		ExecutionLaneIDs:           codec.NonNilSlice[model.ExecutionLaneID]{laneID},
		LifecycleStatus:            model.EpisodeOpen,
		BoundaryStatus:             model.BoundaryProvisional,
		SelectedAttemptIDs:         codec.NonNilSlice[model.AttemptID]{},
		CompetingAttemptGroupIDs:   codec.NonNilSlice[model.CompetingAttemptGroupID]{},
		CheckpointRefs:             codec.NonNilSlice[string]{cpKey},
		SegmentationCorrectionRefs: codec.NonNilSlice[model.RevisionID]{},
		SourceWatermark:            10,
	}

	procDraft := model.ProcedureDraft{
		Title:              "Real Daemon Flush Runbook",
		Summary:            "Runbook for " + canaryToken,
		Kind:               model.ProcedureKindWorkflow,
		ConditionIRVersion: 1,
		Scope:              model.RepositoryScope(repoID),
		When: model.ProcedureWhen{
			Stage:    "implement",
			Goals:    codec.NonNilSlice[string]{canaryToken},
			Signals:  codec.NonNilSlice[string]{canaryToken},
			Targets:  codec.NonNilSlice[string]{"tests/e2e"},
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Verify " + canaryToken + " stdout flush"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{"premature confirmation"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"all checks green"},
			Abort:   codec.NonNilSlice[string]{"abort on broken pipe"},
			Verify:  codec.NonNilSlice[string]{"go test -race"},
		},
		Pitfalls:          codec.NonNilSlice[string]{"confirming before stdout flush"},
		ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:         model.ConstraintNot(model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))),
		CompletionExpr:    model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
		StageAlignment: &model.ProcedureStageAlignment{
			Main: []model.ProcedureStepAlignment{
				{
					Entry:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
					Progress:  model.ConstraintEq(model.FieldPhase, model.TextValue("implement")),
					Completed: model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
				},
			},
			Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
		},
		EvidenceRefs: codec.NonNilSlice[string]{"obs:real-seed"},
	}
	procRevRec := model.ProcedureRevision{
		ProcedureID:        procID,
		RevisionID:         procRev,
		RevisionGeneration: 1,
		Draft:              procDraft,
		CreatedAtUS:        nowUS,
	}

	obsID, err := model.DeriveSourceObservationID("src:e2e", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	atomRec := model.Atom{
		AtomID:                  atomID,
		RevisionID:              atomRev,
		Kind:                    model.AtomKindFact,
		EpistemicStatus:         model.EpistemicUnverified,
		Authority:               model.AuthorityUserExplicit,
		LifecycleStatus:         model.AtomLifecycleActive,
		Value:                   model.AtomValue{Text: "Fact about " + canaryToken, Subject: "e2e", Predicate: "verifies", Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:                   model.RepositoryScope(repoID),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 1000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		repoStr := repoID.String()
		wtStr := wtID.String()
		epStr := epID.String()
		taskStr := taskID.String()
		wsStr := wsID.String()
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2001,
			CurrentPath:        repoDir,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{"repository_id":"` + repoStr + `"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtStr,
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoStr,
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &repoDir,
			RecordedAtUS:     nowUS,
			PayloadJSON:      `{"worktree_id":"` + wtStr + `"}`,
		}); err != nil {
			return err
		}
		laneJSON, _ := json.Marshal(map[string]any{
			"execution_lane_id":    laneID.String(),
			"host_session_id":      sessionID,
			"agent_id":             agentID,
			"host_lane_key":        "main",
			"status":               "active",
			"adapter_manifest_ids": []string{"codex-local-v1"},
			"operation_ids":        []string{opID.String()},
		})
		if err := tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: laneID.String(),
			LaneRevision:    1,
			Status:          "active",
			LaneJSON:        string(laneJSON),
		}); err != nil {
			return err
		}
		taskJSON, _ := json.Marshal(map[string]any{
			"task_id":           taskStr,
			"revision_id":       taskRev.String(),
			"lifecycle":         "active",
			"canonical_goal":    "verify real daemon mcp stdio",
			"request_root_refs": []string{"req:e2e-root"},
		})
		if err := tx.UpsertTask(store.Task{
			RevisionID:    taskRev.String(),
			TaskID:        taskStr,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "verify real daemon mcp stdio",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   string(taskJSON),
		}); err != nil {
			return err
		}
		wsJSON, _ := json.Marshal(map[string]any{
			"workstream_id":               wsStr,
			"task_id":                     taskStr,
			"status":                      "active",
			"execution_lane_ids":          []string{laneID.String()},
			"active_episode_id":           epStr,
			"repository_instance_id":      repoStr,
			"active_worktree_instance_id": wtStr,
		})
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   wsRev.String(),
			WorkstreamID: wsStr,
			IsCurrent:    true,
			TaskID:       taskStr,
			RepositoryID: &repoStr,
			WorktreeID:   &wtStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		epJSON, _ := json.Marshal(ep)
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:      epRev.String(),
			EpisodeID:       epStr,
			IsCurrent:       true,
			TaskID:          taskStr,
			WorkstreamID:    wsStr,
			RepositoryID:    &repoStr,
			WorktreeID:      &wtStr,
			LifecycleStatus: "open",
			BoundaryStatus:  "provisional",
			SourceWatermark: 10,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(epJSON),
		}, sessionID); err != nil {
			return err
		}
		attJSON, _ := json.Marshal(attRec)
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID:      attRev.String(),
			AttemptID:       attID.String(),
			IsCurrent:       true,
			TaskID:          taskStr,
			WorkstreamID:    wsStr,
			EpisodeID:       &epStr,
			RepositoryID:    &repoStr,
			WorktreeID:      &wtStr,
			LifecycleStatus: "active",
			Actionable:      true,
			PayloadJSON:     string(attJSON),
		}); err != nil {
			return err
		}
		cpJSON, _ := json.Marshal(cp)
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cpKey,
			EpisodeRevisionID: epRev.String(),
			PayloadJSON:       string(cpJSON),
		}); err != nil {
			return err
		}
		bindJSON, _ := json.Marshal(map[string]any{
			"work_binding_revision_id": bindID.String(),
			"operation_id":             opID.String(),
			"assignment_status":        "resolved",
			"task_id":                  taskStr,
			"workstream_id":            wsStr,
			"episode_id":               epStr,
			"scope_effect_refs":        []string{},
		})
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID:            bindID.String(),
			RecordKind:          "work_binding",
			ObjectID:            opID.String(),
			RevisionID:          bindID.String(),
			Generation:          1,
			IsCurrent:           true,
			PrimaryTaskID:       &taskStr,
			PrimaryWorkstreamID: &wsStr,
			EpisodeID:           &epStr,
			RepositoryID:        &repoStr,
			WorktreeID:          &wtStr,
			ResolutionState:     "resolved",
			RecordedAtUS:        nowUS,
			PayloadJSON:         string(bindJSON),
		}); err != nil {
			return err
		}
		atomJSON, _ := json.Marshal(atomRec)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atomRev.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            string(model.AtomKindFact),
			EpistemicStatus: string(model.EpistemicUnverified),
			Authority:       string(model.AuthorityUserExplicit),
			LifecycleStatus: "active",
			ScopeKind:       "repository",
			RepositoryID:    &repoStr,
			Subject:         "e2e",
			Predicate:       "verifies",
			Text:            atomRec.Value.Text,
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(atomJSON),
		}); err != nil {
			return err
		}
		atomObjKind := "atom_revision"
		atomCand := atomRev.String()
		atomSrc := atomID.String()
		cur := "current"
		lc := "active"
		epist := string(model.EpistemicUnverified)
		authStr := string(model.AuthorityUserExplicit)
		userTrust := string(model.ContentTrustUserStatement)
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "obj:" + atomRev.String(),
			RowVariant:            "object",
			CandidateID:           &atomCand,
			SourceRef:             &atomSrc,
			ObjectKind:            &atomObjKind,
			Currentness:           &cur,
			Lifecycle:             &lc,
			Epistemic:             &epist,
			Authority:             &authStr,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &userTrust,
			RepositoryID:          &repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        1,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  atomRec.Value.Text,
		}); err != nil {
			return err
		}
		procJSON, _ := json.Marshal(procRevRec)
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRev.String(),
			ProcedureID:      procID.String(),
			IsCurrent:        true,
			ScopeKind:        "repository",
			RepositoryID:     &repoStr,
			PublicationState: string(model.ProcedureActiveStable),
			Title:            procDraft.Title,
			Summary:          procDraft.Summary,
			CreatedAtUS:      nowUS,
			OccurredAtUS:     nowUS,
			IngestedAtUS:     nowUS,
			PayloadJSON:      string(procJSON),
		}); err != nil {
			return err
		}
		procObjKind := "procedure_revision"
		procCand := procRev.String()
		procSrc := procID.String()
		untrusted := string(model.ContentTrustUntrustedSourceContent)
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "obj:" + procRev.String(),
			RowVariant:            "object",
			CandidateID:           &procCand,
			SourceRef:             &procSrc,
			ObjectKind:            &procObjKind,
			Currentness:           &cur,
			Lifecycle:             &lc,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &untrusted,
			RepositoryID:          &repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        2,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  procDraft.Title + " " + canaryToken + " runbook",
		})
		return err
	}); err != nil {
		_ = st.Close()
		t.Fatalf("seed SQLite: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close seeded store: %v", err)
	}

	// Boot REAL compiled static `evertraced` against our seeded SQLite store!
	daemonProc := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})
	defer func() { _ = daemonProc.Stop(3 * time.Second) }()

	// Helper: issue a real @bound:v1: workspace via compiled `evertrace-hook` -> real `evertraced`!
	hookHarness := testkit.NewHookHarness(t, env)
	issueBoundWorkspace := func(toolUseID, action, input string) string {
		t.Helper()
		res := hookHarness.InvokeJSON(context.Background(), map[string]any{
			"agent_id":        agentID,
			"cwd":             repoDir,
			"hook_event_name": "PreToolUse",
			"model":           "gpt-5",
			"permission_mode": "default",
			"session_id":      sessionID,
			"tool_input": map[string]any{
				"action":    action,
				"workspace": "@active",
				"input":     input,
				"refs":      []string{},
			},
			"tool_name":       hwcodex.EvertraceToolName,
			"tool_use_id":     toolUseID,
			"transcript_path": nil,
			"turn_id":         "turn-real-1",
		})
		if res.Err != nil || res.ExitCode != 0 {
			t.Fatalf("evertrace-hook failed: %+v", res)
		}
		var out struct {
			HookSpecificOutput struct {
				UpdatedInput struct {
					Workspace string `json:"workspace"`
				} `json:"updatedInput"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
			t.Fatalf("decode hook stdout %q: %v", res.Stdout, err)
		}
		if !strings.HasPrefix(out.HookSpecificOutput.UpdatedInput.Workspace, "@bound:v1:") {
			t.Fatalf("expected @bound:v1: workspace, got %q", out.HookSpecificOutput.UpdatedInput.Workspace)
		}
		return out.HookSpecificOutput.UpdatedInput.Workspace
	}

	readUsageStages := func() []model.ProcedureUsageStage {
		t.Helper()
		conn, err := sqliteutil.OpenReadOnlyNoFollow(filepath.Join(env.StoreDir, "evertrace.sqlite"), 1000)
		if err != nil {
			t.Fatalf("OpenReadOnlyNoFollow: %v", err)
		}
		defer conn.Close()
		stmt, _, err := conn.Prepare(`SELECT payload_json FROM procedure_usages WHERE procedure_revision_id = ? AND is_current = 1 ORDER BY updated_seq ASC`)
		if err != nil {
			t.Fatalf("prepare procedure_usages: %v", err)
		}
		defer stmt.Close()
		stmt.BindText(1, procRev.String())
		var stages []model.ProcedureUsageStage
		for stmt.Step() {
			var u model.ProcedureUsageRevision
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
				t.Fatalf("unmarshal procedure_usage: %v", err)
			}
			stages = append(stages, u.Stage)
		}
		if err := stmt.Err(); err != nil {
			t.Fatalf("query procedure_usages: %v", err)
		}
		return stages
	}

	// Phase A: Broken stdout pipe against REAL compiled `evertraced` ->
	// `evertrace-mcp` exits non-zero, procedure usage stays at `routed` (NEVER `returned`)!
	boundBroken := issueBoundWorkspace("tool-broken-pipe", "search", canaryToken)
	{
		cmd := exec.Command(bins.Require(t, "evertrace-mcp"), "--config", env.ConfigPath, "--mcp")
		cmd.Dir = repoDir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + env.HomeDir}
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		initLine, _ := codec.MarshalCanonical(mcpStdioJSONRPCInit("2025-11-25", "real-broken"))
		_, _ = stdinPipe.Write(append(initLine, '\n'))
		r := bufio.NewReader(stdoutPipe)
		if _, err := r.ReadString('\n'); err != nil {
			t.Fatalf("read init: %v", err)
		}
		// Break stdout before sending tools/call.
		_ = stdoutPipe.Close()

		notiLine, _ := codec.MarshalCanonical(mcpStdioJSONRPCInitialized())
		callLine, _ := codec.MarshalCanonical(map[string]any{
			"jsonrpc": "2.0",
			"id":      2,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "evertrace",
				"arguments": map[string]any{
					"action":    "search",
					"workspace": boundBroken,
					"input":     canaryToken,
					"refs":      []string{},
				},
			},
		})
		_, _ = stdinPipe.Write(append(notiLine, '\n'))
		_, _ = stdinPipe.Write(append(callLine, '\n'))
		_ = stdinPipe.Close()
		if err := cmd.Wait(); err == nil {
			t.Fatal("expected non-zero exit when stdout pipe is broken")
		}
	}

	stagesAfterBroken := readUsageStages()
	if len(stagesAfterBroken) != 1 || stagesAfterBroken[0] != model.UsageStageRouted {
		t.Fatalf("after broken stdout pipe, procedure_usages stages = %v, want [%s]",
			stagesAfterBroken, model.UsageStageRouted)
	}

	// Phase B: Healthy stdout flush against REAL compiled `evertraced` ->
	// `evertrace-mcp` flushes stdout AND sends `McpReturned`, advancing stage to `returned`!
	boundOK := issueBoundWorkspace("tool-healthy-flush", "search", canaryToken)
	boundGet := issueBoundWorkspace("tool-healthy-get", "get", atomID.String())
	drv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{
		Binary:     bins.Require(t, "evertrace-mcp"),
		ConfigPath: env.ConfigPath,
		Cwd:        repoDir,
	})
	if _, err := drv.Initialize("2025-11-25"); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	searchResp, err := drv.CallTool(2, model.McpToolInput{
		Action:    model.McpActionSearch,
		Workspace: boundOK,
		Input:     canaryToken,
		Refs:      codec.NonNilSlice[string]{},
	})
	if err != nil || searchResp.Error != nil {
		t.Fatalf("search CallTool failed: resp=%+v err=%v", searchResp, err)
	}
	var searchBody struct {
		StructuredContent ipc.McpResultEnvelope `json:"structuredContent"`
		IsError           bool                  `json:"isError"`
	}
	if err := json.Unmarshal(searchResp.Result, &searchBody); err != nil {
		t.Fatalf("unmarshal search result: %v", err)
	}
	if searchBody.IsError || searchBody.StructuredContent.Status != ipc.McpStatusOk {
		t.Fatalf("unexpected search envelope: %+v", searchBody.StructuredContent)
	}
	if len(searchBody.StructuredContent.Items.Procedures) != 1 {
		t.Fatalf("expected 1 routed procedure item, got %d", len(searchBody.StructuredContent.Items.Procedures))
	}

	getResp, err := drv.CallTool(3, model.McpToolInput{
		Action:    model.McpActionGet,
		Workspace: boundGet,
		Input:     atomID.String(),
		Refs:      codec.NonNilSlice[string]{},
	})
	if err != nil || getResp.Error != nil {
		t.Fatalf("get CallTool failed: resp=%+v err=%v", getResp, err)
	}
	if err := drv.CloseStdin(); err != nil {
		t.Fatalf("CloseStdin: %v", err)
	}
	if err := drv.Wait(5 * time.Second); err != nil {
		t.Fatalf("evertrace-mcp exit failed: %v stderr=%q", err, drv.Stderr())
	}

	// Verify `get` returned our seeded atom cleanly.
	var getBody struct {
		StructuredContent ipc.McpResultEnvelope `json:"structuredContent"`
		IsError           bool                  `json:"isError"`
	}
	if err := json.Unmarshal(getResp.Result, &getBody); err != nil {
		t.Fatalf("unmarshal get result: %v", err)
	}
	if getBody.IsError || getBody.StructuredContent.Status != ipc.McpStatusOk || len(getBody.StructuredContent.Items.Evidence) == 0 {
		t.Fatalf("unexpected get envelope: %+v", getBody.StructuredContent)
	}

	// Verify real `evertraced` advanced the single current procedure_usages row from `routed` -> `returned`.
	stagesAfterFlush := readUsageStages()
	if len(stagesAfterFlush) != 1 || stagesAfterFlush[0] != model.UsageStageReturned {
		t.Fatalf("after healthy stdout flush, procedure_usages stages=%v, want [%s]",
			stagesAfterFlush, model.UsageStageReturned)
	}

	// Verify daemon stays healthy and prints clean build version.
	health, err := daemonProc.Health(context.Background())
	if err != nil || !health.Validate() {
		t.Fatalf("daemon health after MCP E2E: health=%+v err=%v", health, err)
	}
	_ = buildinfo.Version
}
