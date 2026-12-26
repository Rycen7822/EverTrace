//go:build linux

package e2e_test

import (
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

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/mcpstdio"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

const (
	mcpStdioWS   = "repo:019c0000-0000-7000-8000-000000000001"
	mcpStdioRev1 = "019c0000-0000-7000-8000-000000000001"
	mcpStdioRev2 = "019c0000-0000-7000-8000-000000000002"
)

func mcpStdioRevForInput(input string) string {
	if input == "second" {
		return mcpStdioRev2
	}
	return mcpStdioRev1
}

func mcpStdioJSONRPCInit(version, client string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": version,
			"clientInfo":      map[string]any{"name": client, "version": "1"},
			"capabilities":    map[string]any{},
		},
	}
}

func mcpStdioJSONRPCInitialized() map[string]any {
	return map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}
}

func mcpStdioJSONRPCToolCall(id int, action, input string, refs []string) map[string]any {
	if refs == nil {
		refs = []string{}
	}
	return map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{
			"name":      "evertrace",
			"arguments": map[string]any{"action": action, "workspace": mcpStdioWS, "input": input, "refs": refs},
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
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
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
	}{Title: text, UsageTracked: true})
	if err != nil {
		panic(err)
	}
	return ipc.McpItem{
		Kind: "procedure_revision", ObjectRef: objectRef, ObjectRevisionRef: strPtr(rev),
		Applicability: strPtr("defer"), Authority: strPtr("none"), Text: strPtr(string(payload)),
		ContentTrust: model.ContentTrustUntrustedSourceContent, InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func mcpStdioOKEnvelope(reqID model.RequestID, scope string, procs, evid []ipc.McpItem) *ipc.McpResultEnvelope {
	return &ipc.McpResultEnvelope{
		SchemaVersion: 1, RequestID: reqID, Status: ipc.McpStatusOk,
		Scope: scope, Freshness: "current", Completeness: "complete",
		Items: ipc.McpItems{
			NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
			Procedures:           codec.NonNilSlice[ipc.McpItem](procs),
			Evidence:             codec.NonNilSlice[ipc.McpItem](evid),
			Warnings:             codec.NonNilSlice[ipc.McpItem]{},
		},
		Warnings: codec.NonNilSlice[string]{}, NextRefs: codec.NonNilSlice[string]{},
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
	errObj := mcpStdioAsMap(t, mcpStdioAsMap(t, msg)["error"])
	codeF, ok := errObj["code"].(float64)
	if !ok {
		t.Fatalf("missing numeric error.code in %v", msg)
	}
	return int(codeF)
}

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
			if got := mcpStdioErrorCode(t, msgs[0]); got != -32002 {
				t.Fatalf("pre-init tools/list code=%d, want -32002", got)
			}
			initRes := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[1])["result"])
			if initRes["protocolVersion"] != "2025-11-25" {
				t.Fatalf("protocolVersion=%v, want 2025-11-25", initRes["protocolVersion"])
			}
			caps := mcpStdioAsMap(t, initRes["capabilities"])
			if len(caps) != 1 || caps["tools"] == nil {
				t.Fatalf("capabilities=%v, want {\"tools\":{}}", caps)
			}
			if got := mcpStdioErrorCode(t, msgs[2]); got != -32002 {
				t.Fatalf("pre-initialized tools/list code=%d, want -32002", got)
			}
			tools := mcpStdioAsSlice(t, mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[3])["result"])["tools"])
			if len(tools) != 1 || mcpStdioAsMap(t, tools[0])["name"] != "evertrace" {
				t.Fatalf("expected exactly 1 tool named evertrace, got %v", tools)
			}
			if got := mcpStdioErrorCode(t, msgs[4]); got != -32601 {
				t.Fatalf("resources/list code=%d, want -32601", got)
			}
			if got := mcpStdioErrorCode(t, msgs[5]); got != -32600 {
				t.Fatalf("duplicate initialize code=%d, want -32600", got)
			}
		})
	}
}

func TestMcpStdioNegotiatesSupportedProtocolVersions(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	mcpBin := bins.Require(t, "evertrace-mcp")
	for _, tc := range []struct{ offered, want string }{
		{"2025-11-25", "2025-11-25"},
		{"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"},
		{"2024-11-05", "2024-11-05"},
		{"1999-01-01", "2025-11-25"},
	} {
		t.Run(tc.offered, func(t *testing.T) {
			env := testkit.NewEnv(t)
			msgs := mcpStdioRunBatchLines(t, mcpBin, env.ConfigPath, env.Root, env.HomeDir,
				mcpStdioFormatLines(t, []any{mcpStdioJSONRPCInit(tc.offered, "agy")}))
			if len(msgs) != 1 {
				t.Fatalf("expected 1 response, got %d", len(msgs))
			}
			if got := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[0])["result"])["protocolVersion"]; got != tc.want {
				t.Fatalf("offered %q: got %v, want %q", tc.offered, got, tc.want)
			}
		})
	}
}

func TestMcpStdio20250326SupportsJSONRPCBatchesAnd256Cap(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)

	overBatch := make([]any, mcpstdio.MaxBatchItems+2)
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

	msgs := mcpStdioRunBatchLines(t, bins.Require(t, "evertrace-mcp"), env.ConfigPath, env.Root, env.HomeDir, payload)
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
	b0, b1 := mcpStdioAsMap(t, batch[0]), mcpStdioAsMap(t, batch[1])
	tools := mcpStdioAsSlice(t, mcpStdioAsMap(t, b0["result"])["tools"])
	if int(b0["id"].(float64)) != 2 || mcpStdioAsMap(t, tools[0])["name"] != "evertrace" {
		t.Fatalf("unexpected batch[0]=%v", b0)
	}
	if int(b1["id"].(float64)) != 3 || len(mcpStdioAsMap(t, b1["result"])) != 0 {
		t.Fatalf("batch[1]=%v, want id=3 result={}", b1)
	}
	if got := mcpStdioErrorCode(t, msgs[2]); got != -32600 {
		t.Fatalf("empty batch code=%d, want -32600", got)
	}
	ping4 := mcpStdioAsMap(t, msgs[3])
	if int(ping4["id"].(float64)) != 4 || len(mcpStdioAsMap(t, ping4["result"])) != 0 {
		t.Fatalf("ping4=%v", ping4)
	}

	overResp := mcpStdioAsSlice(t, msgs[4])
	if len(overResp) != mcpstdio.MaxBatchItems+2 {
		t.Fatalf("overResp len=%d, want %d", len(overResp), mcpstdio.MaxBatchItems+2)
	}
	for i := 0; i < mcpstdio.MaxBatchItems; i++ {
		if mcpStdioAsMap(t, overResp[i])["result"] == nil {
			t.Fatalf("overResp[%d] expected result, got %v", i, overResp[i])
		}
	}
	for i := mcpstdio.MaxBatchItems; i < len(overResp); i++ {
		if code := mcpStdioErrorCode(t, overResp[i]); code != -32600 {
			t.Fatalf("overResp[%d] code=%d, want -32600", i, code)
		}
	}
}

func TestMcpStdioToolCallUsesOnePersistentUDSConnectionAndBrokenPipe(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	for _, target := range []string{"evertrace", "evertrace-mcp"} {
		t.Run(target, func(t *testing.T) {
			bin := bins.Require(t, target)
			env := testkit.NewEnv(t)

			var (
				mu            sync.Mutex
				connectionIDs []uint64
			)
			env.StartMockUDS(t, "s20-test", ipc.Handlers{
				Handle: func(_ context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
					if cc.ClientKind != ipc.ClientMCP {
						return ipc.Response{}, model.NewError(model.ErrorUntrusted, "mcp client required")
					}
					if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil || !filepath.IsAbs(cmd.McpCall.ClientCwd) {
						return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command or cwd")
					}
					call := cmd.McpCall
					mu.Lock()
					connectionIDs = append(connectionIDs, cc.ConnID)
					mu.Unlock()

					procs := []ipc.McpItem{mcpStdioProcedureItem(nil, mcpStdioRevForInput(call.Input.Input), "DEFER: insufficient context")}
					if call.Input.Input != "second" {
						procs = append(procs, mcpStdioProcedureItem(nil, mcpStdioRev2, "DEFER: insufficient context"))
					}
					evid := []ipc.McpItem{{
						Kind: "evidence", ObjectRef: strPtr("atom:test"),
						Text:         strPtr(strings.Repeat(call.Input.Input, 500)),
						ContentTrust: model.ContentTrustUntrustedSourceContent, InstructionAuthority: model.InstructionAuthorityNone,
					}}
					envelope := mcpStdioOKEnvelope(reqID, call.Input.Workspace, procs, evid)
					encoded, err := codec.MarshalCanonical(*envelope)
					if err != nil || len(encoded) < 2401 || len(encoded) > 4800 {
						return ipc.Response{}, model.NewError(model.ErrorInternal, fmt.Sprintf("envelope err=%v len=%d", err, len(encoded)))
					}
					return ipc.Response{Kind: ipc.ResponseMcpResult, McpResult: envelope}, nil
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
			}{{1, "needle"}, {2, "second"}} {
				res := mcpStdioAsMap(t, mcpStdioAsMap(t, msgs[check.idx])["result"])
				sc := mcpStdioAsMap(t, res["structuredContent"])
				evid := mcpStdioAsSlice(t, mcpStdioAsMap(t, sc["items"])["evidence"])
				if mcpStdioAsMap(t, evid[0])["text"] != strings.Repeat(check.word, 500) {
					t.Fatalf("msg[%d] evidence text mismatch", check.idx)
				}
				contentText := mcpStdioAsMap(t, mcpStdioAsSlice(t, res["content"])[0])["text"].(string)
				var parsedText any
				if err := json.Unmarshal([]byte(contentText), &parsedText); err != nil || !reflect.DeepEqual(parsedText, sc) {
					t.Fatalf("msg[%d] content[0].text != structuredContent (err=%v)", check.idx, err)
				}
			}

			mu.Lock()
			if len(connectionIDs) != 3 || connectionIDs[0] != connectionIDs[1] || connectionIDs[1] != connectionIDs[2] {
				mu.Unlock()
				t.Fatalf("expected 3 calls on 1 persistent UDS conn, got %v", connectionIDs)
			}
			mu.Unlock()

			e2eRunBrokenPipeMCP(t, env, bin, env.Root, model.McpToolInput{
				Action: model.McpActionSearch, Workspace: mcpStdioWS, Input: "needle", Refs: codec.NonNilSlice[string]{},
			})
			mu.Lock()
			gotCalls := len(connectionIDs)
			mu.Unlock()
			if gotCalls != 4 {
				t.Fatalf("expected broken-pipe call to reach UDS (total 4), got %d", gotCalls)
			}
		})
	}
}

func TestMcpStdioInvalidFlagsExit2(t *testing.T) {
	mcpBin := testkit.BuildBinaries(t).Require(t, "evertrace-mcp")
	invalidCases := [][]string{
		{}, {"--help"}, {"--doctor"}, {"--daemon"}, {"--version", "--mcp"},
		{"--config"}, {"--config", "/tmp/c.toml"}, {"--mcp", "--bogus"},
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
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("args=%v: expected exit 2, got err=%v stderr=%q", args, err, stderr.String())
			}
			if stdout.Len() != 0 || !strings.Contains(stderr.String(), mcpstdio.OnlyMCPModeMessage) {
				t.Fatalf("args=%v: stdout=%q stderr=%q", args, stdout.String(), stderr.String())
			}
		})
	}
}

func TestMcpStdioRealCompiledDaemonPostStdoutReturnedAndBrokenPipe(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoDir := filepath.Join(env.Root, "ws-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "README.md", []byte("# real mcp stdio e2e\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	e2eWriteCodexTrust(t, codexRoot.CodexHome, repoDir, "trusted")

	repoID, wtID, laneID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewExecutionLaneID()
	taskID, taskRev := model.NewTaskID(), model.NewRevisionID()
	wsID, wsRev := model.NewWorkstreamID(), model.NewRevisionID()
	epID, epRev := model.NewWorkEpisodeID(), model.NewRevisionID()
	opID, bindID := model.NewOperationID(), model.NewWorkBindingRevisionID()
	atomID, atomRev := model.NewAtomID(), model.NewRevisionID()
	procID, procRev := model.NewProcedureID(), model.NewRevisionID()
	nowUS := time.Now().UTC().UnixMicro()
	sessionID, canaryToken := "real-daemon-mcp-sess", "real_daemon_stdio_flush_token"

	obsID, err := model.DeriveSourceObservationID("src:e2e", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	ep := model.WorkEpisode{
		EpisodeID: epID, RevisionID: epRev, RevisionGeneration: 1,
		TaskID: taskID, WorkstreamID: wsID, RepositoryInstanceID: &repoID, WorktreeInstanceID: &wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal: "verify real daemon mcp stdio", PhaseKind: model.PhaseImplement, PhaseLabel: "implement",
			PrimaryTargets: codec.NonNilSlice[string]{"tests/e2e"}, EntryConditions: codec.NonNilSlice[string]{"bound"},
			AcceptanceBoundary: "tests pass", ExpectedStateTransition: "verified",
		},
		SessionIDs: codec.NonNilSlice[string]{sessionID}, LifecycleStatus: model.EpisodeOpen,
		BoundaryStatus: model.BoundaryProvisional, SourceWatermark: 10,
	}
	procDraft := model.ProcedureDraft{
		Title: "Real Daemon Flush Runbook", Summary: "Runbook for " + canaryToken,
		Kind: model.ProcedureKindWorkflow, ConditionIRVersion: 1, Scope: model.RepositoryScope(repoID),
		When: model.ProcedureWhen{
			Stage: "implement", Goals: codec.NonNilSlice[string]{canaryToken}, Signals: codec.NonNilSlice[string]{canaryToken},
			Targets: codec.NonNilSlice[string]{"tests/e2e"}, Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Verify " + canaryToken + " stdout flush"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{"premature confirmation"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"all checks green"}, Abort: codec.NonNilSlice[string]{"abort on broken pipe"},
			Verify: codec.NonNilSlice[string]{"go test -race"},
		},
		Pitfalls:          codec.NonNilSlice[string]{"confirming before stdout flush"},
		ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:         model.ConstraintNot(model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))),
		CompletionExpr:    model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
		EvidenceRefs:      codec.NonNilSlice[string]{"obs:real-seed"},
	}

	e2eWithStore(t, env.DataDir, func(tx *store.Tx) error {
		repoStr, wtStr, epStr, taskStr, wsStr := repoID.String(), wtID.String(), epID.String(), taskID.String(), wsID.String()
		if err := e2eSeedRepo(tx, repoStr, repoDir, 1, 2001, nowUS, ""); err != nil {
			return err
		}
		if err := e2eSeedWorktree(tx, wtStr, repoStr, "main", repoDir, nowUS, ""); err != nil {
			return err
		}
		taskJSON, _ := json.Marshal(map[string]any{
			"task_id": taskStr, "revision_id": taskRev.String(), "lifecycle": "active",
			"canonical_goal": "verify real daemon mcp stdio", "request_root_refs": []string{"req:e2e-root"},
		})
		if err := tx.UpsertTask(store.Task{
			RevisionID: taskRev.String(), TaskID: taskStr, IsCurrent: true, Lifecycle: "active",
			CanonicalGoal: "verify real daemon mcp stdio", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(taskJSON),
		}); err != nil {
			return err
		}
		wsJSON, _ := json.Marshal(map[string]any{
			"workstream_id": wsStr, "task_id": taskStr, "status": "active",
			"execution_lane_ids": []string{laneID.String()}, "active_episode_id": epStr,
			"repository_instance_id": repoStr, "active_worktree_instance_id": wtStr,
		})
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: wsRev.String(), WorkstreamID: wsStr, IsCurrent: true, TaskID: taskStr,
			RepositoryID: &repoStr, WorktreeID: &wtStr, Status: "active", PayloadJSON: string(wsJSON),
		}); err != nil {
			return err
		}
		epJSON, _ := json.Marshal(ep)
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev.String(), EpisodeID: epStr, IsCurrent: true, TaskID: taskStr, WorkstreamID: wsStr,
			RepositoryID: &repoStr, WorktreeID: &wtStr, LifecycleStatus: "open", BoundaryStatus: "provisional",
			SourceWatermark: 10, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(epJSON),
		}, sessionID); err != nil {
			return err
		}
		bindJSON, _ := json.Marshal(map[string]any{
			"work_binding_revision_id": bindID.String(), "operation_id": opID.String(), "assignment_status": "resolved",
			"task_id": taskStr, "workstream_id": wsStr, "episode_id": epStr, "scope_effect_refs": []string{},
		})
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: bindID.String(), RecordKind: "work_binding", ObjectID: opID.String(), RevisionID: bindID.String(),
			Generation: 1, IsCurrent: true, PrimaryTaskID: &taskStr, PrimaryWorkstreamID: &wsStr, EpisodeID: &epStr,
			RepositoryID: &repoStr, WorktreeID: &wtStr, ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: string(bindJSON),
		}); err != nil {
			return err
		}
		if err := e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: atomID.String(), RevID: atomRev.String(), IsCurrent: true,
			Epistemic: model.EpistemicUnverified, RepoID: repoStr, Subject: "e2e", Predicate: "verifies",
			Text: "Fact about " + canaryToken, ObsRef: obsID.String(), CreatedUS: nowUS,
			IndexDoc: true, ContentTrust: model.ContentTrustUserStatement, SearchSeq: 1,
		}); err != nil {
			return err
		}
		procJSON, _ := json.Marshal(model.ProcedureRevision{
			ProcedureID: procID, RevisionID: procRev, RevisionGeneration: 1, Draft: procDraft, CreatedAtUS: nowUS,
		})
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procRev.String(), ProcedureID: procID.String(), IsCurrent: true, ScopeKind: "repository",
			RepositoryID: &repoStr, PublicationState: string(model.ProcedureActiveStable),
			Title: procDraft.Title, Summary: procDraft.Summary, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(procJSON),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "obj:" + procRev.String(), RowVariant: "object", CandidateID: strPtr(procRev.String()),
			SourceRef: strPtr(procID.String()), ObjectKind: strPtr("procedure_revision"),
			Currentness: strPtr("current"), Lifecycle: strPtr("active"),
			InstructionAuthority: string(model.InstructionAuthorityNone),
			ContentTrust:         strPtr(string(model.ContentTrustUntrustedSourceContent)),
			RepositoryID:         &repoStr, EventTimeUS: nowUS, RecordedAtUS: nowUS, SourceSequence: 2,
			TimeDomain: "event_time", RetrievalCompleteness: "complete",
			Text: procDraft.Title + " " + canaryToken + " runbook",
		})
		return err
	})

	daemonProc := testkit.StartDaemon(t, env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + codexRoot.CodexHome}})
	hookHarness := testkit.NewHookHarness(t, env)
	bind := func(toolUseID, action, input string) model.McpToolInput {
		return e2eBindMCPInput(t, hookHarness, repoDir, sessionID, "codex", toolUseID, "turn-real-1", action, input, nil)
	}

	e2eRunBrokenPipeMCP(t, env, bins.Require(t, "evertrace-mcp"), repoDir, bind("tool-broken-pipe", "search", canaryToken))

	boundSearch := bind("tool-healthy-flush", "search", canaryToken)
	boundGet := bind("tool-healthy-get", "get", atomID.String())
	drv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{
		Binary: bins.Require(t, "evertrace-mcp"), ConfigPath: env.ConfigPath, Cwd: repoDir,
	})
	if _, err := drv.Initialize("2025-11-25"); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	searchResp, err := drv.CallTool(2, boundSearch)
	if err != nil || searchResp.Error != nil {
		t.Fatalf("search CallTool failed: resp=%+v err=%v", searchResp, err)
	}
	searchEnv, searchErr := e2eDecodeMCPEnvelope(t, searchResp)
	if searchErr || searchEnv.Status != ipc.McpStatusOk || len(searchEnv.Items.Procedures) != 1 {
		t.Fatalf("unexpected search envelope: err=%v env=%+v", searchErr, searchEnv)
	}

	getResp, err := drv.CallTool(3, boundGet)
	if err != nil || getResp.Error != nil {
		t.Fatalf("get CallTool failed: resp=%+v err=%v", getResp, err)
	}
	if err := drv.CloseStdin(); err != nil {
		t.Fatalf("CloseStdin: %v", err)
	}
	if err := drv.Wait(5 * time.Second); err != nil {
		t.Fatalf("evertrace-mcp exit failed: %v stderr=%q", err, drv.Stderr())
	}
	getEnv, getErr := e2eDecodeMCPEnvelope(t, getResp)
	if getErr || getEnv.Status != ipc.McpStatusOk || len(getEnv.Items.Evidence) == 0 {
		t.Fatalf("unexpected get envelope: err=%v env=%+v", getErr, getEnv)
	}
	if health, err := daemonProc.Health(context.Background()); err != nil || !health.Validate() {
		t.Fatalf("daemon health after MCP E2E: health=%+v err=%v", health, err)
	}
}
