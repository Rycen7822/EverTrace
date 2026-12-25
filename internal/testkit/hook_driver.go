//go:build linux

package testkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire/pi"
)

// HookOutput captures the full outcome of one `evertrace-hook` subprocess run.
type HookOutput struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Duration time.Duration
	Err      error
}

// HookHarness executes the compiled `evertrace-hook` binary against an
// `ETRUN001` v4 runtime snapshot.
type HookHarness struct {
	HookBinary   string
	SnapshotPath string
	Env          []string
}

// NewHookHarness constructs a HookHarness backed by the compiled `evertrace-hook`
// binary and env.SnapshotPath.
func NewHookHarness(t testing.TB, env *TestEnv) *HookHarness {
	t.Helper()
	return &HookHarness{
		HookBinary:   BuildBinaries(t).Require(t, "evertrace-hook"),
		SnapshotPath: env.SnapshotPath,
	}
}

// Invoke runs `evertrace-hook --runtime-snapshot <SnapshotPath>` with payload on stdin.
func (h *HookHarness) Invoke(ctx context.Context, payload []byte, extraEnv ...string) HookOutput {
	return h.InvokeWithArgs(ctx, []string{"--runtime-snapshot", h.SnapshotPath}, payload, extraEnv...)
}

// InvokeJSON marshals v via canonical JSON and passes it to Invoke.
func (h *HookHarness) InvokeJSON(ctx context.Context, v any, extraEnv ...string) HookOutput {
	b, err := codec.MarshalCanonical(v)
	if err != nil {
		return HookOutput{ExitCode: -1, Err: fmt.Errorf("marshal hook input: %w", err)}
	}
	return h.Invoke(ctx, b, extraEnv...)
}

// InvokeWithArgs executes the hook binary with explicit argv and stdin payload.
func (h *HookHarness) InvokeWithArgs(ctx context.Context, args []string, payload []byte, extraEnv ...string) HookOutput {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, h.HookBinary, args...)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if len(h.Env) > 0 || len(extraEnv) > 0 {
		env := append([]string(nil), os.Environ()...)
		env = append(env, h.Env...)
		env = append(env, extraEnv...)
		cmd.Env = env
	}

	started := time.Now()
	procUmaskMu.RLock()
	err := cmd.Start()
	procUmaskMu.RUnlock()
	if err == nil {
		err = cmd.Wait()
	}
	dur := time.Since(started)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return HookOutput{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
		Duration: dur,
		Err:      err,
	}
}

// WriteStubHookScript writes an executable 0700 shell script stub into dir
// (e.g., to test silent exit-0, non-zero exit, slow timeout, or event logging
// in the Node.js Pi extension runner).
func WriteStubHookScript(t testing.TB, dir, name, shellBody string) string {
	t.Helper()
	Mkdir700(t, dir)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(shellBody), 0o700); err != nil {
		t.Fatalf("testkit.WriteStubHookScript(%s): %v", p, err)
	}
	if err := os.Chmod(p, 0o700); err != nil {
		t.Fatalf("testkit.WriteStubHookScript chmod(%s): %v", p, err)
	}
	return p
}

// ============================================================================
// Real Node.js Pi Extension Runner (unmodified evertrace_pi_extension.ts)
// ============================================================================

// PiContextSpec supplies the PiContext passed to `evertrace_pi_extension.ts` handlers.
type PiContextSpec struct {
	Cwd           string
	SessionID     string
	SessionFile   string
	ModelProvider string
	ModelID       string
}

// PiEventStep describes one lifecycle event (or filesystem action) dispatched
// inside a single Node.js execution of `evertrace_pi_extension.ts`.
type PiEventStep struct {
	// Event is one of Pi's extension events ("session_start", "before_agent_start",
	// "message_start", "turn_start", "tool_call", "tool_result", "agent_end",
	// "session_shutdown") OR the special harness action "create_file".
	Event string `json:"event"`
	// Payload is the event object passed to the handler.
	Payload map[string]any `json:"payload,omitempty"`
	// FilePath & FileContent are used when Event == "create_file" (simulating Pi's
	// lazy Turn-1 JSONL creation mid-lifecycle).
	FilePath    string `json:"file_path,omitempty"`
	FileContent string `json:"file_content,omitempty"`
}

// PiStepOutcome captures the return value and any in-place `event.input`
// mutation produced by `evertrace_pi_extension.ts` for one step.
type PiStepOutcome struct {
	Event        string          `json:"event"`
	Result       json.RawMessage `json:"result"`
	MutatedInput json.RawMessage `json:"mutated_input,omitempty"`
}

// PiExtensionRunResult holds the complete output of a Node.js Pi extension run.
type PiExtensionRunResult struct {
	Steps  []PiStepOutcome
	Stdout string
	Stderr string
}

// PiToolCallResult summarizes a single `tool_call` dispatched through the real
// Node.js Pi extension runner.
type PiToolCallResult struct {
	Blocked      bool
	Reason       string
	MutatedInput map[string]any
	RawResult    json.RawMessage
	Stderr       string
}

// PiExtensionRunner renders and executes the unmodified embedded
// `internal/hostwire/pi/assets/evertrace_pi_extension.ts` under real Node.js.
type PiExtensionRunner struct {
	HookExecutable string
	SnapshotPath   string
	WorkDir        string
	ExtensionPath  string
	DriverPath     string
	NodeBinary     string
}

// NewPiExtensionRunner renders unmodified `evertrace_pi_extension.ts` with
// hookExecutable and snapshotPath, verifies its SHA-256 against
// `pi.VerifyManagedExtension`, and prepares a real Node.js runner.
func NewPiExtensionRunner(t testing.TB, hookExecutable, snapshotPath string) *PiExtensionRunner {
	t.Helper()
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("testkit.NewPiExtensionRunner: node binary not found in PATH: %v", err)
	}
	rendered, err := pi.RenderManagedExtension(hookExecutable, snapshotPath)
	if err != nil {
		t.Fatalf("testkit.NewPiExtensionRunner: RenderManagedExtension: %v", err)
	}
	if _, err := pi.VerifyManagedExtension(rendered, hookExecutable, snapshotPath); err != nil {
		t.Fatalf("testkit.NewPiExtensionRunner: VerifyManagedExtension: %v", err)
	}

	workDir := TempDir(t)
	extPath := filepath.Join(workDir, "evertrace_pi_extension.ts")
	WriteFile600(t, extPath, rendered)
	driverPath := filepath.Join(workDir, "driver.mts")
	WriteFile600(t, driverPath, []byte(nodePiDriverScript))

	return &PiExtensionRunner{
		HookExecutable: hookExecutable,
		SnapshotPath:   snapshotPath,
		WorkDir:        workDir,
		ExtensionPath:  extPath,
		DriverPath:     driverPath,
		NodeBinary:     nodePath,
	}
}

// Run executes steps in order against the unmodified rendered
// `evertrace_pi_extension.ts` using real Node.js.
func (r *PiExtensionRunner) Run(t testing.TB, ctxSpec PiContextSpec, steps []PiEventStep) PiExtensionRunResult {
	t.Helper()
	res, err := r.RunErr(context.Background(), ctxSpec, steps)
	if err != nil {
		t.Fatalf("testkit.PiExtensionRunner.Run: %v\nstdout=%s\nstderr=%s", err, res.Stdout, res.Stderr)
	}
	return res
}

// RunErr executes steps in order under real Node.js and returns any error without failing t.
func (r *PiExtensionRunner) RunErr(ctx context.Context, ctxSpec PiContextSpec, steps []PiEventStep) (PiExtensionRunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	specPayload := struct {
		ExtensionPath string        `json:"extension_path"`
		Cwd           string        `json:"cwd"`
		SessionID     string        `json:"session_id"`
		SessionFile   string        `json:"session_file"`
		ModelProvider string        `json:"model_provider"`
		ModelID       string        `json:"model_id"`
		Steps         []PiEventStep `json:"steps"`
	}{
		ExtensionPath: r.ExtensionPath,
		Cwd:           ctxSpec.Cwd,
		SessionID:     ctxSpec.SessionID,
		SessionFile:   ctxSpec.SessionFile,
		ModelProvider: ctxSpec.ModelProvider,
		ModelID:       ctxSpec.ModelID,
		Steps:         steps,
	}
	specJSON, err := json.Marshal(specPayload)
	if err != nil {
		return PiExtensionRunResult{}, fmt.Errorf("marshal pi runner spec: %w", err)
	}

	cmd := exec.CommandContext(ctx, r.NodeBinary, r.DriverPath)
	cmd.Stdin = bytes.NewReader(specJSON)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	procUmaskMu.RLock()
	runErr := cmd.Start()
	procUmaskMu.RUnlock()
	if runErr == nil {
		runErr = cmd.Wait()
	}
	res := PiExtensionRunResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if runErr != nil {
		return res, fmt.Errorf("node driver failed: %w", runErr)
	}

	var decoded struct {
		Steps []PiStepOutcome `json:"steps"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &decoded); err != nil {
		return res, fmt.Errorf("parse node driver stdout: %w", err)
	}
	res.Steps = decoded.Steps
	return res, nil
}

// RunToolCall is a convenience helper that dispatches a single Pi `tool_call`
// event through the unmodified `evertrace_pi_extension.ts` under real Node.js.
func (r *PiExtensionRunner) RunToolCall(
	t testing.TB,
	ctxSpec PiContextSpec,
	toolName string,
	toolCallID string,
	input map[string]any,
) PiToolCallResult {
	t.Helper()
	if input == nil {
		input = map[string]any{}
	}
	runRes := r.Run(t, ctxSpec, []PiEventStep{
		{
			Event: "tool_call",
			Payload: map[string]any{
				"toolName":   toolName,
				"toolCallId": toolCallID,
				"input":      input,
			},
		},
	})
	if len(runRes.Steps) != 1 {
		t.Fatalf("testkit.RunToolCall: expected 1 step outcome, got %d", len(runRes.Steps))
	}
	step := runRes.Steps[0]
	out := PiToolCallResult{
		RawResult: step.Result,
		Stderr:    runRes.Stderr,
	}
	if len(step.Result) > 0 && string(step.Result) != "null" {
		var decision struct {
			Block  bool   `json:"block"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(step.Result, &decision); err != nil {
			t.Fatalf("testkit.RunToolCall: decode result %s: %v", string(step.Result), err)
		}
		out.Blocked = decision.Block
		out.Reason = decision.Reason
	}
	if len(step.MutatedInput) > 0 && string(step.MutatedInput) != "null" {
		var mutated map[string]any
		if err := json.Unmarshal(step.MutatedInput, &mutated); err == nil {
			out.MutatedInput = mutated
		}
	}
	return out
}

const nodePiDriverScript = `
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";

process.umask(0o077);

const rawSpec = readFileSync(0, "utf8");
const spec = JSON.parse(rawSpec);

const mod = await import(pathToFileURL(spec.extension_path).href);
const ext = mod.default;
if (typeof ext !== "function") {
  throw new Error("evertrace_pi_extension.ts did not export a default function");
}

const handlers = new Map();
ext({
  on(eventName, fn) {
    if (!handlers.has(eventName)) handlers.set(eventName, []);
    handlers.get(eventName).push(fn);
  },
});

const ctx = {
  cwd: spec.cwd || process.cwd(),
  model: spec.model_id ? { provider: spec.model_provider || undefined, id: spec.model_id } : undefined,
  sessionManager: {
    getSessionId: () => spec.session_id || "",
    getSessionFile: () => (spec.session_file ? spec.session_file : undefined),
  },
};

const results = [];
for (const step of spec.steps || []) {
  if (step.event === "create_file") {
    mkdirSync(dirname(step.file_path), { recursive: true });
    writeFileSync(step.file_path, step.file_content ?? "", { mode: 0o600 });
    results.push({ event: step.event, result: null });
    continue;
  }
  const fns = handlers.get(step.event) || [];
  const payload = step.payload ? structuredClone(step.payload) : {};
  let lastResult = null;
  for (const fn of fns) {
    const ret = await fn(payload, ctx);
    if (ret !== undefined) {
      lastResult = ret;
    }
  }
  const item = { event: step.event, result: lastResult ?? null };
  if (step.event === "tool_call" && payload && typeof payload.input === "object" && payload.input !== null) {
    item.mutated_input = payload.input;
  }
  results.push(item);
}

process.stdout.write(JSON.stringify({ steps: results }));
`
