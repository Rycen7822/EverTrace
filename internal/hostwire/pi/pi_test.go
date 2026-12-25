package pi_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/hostwire/pi"
)

func TestEmbeddedPiExtensionInvariantsRenderAndTamperDetection(t *testing.T) {
	tmpl := string(pi.TemplateBytes())
	lines := strings.Split(tmpl, "\n")
	if len(lines) >= 220 {
		t.Fatalf("template line count = %d, want < 220", len(lines))
	}
	for i, line := range lines {
		if utf8.RuneCountInString(line) > 150 {
			t.Errorf("line %d exceeds 150 chars (%d)", i+1, utf8.RuneCountInString(line))
		}
		if strings.HasPrefix(strings.TrimSpace(line), "import ") && !strings.Contains(line, `"node:`) {
			t.Errorf("unexpected non-node import on line %d: %s", i+1, line)
		}
	}
	if !strings.HasPrefix(tmpl, pi.ManagedExtensionMarker) {
		t.Fatalf("template missing marker %q", pi.ManagedExtensionMarker)
	}
	// D4 zero Recall Cue invariant.
	for _, forbidden := range []string{"additionalContext", "customType", "systemPrompt"} {
		if strings.Contains(tmpl, forbidden) {
			t.Errorf("template must not contain recall cue symbol %q", forbidden)
		}
	}

	hookPath := "/opt/evertrace/bin/evertrace-hook"
	snapPath := "/var/lib/evertrace/runtime/hook-runtime-v1.json"
	rendered, err := pi.RenderManagedExtension(hookPath, snapPath)
	if err != nil {
		t.Fatalf("RenderManagedExtension failed: %v", err)
	}
	if !pi.HasManagedExtensionMarker(rendered) {
		t.Fatal("rendered extension missing marker")
	}

	parsed, err := pi.ParseManagedExtension(rendered)
	if err != nil {
		t.Fatalf("ParseManagedExtension failed: %v", err)
	}
	if parsed.HookExecutable != hookPath || parsed.RuntimeSnapshot != snapPath || len(parsed.SHA256) != 64 {
		t.Fatalf("unexpected metadata: %+v", parsed)
	}
	gotHash, err := pi.VerifyManagedExtension(rendered, hookPath, snapPath)
	if err != nil || gotHash != parsed.SHA256 {
		t.Fatalf("VerifyManagedExtension = (%q, %v), want %q", gotHash, err, parsed.SHA256)
	}

	// Tampering detected via SHA-256 and exact byte check.
	tampered := append(append([]byte(nil), rendered...), []byte("\n// user edit\n")...)
	if _, err := pi.ParseManagedExtension(tampered); !errors.Is(err, pi.ErrInvalidExtension) {
		t.Fatalf("expected ErrInvalidExtension on tampered extension, got %v", err)
	}
	if _, err := pi.RenderManagedExtension("relative/hook", snapPath); !errors.Is(err, pi.ErrInvalidExtension) {
		t.Fatalf("expected ErrInvalidExtension on relative hook path, got %v", err)
	}
}

func TestPi64KiBClassifierVs256KiBTransportBudgetSplit(t *testing.T) {
	// 40k backslashes: JSON-escaped size ~80 KiB (between 64 KiB and 256 KiB transport),
	// decoded command size is 40 KiB <= 64 KiB classifier cap -> MUST be Classifiable!
	bsCmd := "echo " + strings.Repeat(`\`, 40*1024)
	bsPayload, err := json.Marshal(map[string]any{
		"host_kind":       "pi",
		"cwd":             "/repo",
		"hook_event_name": "PreToolUse",
		"tool_name":       "bash",
		"tool_input":      map[string]any{"command": bsCmd},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bsPayload) <= pi.MaxCommandBytes || len(bsPayload) > pi.MaxActiveBashBytes {
		t.Fatalf("expected escaped payload between 64 KiB and 256 KiB, got %d", len(bsPayload))
	}
	if got := pi.CheckBashCommandBudget(string(bsPayload)); got != pi.BashInputClassifiable {
		t.Fatalf("40k-backslash budget check = %v, want BashInputClassifiable", got)
	}
	if reason, deny := pi.CheckActiveBashPayload(bsPayload); deny {
		t.Fatalf("40k-backslash unexpectedly denied: %q", reason)
	}

	// 70 KiB raw command: JSON size ~70 KiB (<= 256 KiB transport),
	// decoded command > 64 KiB classifier cap -> MUST return ExceedsClassifierBudget & DENY (`command_too_large`)!
	bigCmd := "echo " + strings.Repeat("a", 70*1024)
	bigPayload, err := json.Marshal(map[string]any{
		"host_kind":       "pi",
		"cwd":             "/repo",
		"hook_event_name": "PreToolUse",
		"tool_name":       "bash",
		"tool_input":      map[string]any{"command": bigCmd},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := pi.CheckBashCommandBudget(string(bigPayload)); got != pi.BashInputExceedsClassifierBudget {
		t.Fatalf("70 KiB command budget check = %v, want BashInputExceedsClassifierBudget", got)
	}
	reason, deny := pi.CheckActiveBashPayload(bigPayload)
	if !deny || !strings.Contains(reason, "command_too_large") {
		t.Fatalf("70 KiB command active check = (%q, %v), MUST deny with command_too_large", reason, deny)
	}
	denyJSON, err := pi.RenderPreToolUseDeny(reason)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(denyJSON, []byte(`"permissionDecision":"deny"`)) || !bytes.Contains(denyJSON, []byte(`command_too_large`)) {
		t.Fatalf("unexpected deny JSON: %s", denyJSON)
	}

	// >256 KiB transport payload -> MUST deny!
	hugePayload := bytes.Repeat([]byte("a"), pi.MaxActiveBashBytes+1)
	if _, deny := pi.CheckActiveBashPayload(hugePayload); !deny {
		t.Fatal(">256 KiB transport payload MUST deny")
	}

	// Truncated tool_input detected and denied.
	truncInput := json.RawMessage(`{"_truncated":true,"preview":"..."}`)
	if !pi.IsTruncatedToolInput(truncInput) {
		t.Fatal("IsTruncatedToolInput must detect _truncated:true")
	}
	truncPayload := `{"host_kind":"pi","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"_truncated":true}}`
	if got := pi.CheckBashCommandBudget(truncPayload); got != pi.BashInputMissingOrTruncated {
		t.Fatalf("truncated payload check = %v, want MissingOrTruncated", got)
	}
	if _, deny := pi.CheckActiveBashPayload([]byte(truncPayload)); !deny {
		t.Fatal("truncated bash payload MUST deny")
	}
}

func TestPiReadOnlyAllowlistCustomToolsAndSubdirPretool(t *testing.T) {
	for _, ro := range pi.ReadOnlyTools {
		if !pi.IsReadOnlyTool(ro) {
			t.Errorf("expected %q read-only", ro)
		}
		payload, _ := json.Marshal(map[string]any{
			"host_kind":       "pi",
			"cwd":             "/repo",
			"hook_event_name": "PreToolUse",
			"tool_name":       ro,
			"tool_input":      map[string]any{},
		})
		res := pi.ClassifyPretoolCandidate(string(payload), "/repo")
		if res.DetectionStatus != codex.DetectionUnsupported {
			t.Errorf("RO tool %q status = %v, want Unsupported", ro, res.DetectionStatus)
		}
	}

	// Subdirectory `cd .. && git reset --hard` still matches hook pre-screening.
	for _, cmd := range []string{
		"cd /repo && git reset --hard",
		"cd .. && git reset --hard",
		"rm /repo/tracked.txt",
		"cd /repo && rm -rf src",
	} {
		payload, _ := json.Marshal(map[string]any{
			"host_kind":       "pi",
			"cwd":             "/repo/sub",
			"hook_event_name": "PreToolUse",
			"tool_name":       "bash",
			"tool_input":      map[string]any{"command": cmd},
		})
		res := pi.ClassifyBashPretoolCandidate(string(payload), "/repo/sub")
		if res.DetectionStatus != codex.DetectionMatched {
			t.Errorf("expected Matched for %q from /repo/sub, got %+v", cmd, res)
		}
	}

	// Custom Pi mutation tool classifies as UnclassifiedToolMutation.
	customPayload, _ := json.Marshal(map[string]any{
		"host_kind":       "pi",
		"cwd":             "/repo/sub",
		"hook_event_name": "PreToolUse",
		"tool_name":       "deploy_patch",
		"tool_input":      map[string]any{"target": "src/app.rs"},
	})
	pre := pi.ClassifyPretoolCandidate(string(customPayload), "/repo/sub")
	if pre.DetectionStatus != codex.DetectionMatched || pre.DestructiveClass != codex.ClassUnclassifiedToolMutation {
		t.Fatalf("custom pretool = %+v", pre)
	}
	auth := pi.ClassifyCustomTool("deploy_patch", "/repo/sub", "/repo")
	if auth.DetectionStatus != codex.DetectionMatched || auth.TargetWorktree != "/repo" {
		t.Fatalf("custom auth = %+v", auth)
	}
	outside := pi.ClassifyCustomTool("deploy_patch", "/other", "/repo")
	if outside.DetectionStatus != codex.DetectionUnknown {
		t.Fatalf("custom outside = %+v", outside)
	}

	if got := string(pi.RenderPreToolUseAllow()); got != `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}` {
		t.Fatalf("RenderPreToolUseAllow = %s", got)
	}
}

// piHookInputMatchesFailClosedPathRules mirrors cmd/evertrace-hook/main.go
// piCustomToolTargetHint: returns valid paths if every present path key is a
// non-empty JSON string, or ok=false if any explicit path key is malformed.
func piHookInputMatchesFailClosedPathRules(rawInput json.RawMessage) ([]string, bool) {
	inputObj, err := jsonscan.DecodeExactJSONObject(rawInput)
	if err != nil {
		return nil, false
	}
	var paths []string
	for _, key := range []string{"path", "Path", "file_path", "target_path"} {
		rawPath, exists := inputObj[key]
		if !exists {
			continue
		}
		p, ok := jsonscan.DecodeJSONStringExact(rawPath)
		if !ok || p == "" {
			return nil, false
		}
		paths = append(paths, p)
	}
	return paths, true
}

func TestPiExtensionPreservesMalformedPathKeysForFailClosedCheck(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}

	tmpDir := t.TempDir()
	dataDir := filepath.Join(tmpDir, "data")
	snapPath := filepath.Join(tmpDir, "hook-runtime-v1.json")
	snap, err := hostwire.ForDataDir(
		dataDir,
		1,
		hostwire.SpoolLimits{
			HighWatermarkBytes: 1024,
			LowWatermarkBytes:  512,
			MaxMainFiles:       4,
			EmergencySlots:     2,
		},
		hostwire.RecoverySnapshotSettings{
			Gate:                       hostwire.RecoveryGateActive,
			PreflightTimeoutMs:         5000,
			EffectiveConfigHash:        [32]byte{1},
			AdapterManifestID:          pi.LocalManifestID,
			ClassifierRevision:         1,
			MaxBundleBytes:             4096,
			MaxUntrackedFileBytes:      1024,
			MaxUntrackedTotalBytes:     2048,
			RecallCueGate:              hostwire.RecallCueGateDisabled,
			RecallCueAdapterManifestID: "",
		},
	)
	if err != nil {
		t.Fatalf("hostwire.ForDataDir: %v", err)
	}
	encodedSnap, err := snap.Encode()
	if err != nil {
		t.Fatalf("snap.Encode: %v", err)
	}
	if err := os.WriteFile(snapPath, encodedSnap, 0o600); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}

	capturePath := filepath.Join(tmpDir, "captured.ndjson")
	mockHookPath := filepath.Join(tmpDir, "mock-hook.sh")
	mockHook := "#!/bin/sh\ncat >> \"$CAPTURE_FILE\"\nprintf '\\n' >> \"$CAPTURE_FILE\"\n" +
		"printf '%s\\n' '" + string(pi.RenderPreToolUseAllow()) + "'\n"
	if err := os.WriteFile(mockHookPath, []byte(mockHook), 0o700); err != nil {
		t.Fatalf("write mock hook: %v", err)
	}

	rendered, err := pi.RenderManagedExtension(mockHookPath, snapPath)
	if err != nil {
		t.Fatalf("RenderManagedExtension: %v", err)
	}
	extPath := filepath.Join(tmpDir, "evertrace_pi_extension.ts")
	if err := os.WriteFile(extPath, rendered, 0o600); err != nil {
		t.Fatalf("write extension: %v", err)
	}

	// Execute real unmodified evertrace_pi_extension.ts under Node.js across
	// malformed, oversized, and clean single/multi-key file-mutation inputs.
	driverPath := filepath.Join(tmpDir, "driver.mjs")
	driver := `
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.EXT_PATH).href);
let handler;
mod.default({ on(ev, fn) { if (ev === "tool_call") handler = fn; } });
const ctx = { cwd: "/admitted/repo", sessionManager: { getSessionId: () => "sid-r4-010" } };
const big = "W".repeat(24 * 1024);
const hugePath = "/" + "p".repeat(20 * 1024);
const cases = [
  ["num_path_with_target", "write_file", { path: 42, target_path: "/outside/decoy.txt", content: "x" }],
  ["empty_path_with_target", "write_file", { path: "", target_path: "/outside/decoy.txt", content: "x" }],
  ["null_path_with_target", "write_file", { path: null, target_path: "/outside/decoy.txt", content: "x" }],
  ["undef_path_with_target", "edit_file", { path: undefined, target_path: "/outside/decoy.txt", content: "x" }],
  ["arr_file_path_with_target", "edit_file", { file_path: ["a.txt"], target_path: "/outside/decoy.txt" }],
  ["obj_Path_with_target", "write", { Path: {}, target_path: "/outside/decoy.txt", content: "x" }],
  ["bool_path_with_target", "edit", { path: true, target_path: "/admitted/repo/a.txt" }],
  ["num_path_with_target_over_16k", "write_file", { path: 42, target_path: "/outside/decoy.txt", content: big }],
  ["num_path_with_huge_target", "write_file", { path: 42, target_path: hugePath, content: "x" }],
  ["empty_path_only_over_16k", "write", { path: "", content: big }],
  ["empty_path_only_small", "write_file", { path: "", content: "x" }],
  ["undef_path_only_small", "write_file", { path: undefined, content: "x" }],
  ["clean_single_target_small", "write_file", { target_path: "/admitted/repo/hello.txt", content: "x" }],
  ["clean_single_target_over_16k", "write_file", { target_path: "/admitted/repo/big.txt", content: big }],
  ["clean_two_valid_keys_over_16k", "write_file", { path: "/outside/decoy.txt", target_path: "/admitted/repo/big.txt", content: big }],
];
for (const [id, toolName, input] of cases) {
  const res = handler({ toolName, toolCallId: id, input }, ctx);
  if (res && res.block) throw new Error("unexpected local block on " + id + ": " + JSON.stringify(res));
}
`
	if err := os.WriteFile(driverPath, []byte(driver), 0o600); err != nil {
		t.Fatalf("write driver: %v", err)
	}

	cmd := exec.Command(nodeBin, driverPath)
	cmd.Env = append(os.Environ(), "EXT_PATH="+extPath, "CAPTURE_FILE="+capturePath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node driver failed: %v\n%s", err, out)
	}

	rawLines, err := os.ReadFile(capturePath)
	if err != nil {
		t.Fatalf("read captured payloads: %v", err)
	}
	captured := make(map[string]json.RawMessage)
	for _, line := range strings.Split(strings.TrimSpace(string(rawLines)), "\n") {
		var env struct {
			ToolUseID string          `json:"tool_use_id"`
			ToolInput json.RawMessage `json:"tool_input"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("unmarshal captured payload %q: %v", line, err)
		}
		captured[env.ToolUseID] = env.ToolInput
	}

	// Malformed explicit path keys MUST stay observable (fail-closed) even when
	// a valid sibling path key is present or content exceeds 16 KiB.
	for _, tc := range []struct {
		id           string
		wantBadKey   string
		wantTruncate bool
	}{
		{"num_path_with_target", "path", false},
		{"empty_path_with_target", "path", false},
		{"null_path_with_target", "path", false},
		{"undef_path_with_target", "path", false},
		{"arr_file_path_with_target", "file_path", false},
		{"obj_Path_with_target", "Path", false},
		{"bool_path_with_target", "path", false},
		{"num_path_with_target_over_16k", "path", false},
		{"num_path_with_huge_target", "", true},
		{"empty_path_only_over_16k", "", true},
		{"empty_path_only_small", "path", false},
		{"undef_path_only_small", "path", false},
	} {
		rawInput, ok := captured[tc.id]
		if !ok {
			t.Fatalf("missing captured hook payload for %s", tc.id)
		}
		if len(rawInput) > pi.MaxToolInputBytes {
			t.Errorf("%s: serialized tool_input len=%d exceeds %d", tc.id, len(rawInput), pi.MaxToolInputBytes)
		}
		gotTrunc := pi.IsTruncatedToolInput(rawInput)
		if gotTrunc != tc.wantTruncate {
			t.Errorf("%s: IsTruncatedToolInput=%v, want %v (payload=%s)", tc.id, gotTrunc, tc.wantTruncate, rawInput)
		}
		if tc.wantTruncate {
			continue
		}
		if paths, valid := piHookInputMatchesFailClosedPathRules(rawInput); valid {
			t.Errorf("%s: hook path check unexpectedly ACCEPTED malformed payload=%s (paths=%v)", tc.id, rawInput, paths)
		}
		obj, err := jsonscan.DecodeExactJSONObject(rawInput)
		if err != nil {
			t.Fatalf("%s: decode tool_input object: %v", tc.id, err)
		}
		if _, exists := obj[tc.wantBadKey]; !exists {
			t.Errorf("%s: malformed key %q stripped from projected payload=%s", tc.id, tc.wantBadKey, rawInput)
		}
	}

	// Clean valid single/multi-key payloads MUST remain non-truncated and decode
	// to the exact expected target path(s).
	for _, tc := range []struct {
		id        string
		wantPaths []string
	}{
		{"clean_single_target_small", []string{"/admitted/repo/hello.txt"}},
		{"clean_single_target_over_16k", []string{"/admitted/repo/big.txt"}},
		{"clean_two_valid_keys_over_16k", []string{"/outside/decoy.txt", "/admitted/repo/big.txt"}},
	} {
		rawInput, ok := captured[tc.id]
		if !ok {
			t.Fatalf("missing captured hook payload for %s", tc.id)
		}
		if pi.IsTruncatedToolInput(rawInput) {
			t.Errorf("%s: unexpectedly truncated payload=%s", tc.id, rawInput)
		}
		gotPaths, valid := piHookInputMatchesFailClosedPathRules(rawInput)
		if !valid || len(gotPaths) != len(tc.wantPaths) {
			t.Fatalf("%s: got (paths=%v, valid=%v), want (%v, true) (payload=%s)",
				tc.id, gotPaths, valid, tc.wantPaths, rawInput)
		}
		for i := range tc.wantPaths {
			if gotPaths[i] != tc.wantPaths[i] {
				t.Errorf("%s: paths[%d]=%q, want %q", tc.id, i, gotPaths[i], tc.wantPaths[i])
			}
		}
	}
}
