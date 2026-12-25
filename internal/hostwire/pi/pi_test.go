package pi_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/internal/hostwire/codex"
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
