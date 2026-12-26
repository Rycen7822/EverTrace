package pi_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/edge/wire/pi"
)

func TestEmbeddedPiExtensionInvariantsRenderAndTamperDetection(t *testing.T) {
	tmpl := string(pi.TemplateBytes())
	lines := strings.Split(tmpl, "\n")
	if len(lines) >= 160 {
		t.Fatalf("template line count = %d, want < 160", len(lines))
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
	for _, forbidden := range []string{"additionalContext", "customType", "systemPrompt", "ETRUN001", "readRecoveryPolicy"} {
		if strings.Contains(tmpl, forbidden) {
			t.Errorf("template must not contain symbol %q", forbidden)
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

	tampered := append(append([]byte(nil), rendered...), []byte("\n// user edit\n")...)
	if _, err := pi.ParseManagedExtension(tampered); !errors.Is(err, pi.ErrInvalidExtension) {
		t.Fatalf("expected ErrInvalidExtension on tampered extension, got %v", err)
	}
	if _, err := pi.RenderManagedExtension("relative/hook", snapPath); !errors.Is(err, pi.ErrInvalidExtension) {
		t.Fatalf("expected ErrInvalidExtension on relative hook path, got %v", err)
	}
}

func TestPiReadOnlyAllowlistAndDenyRender(t *testing.T) {
	for _, ro := range pi.ReadOnlyTools {
		if !pi.IsReadOnlyTool(ro) {
			t.Errorf("expected %q read-only", ro)
		}
	}
	if pi.IsReadOnlyTool("bash") {
		t.Fatal("bash must not be read-only")
	}
	denyJSON, err := pi.RenderPreToolUseDeny("oversized_mcp")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(denyJSON, []byte(`"permissionDecision":"deny"`)) || !bytes.Contains(denyJSON, []byte(`oversized_mcp`)) {
		t.Fatalf("unexpected deny JSON: %s", denyJSON)
	}
}
