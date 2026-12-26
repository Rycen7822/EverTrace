package codex

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/adapter"
)

func loadHostProbeFixture(t *testing.T, name string) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "..", "fixtures", "codex", "host_probe", name+".json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read fixture %s: %v", p, err)
	}
	return b
}

func TestHostProbeFixturesEmptyAndComplete(t *testing.T) {
	t.Parallel()

	// 1. fixtures/codex/host_probe/empty.json
	emptyBytes := loadHostProbeFixture(t, "empty")
	emptyReport, err := EvaluateHostProbeFixture(emptyBytes)
	if err != nil {
		t.Fatalf("EvaluateHostProbeFixture(empty) failed: %v", err)
	}
	if emptyReport.Hook.Activation != HookActivationMissing || emptyReport.Hook.Diagnostic != nil {
		t.Fatalf("empty hook: got %+v", emptyReport.Hook)
	}
	if emptyReport.MCP.Binding != McpBindingUnavailable || emptyReport.MCP.Mechanism != McpMechanismNone {
		t.Fatalf("empty mcp: got %+v", emptyReport.MCP)
	}
	if emptyReport.Manifest.CaptureGuarantee != "opaque" ||
		emptyReport.Manifest.SubagentTrace != "unavailable" ||
		len(emptyReport.Manifest.Observable) != 0 ||
		len(emptyReport.Manifest.ProjectPolicySurfaces) != 0 {
		t.Fatalf("unexpected empty manifest: %+v", emptyReport.Manifest)
	}
	for _, rcpt := range []GateReceipt{
		emptyReport.Capture,
		emptyReport.Recovery,
		emptyReport.ActiveSearchDue,
		emptyReport.StrongNormalization,
		emptyReport.ProjectPolicy,
	} {
		if rcpt.Result != GateDisabled || rcpt.Reason != ReasonMissingEvidence || len(rcpt.ProtectedDigest) != 64 {
			t.Fatalf("empty gate %s: got result=%s reason=%s digestLen=%d",
				rcpt.GateKind, rcpt.Result, rcpt.Reason, len(rcpt.ProtectedDigest))
		}
	}

	// 2. fixtures/codex/host_probe/complete.json as raw synthetic_fixture:
	// synthetic_fixture enables 4 gates while keeping strong_normalization disabled!
	completeBytes := loadHostProbeFixture(t, "complete")
	rawComplete, err := EvaluateHostProbeFixture(completeBytes)
	if err != nil {
		t.Fatalf("EvaluateHostProbeFixture(complete) failed: %v", err)
	}
	if rawComplete.Hook.Activation != HookActivationActive {
		t.Fatalf("complete hook activation: got %s, want active", rawComplete.Hook.Activation)
	}
	if rawComplete.MCP.Binding != McpBindingExact || rawComplete.MCP.Mechanism != McpMechanismHookStamped {
		t.Fatalf("complete mcp: got %+v", rawComplete.MCP)
	}
	if rawComplete.Manifest.CaptureGuarantee != "full" || rawComplete.Manifest.SubagentTrace != "full" {
		t.Fatalf("complete manifest: got %+v", rawComplete.Manifest)
	}
	for _, rcpt := range []GateReceipt{
		rawComplete.Capture,
		rawComplete.Recovery,
		rawComplete.ActiveSearchDue,
		rawComplete.ProjectPolicy,
	} {
		if rcpt.Result != GateEnabled || rcpt.Reason != ReasonRequirementsSatisfied {
			t.Fatalf("complete gate %s: got (%s, %s)", rcpt.GateKind, rcpt.Result, rcpt.Reason)
		}
	}
	if rawComplete.StrongNormalization.Result != GateDisabled ||
		rawComplete.StrongNormalization.Reason != ReasonEvidenceIntegrityFailed {
		t.Fatalf("synthetic fixture must not activate strong_normalization: got (%s, %s)",
			rawComplete.StrongNormalization.Result, rawComplete.StrongNormalization.Reason)
	}

	// 3. Promoted to observed_host_canary with qualified normalization fields & canaries:
	// ALL 5 independent gates enable deterministically!
	fx, err := ParseHostProbeFixture(completeBytes)
	if err != nil {
		t.Fatalf("ParseHostProbeFixture(complete) failed: %v", err)
	}
	fx.Context.EvidenceSource = ProbeEvidenceObservedCanar
	for i := range fx.Evidence.Normalization.Observations {
		fx.Evidence.Normalization.Observations[i].OccurrenceSchemaVersion = 1
		fx.Evidence.Normalization.Observations[i].HostInstanceID = "host-a"
	}
	fx.Evidence.Normalization.Canaries = NormalizationCanaryEvidence{
		ForkIsolated:                   true,
		ResumeIsolated:                 true,
		RetryOrdinalIsolated:           true,
		ReplayDeduplicated:             true,
		NonidentitySimilarityNotMerged: true,
		MissingFieldRejected:           true,
		FieldConflictRejected:          true,
	}
	first, err := EvaluateHostProbe(&fx.Context, &fx.Evidence)
	if err != nil {
		t.Fatalf("EvaluateHostProbe(canary complete) failed: %v", err)
	}
	second, err := EvaluateHostProbe(&fx.Context, &fx.Evidence)
	if err != nil {
		t.Fatalf("EvaluateHostProbe second pass failed: %v", err)
	}
	b1, _ := json.Marshal(first)
	b2, _ := json.Marshal(second)
	if string(b1) != string(b2) {
		t.Fatal("EvaluateHostProbe is not deterministic")
	}
	for _, rcpt := range []GateReceipt{
		first.Capture,
		first.Recovery,
		first.ActiveSearchDue,
		first.StrongNormalization,
		first.ProjectPolicy,
	} {
		if rcpt.Result != GateEnabled || rcpt.Reason != ReasonRequirementsSatisfied {
			t.Fatalf("qualified canary gate %s: got (%s, %s)", rcpt.GateKind, rcpt.Result, rcpt.Reason)
		}
	}
	if first.Manifest.AdapterManifestID == first.Manifest.AdapterVersion || len(first.Manifest.AdapterManifestID) != 64 {
		t.Fatalf("manifest revision must be content-bound SHA-256: %+v", first.Manifest.AdapterManifestID)
	}

	// Manifest content-bound digest tamper detection & relation validation.
	tampered := first.Manifest
	tampered.HostVersionRange += "-tampered"
	if err := tampered.Validate(); err != ErrProbeManifestDigest {
		t.Fatalf("expected ErrProbeManifestDigest, got %v", err)
	}
	badRel := first.Manifest
	badRel.Observable = append(append([]ObservableCapability(nil), badRel.Observable...), CapRawHiddenReasoning)
	if err := badRel.Validate(); err != ErrProbeInvalidManifest {
		t.Fatalf("expected ErrProbeInvalidManifest for raw_hidden_reasoning, got %v", err)
	}
	badPair := first.Manifest
	badPair.McpSessionBinding = McpBindingCwdOnly
	if err := badPair.Validate(); err != ErrProbeInvalidManifest {
		t.Fatalf("expected ErrProbeInvalidManifest for invalid MCP binding pair, got %v", err)
	}

	// Degraded partial & opaque manifests compile cleanly.
	partialEv := fx.Evidence
	capCopy := *fx.Evidence.Capture
	capCopy.Observed = []ObservableCapability{CapChildToolCall}
	partialEv.Capture = &capCopy
	partialRep, err := EvaluateHostProbe(&fx.Context, &partialEv)
	if err != nil || partialRep.Manifest.CaptureGuarantee != "partial" {
		t.Fatalf("expected partial capture_guarantee, got %+v err=%v", partialRep, err)
	}

	// Unknown field rejection in fixture JSON.
	if _, err := ParseHostProbeFixture([]byte(`{"context":{"adapter_kind":"codex_hook","adapter_revision":"v1","observed_host_version_range":"x","eligible_event_manifest_ref":"e","evidence_source":"no_host_evidence"},"evidence":{},"extra":1}`)); err == nil {
		t.Fatal("expected unknown field in fixture JSON to be rejected")
	}
}

func TestProbeInstallHostLiveCLI(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	codexHome := filepath.Join(dir, "codex_home")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}

	makeFakeCodex := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid `codex_hooks true` + `CODEX_HOME` env propagation.
	good := makeFakeCodex("codex-good", `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.154.0"
elif [ "$1" = "features" ] && [ "$2" = "list" ]; then
  if [ "$CODEX_HOME" != "`+codexHome+`" ]; then exit 2; fi
  echo "plugins      stable  true"
  echo "codex_hooks  beta    true"
fi
`)
	a := New()
	defer a.Close()
	probe, err := a.ProbeHost(context.Background(), good, codexHome)
	if err != nil {
		t.Fatalf("ProbeHost(good) failed: %v", err)
	}
	if probe.HostKind != adapter.HostCodex || probe.Version != "codex-cli 0.154.0" || !probe.HooksSupported || !probe.HooksEnabled {
		t.Fatalf("unexpected probe: %+v", probe)
	}

	// `hooks false` variant.
	disabled := makeFakeCodex("codex-disabled", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 1.2.3-rc.1"; else echo "hooks false"; fi
`)
	probe2, err := a.ProbeHost(context.Background(), disabled, codexHome)
	if err != nil || probe2.HooksEnabled {
		t.Fatalf("expected hooks disabled probe, got %+v err=%v", probe2, err)
	}

	// Ambiguous duplicate hooks lines rejected.
	ambig := makeFakeCodex("codex-ambig", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.154.0"; else printf "hooks true\ncodex_hooks false\n"; fi
`)
	if _, err := a.ProbeHost(context.Background(), ambig, codexHome); err == nil {
		t.Fatal("expected ambiguous hooks feature lines to fail")
	}

	// Invalid CLI version prefix rejected.
	badVer := makeFakeCodex("codex-badver", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "other-cli 1.0.0"; else echo "hooks true"; fi
`)
	if _, err := a.ProbeHost(context.Background(), badVer, codexHome); err == nil {
		t.Fatal("expected bad CLI version prefix to fail")
	}

	// Oversized stdout (> 16 KiB) rejected with ErrInstallResourceExhausted.
	oversized := makeFakeCodex("codex-big", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.154.0"; else head -c 20000 /dev/zero | tr '\0' 'a'; fi
`)
	if _, err := a.ProbeHost(context.Background(), oversized, codexHome); err != adapter.ErrInstallResourceExhausted {
		t.Fatalf("expected ErrInstallResourceExhausted on oversized output, got %v", err)
	}

	// ValidCLIVersion boundary checks.
	if !ValidCLIVersion("codex-cli 0.154.0") || !ValidCLIVersion("codex-cli 1.0.0-rc.1") {
		t.Fatal("expected valid codex-cli versions")
	}
	for _, bad := range []string{"codex-cli", "other 1.0", "codex-cli 1.0\nextra", "codex-cli 1.0\x1b[31m", "codex-cli " + strings.Repeat("1", 120)} {
		if ValidCLIVersion(bad) {
			t.Fatalf("expected ValidCLIVersion(%q) to be false", bad)
		}
	}
}
