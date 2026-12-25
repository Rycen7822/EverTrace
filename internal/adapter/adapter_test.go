package adapter

import (
	"context"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

// stubAdapter verifies at compile time that all 6 Wave-0 frozen interfaces are
// coherent, non-conflicting, and decoupled from internal/repo and SQLite.
type stubAdapter struct{ kind HostKind }

func (s stubAdapter) Kind() HostKind             { return s.kind }
func (s stubAdapter) SourceFormat() string       { return "stub_v1" }
func (s stubAdapter) LayoutRevision() string     { return "stub_layout_v1" }
func (s stubAdapter) AllowCorruptLineGaps() bool { return false }
func (s stubAdapter) OversizedRecordCap() int64  { return 0 }
func (s stubAdapter) TailScanCap() int64         { return 0 }
func (s stubAdapter) DefaultStopOutput() []byte  { return nil }
func (s stubAdapter) IsReadOnlyTool(string) bool { return false }
func (s stubAdapter) ExtractEntryID([]byte) (string, bool) {
	return "", false
}
func (s stubAdapter) CanonicalizeTranscript(absPath string) (TranscriptLocator, error) {
	return TranscriptLocator{RelPath: absPath, WitnessRelPath: absPath}, nil
}
func (s stubAdapter) WalkPage(*security.ConfinedRoot, string, string, int, WalkBudget) (WalkPageResult, error) {
	return WalkPageResult{Exhausted: true}, nil
}
func (s stubAdapter) ReadHeader(*security.ConfinedRoot, string, string, security.FileIdentity) (SessionCandidate, error) {
	return SessionCandidate{}, nil
}
func (s stubAdapter) EnrichBatch(context.Context, string, []SessionCandidate) {}
func (s stubAdapter) ClassifyRecord([]byte) (ClassifiedRecord, error) {
	return ClassifiedRecord{Role: model.ObservationRoleMessage, SourceRole: model.SourceRoleUser}, nil
}
func (s stubAdapter) SanitizeForSurface(protected []byte, _ int) ([]byte, bool) {
	return protected, false
}
func (s stubAdapter) ParseHookPayload(raw []byte, oversized bool) (HookEnvelope, bool, error) {
	return HookEnvelope{HostKind: s.kind, Oversized: oversized, RawPayload: raw}, true, nil
}
func (s stubAdapter) ClassifyToolMutation(string, []byte, string, string, []string, []string) (RecoveryAssessment, error) {
	return RecoveryAssessment{DetectionStatus: "unsupported"}, nil
}
func (s stubAdapter) ProbeHost(context.Context, string, string) (HostProbe, error) {
	return HostProbe{HostKind: s.kind}, nil
}
func (s stubAdapter) VerifyWiring(string, string, string) (WiringTargets, error) {
	return WiringTargets{HostKind: s.kind, Verified: true}, nil
}
func (s stubAdapter) HasRemovableManagedWiring(string, string, string) bool { return false }
func (s stubAdapter) PlanInstall(ManagedInstallPaths, bool) (*InstallPlan, error) {
	return &InstallPlan{HostKind: s.kind}, nil
}
func (s stubAdapter) ReadTrust(context.Context, TrustRoots) (model.TrustEvidence, error) {
	return model.TrustEvidence{State: model.TrustTrusted, HostKind: string(s.kind)}, nil
}
func (s stubAdapter) PlanInventory(context.Context, InventoryPlanReq, *PlanBudget) (FiniteAssetPlan, error) {
	return FiniteAssetPlan{HostKind: s.kind, SelectionsObserved: true}, nil
}

func TestHostKindAndAdapterContracts(t *testing.T) {
	var (
		s                       = stubAdapter{kind: HostCodex}
		_ HostAdapter           = s
		_ SessionAdapter        = s
		_ HookAdapter           = s
		_ RecoveryAdapter       = s
		_ InstallAdapter        = s
		_ TrustInventoryAdapter = s
	)

	cases := []struct {
		kind  HostKind
		regID string
		label string
	}{
		{HostCodex, "codex_installed", "Codex"},
		{HostPi, "pi_installed", "Pi"},
		{HostAgy, "agy_installed", "Antigravity"},
	}
	for _, tc := range cases {
		if !tc.kind.Valid() {
			t.Fatalf("expected %q to be valid", tc.kind)
		}
		if tc.kind.RegisteredHostID() != tc.regID || tc.kind.Label() != tc.label {
			t.Fatalf("host %q: got (%q, %q), want (%q, %q)",
				tc.kind, tc.kind.RegisteredHostID(), tc.kind.Label(), tc.regID, tc.label)
		}
	}
	if HostKind("unknown").Valid() {
		t.Fatal("unknown host kind must be invalid")
	}

	ev, err := s.ReadTrust(context.Background(), TrustRoots{WorkspacePath: "/tmp/repo"})
	if err != nil || ev.Validate() != nil || ev.State != model.TrustTrusted {
		t.Fatalf("unexpected trust evidence: %+v err=%v", ev, err)
	}
}
