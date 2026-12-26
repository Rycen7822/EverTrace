package ipc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

type goldenFixture struct {
	ErrorCodesAll   []string       `json:"error_codes_all"`
	Framing         string         `json:"framing"`
	MaxFrameSize    int            `json:"max_frame_size"`
	ProtocolVersion uint32         `json:"protocol_version"`
	SchemaVersion   int            `json:"schema_version"`
	SourceCommit    string         `json:"source_repo_commit"`
	Vectors         []goldenVector `json:"vectors"`
}

type goldenVector struct {
	Direction    string `json:"direction"`
	EnvelopeType string `json:"envelope_type"`
	FramedHex    string `json:"framed_hex"`
	Name         string `json:"name"`
	PayloadLen   int    `json:"payload_len"`
	RawJSON      string `json:"raw_json"`
	Variant      string `json:"variant"`
}

func TestUDSWireGoldenVectorsByteExact(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "fixtures", "parity", "uds_wire_golden.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var fix goldenFixture
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatalf("parse golden fixture: %v", err)
	}
	if fix.ProtocolVersion != ProtocolVersion || fix.MaxFrameSize != MaxFrameBytes {
		t.Fatalf("protocol constants mismatch: got v=%d max=%d", fix.ProtocolVersion, fix.MaxFrameSize)
	}
	if len(fix.Vectors) != 31 {
		t.Fatalf("expected 31 golden vectors, got %d", len(fix.Vectors))
	}

	// Verify all 13 closed error codes match model.AllErrorCodes exactly.
	if len(fix.ErrorCodesAll) != len(model.AllErrorCodes) {
		t.Fatalf("error code count mismatch: %d vs %d", len(fix.ErrorCodesAll), len(model.AllErrorCodes))
	}
	for i, code := range fix.ErrorCodesAll {
		if string(model.AllErrorCodes[i]) != code {
			t.Fatalf("error code[%d] = %q, want %q", i, model.AllErrorCodes[i], code)
		}
	}

	for _, vec := range fix.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			wantFramed, err := hex.DecodeString(vec.FramedHex)
			if err != nil {
				t.Fatalf("decode framed_hex: %v", err)
			}
			if len(wantFramed) != 4+vec.PayloadLen || len(vec.RawJSON) != vec.PayloadLen {
				t.Fatalf("fixture length mismatch: framed=%d payload_len=%d raw=%d",
					len(wantFramed), vec.PayloadLen, len(vec.RawJSON))
			}

			switch vec.EnvelopeType {
			case "ClientEnvelope":
				var env ClientEnvelope
				if err := DecodeFrame(wantFramed, MaxFrameBytes, &env); err != nil {
					t.Fatalf("DecodeFrame failed: %v", err)
				}
				gotJSON, err := codec.MarshalCanonical(env)
				if err != nil {
					t.Fatalf("MarshalCanonical failed: %v", err)
				}
				if string(gotJSON) != vec.RawJSON {
					t.Fatalf("JSON mismatch:\ngot:  %s\nwant: %s", gotJSON, vec.RawJSON)
				}
				gotFramed, err := EncodeFrame(env, MaxFrameBytes)
				if err != nil {
					t.Fatalf("EncodeFrame failed: %v", err)
				}
				if !bytes.Equal(gotFramed, wantFramed) {
					t.Fatalf("framed bytes mismatch:\ngot:  %x\nwant: %x", gotFramed, wantFramed)
				}
			case "ServerEnvelope":
				var env ServerEnvelope
				if err := DecodeFrame(wantFramed, MaxFrameBytes, &env); err != nil {
					t.Fatalf("DecodeFrame failed: %v", err)
				}
				gotJSON, err := codec.MarshalCanonical(env)
				if err != nil {
					t.Fatalf("MarshalCanonical failed: %v", err)
				}
				if string(gotJSON) != vec.RawJSON {
					t.Fatalf("JSON mismatch:\ngot:  %s\nwant: %s", gotJSON, vec.RawJSON)
				}
				gotFramed, err := EncodeFrame(env, MaxFrameBytes)
				if err != nil {
					t.Fatalf("EncodeFrame failed: %v", err)
				}
				if !bytes.Equal(gotFramed, wantFramed) {
					t.Fatalf("framed bytes mismatch:\ngot:  %x\nwant: %x", gotFramed, wantFramed)
				}
			default:
				t.Fatalf("unexpected envelope_type %q", vec.EnvelopeType)
			}
		})
	}
}

func TestAll17CommandsAnd15ResponsesRoundTrip(t *testing.T) {
	reqID := model.NewRequestID()
	rev1 := model.NewRevisionID()
	rev2 := model.NewRevisionID()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	jobID := model.NewJobID()
	recReqID := model.NewRecoveryCaptureRequestID()
	recBundleID := model.NewRecoveryBundleID()
	recAppID := model.NewRecoveryApplicationID()
	laneID := model.NewExecutionLaneID()
	presentID := model.NewPresentationAttemptID()
	hex64 := strings.Repeat("a", 64)
	cfgPath := "/home/user/.codex/config.toml"
	boundCwd := "/workspace/repo"
	agentID := "agent-1"
	transcriptPath := "/home/user/.codex/sessions/2026/01/01/rollout.jsonl"
	hasParent := false
	pendingHash := [32]byte{1, 2, 3}
	appStatus := RecoveryApplicationApplied
	diagTrue := true
	diagVer := uint64(1)
	diagCount := uint64(5)
	exportPath := "/home/user/.evertrace/exports/out"
	revRef := "rev:1"

	snap := model.RecallCueSnapshot{
		SessionID:             "sess-1",
		ExecutionLaneID:       laneID,
		HostLaneKey:           "lane-key",
		AdapterManifestID:     "codex-v1",
		RuntimeGeneration:     3,
		RecallNeedHash:        [32]byte{9, 8, 7},
		PresentationAttemptID: presentID,
		ExpiresAtUS:           1_900_000_000_000_000,
	}
	if err := snap.Seal(); err != nil {
		t.Fatalf("seal snapshot: %v", err)
	}

	commands := []Command{
		{Kind: CommandHealth},
		{Kind: CommandConfigReload},
		{Kind: CommandConfigRead},
		{Kind: CommandConfigWrite, ConfigWrite: &ConfigWriteCommand{Source: "config_version = 1\n", ExpectedFileHash: hex64}},
		{Kind: CommandRunHostCanary, RunHostCanary: &RunHostCanaryCommand{HostExecutable: "/usr/bin/codex", HostConfig: cfgPath}},
		{Kind: CommandRunRegisteredHostCanary, RunRegisteredHostCanary: &RunRegisteredHostCanaryCommand{HostID: "codex_installed", HostConfig: &cfgPath}},
		{Kind: CommandRecoveryBarrier, RecoveryBarrier: &RecoveryBarrierLocator{SpoolRecordID: "rec:1", RecoveryCaptureRequestID: recReqID, PendingRevisionID: rev1}},
		{Kind: CommandRequestRecovery, RequestRecovery: &RequestRecoveryCommand{RecoveryBundleID: recBundleID, TargetWorktreeInstanceID: wtID, ApplicationKind: RecoveryApplicationPatch}},
		{Kind: CommandIssueMcpBinding, IssueMcpBinding: &McpBindingIssueCommand{
			SessionID: "s1", TurnID: "t1", ToolUseID: "u1", AgentID: &agentID, TranscriptPath: &transcriptPath, BoundCwd: &boundCwd,
			OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}},
			LauncherProtocolRevision: 1,
		}},
		{Kind: CommandObserveSessionSource, ObserveSessionSource: &ObserveSessionSourceCommand{
			SessionID: "s1", TranscriptPath: transcriptPath, AgentID: &agentID, FreshSessionCwd: &boundCwd, HasParentSession: &hasParent,
		}},
		{Kind: CommandMcpCall, McpCall: &McpCallCommand{
			Input: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}}, ClientCwd: boundCwd,
		}},
		{Kind: CommandMcpReturned, McpReturned: &McpReturnedCommand{RequestID: reqID}},
		{Kind: CommandRecallCue, RecallCue: &RecallCueCommand{Action: RecallCueAuthorize, Snapshot: snap}},
		{Kind: CommandRecallCue, RecallCue: &RecallCueCommand{Action: RecallCueOutcome, Snapshot: snap, Outcome: PresentationEmitted}},
		{Kind: CommandSessionImportAdmin, SessionImportAdmin: &SessionImportAdminCommand{SessionID: "s1", Action: SessionImportQueueImport}},
		{Kind: CommandHumanGovernance, HumanGovernance: &HumanGovernanceRequest{Operation: HumanGovernanceRead, Read: &HumanReadRequest{Kind: HumanReadState}}},
		{Kind: CommandHumanGovernance, HumanGovernance: &HumanGovernanceRequest{Operation: HumanGovernanceRead, Read: &HumanReadRequest{Kind: HumanReadDiagnostics}}},
		{Kind: CommandHumanGovernance, HumanGovernance: &HumanGovernanceRequest{Operation: HumanGovernanceExport, Selections: codec.NonNilSlice[HumanExportSelection]{{ObjectRef: "atom:1"}}}},
		{Kind: CommandHumanGovernance, HumanGovernance: &HumanGovernanceRequest{Operation: HumanGovernanceAct, ExpectedFrontier: 10, Action: &HumanActionRequest{Kind: HumanActionCreateBackup}}},
		{Kind: CommandHumanGovernance, HumanGovernance: &HumanGovernanceRequest{Operation: HumanGovernanceAct, ExpectedFrontier: 10, Action: &HumanActionRequest{Kind: HumanActionVerifyBackup, BackupJobID: jobID}}},
		{Kind: CommandHumanGovernance, HumanGovernance: &HumanGovernanceRequest{Operation: HumanGovernanceAct, ExpectedFrontier: 10, Action: &HumanActionRequest{
			Kind: HumanActionRepositoryAccess, RepositoryID: repoID, ExpectedRepositoryRevision: 2, AccessAction: RepositoryAccessEnable, WorktreeID: &wtID, InventoryRef: &jobID,
		}}},
		{Kind: CommandTriggerDeepDream, TriggerDeepDream: &TriggerDeepDreamCommand{RepositoryID: &repoID}},
		{Kind: CommandTriggerDeepDream, TriggerDeepDream: &TriggerDeepDreamCommand{RepositoryID: nil}},
		{Kind: CommandWebLease, WebLease: &WebLeaseCommand{Port: 18473, ConfigHash: hex64}},
	}

	for i, cmd := range commands {
		if !cmd.Validate() {
			t.Fatalf("command[%d] (%s) failed Validate()", i, cmd.Kind)
		}
		env := ClientEnvelope{
			Kind:    ClientEnvelopeCommand,
			Command: &CommandEnvelope{RequestID: reqID, Command: cmd},
		}
		framed, err := EncodeFrame(env, MaxFrameBytes)
		if err != nil {
			t.Fatalf("command[%d] (%s) EncodeFrame: %v", i, cmd.Kind, err)
		}
		var decoded ClientEnvelope
		if err := DecodeFrame(framed, MaxFrameBytes, &decoded); err != nil {
			t.Fatalf("command[%d] (%s) DecodeFrame: %v", i, cmd.Kind, err)
		}
		if !reflect.DeepEqual(decoded, env) {
			t.Fatalf("command[%d] (%s) round-trip mismatch:\ngot:  %#v\nwant: %#v", i, cmd.Kind, decoded, env)
		}
	}

	// Verify TriggerDeepDream accepts omitted repository_id ("{}").
	var omittedDream Command
	if err := codec.UnmarshalStrict([]byte(`{"trigger_deep_dream":{}}`), &omittedDream); err != nil {
		t.Fatalf("unmarshal omitted trigger_deep_dream: %v", err)
	}
	if omittedDream.Kind != CommandTriggerDeepDream || omittedDream.TriggerDeepDream == nil || omittedDream.TriggerDeepDream.RepositoryID != nil {
		t.Fatalf("unexpected omitted trigger_deep_dream: %#v", omittedDream)
	}

	// Verify WebLease wire JSON matches spec §2.5 verbatim.
	wlEnv := ClientEnvelope{
		Kind: ClientEnvelopeCommand,
		Command: &CommandEnvelope{
			RequestID: reqID,
			Command:   Command{Kind: CommandWebLease, WebLease: &WebLeaseCommand{Port: 18473, ConfigHash: hex64}},
		},
	}
	wlJSON, err := codec.MarshalCanonical(wlEnv)
	if err != nil {
		t.Fatalf("marshal web_lease: %v", err)
	}
	wantWL := `{"kind":"command","body":{"request_id":"` + reqID.String() + `","command":{"web_lease":{"port":18473,"config_hash":"` + hex64 + `"}}}}`
	if string(wlJSON) != wantWL {
		t.Fatalf("web_lease JSON mismatch:\ngot:  %s\nwant: %s", wlJSON, wantWL)
	}

	responses := []Response{
		{Kind: ResponseHealth, Health: &HealthResponse{ProtocolVersion: 1, Mode: HealthModeNormal, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1}},
		{Kind: ResponseConfigReload, ConfigReload: &ConfigReloadResponse{ActiveHash: [32]byte{4, 5}, PendingHash: &pendingHash, Outcome: ConfigReloadApplied}},
		{Kind: ResponseConfigDocument, ConfigDocument: &ConfigDocumentResponse{Source: "config_version = 1\n", FileHash: hex64, ActiveHash: hex64}},
		{Kind: ResponseHostCanary, HostCanary: &HostCanaryDiagnostic{Status: HostCanaryObserved, NativeDeliveryObserved: true, McpClaimConsumed: true}},
		{Kind: ResponseRecoveryTerminal, RecoveryTerminal: &RecoveryTerminalResponse{RecoveryCaptureRequestID: recReqID, PendingRevisionID: rev1, TerminalRevisionID: rev2, Status: RecoveryRequestComplete, RecoveryBundleID: &recBundleID, DurableTerminalProven: true}},
		{Kind: ResponseRecoveryAction, RecoveryAction: &RecoveryActionResponse{RecoveryApplicationID: &recAppID, ApplicationStatus: &appStatus, Replayed: false}},
		{Kind: ResponseMcpBindingIssued, McpBindingIssued: &McpBindingIssuedResponse{BoundWorkspace: "@bound:v1:" + reqID.String(), ExpiresAtUS: 123456}},
		{Kind: ResponseSessionSourceObserved, SessionSourceObserved: &SessionSourceObservedResponse{Changed: true}},
		{Kind: ResponseMcpResult, McpResult: &McpResultEnvelope{
			SchemaVersion: 1, RequestID: reqID, Status: McpStatusOk, Scope: "repo:x", Freshness: "current", Completeness: "complete",
			Items:    McpItems{NormativeConstraints: codec.NonNilSlice[McpItem]{}, Procedures: codec.NonNilSlice[McpItem]{}, Evidence: codec.NonNilSlice[McpItem]{}, Warnings: codec.NonNilSlice[McpItem]{}},
			Warnings: codec.NonNilSlice[string]{}, NextRefs: codec.NonNilSlice[string]{},
		}},
		{Kind: ResponseMcpReturned},
		{Kind: ResponseRecallCue, RecallCue: &RecallCueResponse{Status: RecallCueStatusAuthorized}},
		{Kind: ResponseRecallCue, RecallCue: &RecallCueResponse{Status: RecallCueStatusOutcomeAccepted}},
		{Kind: ResponseSessionImportAdmin, SessionImportAdmin: &SessionImportAdminResponse{Status: SessionImportQueued}},
		{Kind: ResponseSessionImportAdmin, SessionImportAdmin: &SessionImportAdminResponse{Status: SessionImportPartial, Partial: &SessionImportAdminPartial{Changed: 1, Unavailable: 2, Remaining: 3}}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{Kind: HumanGovRespState, State: &ObjectReadState{Frontier: 42, DataIdentity: ReadDataIdentity{1, 2, 3}, EffectiveConfigHash: hex64}}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{
			Kind: HumanGovRespDiagnostics, Frontier: 42,
			Diagnostics: &HumanDiagnostics{
				ConfigVersion: 1, AlgorithmRevision: 1, ConfigHash: hex64, ObservedAtUS: 100,
				Tables: codec.NonNilSlice[HumanTableDiagnostic]{
					{SchemaMatches: &diagTrue, Version: &diagVer, Checkpoint: &diagCount},
					{SchemaMatches: &diagTrue, Version: &diagVer, Checkpoint: &diagCount},
					{SchemaMatches: &diagTrue, Version: &diagVer, Checkpoint: &diagCount},
					{SchemaMatches: &diagTrue, Version: &diagVer, Checkpoint: &diagCount},
				},
				Checks: codec.NonNilSlice[HumanDiagnosticCheck]{{Name: "jobs_queued", State: HumanDiagChecked, Count: &diagCount}},
			},
			RegisteredHosts: codec.NonNilSlice[RegisteredHostInfo]{{HostID: "codex_installed", Label: "Codex", WiringVerified: true}},
		}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{Kind: HumanGovRespExport, Export: &HumanExportResult{Status: HumanExportPublished, Path: &exportPath, Frontier: 42, ObjectCount: 1, TotalBytes: 128}}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{Kind: HumanGovRespAction, Action: &HumanActionResult{Status: HumanActionApplied, CurrentRevisionRef: &revRef}}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{Kind: HumanGovRespConflict, CurrentFrontier: 43, CurrentRevisionRef: &revRef}},
		{Kind: ResponseDeepDreamTriggered, DeepDreamTriggered: &DeepDreamTriggerResponse{Status: DeepDreamQueued, QueuedJobIDs: codec.NonNilSlice[model.JobID]{jobID}, SkippedRepositories: 1}},
		{Kind: ResponseWebLeaseReady, WebLeaseReady: &WebLeaseReadyResponse{Port: 18473, URL: "http://127.0.0.1:18473/"}},
	}

	for i, resp := range responses {
		env := ServerEnvelope{
			Kind:     ServerEnvelopeResponse,
			Response: &ResponseEnvelope{RequestID: reqID, Response: resp},
		}
		framed, err := EncodeFrame(env, MaxFrameBytes)
		if err != nil {
			t.Fatalf("response[%d] (%s) EncodeFrame: %v", i, resp.Kind, err)
		}
		var decoded ServerEnvelope
		if err := DecodeFrame(framed, MaxFrameBytes, &decoded); err != nil {
			t.Fatalf("response[%d] (%s) DecodeFrame: %v", i, resp.Kind, err)
		}
		if !reflect.DeepEqual(decoded, env) {
			t.Fatalf("response[%d] (%s) round-trip mismatch:\ngot:  %#v\nwant: %#v", i, resp.Kind, decoded, env)
		}
	}
}

func TestRetiredWebRPCsAndStrictDecodingRejected(t *testing.T) {
	retiredPayloads := []string{
		// All 8 retired unwired Web* RPCs & removed UDS byte-windowing reads:
		`{"operation":"read","request":{"kind":"web_competing_choices"}}`,
		`{"operation":"read","request":{"kind":"web_mark_new_attempt_availability"}}`,
		`{"operation":"read","request":{"kind":"web_support_action_eligibility"}}`,
		`{"operation":"read","request":{"kind":"web_management_outcome"}}`,
		`{"operation":"read","request":{"kind":"read_exact"}}`,
		`{"operation":"read","request":{"kind":"read_batch"}}`,
		`{"operation":"read","request":{"kind":"export_download"}}`,
		`{"operation":"act","expected_frontier":1,"action":{"kind":"web_support_replace"}}`,
		`{"operation":"act","expected_frontier":1,"action":{"kind":"web_support_deprecate"}}`,
		`{"operation":"act","expected_frontier":1,"action":{"kind":"web_resolve_competing"}}`,
		`{"operation":"act","expected_frontier":1,"action":{"kind":"web_mark_new_attempt"}}`,
		`{"operation":"act","expected_frontier":1,"action":{"kind":"web_accept"}}`,
	}
	for _, raw := range retiredPayloads {
		var hg HumanGovernanceRequest
		if err := codec.UnmarshalStrict([]byte(raw), &hg); err == nil {
			t.Fatalf("expected retired RPC %s to fail closed", raw)
		}
	}

	// Unknown field, duplicate key, invalid UTF-8, trailing tokens must all fail closed.
	badFrames := [][]byte{
		[]byte(`{"kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"v1","max_frame":1024,"extra":true}}`),
		[]byte(`{"kind":"handshake","body":{"protocol_version":1,"protocol_version":1,"client_kind":"cli","build_id":"v1","max_frame":1024}}`),
		[]byte(`{"kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"` + "\xff" + `","max_frame":1024}}`),
		[]byte(`{"kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"v1","max_frame":1024}} trailing`),
	}
	for i, payload := range badFrames {
		var env ClientEnvelope
		if err := decodePayload(payload, &env); err == nil {
			t.Fatalf("badFrame[%d] unexpectedly decoded: %#v", i, env)
		}
	}
}
