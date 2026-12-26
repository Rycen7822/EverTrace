package ipc

import (
	"reflect"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
)

func assertFrameRoundTrip[T any](t *testing.T, label string, want T) {
	t.Helper()
	framed, err := EncodeFrame(want, MaxFrameBytes)
	if err != nil {
		t.Fatalf("%s EncodeFrame: %v", label, err)
	}
	var got T
	if err := DecodeFrame(framed, MaxFrameBytes, &got); err != nil {
		t.Fatalf("%s DecodeFrame: %v", label, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s round-trip mismatch:\ngot:  %#v\nwant: %#v", label, got, want)
	}
}

func TestErrorCodesAndFlatWireFraming(t *testing.T) {
	if len(model.AllErrorCodes) != 11 {
		t.Fatalf("expected 11 error codes, got %d", len(model.AllErrorCodes))
	}
	assertFrameRoundTrip(t, "handshake", ClientEnvelope{
		Kind:      ClientEnvelopeHandshake,
		Handshake: &Handshake{ProtocolVersion: ProtocolVersion, ClientKind: ClientCLI, BuildID: "test-build", MaxFrame: uint32(MaxFrameBytes)},
	})
	assertFrameRoundTrip(t, "ack", ServerEnvelope{
		Kind:         ServerEnvelopeHandshakeAck,
		HandshakeAck: &HandshakeAck{ProtocolVersion: ProtocolVersion, BuildID: "test-build", MaxFrame: uint32(MaxFrameBytes)},
	})
}

func TestAllCommandsAndResponsesRoundTrip(t *testing.T) {
	reqID, repoID, wtID, jobID := model.NewRequestID(), model.NewRepositoryID(), model.NewWorktreeID(), model.NewJobID()
	hex64 := strings.Repeat("a", 64)
	boundCwd, agentID, transcriptPath := "/workspace/repo", "agent-1", "/home/user/.codex/sessions/2026/01/01/rollout.jsonl"
	hasParent, pendingHash := false, [32]byte{1, 2, 3}
	diagTrue, diagVer, diagCount := true, uint64(1), uint64(5)
	exportPath, revRef := "/home/user/.evertrace/exports/out", "rev:1"
	searchIn := model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}}

	for _, cmd := range []Command{
		{Kind: CommandHealth},
		{Kind: CommandConfigReload},
		{Kind: CommandIssueMcpBinding, IssueMcpBinding: &McpBindingIssueCommand{
			SessionID: "s1", TurnID: "t1", ToolUseID: "u1", AgentID: &agentID, TranscriptPath: &transcriptPath,
			BoundCwd: &boundCwd, OriginalInput: searchIn, LauncherProtocolRevision: 1,
		}},
		{Kind: CommandObserveSessionSource, ObserveSessionSource: &ObserveSessionSourceCommand{
			SessionID: "s1", TranscriptPath: transcriptPath, AgentID: &agentID, FreshSessionCwd: &boundCwd, HasParentSession: &hasParent,
		}},
		{Kind: CommandMcpCall, McpCall: &McpCallCommand{Input: searchIn, ClientCwd: boundCwd}},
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
	} {
		if !cmd.Validate() {
			t.Fatalf("command %s failed Validate()", cmd.Kind)
		}
		assertFrameRoundTrip(t, "cmd/"+string(cmd.Kind), ClientEnvelope{
			Kind: ClientEnvelopeCommand, Command: &CommandEnvelope{RequestID: reqID, Command: cmd},
		})
	}

	var omittedDream Command
	if err := codec.UnmarshalStrict([]byte(`{"kind":"trigger_deep_dream","trigger_deep_dream":{}}`), &omittedDream); err != nil ||
		omittedDream.Kind != CommandTriggerDeepDream || omittedDream.TriggerDeepDream == nil || omittedDream.TriggerDeepDream.RepositoryID != nil {
		t.Fatalf("omitted trigger_deep_dream = (%#v, %v)", omittedDream, err)
	}

	wlJSON, err := codec.MarshalCanonical(ClientEnvelope{
		Kind:    ClientEnvelopeCommand,
		Command: &CommandEnvelope{RequestID: reqID, Command: Command{Kind: CommandWebLease, WebLease: &WebLeaseCommand{Port: 18473, ConfigHash: hex64}}},
	})
	wantWL := `{"kind":"command","command":{"request_id":"` + reqID.String() + `","command":{"kind":"web_lease","web_lease":{"port":18473,"config_hash":"` + hex64 + `"}}}}`
	if err != nil || string(wlJSON) != wantWL {
		t.Fatalf("web_lease JSON = (%s, %v), want %s", wlJSON, err, wantWL)
	}

	tbl := HumanTableDiagnostic{SchemaMatches: &diagTrue, Version: &diagVer, Checkpoint: &diagCount}
	for _, resp := range []Response{
		{Kind: ResponseHealth, Health: &HealthResponse{ProtocolVersion: 1, Mode: HealthModeNormal, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1}},
		{Kind: ResponseConfigReload, ConfigReload: &ConfigReloadResponse{ActiveHash: [32]byte{4, 5}, PendingHash: &pendingHash, Outcome: ConfigReloadApplied}},
		{Kind: ResponseMcpBindingIssued, McpBindingIssued: &McpBindingIssuedResponse{BoundWorkspace: "@bound:v1:" + reqID.String(), ExpiresAtUS: 123456}},
		{Kind: ResponseSessionSourceObserved, SessionSourceObserved: &SessionSourceObservedResponse{Changed: true}},
		{Kind: ResponseMcpResult, McpResult: &McpResultEnvelope{
			SchemaVersion: 1, RequestID: reqID, Status: McpStatusOk, Scope: "repo:x", Freshness: "current", Completeness: "complete",
			Items:    McpItems{NormativeConstraints: codec.NonNilSlice[McpItem]{}, Procedures: codec.NonNilSlice[McpItem]{}, Evidence: codec.NonNilSlice[McpItem]{}, Warnings: codec.NonNilSlice[McpItem]{}},
			Warnings: codec.NonNilSlice[string]{}, NextRefs: codec.NonNilSlice[string]{},
		}},
		{Kind: ResponseSessionImportAdmin, SessionImportAdmin: &SessionImportAdminResponse{Status: SessionImportQueued}},
		{Kind: ResponseSessionImportAdmin, SessionImportAdmin: &SessionImportAdminResponse{Status: SessionImportPartial, Partial: &SessionImportAdminPartial{Changed: 1, Unavailable: 2, Remaining: 3}}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{Kind: HumanGovRespState, State: &ObjectReadState{Frontier: 42, DataIdentity: ReadDataIdentity{1, 2, 3}, EffectiveConfigHash: hex64}}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{
			Kind: HumanGovRespDiagnostics, Frontier: 42,
			Diagnostics: &HumanDiagnostics{
				ConfigVersion: 1, AlgorithmRevision: 1, ConfigHash: hex64, ObservedAtUS: 100,
				Tables: codec.NonNilSlice[HumanTableDiagnostic]{tbl, tbl, tbl, tbl},
				Checks: codec.NonNilSlice[HumanDiagnosticCheck]{{Name: "jobs_queued", State: HumanDiagChecked, Count: &diagCount}},
			},
			RegisteredHosts: codec.NonNilSlice[RegisteredHostInfo]{{HostID: "codex_installed", Label: "Codex", WiringVerified: true}},
		}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{Kind: HumanGovRespExport, Export: &HumanExportResult{Status: HumanExportPublished, Path: &exportPath, Frontier: 42, ObjectCount: 1, TotalBytes: 128}}},
		{Kind: ResponseHumanGovernance, HumanGovernance: &HumanGovernanceResponse{Kind: HumanGovRespAction, Action: &HumanActionResult{Status: HumanActionApplied, CurrentRevisionRef: &revRef}}},
		{Kind: ResponseDeepDreamTriggered, DeepDreamTriggered: &DeepDreamTriggerResponse{Status: DeepDreamQueued, QueuedJobIDs: codec.NonNilSlice[model.JobID]{jobID}, SkippedRepositories: 1}},
		{Kind: ResponseWebLeaseReady, WebLeaseReady: &WebLeaseReadyResponse{Port: 18473, URL: "http://127.0.0.1:18473/"}},
	} {
		assertFrameRoundTrip(t, "resp/"+string(resp.Kind), ServerEnvelope{
			Kind: ServerEnvelopeResponse, Response: &ResponseEnvelope{RequestID: reqID, Response: resp},
		})
	}
}

func TestRetiredWebRPCsAndStrictDecodingRejected(t *testing.T) {
	for _, raw := range []string{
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
	} {
		var hg HumanGovernanceRequest
		if err := codec.UnmarshalStrict([]byte(raw), &hg); err == nil {
			t.Fatalf("expected retired RPC %s to fail closed", raw)
		}
	}

	for i, payload := range [][]byte{
		[]byte(`{"kind":"handshake","handshake":{"protocol_version":1,"client_kind":"cli","build_id":"v1","max_frame":1024,"extra":true}}`),
		[]byte(`{"kind":"handshake","handshake":{"protocol_version":1,"protocol_version":1,"client_kind":"cli","build_id":"v1","max_frame":1024}}`),
		[]byte(`{"kind":"handshake","handshake":{"protocol_version":1,"client_kind":"cli","build_id":"` + "\xff" + `","max_frame":1024}}`),
		[]byte(`{"kind":"handshake","handshake":{"protocol_version":1,"client_kind":"cli","build_id":"v1","max_frame":1024}} trailing`),
		[]byte(`{"kind":"handshake"}`),
	} {
		var env ClientEnvelope
		if err := decodePayload(payload, &env); err == nil {
			t.Fatalf("badFrame[%d] unexpectedly decoded: %#v", i, env)
		}
	}
}
