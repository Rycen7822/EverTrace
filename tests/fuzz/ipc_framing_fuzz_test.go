package fuzz_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

func FuzzIPCFraming(f *testing.F) {
	// Seed all 31 byte-exact golden frames & raw JSON payloads from fixtures/parity/uds_wire_golden.json.
	goldenFramed, goldenRaw := loadUDSGoldenVectors(f)
	for _, b := range goldenFramed {
		f.Add(b, ipc.MaxFrameBytes)
	}
	for _, b := range goldenRaw {
		f.Add(b, ipc.MaxFrameBytes)
	}

	// Seed rich valid ClientEnvelope & ServerEnvelope commands/responses.
	reqID := model.NewRequestID()
	repoID := model.NewRepositoryID()
	jobID := model.NewJobID()
	hex64 := strings.Repeat("a", 64)
	validClientEnvs := []ipc.ClientEnvelope{
		{Kind: ipc.ClientEnvelopeCommand, Command: &ipc.CommandEnvelope{
			RequestID: reqID,
			Command:   ipc.Command{Kind: ipc.CommandWebLease, WebLease: &ipc.WebLeaseCommand{Port: 18473, ConfigHash: hex64}},
		}},
		{Kind: ipc.ClientEnvelopeCommand, Command: &ipc.CommandEnvelope{
			RequestID: reqID,
			Command:   ipc.Command{Kind: ipc.CommandTriggerDeepDream, TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: &repoID}},
		}},
		{Kind: ipc.ClientEnvelopeCommand, Command: &ipc.CommandEnvelope{
			RequestID: reqID,
			Command: ipc.Command{Kind: ipc.CommandHumanGovernance, HumanGovernance: &ipc.HumanGovernanceRequest{
				Operation:        ipc.HumanGovernanceAct,
				ExpectedFrontier: 7,
				Action:           &ipc.HumanActionRequest{Kind: ipc.HumanActionVerifyBackup, BackupJobID: jobID},
			}},
		}},
		{Kind: ipc.ClientEnvelopeCommand, Command: &ipc.CommandEnvelope{
			RequestID: reqID,
			Command: ipc.Command{Kind: ipc.CommandHumanGovernance, HumanGovernance: &ipc.HumanGovernanceRequest{
				Operation: ipc.HumanGovernanceRead,
				Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadDiagnostics},
			}},
		}},
	}
	for _, env := range validClientEnvs {
		if framed, err := ipc.EncodeFrame(env, ipc.MaxFrameBytes); err == nil {
			f.Add(framed, ipc.MaxFrameBytes)
			f.Add(framed[4:], ipc.MaxFrameBytes)
		}
	}

	// Hostile framing & strict-JSON seeds.
	bs40k := repeatBackslashes(40000)
	makePrefixed := func(prefix uint32, body []byte) []byte {
		out := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(out[:4], prefix)
		copy(out[4:], body)
		return out
	}

	hostileSeeds := []struct {
		data  []byte
		limit int
	}{
		{[]byte{}, ipc.MaxFrameBytes},
		{[]byte{0x00}, ipc.MaxFrameBytes},
		{[]byte{0x00, 0x00, 0x01}, ipc.MaxFrameBytes},
		{makePrefixed(0, nil), ipc.MaxFrameBytes},
		{makePrefixed(math.MaxUint32, []byte("{}")), ipc.MaxFrameBytes},
		{makePrefixed(0x80000000, []byte("{}")), ipc.MaxFrameBytes},
		{makePrefixed(uint32(ipc.MaxFrameBytes+1), []byte("{}")), ipc.MaxFrameBytes},
		{makePrefixed(100, []byte(`{"kind":"handshake"}`)), ipc.MaxFrameBytes},
		{[]byte("\x00\x00\x00\x04\xff\xfe\xfd\xfc"), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"\uD800","max_frame":1024}}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"handshake","kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"b","max_frame":1024}}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"b","max_frame":1024,"extra":true}}`), ipc.MaxFrameBytes},
		{[]byte(`{"Kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"b","max_frame":1024}}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"handshake","body":{"protocol_version":1,"client_kind":"cli","build_id":"b","max_frame":1024}} trailing`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"handshake","body":{"protocol_version":4294967296,"client_kind":"cli","build_id":"b","max_frame":1024}}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"handshake","body":{"protocol_version":-1,"client_kind":"cli","build_id":"` + bs40k + `","max_frame":0}}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"command","body":` + strings.Repeat(`{"a":`, 260) + `1` + strings.Repeat(`}`, 260) + `}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"error","body":{"code":"invalid_input"}}`), 16},
		{[]byte(`{"kind":"notification","body":{"notification":"server_stopping"}}`), 0},
		{[]byte(`{"kind":"response","body":{"request_id":"00000000-0000-7000-8000-000000000000","response":{"health":{}}}}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"command","body":{"request_id":"00000000-0000-7000-8000-000000000000","command":{"request_recovery":{}}}}`), ipc.MaxFrameBytes},
	}
	for _, s := range hostileSeeds {
		f.Add(s.data, s.limit)
	}

	clientKinds := []ipc.ClientKind{ipc.ClientCLI, ipc.ClientHook, ipc.ClientMCP, ipc.ClientWeb}

	exerciseClientEnv := func(t *testing.T, wire []byte, limit int) {
		t.Helper()
		var env ipc.ClientEnvelope
		decErr := ipc.DecodeFrame(wire, limit, &env)
		if decErr != nil {
			return
		}
		// DecodeFrame == nil => ReadFrame MUST succeed with identical decoded value.
		var env2 ipc.ClientEnvelope
		if err := ipc.ReadFrame(bytes.NewReader(wire), limit, &env2); err != nil {
			t.Fatalf("ReadFrame failed after DecodeFrame succeeded: %v", err)
		}
		if !reflect.DeepEqual(env, env2) {
			t.Fatalf("ReadFrame != DecodeFrame:\ngot:  %#v\nwant: %#v", env2, env)
		}

		// Exercise protocol helpers without panicking.
		canRoundTrip := false
		switch env.Kind {
		case ipc.ClientEnvelopeHandshake:
			if env.Handshake != nil {
				_ = ipc.ValidBuildID(env.Handshake.BuildID)
				canRoundTrip = env.Handshake.ClientKind.Valid()
			}
		case ipc.ClientEnvelopeCommand:
			if env.Command != nil {
				cmd := env.Command.Command
				valid := cmd.Validate()
				_ = cmd.IsDurable()
				for _, ck := range clientKinds {
					_ = cmd.IsCancellableRead(ck)
					_ = cmd.AllowedFor(ck, false)
					_ = cmd.AllowedFor(ck, true)
				}
				canRoundTrip = valid
			}
		}

		reMax := max(ipc.MaxFrameBytes, len(wire)*2+64)
		reencoded, encErr := ipc.EncodeFrame(env, reMax)
		if canRoundTrip {
			if encErr != nil {
				t.Fatalf("EncodeFrame failed for valid decoded ClientEnvelope: %v", encErr)
			}
			var roundTripped ipc.ClientEnvelope
			if err := ipc.DecodeFrame(reencoded, reMax, &roundTripped); err != nil {
				t.Fatalf("DecodeFrame failed on canonical re-encoded ClientEnvelope: %v", err)
			}
			reencoded2, err := ipc.EncodeFrame(roundTripped, reMax)
			if err != nil {
				t.Fatalf("second EncodeFrame failed: %v", err)
			}
			if !bytes.Equal(reencoded, reencoded2) {
				t.Fatalf("non-idempotent ClientEnvelope canonical framing")
			}
			var buf bytes.Buffer
			if err := ipc.WriteFrame(&buf, env, reMax); err != nil {
				t.Fatalf("WriteFrame failed: %v", err)
			}
			if !bytes.Equal(buf.Bytes(), reencoded) {
				t.Fatalf("WriteFrame != EncodeFrame")
			}
		}
	}

	serverEnvelopeRoundTrippable := func(env ipc.ServerEnvelope) bool {
		switch env.Kind {
		case ipc.ServerEnvelopeHandshakeAck:
			return env.HandshakeAck != nil
		case ipc.ServerEnvelopeNotification:
			return env.Notification != nil && env.Notification.Notification.Valid()
		case ipc.ServerEnvelopeError:
			return env.Error != nil && env.Error.Validate() == nil
		case ipc.ServerEnvelopeResponse:
			if env.Response == nil || env.Response.RequestID.Validate() != nil {
				return false
			}
			r := env.Response.Response
			switch r.Kind {
			case ipc.ResponseMcpReturned:
				return true
			case ipc.ResponseHealth:
				return r.Health != nil && r.Health.Mode.Valid() && (r.Health.HostCanary == nil || r.Health.HostCanary.Status.Valid())
			case ipc.ResponseConfigReload:
				return r.ConfigReload != nil && r.ConfigReload.Outcome.Valid()
			case ipc.ResponseConfigDocument:
				return r.ConfigDocument != nil
			case ipc.ResponseHostCanary:
				return r.HostCanary != nil && r.HostCanary.Status.Valid()
			case ipc.ResponseRecoveryTerminal:
				return r.RecoveryTerminal != nil && r.RecoveryTerminal.Status.Valid()
			case ipc.ResponseRecoveryAction:
				return r.RecoveryAction != nil &&
					(r.RecoveryAction.ApplicationStatus == nil || r.RecoveryAction.ApplicationStatus.Valid()) &&
					(r.RecoveryAction.UnsupportedReason == nil || r.RecoveryAction.UnsupportedReason.Valid())
			case ipc.ResponseMcpBindingIssued:
				return r.McpBindingIssued != nil
			case ipc.ResponseSessionSourceObserved:
				return r.SessionSourceObserved != nil
			case ipc.ResponseMcpResult:
				return r.McpResult != nil && r.McpResult.Status.Valid() && r.McpResult.RequestID.Validate() == nil
			case ipc.ResponseRecallCue:
				return r.RecallCue != nil && r.RecallCue.Status.Valid()
			case ipc.ResponseSessionImportAdmin:
				return r.SessionImportAdmin != nil && r.SessionImportAdmin.Status != ""
			case ipc.ResponseHumanGovernance:
				if r.HumanGovernance == nil {
					return false
				}
				switch r.HumanGovernance.Kind {
				case ipc.HumanGovRespState:
					return r.HumanGovernance.State != nil
				case ipc.HumanGovRespDiagnostics:
					return r.HumanGovernance.Diagnostics != nil && r.HumanGovernance.Diagnostics.Validate()
				case ipc.HumanGovRespExport:
					return r.HumanGovernance.Export != nil && r.HumanGovernance.Export.Status.Valid()
				case ipc.HumanGovRespAction:
					return r.HumanGovernance.Action != nil && r.HumanGovernance.Action.Status.Valid()
				case ipc.HumanGovRespConflict:
					return true
				default:
					return false
				}
			case ipc.ResponseDeepDreamTriggered:
				return r.DeepDreamTriggered != nil && r.DeepDreamTriggered.Status.Valid()
			case ipc.ResponseWebLeaseReady:
				return r.WebLeaseReady != nil
			default:
				return false
			}
		default:
			return false
		}
	}

	exerciseServerEnv := func(t *testing.T, wire []byte, limit int) {
		t.Helper()
		var env ipc.ServerEnvelope
		if err := ipc.DecodeFrame(wire, limit, &env); err != nil {
			return
		}
		var env2 ipc.ServerEnvelope
		if err := ipc.ReadFrame(bytes.NewReader(wire), limit, &env2); err != nil {
			t.Fatalf("ReadFrame(ServerEnvelope) failed after DecodeFrame succeeded: %v", err)
		}
		if !reflect.DeepEqual(env, env2) {
			t.Fatalf("ReadFrame(ServerEnvelope) != DecodeFrame")
		}
		if env.Kind == ipc.ServerEnvelopeError && env.Error != nil {
			_ = env.Error.Error()
			_ = env.Error.Validate()
			_, _ = ipc.ErrorCodeOf(*env.Error)
		}

		reMax := max(ipc.MaxFrameBytes, len(wire)*2+64)
		reencoded, err := ipc.EncodeFrame(env, reMax)
		if serverEnvelopeRoundTrippable(env) {
			if err != nil {
				t.Fatalf("EncodeFrame failed for valid ServerEnvelope: %v", err)
			}
			var roundTripped ipc.ServerEnvelope
			if err := ipc.DecodeFrame(reencoded, reMax, &roundTripped); err != nil {
				t.Fatalf("DecodeFrame failed on canonical re-encoded ServerEnvelope: %v", err)
			}
			reencoded2, err := ipc.EncodeFrame(roundTripped, reMax)
			if err != nil {
				t.Fatalf("second EncodeFrame(ServerEnvelope) failed: %v", err)
			}
			if !bytes.Equal(reencoded, reencoded2) {
				t.Fatalf("non-idempotent ServerEnvelope canonical framing")
			}
		}
	}

	f.Fuzz(func(t *testing.T, data []byte, maxPayload int) {
		// Map fuzzed maxPayload into realistic protocol limits (0..MaxFrameBytes).
		decodeLimit := ipc.MaxFrameBytes
		if maxPayload <= 0 {
			decodeLimit = 0
		} else if maxPayload < ipc.MaxFrameBytes {
			decodeLimit = maxPayload
		}
		// Cap ReadFrame allocation budget to 64 KiB so hostile large headers fail closed immediately.
		readLimit := min(decodeLimit, 64*1024)

		// Path A: treat data directly as a raw 4B-BE wire frame.
		if len(data) < 4 {
			var cEnv ipc.ClientEnvelope
			if err := ipc.DecodeFrame(data, decodeLimit, &cEnv); !errors.Is(err, ipc.ErrFrameClosed) {
				t.Fatalf("short frame len=%d DecodeFrame got %v, want ErrFrameClosed", len(data), err)
			}
			if err := ipc.ReadFrame(bytes.NewReader(data), readLimit, &cEnv); !errors.Is(err, ipc.ErrFrameClosed) {
				t.Fatalf("short frame len=%d ReadFrame got %v, want ErrFrameClosed", len(data), err)
			}
		} else {
			headerLen := binary.BigEndian.Uint32(data[:4])
			if uint64(headerLen) > uint64(readLimit) {
				var cEnv ipc.ClientEnvelope
				if err := ipc.DecodeFrame(data, readLimit, &cEnv); !errors.Is(err, ipc.ErrFrameOversize) {
					t.Fatalf("oversize header %d > %d DecodeFrame got %v, want ErrFrameOversize", headerLen, readLimit, err)
				}
				if err := ipc.ReadFrame(bytes.NewReader(data), readLimit, &cEnv); !errors.Is(err, ipc.ErrFrameOversize) {
					t.Fatalf("oversize header %d > %d ReadFrame got %v, want ErrFrameOversize", headerLen, readLimit, err)
				}
			} else {
				var cEnv ipc.ClientEnvelope
				_ = ipc.ReadFrame(bytes.NewReader(data), readLimit, &cEnv)
				var sEnv ipc.ServerEnvelope
				_ = ipc.ReadFrame(bytes.NewReader(data), readLimit, &sEnv)
			}
			exerciseClientEnv(t, data, decodeLimit)
			exerciseServerEnv(t, data, decodeLimit)
		}

		// Path B: auto-frame data as a complete 4B-BE payload so mutations reach deep envelope decoders.
		if len(data) <= ipc.MaxFrameBytes {
			autoFramed := make([]byte, 4+len(data))
			binary.BigEndian.PutUint32(autoFramed[:4], uint32(len(data)))
			copy(autoFramed[4:], data)

			if !utf8.Valid(data) {
				var cEnv ipc.ClientEnvelope
				if err := ipc.DecodeFrame(autoFramed, ipc.MaxFrameBytes, &cEnv); !errors.Is(err, ipc.ErrFrameInvalidUTF8) {
					t.Fatalf("invalid UTF-8 payload got %v, want ErrFrameInvalidUTF8", err)
				}
				if len(data) <= 64*1024 {
					if err := ipc.ReadFrame(bytes.NewReader(autoFramed), 64*1024, &cEnv); !errors.Is(err, ipc.ErrFrameInvalidUTF8) {
						t.Fatalf("invalid UTF-8 ReadFrame got %v, want ErrFrameInvalidUTF8", err)
					}
				}
			} else {
				exerciseClientEnv(t, autoFramed, ipc.MaxFrameBytes)
				exerciseServerEnv(t, autoFramed, ipc.MaxFrameBytes)
			}
		}

		// Also exercise strict decoding of standalone Command/Response unions.
		var cmd ipc.Command
		if err := codec.UnmarshalStrict(data, &cmd); err == nil {
			_ = cmd.Validate()
			_ = cmd.IsDurable()
		}
		var resp ipc.Response
		_ = codec.UnmarshalStrict(data, &resp)
	})
}
