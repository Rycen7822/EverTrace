package fuzz_test

import (
	"bytes"
	"encoding/binary"
	"math"
	"reflect"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
)

func FuzzIPCFraming(f *testing.F) {
	reqID := model.NewRequestID()
	for _, env := range []ipc.ClientEnvelope{
		{Kind: ipc.ClientEnvelopeHandshake, Handshake: &ipc.Handshake{
			ProtocolVersion: ipc.ProtocolVersion, ClientKind: ipc.ClientCLI, BuildID: "fuzz", MaxFrame: uint32(ipc.MaxFrameBytes),
		}},
		{Kind: ipc.ClientEnvelopeCommand, Command: &ipc.CommandEnvelope{
			RequestID: reqID,
			Command:   ipc.Command{Kind: ipc.CommandHealth},
		}},
		{Kind: ipc.ClientEnvelopeCommand, Command: &ipc.CommandEnvelope{
			RequestID: reqID,
			Command:   ipc.Command{Kind: ipc.CommandWebLease, WebLease: &ipc.WebLeaseCommand{Port: 18473, ConfigHash: strings.Repeat("a", 64)}},
		}},
	} {
		if framed, err := ipc.EncodeFrame(env, ipc.MaxFrameBytes); err == nil {
			f.Add(framed, ipc.MaxFrameBytes)
			f.Add(framed[4:], ipc.MaxFrameBytes)
		}
	}

	makePrefixed := func(prefix uint32, body []byte) []byte {
		out := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(out[:4], prefix)
		copy(out[4:], body)
		return out
	}
	for _, s := range []struct {
		data  []byte
		limit int
	}{
		{[]byte{}, ipc.MaxFrameBytes},
		{makePrefixed(0, nil), ipc.MaxFrameBytes},
		{makePrefixed(math.MaxUint32, []byte("{}")), ipc.MaxFrameBytes},
		{makePrefixed(uint32(ipc.MaxFrameBytes+1), []byte("{}")), ipc.MaxFrameBytes},
		{[]byte("\x00\x00\x00\x04\xff\xfe\xfd\xfc"), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"command","body":` + strings.Repeat(`{"a":`, 260) + `1` + strings.Repeat(`}`, 260) + `}`), ipc.MaxFrameBytes},
		{[]byte(`{"kind":"notification","body":{"notification":"server_stopping"}}`), 0},
	} {
		f.Add(s.data, s.limit)
	}

	f.Fuzz(func(t *testing.T, data []byte, maxPayload int) {
		limit := ipc.MaxFrameBytes
		if maxPayload <= 0 {
			limit = 0
		} else if maxPayload < ipc.MaxFrameBytes {
			limit = maxPayload
		}
		readLimit := min(limit, 64*1024)

		var cEnv, cEnv2 ipc.ClientEnvelope
		if err := ipc.DecodeFrame(data, readLimit, &cEnv); err == nil {
			if err := ipc.ReadFrame(bytes.NewReader(data), readLimit, &cEnv2); err != nil {
				t.Fatalf("ReadFrame failed after DecodeFrame: %v", err)
			}
			if !reflect.DeepEqual(cEnv, cEnv2) {
				t.Fatalf("ReadFrame != DecodeFrame for ClientEnvelope")
			}
			if cEnv.Kind == ipc.ClientEnvelopeCommand && cEnv.Command != nil && cEnv.Command.Command.Validate() {
				reMax := max(ipc.MaxFrameBytes, len(data)*2+64)
				re, err := ipc.EncodeFrame(cEnv, reMax)
				if err != nil {
					t.Fatalf("EncodeFrame(ClientEnvelope): %v", err)
				}
				var rt ipc.ClientEnvelope
				if err := ipc.DecodeFrame(re, reMax, &rt); err != nil {
					t.Fatalf("DecodeFrame round-trip: %v", err)
				}
				if re2, err := ipc.EncodeFrame(rt, reMax); err != nil || !bytes.Equal(re, re2) {
					t.Fatalf("non-idempotent ClientEnvelope framing: err=%v", err)
				}
			}
		} else {
			_ = ipc.ReadFrame(bytes.NewReader(data), readLimit, &cEnv2)
		}

		var sEnv, sEnv2 ipc.ServerEnvelope
		if err := ipc.DecodeFrame(data, readLimit, &sEnv); err == nil {
			if err := ipc.ReadFrame(bytes.NewReader(data), readLimit, &sEnv2); err != nil {
				t.Fatalf("ReadFrame(ServerEnvelope) failed after DecodeFrame: %v", err)
			}
			if !reflect.DeepEqual(sEnv, sEnv2) {
				t.Fatalf("ReadFrame != DecodeFrame for ServerEnvelope")
			}
		} else {
			_ = ipc.ReadFrame(bytes.NewReader(data), readLimit, &sEnv2)
		}

		if len(data) <= 64*1024 {
			auto := make([]byte, 4+len(data))
			binary.BigEndian.PutUint32(auto[:4], uint32(len(data)))
			copy(auto[4:], data)
			var cAuto ipc.ClientEnvelope
			_ = ipc.DecodeFrame(auto, ipc.MaxFrameBytes, &cAuto)
			var sAuto ipc.ServerEnvelope
			_ = ipc.DecodeFrame(auto, ipc.MaxFrameBytes, &sAuto)
		}

		var cmd ipc.Command
		if err := codec.UnmarshalStrict(data, &cmd); err == nil {
			_ = cmd.Validate()
		}
		var resp ipc.Response
		_ = codec.UnmarshalStrict(data, &resp)
	})
}
