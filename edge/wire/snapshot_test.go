package wire_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"evertrace/edge/wire"
	"evertrace/edge/wire/pi"
)

func testHash(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

func makeSnapshot(t *testing.T, dataDir string, gate wire.RecoveryGateMode, manifest string, timeoutMs uint32) *wire.RuntimeSnapshot {
	t.Helper()
	snap, err := wire.ForDataDir(
		dataDir,
		7,
		wire.SpoolLimits{
			HighWatermarkBytes: 1024,
			LowWatermarkBytes:  512,
			MaxMainFiles:       4,
			EmergencySlots:     2,
		},
		wire.RecoverySnapshotSettings{
			Gate:                   gate,
			PreflightTimeoutMs:     timeoutMs,
			EffectiveConfigHash:    testHash(7),
			AdapterManifestID:      manifest,
			ClassifierRevision:     1,
			MaxBundleBytes:         4096,
			MaxUntrackedFileBytes:  1024,
			MaxUntrackedTotalBytes: 2048,
		},
	)
	if err != nil {
		t.Fatalf("ForDataDir failed: %v", err)
	}
	return snap
}

func mirrorPiTSReadRecoveryPolicy(buf []byte) (active bool, timeoutMs uint32) {
	if len(buf) < 72 || string(buf[0:8]) != "ETRUN001" || binary.BigEndian.Uint16(buf[8:10]) != 4 {
		return false, 0
	}
	off := 18
	for i := 0; i < 3; i++ {
		if off+2 > len(buf) {
			return false, 0
		}
		off += 2 + int(binary.BigEndian.Uint16(buf[off:off+2]))
	}
	off += 54
	if off+3 > len(buf) {
		return false, 0
	}
	gate := buf[off]
	off++
	manifestLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2 + manifestLen
	if off+6 > len(buf) {
		return false, 0
	}
	off += 4 + 2 + int(binary.BigEndian.Uint16(buf[off+4:off+6]))
	if off+4 > len(buf) {
		return false, 0
	}
	ms := binary.BigEndian.Uint32(buf[off : off+4])
	if ms == 0 || ms > 120_000 {
		ms = 15_000
	}
	return gate == 2 && manifestLen > 0, ms
}

func TestETRUN001v4ExactWireLayoutAndPiExtensionCrossCheck(t *testing.T) {
	tsSrc := string(pi.TemplateBytes())
	for _, needle := range []string{
		`buf.length < 72`,
		`subarray(0, 8).toString("ascii") !== "ETRUN001"`,
		`buf.readUInt16BE(8) !== 4`,
		`let off = 18;`,
		`for (let i = 0; i < 3; i += 1)`,
		`off += 54;`,
		`gate === 2 && manifestLen > 0`,
		`ms > 0 && ms <= 120_000 ? ms : 15_000`,
	} {
		if !strings.Contains(tsSrc, needle) {
			t.Fatalf("embedded evertrace_pi_extension.ts missing expected ETRUN001 v4 offset expression %q", needle)
		}
	}

	const dataDir = "/tmp/et-snap"
	activeSnap := makeSnapshot(t, dataDir, wire.RecoveryGateActive, "pi_local_v1", 9500)
	encoded, err := activeSnap.Encode()
	if err != nil {
		t.Fatalf("Encode active failed: %v", err)
	}

	if string(encoded[0:8]) != "ETRUN001" {
		t.Fatalf("magic = %q, want ETRUN001", encoded[0:8])
	}
	if v := binary.BigEndian.Uint16(encoded[8:10]); v != 4 {
		t.Fatalf("version = %d, want 4", v)
	}
	if g := binary.BigEndian.Uint64(encoded[10:18]); g != 7 {
		t.Fatalf("generation = %d, want 7", g)
	}

	off := 18
	for i, wantPath := range []string{"/tmp/et-snap/keys", "/tmp/et-snap/cas", "/tmp/et-snap/spool"} {
		n := int(binary.BigEndian.Uint16(encoded[off : off+2]))
		off += 2
		got := string(encoded[off : off+n])
		if got != wantPath {
			t.Fatalf("path[%d] = %q, want %q", i, got, wantPath)
		}
		off += n
	}
	if v := binary.BigEndian.Uint64(encoded[off : off+8]); v != 1024 {
		t.Fatalf("high_wm = %d, want 1024", v)
	}
	if v := binary.BigEndian.Uint64(encoded[off+8 : off+16]); v != 512 {
		t.Fatalf("low_wm = %d, want 512", v)
	}
	if v := binary.BigEndian.Uint32(encoded[off+16 : off+20]); v != 4 {
		t.Fatalf("max_main_files = %d, want 4", v)
	}
	if v := binary.BigEndian.Uint16(encoded[off+20 : off+22]); v != 2 {
		t.Fatalf("emergency_slots = %d, want 2", v)
	}
	if !bytes.Equal(encoded[off+22:off+54], bytes.Repeat([]byte{7}, 32)) {
		t.Fatalf("effective_config_hash mismatch")
	}
	off += 54

	if encoded[off] != 2 {
		t.Fatalf("recovery_gate = %d, want 2", encoded[off])
	}
	off++
	mLen := int(binary.BigEndian.Uint16(encoded[off : off+2]))
	off += 2
	if string(encoded[off:off+mLen]) != "pi_local_v1" {
		t.Fatalf("manifest = %q, want pi_local_v1", encoded[off:off+mLen])
	}
	off += mLen
	if rev := binary.BigEndian.Uint32(encoded[off : off+4]); rev != 1 {
		t.Fatalf("classifier_rev = %d, want 1", rev)
	}
	off += 4
	sLen := int(binary.BigEndian.Uint16(encoded[off : off+2]))
	off += 2
	if string(encoded[off:off+sLen]) != "/tmp/et-snap/runtime/evertraced-v1.sock" {
		t.Fatalf("socket = %q", encoded[off:off+sLen])
	}
	off += sLen
	if ms := binary.BigEndian.Uint32(encoded[off : off+4]); ms != 9500 {
		t.Fatalf("timeout_ms = %d, want 9500", ms)
	}

	gotActive, gotTimeout := mirrorPiTSReadRecoveryPolicy(encoded)
	if !gotActive || gotTimeout != 9500 {
		t.Fatalf("TS mirror = (%v, %d), want (true, 9500)", gotActive, gotTimeout)
	}

	disabledSnap := makeSnapshot(t, dataDir, wire.RecoveryGateDisabled, "", 1234)
	disabledBytes, err := disabledSnap.Encode()
	if err != nil {
		t.Fatalf("Encode disabled failed: %v", err)
	}
	gotActive, gotTimeout = mirrorPiTSReadRecoveryPolicy(disabledBytes)
	if gotActive || gotTimeout != 1234 {
		t.Fatalf("TS mirror disabled = (%v, %d), want (false, 1234)", gotActive, gotTimeout)
	}

	if nodeBin, err := exec.LookPath("node"); err == nil {
		start := strings.Index(tsSrc, "function readRecoveryPolicy()")
		end := strings.Index(tsSrc, "function invokeHook(")
		if start < 0 || end <= start {
			t.Fatalf("failed to locate readRecoveryPolicy in evertrace_pi_extension.ts")
		}
		fnBody := tsSrc[start:end]
		fnBody = strings.Replace(fnBody, "function readRecoveryPolicy(): { active: boolean; timeoutMs: number }", "function readRecoveryPolicy()", 1)

		tmpDir := t.TempDir()
		activePath := filepath.Join(tmpDir, "active.json")
		disabledPath := filepath.Join(tmpDir, "disabled.json")
		if err := os.WriteFile(activePath, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(disabledPath, disabledBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name       string
			path       string
			wantActive bool
			wantMs     int
		}{
			{"active", activePath, true, 9500},
			{"disabled", disabledPath, false, 1234},
		} {
			script := fmt.Sprintf(
				`const { readFileSync } = require("node:fs"); const EVERTRACE_RUNTIME_SNAPSHOT = %q; %s console.log(JSON.stringify(readRecoveryPolicy()));`,
				tc.path,
				fnBody,
			)
			out, err := exec.Command(nodeBin, "-e", script).CombinedOutput()
			if err != nil {
				t.Fatalf("node execution (%s) failed: %v\n%s", tc.name, err, out)
			}
			var res struct {
				Active    bool `json:"active"`
				TimeoutMs int  `json:"timeoutMs"`
			}
			if err := json.Unmarshal(bytes.TrimSpace(out), &res); err != nil {
				t.Fatalf("node output invalid JSON (%s): %q: %v", tc.name, out, err)
			}
			if res.Active != tc.wantActive || res.TimeoutMs != tc.wantMs {
				t.Fatalf("node readRecoveryPolicy(%s) = %+v, want active=%v timeoutMs=%d", tc.name, res, tc.wantActive, tc.wantMs)
			}
		}
	}
}

func TestSnapshotRoundTripAndSanitizedForBackup(t *testing.T) {
	snap := makeSnapshot(t, "/tmp/evertrace-runtime-snapshot-test", wire.RecoveryGateDisabled, "", 100)

	if err := snap.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	encoded, err := snap.Encode()
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	decoded, err := wire.DecodeSnapshot(encoded)
	if err != nil {
		t.Fatalf("DecodeSnapshot failed: %v", err)
	}
	if !reflect.DeepEqual(decoded, snap) {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", decoded, snap)
	}

	sanitized, err := snap.SanitizedForBackup()
	if err != nil {
		t.Fatalf("SanitizedForBackup failed: %v", err)
	}
	if !reflect.DeepEqual(sanitized, snap) {
		t.Fatalf("sanitized mismatch:\ngot  %+v\nwant %+v", sanitized, snap)
	}

	withTrailing := append(append([]byte(nil), encoded...), 0x00)
	if _, err := wire.DecodeSnapshot(withTrailing); !errors.Is(err, wire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for trailing byte, got %v", err)
	}

	for idx := len(encoded) - 5; idx < len(encoded); idx++ {
		badTrailer := append([]byte(nil), encoded...)
		badTrailer[idx] = 1
		if _, err := wire.DecodeSnapshot(badTrailer); !errors.Is(err, wire.ErrSnapshotInvalid) {
			t.Fatalf("expected ErrSnapshotInvalid for non-zero trailer byte[%d], got %v", idx, err)
		}
	}

	badGate := append([]byte(nil), encoded...)
	off := 18
	for i := 0; i < 3; i++ {
		off += 2 + int(binary.BigEndian.Uint16(badGate[off:off+2]))
	}
	off += 54
	badGate[off] = 1
	if _, err := wire.DecodeSnapshot(badGate); !errors.Is(err, wire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for gate byte 1, got %v", err)
	}

	defLimits := wire.DefaultSpoolLimits()
	if err := defLimits.Validate(); err != nil ||
		defLimits.HighWatermarkBytes != 64<<20 ||
		defLimits.LowWatermarkBytes != 48<<20 ||
		defLimits.MaxMainFiles != 16_384 ||
		defLimits.EmergencySlots != 8 {
		t.Fatalf("unexpected DefaultSpoolLimits: %+v err=%v", defLimits, err)
	}

	for _, badDir := range []string{"/tmp/bad\ndir", "/tmp/bad\rdir"} {
		if _, err := wire.ForDataDir(badDir, 1, defLimits, wire.RecoverySnapshotSettings{
			Gate:                   wire.RecoveryGateDisabled,
			PreflightTimeoutMs:     1000,
			EffectiveConfigHash:    testHash(1),
			ClassifierRevision:     1,
			MaxBundleBytes:         4096,
			MaxUntrackedFileBytes:  1024,
			MaxUntrackedTotalBytes: 2048,
		}); !errors.Is(err, wire.ErrSnapshotInvalid) {
			t.Errorf("ForDataDir(%q) = %v, want ErrSnapshotInvalid", badDir, err)
		}
	}
}

func TestSnapshotPublishAndLoadSecurity(t *testing.T) {
	dataDir := t.TempDir()
	snapPath := wire.SnapshotPath(dataDir)
	if !strings.HasSuffix(snapPath, "/runtime/hook-runtime-v1.json") {
		t.Fatalf("SnapshotPath = %q, must end with /runtime/hook-runtime-v1.json", snapPath)
	}

	snap := makeSnapshot(t, dataDir, wire.RecoveryGateActive, "pi_local_v1", 15000)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatalf("Publish failed: %v", err)
	}

	info, err := os.Lstat(snapPath)
	if err != nil {
		t.Fatalf("Lstat failed: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %04o, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Lstat(filepath.Dir(snapPath))
	if err != nil {
		t.Fatalf("Lstat parent failed: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("parent dir mode = %04o, want 0700", dirInfo.Mode().Perm())
	}

	loaded, err := wire.LoadRuntimeSnapshot(snapPath)
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot failed: %v", err)
	}
	if !reflect.DeepEqual(loaded, snap) {
		t.Fatalf("loaded mismatch: got %+v, want %+v", loaded, snap)
	}

	linkPath := filepath.Join(filepath.Dir(snapPath), "link.json")
	if err := os.Symlink(snapPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := wire.LoadRuntimeSnapshot(linkPath); !errors.Is(err, wire.ErrSnapshotInvalidType) {
		t.Fatalf("symlink load err = %v, want ErrSnapshotInvalidType", err)
	}

	if err := os.Chmod(snapPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := wire.LoadRuntimeSnapshot(snapPath); !errors.Is(err, wire.ErrSnapshotInvalidPerm) {
		t.Fatalf("0644 load err = %v, want ErrSnapshotInvalidPerm", err)
	}
}

func TestETRUN001v4ByteExactGoldenVectors(t *testing.T) {
	vectors := []struct {
		name          string
		hexBytes      string
		wantSHA256    string
		wantActive    bool
		wantTimeoutMs uint32
	}{
		{
			name:          "clean_empty",
			hexBytes:      "455452554e3030310004000000000000000100232f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f6b65797300222f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f63617300242f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f73706f6f6c000000000400000000000000030000000000004000089818b1f71b9f76673d297c8d2f9682d9fbf7074eb31d8d2a176e0bf41a8c27630000000000000100392f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f72756e74696d652f657665727472616365642d76312e736f636b000027100000000010000000000000000100000000000000080000000000000000",
			wantSHA256:    "6c9f690ed0de53517dae3ba3b028d5f1c7b2331257b54bf44758646ab4dcd205",
			wantActive:    false,
			wantTimeoutMs: 10000,
		},
		{
			name: "active_recovery_barrier",
			hexBytes: "455452554e3030310004000000000000002a00232f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f6b65797300222f766172" +
				"2f6c69622f6576657274726163652d676f6c64656e2f646174612f63617300242f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f73" +
				"706f6f6c000000000400000000000000030000000000004000089818b1f71b9f76673d297c8d2f9682d9fbf7074eb31d8d2a176e0bf41a8c276302001670692d" +
				"7265636f766572792d616461707465722d76310000000200392f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f72756e74696d652f" +
				"657665727472616365642d76312e736f636b00003a980000000010000000000000000100000000000000080000000000000000",
			wantSHA256:    "9688193dced91c2b070ed92c211b06ce360e38f35a8504ebe7f3048a3459cf2b",
			wantActive:    true,
			wantTimeoutMs: 15000,
		},
	}

	for _, tc := range vectors {
		raw, err := hex.DecodeString(tc.hexBytes)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", tc.name, err)
		}
		snap, err := wire.DecodeSnapshot(raw)
		if err != nil {
			t.Fatalf("%s: DecodeSnapshot failed: %v", tc.name, err)
		}
		reencoded, err := snap.Encode()
		if err != nil {
			t.Fatalf("%s: re-Encode failed: %v", tc.name, err)
		}
		if !bytes.Equal(reencoded, raw) {
			t.Fatalf("%s: Go Encode() differs from golden bytes!\ngot  len=%d\nwant len=%d", tc.name, len(reencoded), len(raw))
		}
		if tc.wantSHA256 != "" {
			sum := sha256.Sum256(reencoded)
			if got := hex.EncodeToString(sum[:]); got != tc.wantSHA256 {
				t.Fatalf("%s: sha256 = %s, want %s", tc.name, got, tc.wantSHA256)
			}
		}
		active, timeout := mirrorPiTSReadRecoveryPolicy(reencoded)
		if active != tc.wantActive || timeout != tc.wantTimeoutMs {
			t.Fatalf("%s: TS mirror = (%v, %d), want (%v, %d)", tc.name, active, timeout, tc.wantActive, tc.wantTimeoutMs)
		}
		sanBytesDirect, err := wire.SanitizeSnapshotBytes(raw)
		if err != nil {
			t.Fatalf("%s: SanitizeSnapshotBytes failed: %v", tc.name, err)
		}
		if !bytes.Equal(sanBytesDirect, raw) {
			t.Fatalf("%s: SanitizeSnapshotBytes modified clean snapshot", tc.name)
		}
		if err := wire.ValidateSnapshotBytes(sanBytesDirect); err != nil {
			t.Fatalf("%s: ValidateSnapshotBytes failed: %v", tc.name, err)
		}
	}
	if err := wire.ValidateSnapshotBytes([]byte("bad")); !errors.Is(err, wire.ErrSnapshotInvalid) {
		t.Fatalf("ValidateSnapshotBytes(bad) = %v, want ErrSnapshotInvalid", err)
	}
}
