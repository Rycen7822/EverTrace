package hostwire_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/pi"
)

func testHash(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

func makeSnapshot(t *testing.T, dataDir string, gate hostwire.RecoveryGateMode, manifest string, timeoutMs uint32) *hostwire.RuntimeSnapshot {
	t.Helper()
	snap, err := hostwire.ForDataDir(
		dataDir,
		7,
		hostwire.SpoolLimits{
			HighWatermarkBytes: 1024,
			LowWatermarkBytes:  512,
			MaxMainFiles:       4,
			EmergencySlots:     2,
		},
		hostwire.RecoverySnapshotSettings{
			Gate:                       gate,
			PreflightTimeoutMs:         timeoutMs,
			EffectiveConfigHash:        testHash(7),
			AdapterManifestID:          manifest,
			ClassifierRevision:         1,
			MaxBundleBytes:             4096,
			MaxUntrackedFileBytes:      1024,
			MaxUntrackedTotalBytes:     2048,
			RecallCueGate:              hostwire.RecallCueGateActive,
			RecallCueAdapterManifestID: "adapter:s22",
		},
	)
	if err != nil {
		t.Fatalf("ForDataDir failed: %v", err)
	}
	return snap
}

func makeCue(sessionID, laneUUID, attemptUUID string) hostwire.RecallCueSnapshot {
	cue := hostwire.RecallCueSnapshot{
		SessionID:             sessionID,
		ExecutionLaneID:       "lane:" + laneUUID,
		HostLaneKey:           "lane:" + sessionID,
		AdapterManifestID:     "adapter:s22",
		RuntimeGeneration:     7,
		RecallNeedHash:        hostwire.Digest32(testHash(8)),
		PresentationAttemptID: "present:" + attemptUUID,
		ExpiresAtUs:           math.MaxInt64,
	}
	cue.Seal()
	return cue
}

// mirrorPiTSReadRecoveryPolicy is an exact 1:1 translation of
// evertrace_pi_extension.ts:39-55 to verify wire offset parity regardless of
// whether Node.js is present.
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
	// Cross-check verbatim embedded evertrace_pi_extension.ts contains the exact ETRUN001 v4 parser invariants.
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
	activeSnap := makeSnapshot(t, dataDir, hostwire.RecoveryGateActive, "pi_local_v1", 9500)
	encoded, err := activeSnap.Encode()
	if err != nil {
		t.Fatalf("Encode active failed: %v", err)
	}

	// Verify exact magic, version, generation, and fixed offsets byte-for-byte.
	if string(encoded[0:8]) != "ETRUN001" {
		t.Fatalf("magic = %q, want ETRUN001", encoded[0:8])
	}
	if v := binary.BigEndian.Uint16(encoded[8:10]); v != 4 {
		t.Fatalf("version = %d, want 4", v)
	}
	if g := binary.BigEndian.Uint64(encoded[10:18]); g != 7 {
		t.Fatalf("generation = %d, want 7", g)
	}

	// Walk offsets manually and verify every single field position.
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
	// Fixed 54-byte block: 8 + 8 + 4 + 2 + 32 = 54.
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

	// Recovery gate MUST be byte 2 for Active.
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

	// Mirror TS reader check.
	gotActive, gotTimeout := mirrorPiTSReadRecoveryPolicy(encoded)
	if !gotActive || gotTimeout != 9500 {
		t.Fatalf("TS mirror = (%v, %d), want (true, 9500)", gotActive, gotTimeout)
	}

	disabledSnap := makeSnapshot(t, dataDir, hostwire.RecoveryGateDisabled, "", 1234)
	disabledBytes, err := disabledSnap.Encode()
	if err != nil {
		t.Fatalf("Encode disabled failed: %v", err)
	}
	gotActive, gotTimeout = mirrorPiTSReadRecoveryPolicy(disabledBytes)
	if gotActive || gotTimeout != 1234 {
		t.Fatalf("TS mirror disabled = (%v, %d), want (false, 1234)", gotActive, gotTimeout)
	}

	// If Node.js is available, execute the exact readRecoveryPolicy function from
	// internal/hostwire/pi/assets/evertrace_pi_extension.ts directly against published files!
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

func TestSnapshotRoundTripRecallCuesAndSanitizedForBackup(t *testing.T) {
	snap := makeSnapshot(t, "/tmp/evertrace-runtime-snapshot-test", hostwire.RecoveryGateDisabled, "", 100)
	cueA := makeCue("a", "019d0000-0000-7000-8000-000000000001", "019d0000-0000-7000-8000-000000000011")
	cueB := makeCue("b", "019d0000-0000-7000-8000-000000000002", "019d0000-0000-7000-8000-000000000012")
	snap.RecallCues = []hostwire.RecallCueSnapshot{cueA, cueB}

	if err := snap.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	encoded, err := snap.Encode()
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	decoded, err := hostwire.DecodeSnapshot(encoded)
	if err != nil {
		t.Fatalf("DecodeSnapshot failed: %v", err)
	}
	if !reflect.DeepEqual(decoded, snap) {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", decoded, snap)
	}

	// SanitizedForBackup clears recall_cues without mutating original.
	sanitized, err := snap.SanitizedForBackup()
	if err != nil {
		t.Fatalf("SanitizedForBackup failed: %v", err)
	}
	if len(sanitized.RecallCues) != 0 {
		t.Fatalf("sanitized recall_cues = %d, want 0", len(sanitized.RecallCues))
	}
	if len(snap.RecallCues) != 2 {
		t.Fatalf("original snapshot recall_cues mutated: len=%d", len(snap.RecallCues))
	}

	// Out-of-order recall cues rejected.
	snap.RecallCues = []hostwire.RecallCueSnapshot{cueB, cueA}
	if !errors.Is(snap.Validate(), hostwire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for unsorted recall cues")
	}

	// >32 recall cues rejected.
	many := make([]hostwire.RecallCueSnapshot, 33)
	for i := range many {
		many[i] = makeCue(
			fmt.Sprintf("s%02d", i),
			fmt.Sprintf("019d0000-0000-7000-8000-%012d", i+1),
			fmt.Sprintf("019d0000-0000-7000-8000-%012d", i+101),
		)
	}
	snap.RecallCues = many
	if !errors.Is(snap.Validate(), hostwire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for 33 recall cues")
	}

	// Trailing bytes rejected.
	withTrailing := append(append([]byte(nil), encoded...), 0x00)
	if _, err := hostwire.DecodeSnapshot(withTrailing); !errors.Is(err, hostwire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for trailing byte, got %v", err)
	}

	// Invalid recovery gate byte (1 instead of 0 or 2) rejected.
	badGate := append([]byte(nil), encoded...)
	// Find gate offset: 18 + 3*(2+path) + 54
	off := 18
	for i := 0; i < 3; i++ {
		off += 2 + int(binary.BigEndian.Uint16(badGate[off:off+2]))
	}
	off += 54
	badGate[off] = 1
	if _, err := hostwire.DecodeSnapshot(badGate); !errors.Is(err, hostwire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for gate byte 1, got %v", err)
	}

	// Tampered cue checksum rejected.
	badCue := cueA
	badCue.Checksum[0] ^= 0xff
	if badCue.Validate() {
		t.Fatalf("expected tampered cue checksum to fail validation")
	}

	// DefaultSpoolLimits matches canonical ETRUN001 v4 defaults and validates.
	defLimits := hostwire.DefaultSpoolLimits()
	if err := defLimits.Validate(); err != nil ||
		defLimits.HighWatermarkBytes != 64<<20 ||
		defLimits.LowWatermarkBytes != 48<<20 ||
		defLimits.MaxMainFiles != 16_384 ||
		defLimits.EmergencySlots != 8 {
		t.Fatalf("unexpected DefaultSpoolLimits: %+v err=%v", defLimits, err)
	}

	// Control characters (\n, \r) in data_dir are rejected by ValidLexicalAbsolutePath.
	for _, badDir := range []string{"/tmp/bad\ndir", "/tmp/bad\rdir"} {
		if _, err := hostwire.ForDataDir(badDir, 1, defLimits, hostwire.RecoverySnapshotSettings{
			Gate:                   hostwire.RecoveryGateDisabled,
			PreflightTimeoutMs:     1000,
			EffectiveConfigHash:    testHash(1),
			ClassifierRevision:     1,
			MaxBundleBytes:         4096,
			MaxUntrackedFileBytes:  1024,
			MaxUntrackedTotalBytes: 2048,
			RecallCueGate:          hostwire.RecallCueGateDisabled,
		}); !errors.Is(err, hostwire.ErrSnapshotInvalid) {
			t.Errorf("ForDataDir(%q) = %v, want ErrSnapshotInvalid", badDir, err)
		}
	}
}

func TestSnapshotPublishAndLoadSecurity(t *testing.T) {
	dataDir := t.TempDir()
	snapPath := hostwire.SnapshotPath(dataDir)
	if !strings.HasSuffix(snapPath, "/runtime/hook-runtime-v1.json") {
		t.Fatalf("SnapshotPath = %q, must end with /runtime/hook-runtime-v1.json", snapPath)
	}

	snap := makeSnapshot(t, dataDir, hostwire.RecoveryGateActive, "pi_local_v1", 15000)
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

	loaded, err := hostwire.LoadRuntimeSnapshot(snapPath)
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot failed: %v", err)
	}
	if !reflect.DeepEqual(loaded, snap) {
		t.Fatalf("loaded mismatch: got %+v, want %+v", loaded, snap)
	}

	// Symlink target rejected on load.
	linkPath := filepath.Join(filepath.Dir(snapPath), "link.json")
	if err := os.Symlink(snapPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := hostwire.LoadRuntimeSnapshot(linkPath); !errors.Is(err, hostwire.ErrSnapshotInvalidType) {
		t.Fatalf("symlink load err = %v, want ErrSnapshotInvalidType", err)
	}

	// Wrong permission (0644) rejected on load.
	if err := os.Chmod(snapPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := hostwire.LoadRuntimeSnapshot(snapPath); !errors.Is(err, hostwire.ErrSnapshotInvalidPerm) {
		t.Fatalf("0644 load err = %v, want ErrSnapshotInvalidPerm", err)
	}
}

func TestETRUN001v4ByteExactRustGoldenVectors(t *testing.T) {
	// Real Rust-generated ETRUN001 v4 hex vectors from fixtures/parity/pi_extension_contract_vectors.json.
	vectors := []struct {
		name           string
		hexBytes       string
		wantSHA256     string
		wantActive     bool
		wantTimeoutMs  uint32
		wantCueCount   int
		wantSanitizedB int
	}{
		{
			name:          "clean_empty",
			hexBytes:      "455452554e3030310004000000000000000100232f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f6b65797300222f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f63617300242f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f73706f6f6c000000000400000000000000030000000000004000089818b1f71b9f76673d297c8d2f9682d9fbf7074eb31d8d2a176e0bf41a8c27630000000000000100392f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f72756e74696d652f657665727472616365642d76312e736f636b000027100000000010000000000000000100000000000000080000000000000000",
			wantSHA256:    "6c9f690ed0de53517dae3ba3b028d5f1c7b2331257b54bf44758646ab4dcd205",
			wantActive:    false,
			wantTimeoutMs: 10000,
			wantCueCount:  0,
		},
		{
			name:           "active_recovery_barrier_and_recall_cues",
			hexBytes:       "455452554e3030310004000000000000002a00232f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f6b65797300222f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f63617300242f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f73706f6f6c000000000400000000000000030000000000004000089818b1f71b9f76673d297c8d2f9682d9fbf7074eb31d8d2a176e0bf41a8c276302001670692d7265636f766572792d616461707465722d76310000000200392f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f72756e74696d652f657665727472616365642d76312e736f636b00003a9800000000100000000000000001000000000000000800000001001870692d726563616c6c2d6375652d616461707465722d76310002000002247b2273657373696f6e5f6964223a22736573732d616c7068612d3031222c22657865637574696f6e5f6c616e655f6964223a226c616e653a30313936303030302d303030302d373030302d383030302d303030303030303030323031222c22686f73745f6c616e655f6b6579223a226c616e653a6d61696e222c22616461707465725f6d616e69666573745f6964223a2270692d726563616c6c2d6375652d616461707465722d7631222c2272756e74696d655f67656e65726174696f6e223a34322c22726563616c6c5f6e6565645f68617368223a5b33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33342c33345d2c2270726573656e746174696f6e5f617474656d70745f6964223a2270726573656e743a30313936303030302d303030302d373030302d383030302d303030303030303030333031222c22657870697265735f61745f7573223a313739383030303030303030303030302c22636865636b73756d223a5b3232322c3134332c3234322c3138372c3235332c39382c3132352c3133352c3230352c3135322c3131382c38372c3232362c3231312c3139382c3131362c3131352c302c3135392c3231312c3132312c32372c3133382c3235322c3233382c38352c312c39382c3139352c3233302c322c3231355d7d0000021f7b2273657373696f6e5f6964223a22736573732d626574612d3032222c22657865637574696f6e5f6c616e655f6964223a226c616e653a30313936303030302d303030302d373030302d383030302d303030303030303030323032222c22686f73745f6c616e655f6b6579223a226c616e653a776f726b65722de4b8ade69687222c22616461707465725f6d616e69666573745f6964223a2270692d726563616c6c2d6375652d616461707465722d7631222c2272756e74696d655f67656e65726174696f6e223a34322c22726563616c6c5f6e6565645f68617368223a5b35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35312c35315d2c2270726573656e746174696f6e5f617474656d70745f6964223a2270726573656e743a30313936303030302d303030302d373030302d383030302d303030303030303030333032222c22657870697265735f61745f7573223a313739383030303036303030303030302c22636865636b73756d223a5b35322c37342c3134312c302c3234352c3231312c3230372c31362c3135362c3135372c32352c37382c37302c32322c38322c31302c3135392c382c36372c3133352c3132392c392c312c35392c3130322c3233372c3234362c35322c34372c38382c33302c31315d7d",
			wantSHA256:     "e3a98006edc97388b3d02abc2aa7005203cfed8e2410b3f766be0fb1cde4f606",
			wantActive:     true,
			wantTimeoutMs:  15000,
			wantCueCount:   2,
			wantSanitizedB: 328,
		},
		{
			name:          "sanitized_for_backup",
			hexBytes:      "455452554e3030310004000000000000002a00232f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f6b65797300222f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f63617300242f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f73706f6f6c000000000400000000000000030000000000004000089818b1f71b9f76673d297c8d2f9682d9fbf7074eb31d8d2a176e0bf41a8c276302001670692d7265636f766572792d616461707465722d76310000000200392f7661722f6c69622f6576657274726163652d676f6c64656e2f646174612f72756e74696d652f657665727472616365642d76312e736f636b00003a9800000000100000000000000001000000000000000800000001001870692d726563616c6c2d6375652d616461707465722d76310000",
			wantActive:    true,
			wantTimeoutMs: 15000,
			wantCueCount:  0,
		},
	}

	var sanitizedGolden []byte
	for _, tc := range vectors {
		raw, err := hex.DecodeString(tc.hexBytes)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", tc.name, err)
		}
		if tc.name == "sanitized_for_backup" {
			sanitizedGolden = raw
		}
		snap, err := hostwire.DecodeSnapshot(raw)
		if err != nil {
			t.Fatalf("%s: DecodeSnapshot failed: %v", tc.name, err)
		}
		if len(snap.RecallCues) != tc.wantCueCount {
			t.Fatalf("%s: cue count = %d, want %d", tc.name, len(snap.RecallCues), tc.wantCueCount)
		}
		reencoded, err := snap.Encode()
		if err != nil {
			t.Fatalf("%s: re-Encode failed: %v", tc.name, err)
		}
		if !bytes.Equal(reencoded, raw) {
			t.Fatalf("%s: Go Encode() differs from Rust golden bytes!\ngot  len=%d\nwant len=%d", tc.name, len(reencoded), len(raw))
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
		if tc.wantSanitizedB > 0 {
			san, err := snap.SanitizedForBackup()
			if err != nil {
				t.Fatalf("%s: SanitizedForBackup failed: %v", tc.name, err)
			}
			sanBytes, err := san.Encode()
			if err != nil {
				t.Fatalf("%s: sanitized Encode failed: %v", tc.name, err)
			}
			if len(sanBytes) != tc.wantSanitizedB {
				t.Fatalf("%s: sanitized len = %d, want %d", tc.name, len(sanBytes), tc.wantSanitizedB)
			}
			// Compare against third vector once loaded below.
			_ = sanitizedGolden
		}
	}
	// Verify active.SanitizedForBackup() matches Rust's sanitized_for_backup vector byte-for-byte.
	activeRaw, _ := hex.DecodeString(vectors[1].hexBytes)
	activeSnap, err := hostwire.DecodeSnapshot(activeRaw)
	if err != nil {
		t.Fatal(err)
	}
	sanSnap, err := activeSnap.SanitizedForBackup()
	if err != nil {
		t.Fatal(err)
	}
	sanBytes, err := sanSnap.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sanBytes, sanitizedGolden) {
		t.Fatalf("SanitizedForBackup bytes differ from Rust golden vector")
	}
	sanBytesDirect, err := hostwire.SanitizeSnapshotBytes(activeRaw)
	if err != nil {
		t.Fatalf("SanitizeSnapshotBytes failed: %v", err)
	}
	if !bytes.Equal(sanBytesDirect, sanitizedGolden) {
		t.Fatalf("SanitizeSnapshotBytes differs from Rust golden vector")
	}
	if err := hostwire.ValidateSnapshotBytes(sanBytesDirect); err != nil {
		t.Fatalf("ValidateSnapshotBytes failed: %v", err)
	}
	if err := hostwire.ValidateSnapshotBytes([]byte("bad")); !errors.Is(err, hostwire.ErrSnapshotInvalid) {
		t.Fatalf("ValidateSnapshotBytes(bad) = %v, want ErrSnapshotInvalid", err)
	}
}
