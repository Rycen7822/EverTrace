package wire_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"evertrace/edge/wire"
)

func testHash(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

func makeSnapshot(t *testing.T, dataDir string) *wire.RuntimeSnapshot {
	t.Helper()
	snap, err := wire.ForDataDir(dataDir, 7, testHash(7))
	if err != nil {
		t.Fatalf("ForDataDir failed: %v", err)
	}
	return snap
}

func TestSnapshotRoundTripAndSanitizedForBackup(t *testing.T) {
	snap := makeSnapshot(t, "/tmp/evertrace-runtime-snapshot-test")

	if err := snap.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	encoded, err := snap.Encode()
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if !json.Valid(encoded) {
		t.Fatalf("encoded snapshot is not valid JSON: %s", encoded)
	}
	decoded, err := wire.DecodeSnapshot(encoded)
	if err != nil {
		t.Fatalf("DecodeSnapshot failed: %v", err)
	}
	if !reflect.DeepEqual(decoded, snap) {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", decoded, snap)
	}

	dd, err := decoded.DataDir()
	if err != nil || dd != "/tmp/evertrace-runtime-snapshot-test" {
		t.Fatalf("DataDir = (%q, %v)", dd, err)
	}

	sanitized, err := snap.SanitizedForBackup()
	if err != nil {
		t.Fatalf("SanitizedForBackup failed: %v", err)
	}
	if !reflect.DeepEqual(sanitized, snap) {
		t.Fatalf("sanitized mismatch:\ngot  %+v\nwant %+v", sanitized, snap)
	}

	sanBytes, err := wire.SanitizeSnapshotBytes(encoded)
	if err != nil {
		t.Fatalf("SanitizeSnapshotBytes failed: %v", err)
	}
	if !bytes.Equal(sanBytes, encoded) {
		t.Fatalf("SanitizeSnapshotBytes modified clean snapshot")
	}
	if err := wire.ValidateSnapshotBytes(sanBytes); err != nil {
		t.Fatalf("ValidateSnapshotBytes failed: %v", err)
	}
	if err := wire.ValidateSnapshotBytes([]byte("bad")); !errors.Is(err, wire.ErrSnapshotInvalid) {
		t.Fatalf("ValidateSnapshotBytes(bad) = %v, want ErrSnapshotInvalid", err)
	}

	withTrailing := append(append([]byte(nil), encoded...), []byte(" {}")...)
	if _, err := wire.DecodeSnapshot(withTrailing); !errors.Is(err, wire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for trailing JSON token, got %v", err)
	}

	unknownField := []byte(`{"snapshot_version":5,"generation":1,"socket_path":"/tmp/d/runtime/evertraced-v1.sock","effective_config_hash":"` +
		strings.Repeat("07", 32) + `","extra":true}`)
	if _, err := wire.DecodeSnapshot(unknownField); !errors.Is(err, wire.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid for unknown field, got %v", err)
	}

	for _, badDir := range []string{"/tmp/bad\ndir", "/tmp/bad\rdir"} {
		if _, err := wire.ForDataDir(badDir, 1, testHash(1)); !errors.Is(err, wire.ErrSnapshotInvalid) {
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

	snap := makeSnapshot(t, dataDir)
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
