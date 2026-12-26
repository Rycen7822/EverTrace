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
		t.Fatalf("Validate: %v", err)
	}
	encoded, err := snap.Encode()
	if err != nil || !json.Valid(encoded) {
		t.Fatalf("Encode = (%s, %v)", encoded, err)
	}
	decoded, err := wire.DecodeSnapshot(encoded)
	if err != nil || !reflect.DeepEqual(decoded, snap) {
		t.Fatalf("DecodeSnapshot = (%+v, %v)", decoded, err)
	}
	if dd, err := decoded.DataDir(); err != nil || dd != "/tmp/evertrace-runtime-snapshot-test" {
		t.Fatalf("DataDir = (%q, %v)", dd, err)
	}
	if sanitized, err := snap.SanitizedForBackup(); err != nil || !reflect.DeepEqual(sanitized, snap) {
		t.Fatalf("SanitizedForBackup = (%+v, %v)", sanitized, err)
	}
	if sanBytes, err := wire.SanitizeSnapshotBytes(encoded); err != nil || !bytes.Equal(sanBytes, encoded) || wire.ValidateSnapshotBytes(sanBytes) != nil {
		t.Fatalf("Sanitize/ValidateSnapshotBytes failed: err=%v", err)
	}
	if err := wire.ValidateSnapshotBytes([]byte("bad")); !errors.Is(err, wire.ErrSnapshotInvalid) {
		t.Fatalf("ValidateSnapshotBytes(bad) = %v, want ErrSnapshotInvalid", err)
	}

	for _, bad := range [][]byte{
		append(append([]byte(nil), encoded...), []byte(" {}")...),
		[]byte(`{"snapshot_version":5,"generation":1,"socket_path":"/tmp/d/runtime/evertraced-v1.sock","effective_config_hash":"` + strings.Repeat("07", 32) + `","extra":true}`),
	} {
		if _, err := wire.DecodeSnapshot(bad); !errors.Is(err, wire.ErrSnapshotInvalid) {
			t.Fatalf("DecodeSnapshot(%s) = %v, want ErrSnapshotInvalid", bad, err)
		}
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
		t.Fatalf("SnapshotPath = %q", snapPath)
	}
	snap := makeSnapshot(t, dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if info, err := os.Lstat(snapPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file stat = (%v, %v), want 0600", info, err)
	}
	if dirInfo, err := os.Lstat(filepath.Dir(snapPath)); err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("parent stat = (%v, %v), want 0700", dirInfo, err)
	}
	if loaded, err := wire.LoadRuntimeSnapshot(snapPath); err != nil || !reflect.DeepEqual(loaded, snap) {
		t.Fatalf("LoadRuntimeSnapshot = (%+v, %v)", loaded, err)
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
