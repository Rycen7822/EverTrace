//go:build linux

package testkit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/edge/ipc"
	"evertrace/edge/wire"
)

const (
	// LinuxSunPathMax is Linux's hard sockaddr_un.sun_path ceiling (including NUL).
	LinuxSunPathMax = 108
)

// TempDir allocates a short /tmp/et-* dir instead of t.TempDir() so UDS paths stay under Linux's 108-byte sun_path ceiling.
func TempDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "et-*")
	if err == nil {
		err = os.Chmod(dir, 0o700)
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}
	if err != nil {
		t.Fatalf("testkit.TempDir: %v", err)
	}
	t.Cleanup(func() {
		_ = makeTreeRemovable(dir)
		_ = os.RemoveAll(dir)
	})
	return dir
}

func makeTreeRemovable(root string) error {
	_ = os.Chmod(root, 0o700)
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
}

func Mkdir700(t testing.TB, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("testkit.Mkdir700(%s): %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("testkit.Mkdir700 chmod(%s): %v", path, err)
	}
}

func WriteFile600(t testing.TB, path string, data []byte) {
	t.Helper()
	Mkdir700(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("testkit.WriteFile600(%s): %v", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("testkit.WriteFile600 chmod(%s): %v", path, err)
	}
}

type TestEnv struct {
	Root         string
	DataDir      string
	RuntimeDir   string
	KeysDir      string
	CasDir       string
	SpoolDir     string
	StoreDir     string
	HomeDir      string
	ConfigPath   string
	SocketPath   string
	SnapshotPath string
}

func NewEnv(t testing.TB) *TestEnv {
	t.Helper()
	root := TempDir(t)
	dataDir := filepath.Join(root, "d")
	runtimeDir := filepath.Join(dataDir, "runtime")
	keysDir := filepath.Join(dataDir, "keys")
	casDir := filepath.Join(dataDir, "cas")
	spoolDir := filepath.Join(dataDir, "spool")
	storeDir := filepath.Join(dataDir, "store")
	homeDir := filepath.Join(root, "home")

	for _, dir := range []string{dataDir, runtimeDir, keysDir, casDir, spoolDir, storeDir, homeDir} {
		Mkdir700(t, dir)
	}

	env := &TestEnv{
		Root:         root,
		DataDir:      dataDir,
		RuntimeDir:   runtimeDir,
		KeysDir:      keysDir,
		CasDir:       casDir,
		SpoolDir:     spoolDir,
		StoreDir:     storeDir,
		HomeDir:      homeDir,
		ConfigPath:   filepath.Join(root, "config.toml"),
		SocketPath:   filepath.Join(runtimeDir, ipc.SocketFilename),
		SnapshotPath: wire.SnapshotPath(dataDir),
	}
	if len(env.SocketPath) >= LinuxSunPathMax {
		t.Fatalf("testkit.NewEnv: socket path %q (%d bytes) exceeds Linux sun_path limit %d",
			env.SocketPath, len(env.SocketPath), LinuxSunPathMax)
	}
	env.WriteConfig(t, "")
	return env
}

func (e *TestEnv) WriteConfig(t testing.TB, extraTOML string) string {
	t.Helper()
	src := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\n", e.DataDir)
	if extraTOML != "" {
		src += "\n" + extraTOML + "\n"
	}
	WriteFile600(t, e.ConfigPath, []byte(src))
	return e.ConfigPath
}

type SnapshotOptions struct {
	Generation                 uint64
	RecoveryGate               wire.RecoveryGateMode
	RecoveryAdapterManifestID  string
	RecoveryPreflightTimeoutMs uint32
	RecallCueGate              wire.RecallCueGateMode
	RecallCueAdapterManifestID string
	RecallCues                 []wire.RecallCueSnapshot
	ConfigHashByte             byte
}

func (e *TestEnv) PublishSnapshot(t testing.TB, opts SnapshotOptions) *wire.RuntimeSnapshot {
	t.Helper()
	gen := opts.Generation
	if gen == 0 {
		gen = 1
	}
	timeoutMs := opts.RecoveryPreflightTimeoutMs
	if timeoutMs == 0 {
		timeoutMs = 1_000
	}
	recManifest := opts.RecoveryAdapterManifestID
	if opts.RecoveryGate == wire.RecoveryGateActive && recManifest == "" {
		recManifest = "native-hook-v1-generation-1"
	}
	cueManifest := opts.RecallCueAdapterManifestID
	if opts.RecallCueGate == wire.RecallCueGateActive && cueManifest == "" {
		cueManifest = "native-hook-v1-generation-1"
	}
	hashByte := opts.ConfigHashByte
	if hashByte == 0 {
		hashByte = 1
	}
	var cfgHash [32]byte
	for i := range cfgHash {
		cfgHash[i] = hashByte
	}

	snap, err := wire.ForDataDir(
		e.DataDir,
		gen,
		wire.SpoolLimits{
			HighWatermarkBytes: 256 * 1024,
			LowWatermarkBytes:  64 * 1024,
			MaxMainFiles:       8,
			EmergencySlots:     2,
		},
		wire.RecoverySnapshotSettings{
			Gate:                       opts.RecoveryGate,
			PreflightTimeoutMs:         timeoutMs,
			EffectiveConfigHash:        cfgHash,
			AdapterManifestID:          recManifest,
			ClassifierRevision:         1,
			MaxBundleBytes:             4 << 20,
			MaxUntrackedFileBytes:      1 << 20,
			MaxUntrackedTotalBytes:     2 << 20,
			RecallCueGate:              opts.RecallCueGate,
			RecallCueAdapterManifestID: cueManifest,
		},
	)
	if err != nil {
		t.Fatalf("testkit.PublishSnapshot: ForDataDir: %v", err)
	}
	if len(opts.RecallCues) > 0 {
		snap.RecallCues = append([]wire.RecallCueSnapshot(nil), opts.RecallCues...)
	}
	if err := snap.Publish(e.SnapshotPath); err != nil {
		t.Fatalf("testkit.PublishSnapshot: Publish(%s): %v", e.SnapshotPath, err)
	}
	return snap
}

func (e *TestEnv) StartMockUDS(t testing.TB, buildID string, handler ipc.CommandHandler) *ipc.LocalServer {
	t.Helper()
	opts := ipc.DefaultServerOptions(buildID)
	return e.StartMockUDSWithOptions(t, opts, handler)
}

func (e *TestEnv) StartMockUDSWithOptions(t testing.TB, opts ipc.ServerOptions, handler ipc.CommandHandler) *ipc.LocalServer {
	t.Helper()
	srv, err := ipc.BindServer(e.DataDir, opts)
	if err != nil {
		t.Fatalf("testkit.StartMockUDS: BindServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, handler)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("testkit.StartMockUDS: server did not shut down within 5s")
		}
	})
	return srv
}

type FakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func NewFakeClock(start time.Time) *FakeClock {
	if start.IsZero() {
		start = time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	}
	return &FakeClock{now: start.UTC()}
}

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *FakeClock) NowUS() int64 {
	return c.Now().UnixMicro()
}

func (c *FakeClock) UnixMicro() int64 {
	return c.NowUS()
}

func (c *FakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

func (c *FakeClock) Set(ts time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = ts.UTC()
}
