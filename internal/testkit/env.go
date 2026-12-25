//go:build linux

// Package testkit provides the shared hermetic test harness for EverTrace Go v2
// unit, integration, black-box E2E, and stress suites.
//
// All UDS-bearing temporary environments allocate short paths under /tmp/et-*
// to stay well below Linux's 108-byte UNIX_PATH_MAX (sun_path) limit even under
// deeply nested subtests.
package testkit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
)

const (
	// LinuxSunPathMax is Linux's hard sockaddr_un.sun_path ceiling (including NUL).
	LinuxSunPathMax = 108
)

// procUmaskMu coordinates in-process ipc.BindServer calls (which briefly set
// process-wide umask 0177 so UDS sockets are born 0600) against concurrent
// directory creation and subprocess fork/exec calls across parallel tests.
// Readers (subprocess Start / Mkdir700) hold RLock only for the brief syscall
// window so subprocesses still execute concurrently at full parallelism.
var procUmaskMu sync.RWMutex

// TempDir creates a short private (0700) directory under /tmp (`et-*`) so Unix
// domain sockets inside it never exceed Linux's 108-byte sun_path limit, and
// registers deterministic cleanup with t.Cleanup.
func TempDir(t testing.TB) string {
	t.Helper()
	procUmaskMu.RLock()
	dir, err := os.MkdirTemp("/tmp", "et-*")
	if err == nil {
		err = os.Chmod(dir, 0o700)
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}
	procUmaskMu.RUnlock()
	if err != nil {
		t.Fatalf("testkit.TempDir: %v", err)
	}
	t.Cleanup(func() {
		// Ensure unreadable test subdirs (e.g. 0000 failure-injection dirs) can be removed.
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

// Mkdir700 creates path (and any missing parents) step-by-step, enforcing mode
// 0700 on each created segment immediately. Doing this per-segment avoids EACCES
// when another parallel test calls ipc.BindServer (which briefly sets umask 0177).
func Mkdir700(t testing.TB, path string) {
	t.Helper()
	procUmaskMu.RLock()
	defer procUmaskMu.RUnlock()
	clean := filepath.Clean(path)
	var missing []string
	cur := clean
	for {
		if st, err := os.Stat(cur); err == nil {
			if !st.IsDir() {
				t.Fatalf("testkit.Mkdir700(%s): %s exists and is not a directory", path, cur)
			}
			break
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		dir := missing[i]
		if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
			t.Fatalf("testkit.Mkdir700(%s): mkdir %s: %v", path, dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("testkit.Mkdir700 chmod(%s): %v", dir, err)
		}
	}
	if err := os.Chmod(clean, 0o700); err != nil {
		t.Fatalf("testkit.Mkdir700 chmod(%s): %v", clean, err)
	}
}

// WriteFile600 writes data to path with private 0600 permissions, ensuring its
// parent directory exists with mode 0700.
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

// TestEnv encapsulates an isolated, short-path EverTrace workspace for tests.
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

// NewEnv creates an isolated TestEnv rooted at a short /tmp/et-* directory with
// 0700 directories and a valid default config.toml.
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
		SnapshotPath: hostwire.SnapshotPath(dataDir),
	}
	if len(env.SocketPath) >= LinuxSunPathMax {
		t.Fatalf("testkit.NewEnv: socket path %q (%d bytes) exceeds Linux sun_path limit %d",
			env.SocketPath, len(env.SocketPath), LinuxSunPathMax)
	}
	env.WriteConfig(t, "")
	return env
}

// WriteConfig writes a valid config_version=1 TOML config pointing runtime.data_dir
// at e.DataDir, appending extraTOML if non-empty.
func (e *TestEnv) WriteConfig(t testing.TB, extraTOML string) string {
	t.Helper()
	src := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\n", e.DataDir)
	if extraTOML != "" {
		src += "\n" + extraTOML + "\n"
	}
	WriteFile600(t, e.ConfigPath, []byte(src))
	return e.ConfigPath
}

// WriteRawConfig overwrites e.ConfigPath with exact raw bytes (e.g., to test
// malformed TOML or secret-leak handling).
func (e *TestEnv) WriteRawConfig(t testing.TB, raw string) string {
	t.Helper()
	WriteFile600(t, e.ConfigPath, []byte(raw))
	return e.ConfigPath
}

// SnapshotOptions customizes an ETRUN001 v4 RuntimeSnapshot published by TestEnv.
type SnapshotOptions struct {
	Generation                 uint64
	RecoveryGate               hostwire.RecoveryGateMode
	RecoveryAdapterManifestID  string
	RecoveryPreflightTimeoutMs uint32
	RecallCueGate              hostwire.RecallCueGateMode
	RecallCueAdapterManifestID string
	RecallCues                 []hostwire.RecallCueSnapshot
	ConfigHashByte             byte
}

// PublishSnapshot constructs and atomically publishes a valid ETRUN001 v4
// RuntimeSnapshot at e.SnapshotPath (`<data_dir>/runtime/hook-runtime-v1.json`).
func (e *TestEnv) PublishSnapshot(t testing.TB, opts SnapshotOptions) *hostwire.RuntimeSnapshot {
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
	if opts.RecoveryGate == hostwire.RecoveryGateActive && recManifest == "" {
		recManifest = "native-hook-v1-generation-1"
	}
	cueManifest := opts.RecallCueAdapterManifestID
	if opts.RecallCueGate == hostwire.RecallCueGateActive && cueManifest == "" {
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

	snap, err := hostwire.ForDataDir(
		e.DataDir,
		gen,
		hostwire.SpoolLimits{
			HighWatermarkBytes: 256 * 1024,
			LowWatermarkBytes:  64 * 1024,
			MaxMainFiles:       8,
			EmergencySlots:     2,
		},
		hostwire.RecoverySnapshotSettings{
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
		snap.RecallCues = append([]hostwire.RecallCueSnapshot(nil), opts.RecallCues...)
	}
	if err := snap.Publish(e.SnapshotPath); err != nil {
		t.Fatalf("testkit.PublishSnapshot: Publish(%s): %v", e.SnapshotPath, err)
	}
	return snap
}

// StartMockUDS binds an in-process ipc.LocalServer at e.SocketPath, starts
// serving handler in the background, and shuts it down cleanly on t.Cleanup.
func (e *TestEnv) StartMockUDS(t testing.TB, buildID string, handler ipc.CommandHandler) *ipc.LocalServer {
	t.Helper()
	opts := ipc.DefaultServerOptions(buildID)
	return e.StartMockUDSWithOptions(t, opts, handler)
}

// StartMockUDSWithOptions binds an in-process ipc.LocalServer with custom
// ServerOptions at e.SocketPath and registers clean shutdown on t.Cleanup.
func (e *TestEnv) StartMockUDSWithOptions(t testing.TB, opts ipc.ServerOptions, handler ipc.CommandHandler) *ipc.LocalServer {
	t.Helper()
	procUmaskMu.Lock()
	srv, err := ipc.BindServer(e.DataDir, opts)
	procUmaskMu.Unlock()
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

// FakeClock is a thread-safe deterministic clock for tests (satisfies llm.Clock).
type FakeClock struct {
	mu  sync.Mutex
	now time.Time
}

// NewFakeClock creates a FakeClock initialized to start (or 2026-10-18T12:00:00Z if zero).
func NewFakeClock(start time.Time) *FakeClock {
	if start.IsZero() {
		start = time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	}
	return &FakeClock{now: start.UTC()}
}

// Now returns the current mock time.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// NowUS returns the current mock time in Unix microseconds (satisfies llm.Clock).
func (c *FakeClock) NowUS() int64 {
	return c.Now().UnixMicro()
}

// UnixMicro returns the current mock time in Unix microseconds.
func (c *FakeClock) UnixMicro() int64 {
	return c.NowUS()
}

// Advance moves the mock clock forward by d and returns the new time.
func (c *FakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

// Set sets the mock clock to ts.
func (c *FakeClock) Set(ts time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = ts.UTC()
}
