//go:build linux

package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/app/scheduler"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
	"evertrace/hosts/importer"
	"evertrace/hosts/recovery"
	"evertrace/storage/store"
	"evertrace/storage/vector"
)

const testBuildVersion = "test-daemon-v2"

type testDaemonEnv struct {
	root       string
	home       string
	dataDir    string
	configPath string
	lookupEnv  func(string) (string, bool)
}

func newTestDaemonEnv(t *testing.T, extraTOML string) *testDaemonEnv {
	t.Helper()
	// Use short /tmp directory to stay well under Linux UNIX_PATH_MAX (108 bytes).
	root, err := os.MkdirTemp("/tmp", "etd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	home := filepath.Join(root, "h")
	dataDir := filepath.Join(root, "d")
	mustMkdirs(t, home, dataDir)

	cfgPath := filepath.Join(root, "config.toml")
	src := renderTestConfig(dataDir, "info", extraTOML)
	mustWriteFile(t, cfgPath, src)

	envMap := map[string]string{
		"HOME":                 home,
		"EVERTRACE_CONFIG":     cfgPath,
		"EVERTRACE_TEST_TOKEN": "sk-test-dummy-token-000000000000",
	}
	return &testDaemonEnv{
		root:       root,
		home:       home,
		dataDir:    dataDir,
		configPath: cfgPath,
		lookupEnv: func(k string) (string, bool) {
			v, ok := envMap[k]
			return v, ok
		},
	}
}

func startTestDaemon(t *testing.T, env *testDaemonEnv, opts Options) (*Daemon, chan os.Signal, <-chan error) {
	t.Helper()
	sigCh := make(chan os.Signal, 4)
	if opts.ConfigPath == "" {
		opts.ConfigPath = env.configPath
	}
	if opts.BuildVersion == "" {
		opts.BuildVersion = testBuildVersion
	}
	if opts.LookupEnv == nil {
		opts.LookupEnv = env.lookupEnv
	}
	if opts.SignalCh == nil {
		opts.SignalCh = sigCh
	}
	if opts.ConfigPollInterval <= 0 {
		opts.ConfigPollInterval = 100 * time.Millisecond
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = 2 * time.Second
	}

	d, err := Open(context.Background(), opts)
	if err != nil {
		t.Fatalf("daemon.Open: %v", err)
	}

	errCh := make(chan error, 1)
	doneCh := make(chan struct{})
	go func() {
		errCh <- d.Serve(context.Background())
		close(doneCh)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, cErr := ipc.Connect(context.Background(), d.SocketPath(), opts.BuildVersion, ipc.ClientCLI, time.Second)
		if cErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	t.Cleanup(func() {
		select {
		case sigCh <- syscall.SIGTERM:
		default:
		}
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
			t.Errorf("daemon did not shut down within 5s")
		}
	})
	return d, sigCh, errCh
}

func renderTestConfig(dataDir, logLevel, extra string) string {
	return fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = %q\n%s", dataDir, logLevel, extra)
}

func mustMkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initDirtyGitRepo(t *testing.T, dir, fileName, initial, modified string, extraFiles map[string]string) {
	t.Helper()
	runGitCmd(t, dir, "init", "-q")
	target := filepath.Join(dir, fileName)
	mustWriteFile(t, target, initial)
	addArgs := []string{"add", fileName}
	for rel, content := range extraFiles {
		full := filepath.Join(dir, rel)
		mustMkdirs(t, filepath.Dir(full))
		mustWriteFile(t, full, content)
		addArgs = append(addArgs, rel)
	}
	runGitCmd(t, dir, addArgs...)
	runGitCmd(t, dir, "commit", "-q", "-m", "init")
	mustWriteFile(t, target, modified)
}

type worktreeAdmission struct {
	repoID model.RepositoryID
	wtID   model.WorktreeID
	dir    string
}

func admitTestWorktreeTx(t *testing.T, tx *store.Tx, w worktreeAdmission, nowUS int64) error {
	t.Helper()
	var gitStat syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(w.dir, ".git"), &gitStat); err != nil {
		return fmt.Errorf("stat %s/.git: %w", w.dir, err)
	}
	dir := w.dir
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID: w.repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
		CommonDirDev: int64(gitStat.Dev), CommonDirIno: int64(gitStat.Ino),
		CurrentPath: dir, RecordedAtUS: nowUS, PayloadJSON: `{}`,
	}); err != nil {
		return err
	}
	return tx.UpsertWorktree(store.Worktree{
		WorktreeID: w.wtID.String(), WorktreeRevision: 1, IsCurrent: true,
		RepositoryID: w.repoID.String(), Kind: "main", Lifecycle: "active",
		CurrentPath: &dir, RecordedAtUS: nowUS, PayloadJSON: `{}`,
	})
}

func admitTestWorktrees(t *testing.T, dataDir string, items ...worktreeAdmission) {
	t.Helper()
	st, err := store.OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("pre-open store: %v", err)
	}
	defer func() { _ = st.Close() }()
	nowUS := time.Now().UnixMicro()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, item := range items {
			if err := admitTestWorktreeTx(t, tx, item, nowUS); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("admit worktrees: %v", err)
	}
}

func dialTestIPC(t *testing.T, d *Daemon, kind ipc.ClientKind, timeout time.Duration) *ipc.LocalClient {
	t.Helper()
	c, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, kind, timeout)
	if err != nil {
		t.Fatalf("ipc.Connect(%s): %v", kind, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func assertIPCErrorCode(t *testing.T, err error, want model.ErrorCode) {
	t.Helper()
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != want {
		t.Fatalf("err = %v, want IPC error code %q", err, want)
	}
}

func waitUntil(t *testing.T, timeout, interval time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(interval)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func assertHealthMode(t *testing.T, cli *ipc.LocalClient, want ipc.HealthMode) *ipc.HealthResponse {
	t.Helper()
	resp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil || resp.Kind != ipc.ResponseHealth || resp.Health == nil {
		t.Fatalf("Health RPC: resp=%+v err=%v", resp, err)
	}
	if want == ipc.HealthModeNormal && !resp.Health.Validate() {
		t.Fatalf("Health normal Validate() failed: %+v", resp.Health)
	}
	if !resp.Health.ValidateAnyMode() || resp.Health.Mode != want {
		t.Fatalf("Health mode = %q (valid=%v), want %q", resp.Health.Mode, resp.Health.ValidateAnyMode(), want)
	}
	return resp.Health
}

func startMaintenanceBarrierHold(t *testing.T, d *Daemon) func() {
	t.Helper()
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- d.Barrier().RunExclusive(context.Background(), scheduler.MaintenanceHooks{}, func(_ context.Context) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	var once sync.Once
	releaseFn := func() {
		once.Do(func() {
			close(release)
			if err := <-done; err != nil {
				t.Errorf("RunExclusive: %v", err)
			}
		})
	}
	t.Cleanup(releaseFn)
	return releaseFn
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func assertMaintenanceModeErr(t *testing.T, op string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded, want maintenance_mode error", op)
	}
	var domErr *model.DomainError
	if !errors.As(err, &domErr) || domErr.Code != model.ErrorMaintenanceMode {
		t.Fatalf("%s err = %v, want DomainError(%s)", op, err, model.ErrorMaintenanceMode)
	}
}

func readConfigAuditState(t *testing.T, st *store.Store) (effHash [32]byte, currentJSON, lastAuditJSON string, auditCount int64) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		effHash = meta.EffectiveConfigHash
		if meta.ConfigCurrentJSON != nil {
			currentJSON = *meta.ConfigCurrentJSON
		}
		if meta.ConfigAttemptJSON != nil {
			lastAuditJSON = *meta.ConfigAttemptJSON
		}
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM governance_audit_events`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if stmt.Step() {
			auditCount = stmt.ColumnInt64(0)
		}
		return stmt.Err()
	}); err != nil {
		t.Fatalf("readConfigAuditState: %v", err)
	}
	return effHash, currentJSON, lastAuditJSON, auditCount
}

func atomicWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := fmt.Sprintf("%s.%d.tmp", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatalf("write temp %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		t.Fatalf("rename %s -> %s: %v", tmp, path, err)
	}
}

type snapFileState struct {
	raw  []byte
	stat syscall.Stat_t
}

func captureSnapState(t *testing.T, snapPath string) snapFileState {
	t.Helper()
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read runtime snapshot: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(snapPath, &st); err != nil {
		t.Fatalf("stat runtime snapshot: %v", err)
	}
	return snapFileState{raw: raw, stat: st}
}

func assertSnapUnchanged(t *testing.T, snapPath string, orig snapFileState, label string) {
	t.Helper()
	after := captureSnapState(t, snapPath)
	if !bytes.Equal(after.raw, orig.raw) || after.stat.Ino != orig.stat.Ino || after.stat.Mtim != orig.stat.Mtim {
		t.Fatalf("runtime/hook-runtime-v1.json mutated %s (ino %d->%d)", label, orig.stat.Ino, after.stat.Ino)
	}
}

func assertWebUICallbacksBlockedInMaintenance(t *testing.T, ctx context.Context, d *Daemon, suffix, editedSrc, sessID string) {
	t.Helper()
	rawSum := sha256.Sum256([]byte(editedSrc))
	fileHash := hex.EncodeToString(rawSum[:])
	checks := []struct {
		name string
		call func() error
	}{
		{"ConfigRead", func() error { _, err := d.ConfigRead(ctx); return err }},
		{"ConfigWriteOptimistic", func() error {
			_, err := d.ConfigWriteOptimistic(ctx, model.NewRequestID().String(), editedSrc, fileHash, config.ReloadSourceWeb)
			return err
		}},
		{"ConfigReload", func() error {
			_, err := d.ConfigReload(ctx, model.NewRequestID().String(), config.ReloadSourceWeb)
			return err
		}},
		{"TriggerDeepDream", func() error { _, err := d.TriggerDeepDream(ctx, model.NewRequestID(), nil); return err }},
		{"QueueSessionImport", func() error { _, err := d.QueueSessionImport(ctx, model.NewRequestID().String(), sessID); return err }},
		{"RevokeSessionAccess", func() error { _, err := d.RevokeSessionAccess(ctx, model.NewRequestID().String(), sessID); return err }},
		{"RunRegisteredHostCanary", func() error { _, err := d.RunRegisteredHostCanary(ctx, "codex_installed", nil); return err }},
	}
	for _, chk := range checks {
		assertMaintenanceModeErr(t, chk.name+suffix, chk.call())
	}
}

func TestParseStartupArgsAndResolveConfigPath(t *testing.T) {
	args, err := ParseStartupArgs([]string{"--version"})
	if err != nil || !args.Version {
		t.Fatalf("ParseStartupArgs(--version) = %+v, %v", args, err)
	}
	args, err = ParseStartupArgs([]string{"--verify-journal", "--config", "/tmp/c.toml", "--browse-only", "--maintenance"})
	if err != nil || args.ConfigPath != "/tmp/c.toml" || !args.VerifyJournal || !args.BrowseOnly || !args.Maintenance {
		t.Fatalf("unexpected parsed args: %+v, %v", args, err)
	}
	for _, bad := range [][]string{
		{"--version", "--maintenance"},
		{"--config"},
		{"--config", ""},
		{"--maintenance", "--maintenance"},
		{"--unknown"},
	} {
		if _, err := ParseStartupArgs(bad); err == nil {
			t.Fatalf("expected ParseStartupArgs(%v) to fail", bad)
		}
	}

	env := map[string]string{"HOME": "/home/alice", "EVERTRACE_CONFIG": "/etc/evertrace/custom.toml"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	for _, tc := range []struct {
		explicit string
		unsetKey string
		want     string
		wantErr  bool
	}{
		{explicit: "/explicit/config.toml", want: "/explicit/config.toml"},
		{want: "/etc/evertrace/custom.toml"},
		{unsetKey: "EVERTRACE_CONFIG", want: "/home/alice/.evertrace/config.toml"},
		{unsetKey: "HOME", wantErr: true},
	} {
		if tc.unsetKey != "" {
			delete(env, tc.unsetKey)
		}
		p, err := ResolveConfigPath(tc.explicit, lookup)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected ResolveConfigPath(%q) to fail", tc.explicit)
			}
			continue
		}
		if err != nil || p != tc.want {
			t.Fatalf("ResolveConfigPath(%q) = (%q, %v), want %q", tc.explicit, p, err, tc.want)
		}
	}
}

func TestDaemonBootHealthAndDualWriterLock(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, sigCh, errCh := startTestDaemon(t, env, Options{})

	snapPath := wire.SnapshotPath(d.DataDir())
	info, err := os.Lstat(snapPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot lstat = (%v, %v), want perm 0600", info, err)
	}
	if snap, err := wire.LoadRuntimeSnapshot(snapPath); err != nil || snap.Generation != 1 {
		t.Fatalf("LoadRuntimeSnapshot: snap=%+v err=%v", snap, err)
	}

	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)
	health := assertHealthMode(t, cli, ipc.HealthModeNormal)
	if health.EffectiveConfigHash != d.ConfigManager().Admit().HashHex() {
		t.Fatalf("unexpected Health payload: %+v", health)
	}

	if d2, err := Open(context.Background(), Options{
		ConfigPath: env.configPath, BuildVersion: testBuildVersion,
		LookupEnv: env.lookupEnv, SignalCh: make(chan os.Signal, 1),
	}); err == nil {
		d2.Close()
		t.Fatalf("expected second daemon on same data_dir to fail writer lock")
	}

	sockPath := d.SocketPath()
	sigCh <- syscall.SIGTERM
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("daemon Serve returned err on SIGTERM: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("daemon did not exit after SIGTERM")
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %q to be removed on graceful shutdown, err=%v", sockPath, err)
	}
}

func TestDaemonPreRegisteredSignalRetainedDuringStartup(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	sigCh := make(chan os.Signal, 2)
	sigCh <- syscall.SIGTERM

	d, err := Open(context.Background(), Options{
		ConfigPath: env.configPath, BuildVersion: testBuildVersion, LookupEnv: env.lookupEnv, SignalCh: sigCh,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- d.Serve(context.Background()) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error on pre-registered SIGTERM: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Serve ignored pre-registered SIGTERM")
	}
}

func TestDaemonConfigReadWriteReloadAndPoll(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{ConfigPollInterval: 50 * time.Millisecond})
	ctx := context.Background()
	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)

	readResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || readResp.ConfigDocument == nil {
		t.Fatalf("ConfigRead: resp=%+v err=%v", readResp, err)
	}
	doc := readResp.ConfigDocument
	origHash := doc.ActiveHash

	_, err = cli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:        ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{Source: doc.Source, ExpectedFileHash: strings.Repeat("0", 64)},
	})
	assertIPCErrorCode(t, err, model.ErrorConflict)

	const testEndpoint = "https://circuit-test.invalid"
	for i := 0; i < 4; i++ {
		d.CircuitBreaker().RecordTransportFailure(testEndpoint)
	}
	if d.CircuitBreaker().CooldownRemaining(testEndpoint) <= 0 {
		t.Fatalf("expected circuit breaker to be in cooldown before reload")
	}

	updatedSrc := renderTestConfig(env.dataDir, "debug", "\n[llm]\nmax_concurrency = 3\n")
	writeResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:        ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{Source: updatedSrc, ExpectedFileHash: doc.FileHash},
	})
	if err != nil || writeResp.ConfigReload == nil || writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigWrite: resp=%+v err=%v", writeResp, err)
	}
	if d.ConfigManager().Admit().HashHex() == origHash || d.CircuitBreaker().CooldownRemaining(testEndpoint) != 0 ||
		d.Semaphore().Limit() != 3 || d.RuntimeSnapshot() == nil ||
		d.RuntimeSnapshot().EffectiveConfigHash != d.ConfigManager().Admit().Hash() {
		t.Fatalf("post-ConfigWrite state check failed (sem=%d)", d.Semaphore().Limit())
	}

	restartSrc := renderTestConfig(filepath.Join(env.root, "d2"), "debug", "\n[llm]\nmax_concurrency = 3\n")
	mustWriteFile(t, env.configPath, restartSrc)
	reloadReqID := model.NewRequestID()
	reloadResp, err := cli.Call(ctx, reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp.ConfigReload == nil ||
		reloadResp.ConfigReload.Outcome != ipc.ConfigReloadRestartRequired || reloadResp.ConfigReload.PendingHash == nil {
		t.Fatalf("expected RestartRequired with PendingHash, got resp=%+v err=%v", reloadResp, err)
	}
	replayResp, err := cli.Call(ctx, reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || replayResp.ConfigReload == nil || replayResp.ConfigReload.Outcome != ipc.ConfigReloadRestartRequired {
		t.Fatalf("ConfigReload replay mismatch: resp=%+v err=%v", replayResp, err)
	}

	beforePollHash := d.ConfigManager().Admit().HashHex()
	mustWriteFile(t, env.configPath, renderTestConfig(env.dataDir, "warn", "\n[llm]\nmax_concurrency = 2\n"))
	waitUntil(t, 2*time.Second, 25*time.Millisecond, "background config poll apply", func() bool {
		return d.ConfigManager().Admit().HashHex() != beforePollHash && d.Semaphore().Limit() == 2
	})
}

func TestDaemonMcpBindingCallReturned(t *testing.T) {
	requireGit(t)

	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{})

	repoDir := filepath.Join(env.root, "mcp-repo")
	mustMkdirs(t, repoDir)
	runGitCmd(t, repoDir, "init", "-q")

	repoID, wtID, laneID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewExecutionLaneID()
	taskID, taskRevID := model.NewTaskID(), model.NewRevisionID()
	wsID, wsRevID := model.NewWorkstreamID(), model.NewRevisionID()
	epID, epRevID := model.NewWorkEpisodeID(), model.NewRevisionID()
	opID, bindID := model.NewOperationID(), model.NewWorkBindingRevisionID()
	procID, procRevID := model.NewProcedureID(), model.NewRevisionID()
	nowUS := time.Now().UnixMicro()

	epRec := model.WorkEpisode{
		EpisodeID: epID, RevisionID: epRevID, RevisionGeneration: 1,
		TaskID: taskID, WorkstreamID: wsID, RepositoryInstanceID: &repoID, WorktreeInstanceID: &wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal: "zebrafish deployment rollout", PhaseKind: model.PhaseImplement, PhaseLabel: "implement",
			PrimaryTargets: codec.NonNilSlice[string]{"zebrafish"}, EntryConditions: codec.NonNilSlice[string]{"bound"},
			AcceptanceBoundary: "zebrafish smoke ok", ExpectedStateTransition: "verified",
		},
		SessionIDs: codec.NonNilSlice[string]{"sess-1"}, LifecycleStatus: model.EpisodeOpen,
		BoundaryStatus: model.BoundaryProvisional, SourceWatermark: 10,
	}
	procObj := model.ProcedureRevision{
		ProcedureID: procID, RevisionID: procRevID, RevisionGeneration: 1, SourceWatermark: 1, CreatedAtUS: nowUS,
		Draft: model.ProcedureDraft{
			Scope: model.RepositoryScope(repoID), Title: "Zebrafish Deployment Checklist",
			Summary: "Always run zebrafish smoke verification before rollout.", Kind: model.ProcedureKindWorkflow,
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintExists(model.FieldPhase),
			CompletionExpr:     model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
			When: model.ProcedureWhen{
				Goals: codec.NonNilSlice[string]{"zebrafish"}, Targets: codec.NonNilSlice[string]{"zebrafish"},
				Signals: codec.NonNilSlice[string]{"zebrafish"}, Stage: "implement",
				Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
			},
			Actions: model.ProcedureActions{
				Stages: codec.NonNilSlice[string]{"Run zebrafish smoke check"},
				Avoid:  codec.NonNilSlice[string]{}, Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"zebrafish smoke ok"},
				Abort:   codec.NonNilSlice[string]{"zebrafish smoke error"},
				Verify:  codec.NonNilSlice[string]{"confirm zebrafish status"},
			},
			Pitfalls: codec.NonNilSlice[string]{}, EvidenceRefs: codec.NonNilSlice[string]{"ref:zebrafish-1"},
			SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
	}
	if err := procObj.Validate(); err != nil {
		t.Fatalf("procObj.Validate: %v", err)
	}
	mustJSON := func(v any) string {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		return string(b)
	}
	taskJSON := mustJSON(map[string]any{
		"task_id": taskID.String(), "revision_id": taskRevID.String(), "lifecycle": "active",
		"canonical_goal": "zebrafish deployment rollout", "request_root_refs": []string{"req:root-1"},
	})
	wsJSON := mustJSON(map[string]any{
		"workstream_id": wsID.String(), "task_id": taskID.String(), "status": "active",
		"execution_lane_ids": []string{laneID.String()}, "active_episode_id": epID.String(),
		"repository_instance_id": repoID.String(), "active_worktree_instance_id": wtID.String(),
	})
	epJSON := mustJSON(epRec)
	bindJSON := mustJSON(map[string]any{
		"work_binding_revision_id": bindID.String(), "operation_id": opID.String(), "assignment_status": "resolved",
		"task_id": taskID.String(), "workstream_id": wsID.String(), "episode_id": epID.String(), "scope_effect_refs": []string{},
	})
	procJSON := mustJSON(procObj)

	repoIDStr, wtIDStr, epIDStr, taskIDStr, wsIDStr := repoID.String(), wtID.String(), epID.String(), taskID.String(), wsID.String()
	if err := d.Store().WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := admitTestWorktreeTx(t, tx, worktreeAdmission{repoID: repoID, wtID: wtID, dir: repoDir}, nowUS); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: taskRevID.String(), TaskID: taskIDStr, IsCurrent: true, Lifecycle: "active",
			CanonicalGoal: "zebrafish deployment rollout", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: taskJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: wsRevID.String(), WorkstreamID: wsIDStr, IsCurrent: true, TaskID: taskIDStr,
			RepositoryID: &repoIDStr, WorktreeID: &wtIDStr, Status: "active", PayloadJSON: wsJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRevID.String(), EpisodeID: epIDStr, IsCurrent: true, TaskID: taskIDStr, WorkstreamID: wsIDStr,
			RepositoryID: &repoIDStr, WorktreeID: &wtIDStr, LifecycleStatus: string(model.EpisodeOpen),
			BoundaryStatus: string(model.BoundaryProvisional), SourceWatermark: 10, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: epJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: bindID.String(), RecordKind: "work_binding", ObjectID: opID.String(), RevisionID: bindID.String(),
			Generation: 1, IsCurrent: true, PrimaryTaskID: &taskIDStr, PrimaryWorkstreamID: &wsIDStr, EpisodeID: &epIDStr,
			RepositoryID: &repoIDStr, WorktreeID: &wtIDStr, ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: bindJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procRevID.String(), ProcedureID: procID.String(), IsCurrent: true,
			ScopeKind: string(model.ScopeRepository), RepositoryID: &repoIDStr,
			PublicationState: string(model.ProcedureActiveStable), Title: procObj.Draft.Title, Summary: procObj.Draft.Summary,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: procJSON,
		}); err != nil {
			return err
		}
		objKind, cur, life, auth := "procedure_revision", "current", "active", "objective_evidence"
		ct, comp, candID, srcRef := string(model.ContentTrustObserved), "complete", procRevID.String(), procID.String()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "obj:" + procRevID.String(), RowVariant: "object", CandidateID: &candID, SourceRef: &srcRef,
			ObjectKind: &objKind, Currentness: &cur, Lifecycle: &life, Authority: &auth,
			InstructionAuthority: string(model.InstructionAuthorityNone), ContentTrust: &ct, CaptureCompleteness: &comp,
			RepositoryID: &repoIDStr, EventTimeUS: nowUS, RecordedAtUS: nowUS, TimeDomain: "event_time", RetrievalCompleteness: "complete",
			Text: "Zebrafish Deployment Checklist Always run zebrafish smoke verification before rollout.",
		})
		return err
	}); err != nil {
		t.Fatalf("seed procedure: %v", err)
	}

	hook := dialTestIPC(t, d, ipc.ClientHook, 2*time.Second)
	agentCodex := "codex"
	bindResp, err := hook.RequestMcpBinding(context.Background(), ipc.McpBindingIssueCommand{
		SessionID: "sess-1", TurnID: "turn-1", ToolUseID: "tool-1", AgentID: &agentCodex, BoundCwd: &repoDir,
		OriginalInput: model.McpToolInput{
			Action: model.McpActionSearch, Workspace: "@active", Input: "zebrafish", Refs: codec.NonNilSlice[string]{},
		},
		LauncherProtocolRevision: 1,
	})
	if err != nil || !strings.HasPrefix(bindResp.BoundWorkspace, "@bound:v1:") {
		t.Fatalf("IssueMcpBinding: resp=%+v err=%v", bindResp, err)
	}

	mcpClient := dialTestIPC(t, d, ipc.ClientMCP, 2*time.Second)
	searchResp, err := mcpClient.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action: model.McpActionSearch, Workspace: bindResp.BoundWorkspace, Input: "zebrafish", Refs: codec.NonNilSlice[string]{},
			},
			ClientCwd: repoDir,
		},
	})
	if err != nil || searchResp.Kind != ipc.ResponseMcpResult || searchResp.McpResult == nil {
		t.Fatalf("McpCall(search): resp=%+v err=%v", searchResp, err)
	}
	if len(searchResp.McpResult.Items.Procedures) != 1 ||
		searchResp.McpResult.Items.Procedures[0].ObjectRevisionRef == nil ||
		*searchResp.McpResult.Items.Procedures[0].ObjectRevisionRef != procRevID.String() {
		t.Fatalf("expected 1 procedure card for %s in search result, got %+v", procRevID, searchResp.McpResult)
	}
}

func TestDaemonObserveSessionSourceAndImportAdmin(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{})
	ctx := context.Background()

	sessDir := filepath.Join(env.home, ".codex", "sessions", "2026", "12", "25")
	wsDir := filepath.Join(env.root, "ws")
	mustMkdirs(t, sessDir, wsDir)
	sessID := "01950000-0000-7000-8000-000000000001"
	transcriptPath := filepath.Join(sessDir, "rollout-2026-12-25T00-00-00-"+sessID+".jsonl")
	metaLine := fmt.Sprintf(
		`{"timestamp":"2026-12-25T00:00:00Z","type":"session_meta","payload":`+
			`{"id":%q,"timestamp":"2026-12-25T00:00:00Z","cwd":%q,"originator":"codex_cli_rs"}}`,
		sessID, wsDir,
	)
	mustWriteFile(t, transcriptPath, strings.Join([]string{
		metaLine,
		`{"timestamp":"2026-12-25T00:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"hello evertrace"}}`,
		"",
	}, "\n"))

	hook := dialTestIPC(t, d, ipc.ClientHook, 2*time.Second)
	obsResp, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID: sessID, TranscriptPath: transcriptPath, FreshSessionCwd: &wsDir,
		},
	})
	if err != nil || obsResp.Kind != ipc.ResponseSessionSourceObserved || obsResp.SessionSourceObserved == nil {
		t.Fatalf("ObserveSessionSource: resp=%+v err=%v", obsResp, err)
	}

	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)
	adminReqID := model.NewRequestID()
	adminCmd := ipc.Command{
		Kind:               ipc.CommandSessionImportAdmin,
		SessionImportAdmin: &ipc.SessionImportAdminCommand{SessionID: sessID, Action: ipc.SessionImportRevokeAccess},
	}
	admResp, err := cli.Call(ctx, adminReqID, adminCmd)
	if err != nil || admResp.Kind != ipc.ResponseSessionImportAdmin || admResp.SessionImportAdmin == nil {
		t.Fatalf("SessionImportAdmin: resp=%+v err=%v", admResp, err)
	}
	replayResp, err := cli.Call(ctx, adminReqID, adminCmd)
	if err != nil || replayResp.SessionImportAdmin == nil || replayResp.SessionImportAdmin.Status != admResp.SessionImportAdmin.Status {
		t.Fatalf("SessionImportAdmin replay: resp=%+v err=%v", replayResp, err)
	}
}

func TestDaemonRecoveryBarrierRequestRecoveryAndStartupReconcile(t *testing.T) {
	requireGit(t)

	env := newTestDaemonEnv(t, "")
	wtDir := filepath.Join(env.root, "repo-wt")
	mustMkdirs(t, wtDir)
	initDirtyGitRepo(t, wtDir, "hello.txt", "line1\nline2\n", "line1\nline2-modified\n", nil)

	orphanBundleID := model.NewRecoveryBundleID()
	orphanReqID := model.NewRecoveryCaptureRequestID()
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	{
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatalf("pre-open store: %v", err)
		}
		nowUS := time.Now().UnixMicro()
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if err := admitTestWorktreeTx(t, tx, worktreeAdmission{repoID: repoID, wtID: wtID, dir: wtDir}, nowUS); err != nil {
				return err
			}
			return tx.UpsertRecoveryBundle(store.RecoveryBundle{
				BundleID: orphanBundleID.String(), RequestID: orphanReqID.String(),
				RepositoryID: repoID.String(), WorktreeID: wtID.String(),
				Status: string(recovery.StatusPending), CreatedAtUS: nowUS - 10_000_000, MetadataJSON: `{}`,
			})
		}); err != nil {
			_ = st.Close()
			t.Fatalf("seed repo/worktree/orphan: %v", err)
		}
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{RecoveryAdapterManifestID: "manifest-rec-test"})

	var orphanStatus string
	if err := d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		b, err := rx.GetRecoveryBundle(orphanBundleID.String())
		if err != nil {
			return err
		}
		orphanStatus = b.Status
		return nil
	}); err != nil {
		t.Fatalf("read orphan bundle: %v", err)
	}
	if orphanStatus != string(recovery.StatusTimedOut) {
		t.Fatalf("orphan bundle status = %q, want timed_out", orphanStatus)
	}

	barReqID := model.NewRecoveryCaptureRequestID()
	if err := d.Store().WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID: model.NewRecoveryBundleID().String(), RequestID: barReqID.String(),
			RepositoryID: repoID.String(), WorktreeID: wtID.String(),
			Status: string(recovery.StatusPending), CreatedAtUS: time.Now().UnixMicro(),
			MetadataJSON: `{"adapter_manifest_id":"manifest-rec-test","destructive_class":"git_reset_hard","command_digest":"cmd-1"}`,
		})
	}); err != nil {
		t.Fatalf("seed pending barrier request: %v", err)
	}

	hook := dialTestIPC(t, d, ipc.ClientHook, 5*time.Second)
	loc := ipc.RecoveryBarrierLocator{
		SpoolRecordID: "spool-rec-1", RecoveryCaptureRequestID: barReqID, PendingRevisionID: model.NewRevisionID(),
	}
	term, err := hook.RequestRecoveryBarrier(context.Background(), loc)
	if err != nil || !term.Validate() || term.Status != ipc.RecoveryRequestComplete || term.RecoveryBundleID == nil {
		t.Fatalf("RequestRecoveryBarrier: term=%+v err=%v", term, err)
	}
	term2, err := hook.RequestRecoveryBarrier(context.Background(), loc)
	if err != nil || term2.RecoveryBundleID == nil || *term2.RecoveryBundleID != *term.RecoveryBundleID {
		t.Fatalf("RecoveryBarrier replay mismatch: %+v vs %+v, err=%v", term2, term, err)
	}
}

func TestDaemonTriggerDeepDreamAndHumanGovernanceAndBackupSanitizer(t *testing.T) {
	env := newTestDaemonEnv(t, "\n[llm]\nenabled = false\n")
	d, _, _ := startTestDaemon(t, env, Options{})
	ctx := context.Background()

	snapCopy := *d.RuntimeSnapshot()
	rawSnap, err := snapCopy.Encode()
	if err != nil {
		t.Fatalf("encode snap: %v", err)
	}
	sanitizedBytes, err := wire.SanitizeSnapshotBytes(rawSnap)
	if err != nil {
		t.Fatalf("wire.SanitizeSnapshotBytes: %v", err)
	}
	if err := wire.ValidateSnapshotBytes(sanitizedBytes); err != nil {
		t.Fatalf("wire.ValidateSnapshotBytes: %v", err)
	}
	if _, err := wire.DecodeSnapshot(sanitizedBytes); err != nil {
		t.Fatalf("decode sanitized snapshot: %v", err)
	}
	tamperedSnap := append([]byte(nil), rawSnap...)
	tamperedSnap[len(tamperedSnap)-1] = 1
	if err := wire.ValidateSnapshotBytes(tamperedSnap); err == nil {
		t.Fatal("expected ValidateSnapshotBytes to reject non-zero trailer byte")
	}
	if err := snapCopy.Publish(wire.SnapshotPath(d.DataDir())); err != nil {
		t.Fatalf("publish live snap: %v", err)
	}

	cli := dialTestIPC(t, d, ipc.ClientCLI, 5*time.Second)

	ddReqID := model.NewRequestID()
	ddCmd := ipc.Command{Kind: ipc.CommandTriggerDeepDream, TriggerDeepDream: &ipc.TriggerDeepDreamCommand{}}
	for _, label := range []string{"initial", "replay"} {
		ddResp, err := cli.Call(ctx, ddReqID, ddCmd)
		if err != nil || ddResp.DeepDreamTriggered == nil || ddResp.DeepDreamTriggered.Status != ipc.DeepDreamLLMUnavailable {
			t.Fatalf("TriggerDeepDream(%s): resp=%+v err=%v", label, ddResp, err)
		}
	}
	otherRepo := model.NewRepositoryID()
	if _, err := cli.Call(ctx, ddReqID, ipc.Command{
		Kind: ipc.CommandTriggerDeepDream, TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: &otherRepo},
	}); err == nil {
		t.Fatalf("expected conflict when replaying TriggerDeepDream request_id with different repo")
	}

	readGov := func(kind ipc.HumanReadKind) *ipc.HumanGovernanceResponse {
		t.Helper()
		resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
			Kind: ipc.CommandHumanGovernance,
			HumanGovernance: &ipc.HumanGovernanceRequest{
				Operation: ipc.HumanGovernanceRead, Read: &ipc.HumanReadRequest{Kind: kind},
			},
		})
		if err != nil || resp.HumanGovernance == nil {
			t.Fatalf("HumanGovernance Read(%s): resp=%+v err=%v", kind, resp, err)
		}
		return resp.HumanGovernance
	}

	if st := readGov(ipc.HumanReadState); st.State == nil {
		t.Fatalf("HumanGovernance Read(State) returned nil State")
	}
	diag := readGov(ipc.HumanReadDiagnostics)
	if diag.Diagnostics == nil || !diag.Diagnostics.Validate() || len(diag.RegisteredHosts) != 3 {
		t.Fatalf("HumanGovernance Read(Diagnostics): %+v", diag)
	}

	canaryResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:                    ipc.CommandRunRegisteredHostCanary,
		RunRegisteredHostCanary: &ipc.RunRegisteredHostCanaryCommand{HostID: "codex_installed"},
	})
	if err != nil || canaryResp.HostCanary == nil || canaryResp.HostCanary.Status != ipc.HostCanaryUnavailable {
		t.Fatalf("RunRegisteredHostCanary(codex_installed): resp=%+v err=%v", canaryResp, err)
	}

	var backupReqID model.RequestID
	var bkAction *ipc.HumanActionResult
	for attempt := 0; attempt < 5; attempt++ {
		st := readGov(ipc.HumanReadState)
		backupReqID = model.NewRequestID()
		bkResp, err := cli.Call(ctx, backupReqID, ipc.Command{
			Kind: ipc.CommandHumanGovernance,
			HumanGovernance: &ipc.HumanGovernanceRequest{
				Operation: ipc.HumanGovernanceAct, ExpectedFrontier: st.State.Frontier,
				Action: &ipc.HumanActionRequest{Kind: ipc.HumanActionCreateBackup},
			},
		})
		if err != nil || bkResp.HumanGovernance == nil || bkResp.HumanGovernance.Action == nil {
			t.Fatalf("HumanGovernance CreateBackup: resp=%+v err=%v", bkResp, err)
		}
		bkAction = bkResp.HumanGovernance.Action
		if bkAction.Status == ipc.HumanActionApplied {
			break
		}
		if bkAction.Status != ipc.HumanActionConflict {
			t.Fatalf("HumanGovernance CreateBackup unexpected action=%+v", bkAction)
		}
	}
	if bkAction == nil || bkAction.Status != ipc.HumanActionApplied {
		t.Fatalf("HumanGovernance CreateBackup did not apply: %+v", bkAction)
	}

	var jobState string
	waitUntil(t, 5*time.Second, 30*time.Millisecond, "quiesced backup job terminal state", func() bool {
		_ = d.Store().WithReadTx(ctx, func(rx *store.ReadTx) error {
			if j, err := rx.GetJob(backupReqID.String()); err == nil {
				jobState = j.State
			}
			return nil
		})
		return jobState == "succeeded" || jobState == "failed"
	})
	if jobState != "succeeded" {
		t.Fatalf("expected quiesced backup job to succeed, got state=%q", jobState)
	}
	backupDir := filepath.Join(d.DataDir(), "backups", "backup-"+backupReqID.String())
	if _, err := wire.LoadRuntimeSnapshot(filepath.Join(backupDir, store.RuntimeSnapshotRelPath)); err != nil {
		t.Fatalf("load backed-up runtime snapshot: %v", err)
	}
}

func TestDaemonWebLeaseSingleActiveAndImmediateEOFShutdown(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	var (
		startCount     atomic.Int32
		shutdownCount  atomic.Int32
		shutdownCalled = make(chan time.Duration, 4)
	)
	starter := WebLeaseStarterFunc(func(_ context.Context, _ uint16) (string, func(context.Context) error, error) {
		port := 18470 + int(startCount.Add(1))
		return fmt.Sprintf("127.0.0.1:%d", port), func(ctx context.Context) error {
			shutdownCount.Add(1)
			var rem time.Duration
			if dl, ok := ctx.Deadline(); ok {
				rem = time.Until(dl)
			}
			shutdownCalled <- rem
			return nil
		}, nil
	})

	d, _, _ := startTestDaemon(t, env, Options{WebLeaseStarter: starter})
	activeHash := d.ConfigManager().Admit().HashHex()
	callLease := func(hash string) (*ipc.LocalClient, ipc.Response, error) {
		c := dialTestIPC(t, d, ipc.ClientWeb, 2*time.Second)
		resp, err := c.Call(context.Background(), model.NewRequestID(), ipc.Command{
			Kind: ipc.CommandWebLease, WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: hash},
		})
		return c, resp, err
	}

	webBad, _, err := callLease(strings.Repeat("a", 64))
	_ = webBad.Close()
	assertIPCErrorCode(t, err, model.ErrorConflict)

	web1, resp1, err := callLease(activeHash)
	if err != nil || resp1.Kind != ipc.ResponseWebLeaseReady || resp1.WebLeaseReady == nil ||
		resp1.WebLeaseReady.Port != 18471 || resp1.WebLeaseReady.URL != "http://127.0.0.1:18471/" {
		t.Fatalf("WebLease #1: resp=%+v err=%v", resp1, err)
	}

	web2, _, err := callLease(activeHash)
	_ = web2.Close()
	assertIPCErrorCode(t, err, model.ErrorConflict)

	closedAt := time.Now()
	_ = web1.Close()
	select {
	case rem := <-shutdownCalled:
		if elapsed := time.Since(closedAt); elapsed > time.Second {
			t.Fatalf("WebLease shutdown took %v after UDS EOF, expected immediate", elapsed)
		}
		if rem <= 500*time.Millisecond || rem > 2500*time.Millisecond {
			t.Fatalf("WebLease shutdown context deadline remaining = %v, want ~2s", rem)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("WebLease shutdown was NOT called on UDS EOF")
	}

	waitUntil(t, 2*time.Second, 10*time.Millisecond, "web lease inactive", func() bool { return !d.webLeases.Active() })
	_, resp3, err := callLease(activeHash)
	if err != nil || resp3.WebLeaseReady == nil || resp3.WebLeaseReady.Port != 18472 {
		t.Fatalf("WebLease #2 after EOF release: resp=%+v err=%v", resp3, err)
	}
}

func TestDaemonMaintenanceStartupAndRuntimeBarrier(t *testing.T) {
	ctx := context.Background()

	envMaint := newTestDaemonEnv(t, "")
	dMaint, _, _ := startTestDaemon(t, envMaint, Options{Maintenance: true})
	cliM := dialTestIPC(t, dMaint, ipc.ClientCLI, 2*time.Second)
	assertHealthMode(t, cliM, ipc.HealthModeMaintenance)
	_, err := cliM.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	assertIPCErrorCode(t, err, model.ErrorMaintenanceMode)

	envNorm := newTestDaemonEnv(t, "")
	dNorm, _, _ := startTestDaemon(t, envNorm, Options{
		WebLeaseStarter: WebLeaseStarterFunc(func(_ context.Context, _ uint16) (string, func(context.Context) error, error) {
			return "127.0.0.1:18490", func(context.Context) error { return nil }, nil
		}),
	})
	releaseBarrier := startMaintenanceBarrierHold(t, dNorm)

	cliN := dialTestIPC(t, dNorm, ipc.ClientCLI, 2*time.Second)
	assertHealthMode(t, cliN, ipc.HealthModeMaintenance)
	_, err = cliN.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	assertIPCErrorCode(t, err, model.ErrorMaintenanceMode)

	webM := dialTestIPC(t, dNorm, ipc.ClientWeb, 2*time.Second)
	_, err = webM.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: dNorm.ConfigManager().Admit().HashHex()},
	})
	_ = webM.Close()
	assertIPCErrorCode(t, err, model.ErrorMaintenanceMode)

	releaseBarrier()
	assertHealthMode(t, cliN, ipc.HealthModeNormal)
}

func TestDaemonBrowseOnlyVerifyJournalAndZeroGoroutineLeak(t *testing.T) {
	envBrowse := newTestDaemonEnv(t, "")
	dBrowse, _, _ := startTestDaemon(t, envBrowse, Options{BrowseOnly: true, VerifyJournal: true})
	if !dBrowse.Scheduler().Paused() {
		t.Fatalf("expected scheduler paused in --browse-only mode")
	}
	assertHealthMode(t, dialTestIPC(t, dBrowse, ipc.ClientCLI, 2*time.Second), ipc.HealthModeNormal)

	envCorrupt := newTestDaemonEnv(t, "")
	{
		st, err := store.OpenWriter(envCorrupt.dataDir)
		if err != nil {
			t.Fatalf("open corrupt fixture store: %v", err)
		}
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: "doc-parity-1", RowVariant: "object",
				InstructionAuthority: string(model.InstructionAuthorityNone),
				TimeDomain:           "none", RetrievalCompleteness: "complete", Text: "parity test document",
			}); err != nil {
				return err
			}
			return tx.Conn().Exec(`DELETE FROM search_fts`)
		}); err != nil {
			_ = st.Close()
			t.Fatalf("corrupt FTS parity: %v", err)
		}
		_ = st.Close()
	}
	if dBad, err := Open(context.Background(), Options{
		ConfigPath: envCorrupt.configPath, VerifyJournal: true,
		BuildVersion: testBuildVersion, LookupEnv: envCorrupt.lookupEnv, SignalCh: make(chan os.Signal, 1),
	}); err == nil {
		dBad.Close()
		t.Fatalf("expected --verify-journal to reject broken FTS5 parity")
	}

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	envLeak := newTestDaemonEnv(t, "")
	sigCh := make(chan os.Signal, 2)
	dLeak, err := Open(context.Background(), Options{
		ConfigPath: envLeak.configPath, BuildVersion: testBuildVersion, LookupEnv: envLeak.lookupEnv,
		SignalCh: sigCh, ConfigPollInterval: 50 * time.Millisecond,
		WebLeaseStarter: WebLeaseStarterFunc(func(_ context.Context, _ uint16) (string, func(context.Context) error, error) {
			return "127.0.0.1:18499", func(context.Context) error { return nil }, nil
		}),
	})
	if err != nil {
		t.Fatalf("Open leak test daemon: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- dLeak.Serve(context.Background()) }()

	c, err := ipc.Connect(context.Background(), dLeak.SocketPath(), testBuildVersion, ipc.ClientWeb, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect leak test web: %v", err)
	}
	if _, err := c.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: dLeak.ConfigManager().Admit().HashHex()},
	}); err != nil {
		t.Fatalf("WebLease in leak test: %v", err)
	}

	sigCh <- syscall.SIGTERM
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve error in leak test: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("leak test daemon did not stop within 4s")
	}
	_ = c.Close()

	waitUntil(t, 2*time.Second, 25*time.Millisecond, fmt.Sprintf("goroutines <= baseline(%d)", baseline), func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= baseline
	})
}

func TestDaemonObserveCodexChildSessionWithAgentID(t *testing.T) {
	requireGit(t)

	env := newTestDaemonEnv(t, "")
	codexHome := filepath.Join(env.root, "codex")
	sessDir := filepath.Join(codexHome, "sessions", "2026", "10", "17")
	workspace := filepath.Join(env.root, "workspace")
	mustMkdirs(t, sessDir, workspace)
	if err := os.Chmod(codexHome, 0o700); err != nil {
		t.Fatalf("chmod codexHome: %v", err)
	}

	runGitCmd(t, workspace, "init", "-q", "-b", "main")
	runGitCmd(t, workspace, "commit", "--allow-empty", "-qm", "source locator")
	wsCanon, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		t.Fatalf("EvalSymlinks(workspace): %v", err)
	}
	head := runGitCmd(t, workspace, "rev-parse", "HEAD")
	mustWriteFile(t, filepath.Join(codexHome, "config.toml"), fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", wsCanon))

	origLookup := env.lookupEnv
	env.lookupEnv = func(k string) (string, bool) {
		if k == "CODEX_HOME" {
			return codexHome, true
		}
		return origLookup(k)
	}

	d, _, _ := startTestDaemon(t, env, Options{})
	const (
		rootThread  = "019d0000-0000-7000-8000-0000000000c1"
		childThread = "019d0000-0000-7000-8000-0000000000c2"
		wrongThread = "019d0000-0000-7000-8000-0000000000c3"
	)

	writeRollout := func(threadID string) string {
		p := filepath.Join(sessDir, "rollout-2026-10-17T00-00-00-"+threadID+".jsonl")
		mustWriteFile(t, p, fmt.Sprintf(
			`{"timestamp":"2026-10-17T00:00:00Z","type":"session_meta","payload":{"id":%q,"session_id":%q,"cwd":%q,"git":{"commit_hash":%q}}}`+"\n",
			threadID, rootThread, wsCanon, head,
		))
		return p
	}
	rootTranscript := writeRollout(rootThread)
	childTranscript := writeRollout(childThread)

	hook := dialTestIPC(t, d, ipc.ClientHook, 2*time.Second)
	childID, wrongID := childThread, wrongThread
	for _, tc := range []struct {
		name       string
		agentID    *string
		transcript string
	}{
		{"root", nil, rootTranscript},
		{"child", &childID, childTranscript},
	} {
		resp, err := hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
			Kind: ipc.CommandObserveSessionSource,
			ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
				SessionID: rootThread, AgentID: tc.agentID, TranscriptPath: tc.transcript,
			},
		})
		if err != nil || resp.Kind != ipc.ResponseSessionSourceObserved || resp.SessionSourceObserved == nil || !resp.SessionSourceObserved.Changed {
			t.Fatalf("%s ObserveSessionSource: resp=%+v err=%v", tc.name, resp, err)
		}
	}

	_, err = hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID: rootThread, AgentID: &wrongID, TranscriptPath: childTranscript,
		},
	})
	assertIPCErrorCode(t, err, model.ErrorInvalidInput)

	for _, tc := range []struct{ thread, transcript string }{
		{rootThread, rootTranscript},
		{childThread, childTranscript},
	} {
		sourceKey := "session-rollout:" + tc.thread + ":" + tc.thread
		var gotSessionID, gotSourcePath, gotMetaJSON string
		var found bool
		if err := d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT session_id, source_path, metadata_json FROM sessions WHERE source_key = ?`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, sourceKey)
			if stmt.Step() {
				found = true
				gotSessionID, gotSourcePath, gotMetaJSON = stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2)
			}
			return stmt.Err()
		}); err != nil {
			t.Fatalf("query session %s: %v", sourceKey, err)
		}
		if !found || gotSessionID != tc.thread || filepath.Base(gotSourcePath) != filepath.Base(tc.transcript) {
			t.Fatalf("session row %s mismatch: found=%v sid=%q path=%q", sourceKey, found, gotSessionID, gotSourcePath)
		}
		var meta importer.SessionMetadataBlob
		if err := json.Unmarshal([]byte(gotMetaJSON), &meta); err != nil {
			t.Fatalf("unmarshal metadata_json for %s: %v", sourceKey, err)
		}
		if meta.ProspectiveOrigin == nil || meta.ProspectiveOrigin.Closed ||
			meta.ProspectiveOrigin.ObservedEnd != 0 || meta.ProspectiveOrigin.RecordStart == nil || *meta.ProspectiveOrigin.RecordStart != 0 {
			t.Fatalf("unexpected prospective_origin for %s: %+v", sourceKey, meta.ProspectiveOrigin)
		}
	}
}

func TestDaemonDynamicLogLevelAndDedupedConfigWatchRejection(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	logBuf := &syncLogBuffer{}
	d, _, _ := startTestDaemon(t, env, Options{ConfigPollInterval: 40 * time.Millisecond, LogWriter: logBuf})
	ctx := context.Background()
	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)

	for _, level := range []string{"error", "info", "error"} {
		readResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
		if err != nil || readResp.ConfigDocument == nil {
			t.Fatalf("ConfigRead (%s): resp=%+v err=%v", level, readResp, err)
		}
		writeResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
			Kind:        ipc.CommandConfigWrite,
			ConfigWrite: &ipc.ConfigWriteCommand{Source: renderTestConfig(env.dataDir, level, ""), ExpectedFileHash: readResp.ConfigDocument.FileHash},
		})
		if err != nil || writeResp.ConfigReload == nil || writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
			t.Fatalf("ConfigWrite (%s): resp=%+v err=%v", level, writeResp, err)
		}
	}
	assertLogCount := func(substr string, want int) {
		t.Helper()
		if got := strings.Count(logBuf.String(), substr); got != want {
			t.Fatalf("%q log count = %d, want %d\nlogs:\n%s", substr, got, want, logBuf.String())
		}
	}
	assertLogCount("configuration result", 1)

	mustWriteFile(t, env.configPath, "invalid[")
	rejResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || rejResp.ConfigReload == nil || rejResp.ConfigReload.Outcome != ipc.ConfigReloadRejected {
		t.Fatalf("ConfigReload invalid: resp=%+v err=%v", rejResp, err)
	}
	assertLogCount("configuration result", 1)

	mustWriteFile(t, env.configPath, renderTestConfig(env.dataDir, "info", ""))
	restoredResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || restoredResp.ConfigReload == nil || restoredResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload restore: resp=%+v err=%v", restoredResp, err)
	}
	assertLogCount("configuration result", 2)

	mustWriteFile(t, env.configPath, "invalid[")
	waitUntil(t, 3*time.Second, 20*time.Millisecond, "configuration watch rejected >= 1", func() bool {
		return strings.Count(logBuf.String(), "configuration watch rejected") >= 1
	})

	time.Sleep(200 * time.Millisecond)
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(env.configPath, future, future); err != nil {
		t.Fatalf("Chtimes invalid config: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	assertLogCount("configuration watch rejected", 1)

	mustWriteFile(t, env.configPath, renderTestConfig(env.dataDir, "warn", ""))
	waitUntil(t, 3*time.Second, 20*time.Millisecond, "dynamic slog.LevelVar == warn", func() bool {
		return d.ConfigManager().Admit().Config().Runtime.LogLevel == config.LogLevelWarn && d.logLevel.Level() == slog.LevelWarn
	})
	if _, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload}); err != nil {
		t.Fatalf("ConfigReload at warn level: %v", err)
	}
	assertLogCount("configuration result", 2)

	mustWriteFile(t, env.configPath, "invalid[")
	waitUntil(t, 3*time.Second, 20*time.Millisecond, "configuration watch rejected >= 2", func() bool {
		return strings.Count(logBuf.String(), "configuration watch rejected") >= 2
	})
}

func TestDaemonConcurrentConfigReloadBackupCreateAndHealth(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{BrowseOnly: true, ConfigPollInterval: time.Hour})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const iters = 15
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	runWorker := func(fn func(cli *ipc.LocalClient) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			defer cli.Close()
			if err := fn(cli); err != nil {
				errCh <- err
			}
		}()
	}

	runWorker(func(cli *ipc.LocalClient) error {
		for i := 0; i < iters; i++ {
			doc := renderTestConfig(env.dataDir, "info", fmt.Sprintf("\n[search]\nget_token_budget = %d\n", 200+i))
			if err := os.WriteFile(env.configPath, []byte(doc), 0o600); err != nil {
				return fmt.Errorf("write config iter %d: %w", i, err)
			}
			resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
			if err != nil || resp.ConfigReload == nil || resp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
				return fmt.Errorf("ConfigReload iter %d: resp=%+v err=%v", i, resp, err)
			}
		}
		return nil
	})
	runWorker(func(cli *ipc.LocalClient) error {
		for i := 0; i < iters; i++ {
			stResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind: ipc.CommandHumanGovernance,
				HumanGovernance: &ipc.HumanGovernanceRequest{
					Operation: ipc.HumanGovernanceRead, Read: &ipc.HumanReadRequest{Kind: ipc.HumanReadState},
				},
			})
			if err != nil || stResp.HumanGovernance == nil || stResp.HumanGovernance.State == nil {
				return fmt.Errorf("HumanReadState iter %d: resp=%+v err=%v", i, stResp, err)
			}
			actResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind: ipc.CommandHumanGovernance,
				HumanGovernance: &ipc.HumanGovernanceRequest{
					Operation: ipc.HumanGovernanceAct, ExpectedFrontier: stResp.HumanGovernance.State.Frontier,
					Action: &ipc.HumanActionRequest{Kind: ipc.HumanActionCreateBackup},
				},
			})
			if err != nil || actResp.HumanGovernance == nil || actResp.HumanGovernance.Action == nil {
				return fmt.Errorf("CreateBackup iter %d: resp=%+v err=%v", i, actResp, err)
			}
		}
		return nil
	})
	runWorker(func(cli *ipc.LocalClient) error {
		for i := 0; i < iters*2; i++ {
			resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
			if err != nil || resp.Health == nil || resp.Health.EffectiveConfigHash == "" {
				return fmt.Errorf("Health iter %d: resp=%+v err=%v", i, resp, err)
			}
			_ = d.RuntimeSnapshot()
		}
		return nil
	})

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	h := assertHealthMode(t, dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second), ipc.HealthModeNormal)
	if h.EffectiveConfigHash != d.ConfigManager().Admit().HashHex() {
		t.Fatalf("post-round health hash=%s, want %s", h.EffectiveConfigHash, d.ConfigManager().Admit().HashHex())
	}
}

func TestDaemonMaintenanceModeBlocksConfigWatchAndWebUICallbacks(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{Maintenance: true, ConfigPollInterval: 20 * time.Millisecond})

	ctx := context.Background()
	origHash := d.ConfigManager().Admit().HashHex()
	origSemLimit := d.Semaphore().Limit()
	snapPath := wire.SnapshotPath(d.DataDir())
	origSnap := captureSnapState(t, snapPath)
	origMetaHash, origCurJSON, origLastAuditJSON, origAuditCount := readConfigAuditState(t, d.Store())

	editedSrc := renderTestConfig(env.dataDir, "debug", "\n[llm]\nmax_concurrency = 7\n")
	atomicWriteFile(t, env.configPath, []byte(editedSrc))

	time.Sleep(180 * time.Millisecond)
	if res, skipped, wErr := d.watchConfigOnce(ctx); !skipped || res != nil || wErr != nil {
		t.Fatalf("watchConfigOnce in --maintenance = (%+v, skipped=%v, err=%v), want (nil, true, nil)", res, skipped, wErr)
	}
	if d.ConfigManager().Admit().HashHex() != origHash || d.Semaphore().Limit() != origSemLimit {
		t.Fatalf("config/semaphore mutated in --maintenance")
	}
	assertSnapUnchanged(t, snapPath, origSnap, "in --maintenance mode")
	afterMetaHash, afterCurJSON, afterLastAuditJSON, afterAuditCount := readConfigAuditState(t, d.Store())
	if afterMetaHash != origMetaHash || afterCurJSON != origCurJSON || afterLastAuditJSON != origLastAuditJSON || afterAuditCount != origAuditCount {
		t.Fatalf("SQLite config/audit state mutated in --maintenance: count %d->%d", origAuditCount, afterAuditCount)
	}

	if mode, hash, err := d.HealthStatus(ctx); err != nil || mode != string(ipc.HealthModeMaintenance) || hash != origHash {
		t.Fatalf("HealthStatus in --maintenance = (%q, %q, %v), want (%q, %q, nil)", mode, hash, err, ipc.HealthModeMaintenance, origHash)
	}

	assertWebUICallbacksBlockedInMaintenance(t, ctx, d, "", editedSrc, "sess-maint-1")
	if d.ConfigManager().Admit().HashHex() != origHash {
		t.Fatalf("active config hash mutated after rejected WebUI callbacks")
	}
	if _, _, _, finalAuditCount := readConfigAuditState(t, d.Store()); finalAuditCount != origAuditCount {
		t.Fatalf("governance_audit_events count mutated after rejected WebUI callbacks: %d -> %d", origAuditCount, finalAuditCount)
	}
}

func TestDaemonMaintenanceBarrierBlocksWatchOnceAndWebUICallbacksUnderRace(t *testing.T) {
	env := newTestDaemonEnv(t, "\n[llm]\nenabled = false\n")
	d, _, _ := startTestDaemon(t, env, Options{BrowseOnly: true, ConfigPollInterval: 20 * time.Millisecond})

	ctx := context.Background()
	releaseBarrier := startMaintenanceBarrierHold(t, d)

	origHash := d.ConfigManager().Admit().HashHex()
	snapPath := wire.SnapshotPath(d.DataDir())
	origSnap := captureSnapState(t, snapPath)
	_, _, _, origAuditCount := readConfigAuditState(t, d.Store())

	editedSrc := renderTestConfig(env.dataDir, "debug", "\n[llm]\nenabled = false\nmax_concurrency = 6\n")
	atomicWriteFile(t, env.configPath, []byte(editedSrc))
	time.Sleep(150 * time.Millisecond)

	if mode, hash, err := d.HealthStatus(ctx); err != nil || mode != string(ipc.HealthModeMaintenance) || hash != origHash {
		t.Fatalf("HealthStatus during barrier = (%q, %q, %v), want (%q, %q, nil)", mode, hash, err, ipc.HealthModeMaintenance, origHash)
	}
	if d.ConfigManager().Admit().HashHex() != origHash {
		t.Fatalf("WatchOnce mutated config during MaintenanceBarrier")
	}
	assertSnapUnchanged(t, snapPath, origSnap, "during MaintenanceBarrier")
	if _, _, _, afterAuditCount := readConfigAuditState(t, d.Store()); afterAuditCount != origAuditCount {
		t.Fatalf("governance_audit_events changed during MaintenanceBarrier: %d -> %d", origAuditCount, afterAuditCount)
	}

	assertWebUICallbacksBlockedInMaintenance(t, ctx, d, "(barrier)", editedSrc, "sess-bar-1")

	releaseBarrier()
	waitUntil(t, 2*time.Second, 20*time.Millisecond, "deferred config apply after MaintenanceBarrier release", func() bool {
		return d.ConfigManager().Admit().HashHex() != origHash && d.Semaphore().Limit() == 6
	})

	stressCtx, cancelStress := context.WithTimeout(ctx, 10*time.Second)
	defer cancelStress()

	isAllowedStressErr := func(err error, allowConfigRace bool) bool {
		if err == nil {
			return true
		}
		var domErr *model.DomainError
		if errors.As(err, &domErr) {
			if domErr.Code == model.ErrorMaintenanceMode {
				return true
			}
			if allowConfigRace && (domErr.Code == model.ErrorConflict ||
				(domErr.Code == model.ErrorInvalidInput && strings.Contains(domErr.Message, config.ErrReloadInvalid.Error()))) {
				return true
			}
		}
		return false
	}

	var (
		wg    sync.WaitGroup
		stopW atomic.Bool
		errCh = make(chan error, 8)
	)
	spawn := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil {
				errCh <- err
			}
		}()
	}

	spawn(func() error {
		defer stopW.Store(true)
		hooks := scheduler.MaintenanceHooks{
			QuiesceRecovery:         d.quiesceRecoveryForMaintenance,
			ResumeRecovery:          d.resumeRecoveryAfterMaintenance,
			SanitizeRuntimeSnapshot: wire.SanitizeSnapshotBytes,
			ValidateRuntimeSnapshot: wire.ValidateSnapshotBytes,
		}
		for i := 0; i < 12; i++ {
			if i%4 == 0 {
				if _, err := d.Barrier().RunQuiescedBackup(stressCtx, d.Store(), store.BackupOptions{
					JobID: fmt.Sprintf("race-backup-%d", i), NowUS: d.nowUS(),
				}, hooks); err != nil {
					return fmt.Errorf("RunQuiescedBackup iter %d: %w", i, err)
				}
			} else if err := d.Barrier().RunExclusive(stressCtx, hooks, func(_ context.Context) error {
				time.Sleep(10 * time.Millisecond)
				return nil
			}); err != nil {
				return fmt.Errorf("RunExclusive iter %d: %w", i, err)
			}
			time.Sleep(5 * time.Millisecond)
		}
		return nil
	})

	spawn(func() error {
		for i := 0; !stopW.Load() && i < 200; i++ {
			doc := renderTestConfig(env.dataDir, "info", fmt.Sprintf("\n[llm]\nenabled = false\n\n[search]\nget_token_budget = %d\n", 250+i))
			tmp := fmt.Sprintf("%s.w2.%d.tmp", env.configPath, i)
			if err := os.WriteFile(tmp, []byte(doc), 0o600); err != nil {
				return fmt.Errorf("write tmp config %d: %w", i, err)
			}
			if err := os.Rename(tmp, env.configPath); err != nil {
				_ = os.Remove(tmp)
				return fmt.Errorf("rename config %d: %w", i, err)
			}
			if _, _, err := d.watchConfigOnce(stressCtx); err != nil &&
				!errors.Is(err, config.ErrReloadConflict) && !errors.Is(err, config.ErrReloadInvalid) {
				return fmt.Errorf("watchConfigOnce %d: %w", i, err)
			}
			time.Sleep(3 * time.Millisecond)
		}
		return nil
	})

	spawn(func() error {
		for i := 0; !stopW.Load() && i < 200; i++ {
			doc, err := d.ConfigRead(stressCtx)
			if !isAllowedStressErr(err, true) {
				return fmt.Errorf("ConfigRead %d: %w", i, err)
			}
			if err == nil && doc != nil {
				nextSrc := renderTestConfig(env.dataDir, "info", fmt.Sprintf("\n[llm]\nenabled = false\n\n[search]\nget_token_budget = %d\n", 500+i))
				_, err := d.ConfigWriteOptimistic(stressCtx, model.NewRequestID().String(), nextSrc, doc.FileHash, config.ReloadSourceWeb)
				if !isAllowedStressErr(err, true) {
					return fmt.Errorf("ConfigWriteOptimistic %d: %w", i, err)
				}
			}
			if _, err := d.ConfigReload(stressCtx, model.NewRequestID().String(), config.ReloadSourceWeb); !isAllowedStressErr(err, true) {
				return fmt.Errorf("ConfigReload %d: %w", i, err)
			}
			time.Sleep(2 * time.Millisecond)
		}
		return nil
	})

	spawn(func() error {
		for i := 0; !stopW.Load() && i < 150; i++ {
			if _, err := d.TriggerDeepDream(stressCtx, model.NewRequestID(), nil); !isAllowedStressErr(err, false) {
				return fmt.Errorf("TriggerDeepDream %d: %w", i, err)
			}
			if _, err := d.QueueSessionImport(stressCtx, model.NewRequestID().String(), "sess-race-1"); !isAllowedStressErr(err, false) {
				return fmt.Errorf("QueueSessionImport %d: %w", i, err)
			}
			if _, err := d.RevokeSessionAccess(stressCtx, model.NewRequestID().String(), "sess-race-1"); !isAllowedStressErr(err, false) {
				return fmt.Errorf("RevokeSessionAccess %d: %w", i, err)
			}
			if _, err := d.RunRegisteredHostCanary(stressCtx, "codex_installed", nil); !isAllowedStressErr(err, false) {
				return fmt.Errorf("RunRegisteredHostCanary %d: %w", i, err)
			}
			time.Sleep(2 * time.Millisecond)
		}
		return nil
	})

	spawn(func() error {
		cli, err := ipc.Connect(stressCtx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
		if err != nil {
			return fmt.Errorf("connect health cli: %w", err)
		}
		defer cli.Close()
		for i := 0; !stopW.Load() && i < 300; i++ {
			if _, h, err := d.HealthStatus(stressCtx); err != nil || h == "" {
				return fmt.Errorf("HealthStatus %d: hash=%q err=%v", i, h, err)
			}
			resp, err := cli.Call(stressCtx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
			if err != nil || resp.Health == nil || resp.Health.EffectiveConfigHash == "" {
				return fmt.Errorf("UDS Health %d: resp=%+v err=%v", i, resp, err)
			}
			time.Sleep(2 * time.Millisecond)
		}
		return nil
	})

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	postMode, postHash, err := d.HealthStatus(ctx)
	if err != nil || postMode != string(ipc.HealthModeNormal) || postHash != d.ConfigManager().Admit().HashHex() {
		t.Fatalf("post-stress HealthStatus = (%q, %q, %v), want normal/%s", postMode, postHash, err, d.ConfigManager().Admit().HashHex())
	}
}

func TestDaemonConfigIdempotencyValidationAndConflict(t *testing.T) {
	ctx := context.Background()
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{})
	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)

	readDoc := func() *ipc.ConfigDocumentResponse {
		t.Helper()
		resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
		if err != nil || resp.ConfigDocument == nil {
			t.Fatalf("ConfigRead: resp=%+v err=%v", resp, err)
		}
		return resp.ConfigDocument
	}
	origFileHash := readDoc().FileHash

	srcA := renderTestConfig(env.dataDir, "debug", "\n[llm]\nmax_concurrency = 3\n")
	srcB := renderTestConfig(env.dataDir, "warn", "\n[llm]\nmax_concurrency = 4\n")

	writeReqID := model.NewRequestID()
	writeResp, err := cli.Call(ctx, writeReqID, ipc.Command{
		Kind:        ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{Source: srcA, ExpectedFileHash: origFileHash},
	})
	if err != nil || writeResp.ConfigReload == nil || writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("initial ConfigWrite: resp=%+v err=%v", writeResp, err)
	}
	appliedHash := writeResp.ConfigReload.ActiveHash

	var storedAction string
	var storedPayload persistedConfigReloadPayload
	if err := d.Store().WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT action, payload_json FROM governance_audit_events WHERE request_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, writeReqID.String())
		if !stmt.Step() {
			return fmt.Errorf("missing audit row for %s", writeReqID)
		}
		storedAction = stmt.ColumnText(0)
		return json.Unmarshal([]byte(stmt.ColumnText(1)), &storedPayload)
	}); err != nil {
		t.Fatalf("read config_write audit row: %v", err)
	}
	wantSrcSum := sha256.Sum256([]byte(srcA))
	if storedAction != "config_write" || storedPayload.Operation != config.ReloadOperationWrite ||
		storedPayload.SourceSHA256 != hex.EncodeToString(wantSrcSum[:]) ||
		storedPayload.ExpectedFileHash != origFileHash || storedPayload.RequestFingerprint == "" {
		t.Fatalf("unexpected persisted config_write audit: action=%q payload=%+v", storedAction, storedPayload)
	}

	replayResp, err := cli.Call(ctx, writeReqID, ipc.Command{
		Kind:        ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{Source: srcA, ExpectedFileHash: origFileHash},
	})
	if err != nil || replayResp.ConfigReload == nil ||
		replayResp.ConfigReload.Outcome != ipc.ConfigReloadApplied || replayResp.ConfigReload.ActiveHash != appliedHash {
		t.Fatalf("identical ConfigWrite replay mismatch: resp=%+v err=%v", replayResp, err)
	}

	afterFileHash := readDoc().FileHash
	reloadReqID := model.NewRequestID()
	reloadResp, err := cli.Call(ctx, reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp.ConfigReload == nil || reloadResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload: resp=%+v err=%v", reloadResp, err)
	}
	reloadReplay, err := cli.Call(ctx, reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadReplay.ConfigReload == nil ||
		reloadReplay.ConfigReload.Outcome != ipc.ConfigReloadApplied || reloadReplay.ConfigReload.ActiveHash != reloadResp.ConfigReload.ActiveHash {
		t.Fatalf("ConfigReload replay mismatch: resp=%+v err=%v", reloadReplay, err)
	}

	insertAudit := func(auditID string, reqID model.RequestID, action, targetKind, targetID, payload string) {
		t.Helper()
		if err := d.Store().WithWriteTx(ctx, func(tx *store.Tx) error {
			_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
				AuditID: auditID, RequestID: reqID.String(), Actor: "cli_admin",
				Action: action, TargetKind: targetKind, TargetID: targetID,
				OccurredAtUS: time.Now().UnixMicro(), PayloadJSON: payload,
			})
			return err
		}); err != nil {
			t.Fatalf("insert audit row %s: %v", auditID, err)
		}
	}

	legacyReqID := model.NewRequestID()
	legacyPayload, err := json.Marshal(struct {
		ActiveHash [32]byte             `json:"active_hash"`
		Outcome    config.ReloadOutcome `json:"outcome"`
	}{ActiveHash: appliedHash, Outcome: config.ReloadOutcomeApplied})
	if err != nil {
		t.Fatalf("marshal legacy payload: %v", err)
	}
	insertAudit("audit:legacy-config-reload", legacyReqID, "config_reload", "config", "config.toml", string(legacyPayload))
	if legacyReplay, err := cli.Call(ctx, legacyReqID, ipc.Command{Kind: ipc.CommandConfigReload}); err != nil ||
		legacyReplay.ConfigReload == nil || legacyReplay.ConfigReload.Outcome != ipc.ConfigReloadApplied ||
		legacyReplay.ConfigReload.ActiveHash != appliedHash {
		t.Fatalf("legacy ConfigReload replay failed: resp=%+v err=%v", legacyReplay, err)
	}

	otherActionReqID := model.NewRequestID()
	insertAudit("audit:other-subsystem-reqid", otherActionReqID, "trigger_deep_dream", "deep_dream", "global", `{"status":"queued"}`)

	writeCmd := func(src, hash string) ipc.Command {
		return ipc.Command{Kind: ipc.CommandConfigWrite, ConfigWrite: &ipc.ConfigWriteCommand{Source: src, ExpectedFileHash: hash}}
	}
	for _, tc := range []struct {
		name  string
		reqID model.RequestID
		cmd   ipc.Command
		want  model.ErrorCode
	}{
		{"invalid_toml_reusing_write_id", writeReqID, writeCmd("broken = [", strings.Repeat("0", 64)), model.ErrorInvalidInput},
		{"bad_hash_reusing_write_id", writeReqID, writeCmd(srcA, "not-a-hex64-digest"), model.ErrorInvalidInput},
		{"diff_body_reusing_write_id", writeReqID, writeCmd(srcB, origFileHash), model.ErrorConflict},
		{"zero_hash_reusing_write_id", writeReqID, writeCmd(srcA, strings.Repeat("0", 64)), model.ErrorConflict},
		{"new_hash_reusing_write_id", writeReqID, writeCmd(srcA, afterFileHash), model.ErrorConflict},
		{"reload_reusing_write_id", writeReqID, ipc.Command{Kind: ipc.CommandConfigReload}, model.ErrorConflict},
		{"write_reusing_reload_id", reloadReqID, writeCmd(srcB, afterFileHash), model.ErrorConflict},
		{"invalid_write_reusing_reload_id", reloadReqID, writeCmd("broken = [", afterFileHash), model.ErrorInvalidInput},
		{"write_reusing_legacy_reload_id", legacyReqID, writeCmd(srcB, afterFileHash), model.ErrorConflict},
		{"write_reusing_other_action_id", otherActionReqID, writeCmd(srcB, afterFileHash), model.ErrorConflict},
		{"reload_reusing_other_action_id", otherActionReqID, ipc.Command{Kind: ipc.CommandConfigReload}, model.ErrorConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cli.Call(ctx, tc.reqID, tc.cmd)
			assertIPCErrorCode(t, err, tc.want)
		})
	}

	diskBytes, err := os.ReadFile(env.configPath)
	if err != nil || string(diskBytes) != srcA {
		t.Fatalf("config.toml mutated by rejected/conflicting requests: err=%v got=%q", err, string(diskBytes))
	}
	if d.ConfigManager().Admit().Hash() != appliedHash {
		t.Fatalf("active config hash mutated after rejected/conflicting requests")
	}
}

func TestDaemonHotReloadRecoveryBudget(t *testing.T) {
	ctx := context.Background()
	const (
		recManifest = "manifest-rec-reload-v1"
		mib         = uint64(1 << 20)
		mibInt64    = int64(1 << 20)
	)
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{RecoveryAdapterManifestID: recManifest, ConfigPollInterval: time.Hour})

	startupSnap := d.RuntimeSnapshot()
	if startupSnap == nil || startupSnap.RecoveryPreflightTimeoutMs != 10_000 || startupSnap.RecoveryMaxBundleBytes != 256*mib {
		t.Fatalf("unexpected startup RuntimeSnapshot: %+v", startupSnap)
	}
	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)

	assertSnapAndBudget := func(label string, wantTimeoutMs uint32, wantBundleMiB, wantFileMiB, wantTotalMiB uint64, wantHash [32]byte) {
		t.Helper()
		diskSnap, err := wire.LoadRuntimeSnapshot(wire.SnapshotPath(env.dataDir))
		if err != nil {
			t.Fatalf("%s: LoadRuntimeSnapshot: %v", label, err)
		}
		for name, s := range map[string]*wire.RuntimeSnapshot{"disk": diskSnap, "memory": d.RuntimeSnapshot()} {
			if s == nil || s.RecoveryGate != wire.RecoveryGateActive || s.RecoveryAdapterManifestID != recManifest ||
				s.RecoveryPreflightTimeoutMs != wantTimeoutMs || s.RecoveryMaxBundleBytes != wantBundleMiB*mib ||
				s.RecoveryMaxUntrackedFileBytes != wantFileMiB*mib || s.RecoveryMaxUntrackedTotalBytes != wantTotalMiB*mib ||
				s.EffectiveConfigHash != wantHash {
				t.Fatalf("%s (%s): snapshot mismatch: %+v", label, name, s)
			}
		}
		wantBudget := recovery.CaptureBudget{
			MaxBundleBytes: int64(wantBundleMiB) * mibInt64, MaxUntrackedFileBytes: int64(wantFileMiB) * mibInt64,
			MaxUntrackedTotalBytes: int64(wantTotalMiB) * mibInt64, MaxUntrackedFiles: recovery.MaxUntrackedFiles,
			Timeout: time.Duration(wantTimeoutMs) * time.Millisecond,
		}
		if gotBudget := d.recoverySvc.Budget(); gotBudget != wantBudget {
			t.Fatalf("%s: recoverySvc.Budget() = %+v, want %+v", label, gotBudget, wantBudget)
		}
	}

	recCfg := func(timeout string, bundle, file, total int) string {
		return renderTestConfig(env.dataDir, "info", fmt.Sprintf(
			"\n[recovery]\ncapture_timeout = %q\nmax_bundle_mib = %d\nmax_untracked_file_mib = %d\nmax_untracked_total_mib = %d\n",
			timeout, bundle, file, total,
		))
	}
	cfgFileGtTotal := recCfg("3s", 64, 32, 16)
	cfgNormal := recCfg("5s", 128, 8, 64)

	applyReload := func(label, src string) [32]byte {
		t.Helper()
		mustWriteFile(t, env.configPath, src)
		resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
		if err != nil || resp.ConfigReload == nil || resp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
			t.Fatalf("ConfigReload (%s): resp=%+v err=%v", label, resp, err)
		}
		return d.ConfigManager().Admit().Hash()
	}

	hotHash := applyReload("file>total", cfgFileGtTotal)
	assertSnapAndBudget("after file>total hot-reload", 3_000, 64, 16, 16, hotHash)

	if err := d.recoverySvc.SetBudget(recovery.CaptureBudget{}); !errors.Is(err, recovery.ErrInvalidInput) {
		t.Fatalf("SetBudget(zero) err = %v, want ErrInvalidInput", err)
	}
	assertSnapAndBudget("after rejected SetBudget", 3_000, 64, 16, 16, hotHash)

	hotHash2 := applyReload("normal", cfgNormal)
	assertSnapAndBudget("after normal hot-reload", 5_000, 128, 8, 64, hotHash2)

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			src := cfgFileGtTotal
			if i%2 == 1 {
				src = cfgNormal
			}
			atomicWriteFile(t, env.configPath, []byte(src))
			if _, err := d.ConfigReload(ctx, model.NewRequestID().String(), config.ReloadSourceCli); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if b := d.recoverySvc.Budget(); b.Timeout != 3*time.Second && b.Timeout != 5*time.Second {
				errCh <- fmt.Errorf("unexpected fallback budget timeout: %+v", b)
				return
			}
			if s := d.RuntimeSnapshot(); s != nil && s.RecoveryPreflightTimeoutMs != 3_000 && s.RecoveryPreflightTimeoutMs != 5_000 {
				errCh <- fmt.Errorf("unexpected snapshot timeoutMs=%d", s.RecoveryPreflightTimeoutMs)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestDaemonFIFOConfigWatchRejectionAndSIGTERMExit(t *testing.T) {
	env := newTestDaemonEnv(t, "")

	fifoUnit := filepath.Join(env.root, "unit.fifo")
	if err := syscall.Mkfifo(fifoUnit, 0o600); err != nil {
		t.Fatalf("Mkfifo unit: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(fifoUnit) })

	keyDone := make(chan string, 1)
	go func() { keyDone <- configWatchRejectedKey(fifoUnit) }()
	select {
	case got := <-keyDone:
		if got != "rejected:invalid_file" {
			t.Fatalf("configWatchRejectedKey(fifo) = %q, want rejected:invalid_file", got)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("configWatchRejectedKey blocked on FIFO")
	}

	regInvalid := filepath.Join(env.root, "invalid.toml")
	rawInvalid := []byte("broken = [")
	mustWriteFile(t, regInvalid, string(rawInvalid))
	wantSum := sha256.Sum256(rawInvalid)
	if got := configWatchRejectedKey(regInvalid); got != "rejected:"+hex.EncodeToString(wantSum[:]) {
		t.Fatalf("configWatchRejectedKey(regular) = %q, want rejected:%x", got, wantSum)
	}

	symPath := filepath.Join(env.root, "link.toml")
	mustSymlink(t, regInvalid, symPath)
	if got := configWatchRejectedKey(symPath); got != "rejected:unreadable" {
		t.Fatalf("configWatchRejectedKey(symlink) = %q, want rejected:unreadable", got)
	}

	var logs syncLogBuffer
	d, sigCh, errCh := startTestDaemon(t, env, Options{
		ConfigPollInterval: 50 * time.Millisecond,
		ShutdownGrace:      2 * time.Second,
		Logger:             slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})

	if err := os.Remove(env.configPath); err != nil {
		t.Fatalf("remove config.toml: %v", err)
	}
	if err := syscall.Mkfifo(env.configPath, 0o600); err != nil {
		t.Fatalf("Mkfifo config.toml: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(env.configPath) })

	waitUntil(t, 2*time.Second, 20*time.Millisecond, "FIFO configuration watch rejected log", func() bool {
		return strings.Contains(logs.String(), "configuration watch rejected")
	})

	sigCh <- syscall.SIGTERM
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("daemon Serve returned error on SIGTERM after FIFO config: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("daemon hung on SIGTERM after FIFO config.toml watch rejection")
	}
	if _, err := os.Stat(d.SocketPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected UDS socket %q unlinked on graceful SIGTERM, stat err=%v", d.SocketPath(), err)
	}
}

func TestDaemonPeriodicVectorIdleEvictionAndCanaryTildeAndPeerCwd(t *testing.T) {
	var clockMu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	env := newTestDaemonEnv(t, "\n[llm]\nenabled = false\n")
	d, _, _ := startTestDaemon(t, env, Options{BrowseOnly: true, Clock: clk, ConfigPollInterval: 20 * time.Millisecond})

	ctx := context.Background()
	if err := d.Store().WithWriteTx(ctx, func(tx *store.Tx) error {
		objKind, srcKind := "atom", "object_projection"
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "atom:evict-1", RowVariant: "object", ObjectKind: &objKind, SourceKind: &srcKind,
			InstructionAuthority: "none", EventTimeUS: clk().UnixMicro(), RecordedAtUS: clk().UnixMicro(),
			TimeDomain: "recorded", RetrievalCompleteness: "complete", Text: "evict test summary", UpdatedSeq: tx.Seq(),
		}); err != nil {
			return err
		}
		return tx.UpsertVectors("test-emb", 4, []vector.UpsertEntry{{
			DocID: "atom:evict-1", ContentHash: "h1", Embedding: []float32{1, 0, 0, 0},
		}}, clk().UnixMicro())
	}); err != nil {
		t.Fatalf("seed vector doc: %v", err)
	}
	if err := d.Store().WithReadTx(ctx, func(rx *store.ReadTx) error {
		hits, err := rx.SearchVectors(ctx, "test-emb", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 4)
		if err != nil || len(hits) != 1 {
			return fmt.Errorf("SearchVectors = (%v, %v)", hits, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("hydrate vector arena: %v", err)
	}
	if !d.vecIdx.Stats().Loaded {
		t.Fatal("expected SQ8 arena hydrated after vector search")
	}

	clockMu.Lock()
	curTime = curTime.Add(vector.DefaultIdleEvictTimeout + time.Second)
	clockMu.Unlock()
	waitUntil(t, 2*time.Second, 15*time.Millisecond, "idle SQ8 arena eviction", func() bool {
		return !d.vecIdx.Stats().Loaded
	})

	customPiSessions := filepath.Join(env.home, "custom-pi", "sessions")
	mustMkdirs(t, customPiSessions)
	tildeEnv := func(k string) (string, bool) {
		switch k {
		case "HOME":
			return env.home, true
		case "PI_CODING_AGENT_DIR":
			return "~/custom-pi", true
		default:
			return "", false
		}
	}
	canary := newHostCanaryService(env.dataDir, env.configPath, tildeEnv, d.adapters, d.bindings)
	var foundPiRoot bool
	for _, r := range canary.CatalogRoots() {
		if r.HostKind == adapter.HostPi && r.RootPath == customPiSessions {
			foundPiRoot = true
		}
	}
	if !foundPiRoot {
		t.Fatalf("expected HostCanaryService to expand PI_CODING_AGENT_DIR=~/custom-pi; roots=%+v", canary.CatalogRoots())
	}

	if _, err := readVerifiedPeerCwd(&ipc.PeerCredentials{PID: 999_999_999, UID: uint32(os.Geteuid())}); err == nil {
		t.Fatal("expected readVerifiedPeerCwd to fail closed for nonexistent PID")
	}
	if _, err := readVerifiedPeerCwd(&ipc.PeerCredentials{PID: int32(os.Getpid()), UID: uint32(os.Geteuid()) + 1}); err == nil {
		t.Fatal("expected readVerifiedPeerCwd to fail closed for mismatched UID")
	}
	if cwd, err := readVerifiedPeerCwd(&ipc.PeerCredentials{PID: int32(os.Getpid()), UID: uint32(os.Geteuid())}); err != nil || cwd == "" {
		t.Fatalf("expected readVerifiedPeerCwd to succeed for self PID, got (%q, %v)", cwd, err)
	}
}
