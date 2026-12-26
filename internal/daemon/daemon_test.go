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

	"evertrace/internal/adapter"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	"evertrace/internal/importer"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/recovery"
	"evertrace/internal/scheduler"
	"evertrace/internal/store"
	"evertrace/internal/vector"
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
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	cfgPath := filepath.Join(root, "config.toml")
	src := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n%s", dataDir, extraTOML)
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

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

	// Wait briefly until socket responds to Health.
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

func TestParseStartupArgsAndResolveConfigPath(t *testing.T) {
	args, err := ParseStartupArgs([]string{"--version"})
	if err != nil || !args.Version {
		t.Fatalf("ParseStartupArgs(--version) = %+v, %v", args, err)
	}
	if _, err := ParseStartupArgs([]string{"--version", "--maintenance"}); err == nil {
		t.Fatalf("expected --version with other flags to fail")
	}

	args, err = ParseStartupArgs([]string{"--verify-journal", "--config", "/tmp/c.toml", "--browse-only", "--maintenance"})
	if err != nil || args.ConfigPath != "/tmp/c.toml" || !args.VerifyJournal || !args.BrowseOnly || !args.Maintenance {
		t.Fatalf("unexpected parsed args: %+v, %v", args, err)
	}
	for _, bad := range [][]string{
		{"--config"},
		{"--config", ""},
		{"--maintenance", "--maintenance"},
		{"--unknown"},
	} {
		if _, err := ParseStartupArgs(bad); err == nil {
			t.Fatalf("expected ParseStartupArgs(%v) to fail", bad)
		}
	}

	env := map[string]string{
		"HOME":             "/home/alice",
		"EVERTRACE_CONFIG": "/etc/evertrace/custom.toml",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	p, err := ResolveConfigPath("/explicit/config.toml", lookup)
	if err != nil || p != "/explicit/config.toml" {
		t.Fatalf("explicit precedence failed: %q, %v", p, err)
	}
	p, err = ResolveConfigPath("", lookup)
	if err != nil || p != "/etc/evertrace/custom.toml" {
		t.Fatalf("EVERTRACE_CONFIG precedence failed: %q, %v", p, err)
	}
	delete(env, "EVERTRACE_CONFIG")
	p, err = ResolveConfigPath("", lookup)
	if err != nil || p != "/home/alice/.evertrace/config.toml" {
		t.Fatalf("HOME default precedence failed: %q, %v", p, err)
	}
	delete(env, "HOME")
	if _, err := ResolveConfigPath("", lookup); err == nil {
		t.Fatalf("expected missing HOME to fail")
	}
}

func TestDaemonBootHealthAndDualWriterLock(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, sigCh, errCh := startTestDaemon(t, env, Options{})

	// Verify runtime snapshot published with mode 0600.
	snapPath := hostwire.SnapshotPath(d.DataDir())
	info, err := os.Lstat(snapPath)
	if err != nil {
		t.Fatalf("stat runtime snapshot: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot perms = %04o, want 0600", info.Mode().Perm())
	}
	snap, err := hostwire.LoadRuntimeSnapshot(snapPath)
	if err != nil || snap.Generation != 1 {
		t.Fatalf("LoadRuntimeSnapshot: snap=%+v err=%v", snap, err)
	}

	// Verify Health RPC over UDS.
	cli, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("ipc.Connect: %v", err)
	}
	defer cli.Close()

	resp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil {
		t.Fatalf("Health RPC: %v", err)
	}
	if resp.Kind != ipc.ResponseHealth || resp.Health == nil || !resp.Health.Validate() {
		t.Fatalf("invalid Health response: %+v", resp)
	}
	if resp.Health.Mode != ipc.HealthModeNormal || resp.Health.EffectiveConfigHash != d.ConfigManager().Admit().HashHex() {
		t.Fatalf("unexpected Health payload: %+v", resp.Health)
	}

	// Dual-layer lock: a second daemon on the same data_dir MUST fail.
	if d2, err := Open(context.Background(), Options{
		ConfigPath:   env.configPath,
		BuildVersion: testBuildVersion,
		LookupEnv:    env.lookupEnv,
		SignalCh:     make(chan os.Signal, 1),
	}); err == nil {
		d2.Close()
		t.Fatalf("expected second daemon on same data_dir to fail writer lock")
	}

	// Graceful SIGTERM shutdown unlinks socket.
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
	// Simulate SIGTERM arriving before Serve() starts.
	sigCh <- syscall.SIGTERM

	d, err := Open(context.Background(), Options{
		ConfigPath:   env.configPath,
		BuildVersion: testBuildVersion,
		LookupEnv:    env.lookupEnv,
		SignalCh:     sigCh,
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

	cli, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cli.Close()

	// 1. ConfigRead
	readResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || readResp.ConfigDocument == nil {
		t.Fatalf("ConfigRead: resp=%+v err=%v", readResp, err)
	}
	doc := readResp.ConfigDocument
	origHash := doc.ActiveHash

	// 2. Optimistic conflict on wrong file hash.
	_, err = cli.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           doc.Source,
			ExpectedFileHash: strings.Repeat("0", 64),
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict on wrong ExpectedFileHash, got %v", err)
	}

	// 3. Trip circuit breaker, then hot-reload via ConfigWrite changing max_concurrency & log_level.
	const testEndpoint = "https://circuit-test.invalid"
	for i := 0; i < 4; i++ {
		d.CircuitBreaker().RecordTransportFailure(testEndpoint)
	}
	if d.CircuitBreaker().CooldownRemaining(testEndpoint) <= 0 {
		t.Fatalf("expected circuit breaker to be in cooldown before reload")
	}

	updatedSrc := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"debug\"\n\n[llm]\nmax_concurrency = 3\n", env.dataDir)
	writeReqID := model.NewRequestID()
	writeResp, err := cli.Call(context.Background(), writeReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           updatedSrc,
			ExpectedFileHash: doc.FileHash,
		},
	})
	if err != nil || writeResp.ConfigReload == nil {
		t.Fatalf("ConfigWrite: resp=%+v err=%v", writeResp, err)
	}
	if writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigWrite outcome = %s, want applied", writeResp.ConfigReload.Outcome)
	}
	if d.ConfigManager().Admit().HashHex() == origHash {
		t.Fatalf("expected active config hash to change after ConfigWrite")
	}
	if d.CircuitBreaker().CooldownRemaining(testEndpoint) != 0 {
		t.Fatalf("expected circuit breaker to reset on successful config reload")
	}
	if got := d.Semaphore().Limit(); got != 3 {
		t.Fatalf("DynamicSemaphore limit = %d, want 3", got)
	}
	if snap := d.RuntimeSnapshot(); snap == nil || snap.EffectiveConfigHash != d.ConfigManager().Admit().Hash() {
		t.Fatalf("RuntimeSnapshot effective config hash not updated after ConfigWrite")
	}

	// 4. RestartRequired when runtime.data_dir changes.
	otherDataDir := filepath.Join(env.root, "d2")
	restartSrc := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"debug\"\n\n[llm]\nmax_concurrency = 3\n", otherDataDir)
	if err := os.WriteFile(env.configPath, []byte(restartSrc), 0o600); err != nil {
		t.Fatalf("write restart config: %v", err)
	}
	reloadReqID := model.NewRequestID()
	reloadResp, err := cli.Call(context.Background(), reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp.ConfigReload == nil {
		t.Fatalf("ConfigReload: resp=%+v err=%v", reloadResp, err)
	}
	if reloadResp.ConfigReload.Outcome != ipc.ConfigReloadRestartRequired || reloadResp.ConfigReload.PendingHash == nil {
		t.Fatalf("expected RestartRequired with PendingHash, got %+v", reloadResp.ConfigReload)
	}

	// Verify idempotent replay with same request_id returns identical result.
	replayResp, err := cli.Call(context.Background(), reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || replayResp.ConfigReload == nil || replayResp.ConfigReload.Outcome != ipc.ConfigReloadRestartRequired {
		t.Fatalf("ConfigReload replay mismatch: resp=%+v err=%v", replayResp, err)
	}

	// 5. Background file poll picks up on-disk hot-reload without RPC!
	beforePollHash := d.ConfigManager().Admit().HashHex()
	pollSrc := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"warn\"\n\n[llm]\nmax_concurrency = 2\n", env.dataDir)
	if err := os.WriteFile(env.configPath, []byte(pollSrc), 0o600); err != nil {
		t.Fatalf("write poll config: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d.ConfigManager().Admit().HashHex() != beforePollHash && d.Semaphore().Limit() == 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if d.Semaphore().Limit() != 2 {
		t.Fatalf("1s background config poll did not apply updated config (sem limit=%d)", d.Semaphore().Limit())
	}
}

func TestDaemonMcpBindingCallReturnedAndRecallCue(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	env := newTestDaemonEnv(t, "")
	const manifestID = "manifest-recall-test-v1"
	d, _, _ := startTestDaemon(t, env, Options{
		RecallCueAdapterManifestID: manifestID,
	})

	// Create a real git repository + register repo/worktree + active_stable procedure
	// so IssueMcpBinding -> McpCall(search) returns a procedure card and queues
	// pending_mcp_returns for McpReturned!
	repoDir := filepath.Join(env.root, "mcp-repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir mcp-repo: %v", err)
	}
	if out, err := exec.Command("git", "-C", repoDir, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	var gitStat syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(repoDir, ".git"), &gitStat); err != nil {
		t.Fatalf("stat .git: %v", err)
	}

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	laneID := model.NewExecutionLaneID()
	taskID := model.NewTaskID()
	taskRevID := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	wsRevID := model.NewRevisionID()
	epID := model.NewWorkEpisodeID()
	epRevID := model.NewRevisionID()
	attID := model.NewAttemptID()
	attRevID := model.NewRevisionID()
	opID := model.NewOperationID()
	bindID := model.NewWorkBindingRevisionID()
	procID := model.NewProcedureID()
	procRevID := model.NewRevisionID()
	nowUS := time.Now().UnixMicro()

	phase := model.PhaseContract{
		LocalGoal:               "zebrafish deployment rollout",
		PhaseKind:               model.PhaseImplement,
		PhaseLabel:              "implement",
		PrimaryTargets:          codec.NonNilSlice[string]{"zebrafish"},
		EntryConditions:         codec.NonNilSlice[string]{"bound"},
		AcceptanceBoundary:      "zebrafish smoke ok",
		ExpectedStateTransition: "verified",
	}
	cpRec := procedure.WorkCheckpointRecord{
		EpisodeID:             epID,
		EpisodeRevisionID:     epRevID,
		SourceWatermark:       10,
		ActiveAttemptIDs:      []model.AttemptID{attID},
		AttemptRevisionRefs:   []procedure.CheckpointAttemptRef{{AttemptID: attID, RevisionID: attRevID}},
		PhaseContract:         phase,
		OpenLoops:             []string{},
		VerifierState:         model.VerifierUnverified,
		VerifierRefs:          []string{},
		CreatedReason:         model.CheckpointManual,
		ContinuationCandidate: false,
		AlgorithmRevision:     1,
	}
	cpKey := cpRec.StableKey()
	epRec := model.WorkEpisode{
		EpisodeID:                  epID,
		RevisionID:                 epRevID,
		RevisionGeneration:         1,
		TaskID:                     taskID,
		WorkstreamID:               wsID,
		RepositoryInstanceID:       &repoID,
		WorktreeInstanceID:         &wtID,
		PhaseContract:              phase,
		SessionIDs:                 codec.NonNilSlice[string]{"sess-1"},
		ExecutionLaneIDs:           codec.NonNilSlice[model.ExecutionLaneID]{laneID},
		LifecycleStatus:            model.EpisodeOpen,
		BoundaryStatus:             model.BoundaryProvisional,
		SelectedAttemptIDs:         codec.NonNilSlice[model.AttemptID]{},
		CompetingAttemptGroupIDs:   codec.NonNilSlice[model.CompetingAttemptGroupID]{},
		CheckpointRefs:             codec.NonNilSlice[string]{cpKey},
		SegmentationCorrectionRefs: codec.NonNilSlice[model.RevisionID]{},
		SourceWatermark:            10,
		ConfirmationWatermark:      0,
	}
	attRec := procedure.AttemptRecord{
		AttemptID:          attID,
		RevisionID:         attRevID,
		RevisionGeneration: 1,
		TaskID:             taskID,
		WorkstreamID:       wsID,
		EpisodeID:          &epID,
		RepositoryID:       &repoID,
		WorktreeIDs:        []model.WorktreeID{wtID},
		ExecutionStatus:    procedure.ExecRunning,
		AdoptionStatus:     procedure.AdoptionCandidate,
		Verification:       model.VerifierUnverified,
		LifecycleStatus:    procedure.AttemptLifecycleActive,
		StrategyContract: procedure.StrategyContract{
			AcceptanceBoundaryRef: "zebrafish smoke ok",
			ExpectedEffect:        "verified",
		},
		SourceWatermark: 10,
	}
	procObj := model.ProcedureRevision{
		ProcedureID:        procID,
		RevisionID:         procRevID,
		RevisionGeneration: 1,
		SourceWatermark:    1,
		CreatedAtUS:        nowUS,
		Draft: model.ProcedureDraft{
			Scope:              model.RepositoryScope(repoID),
			Title:              "Zebrafish Deployment Checklist",
			Summary:            "Always run zebrafish smoke verification before rollout.",
			Kind:               model.ProcedureKindWorkflow,
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintExists(model.FieldFailureSignature),
			CompletionExpr:     model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
			StageAlignment: &model.ProcedureStageAlignment{
				Main: []model.ProcedureStepAlignment{
					{
						Entry:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
						Progress:  model.ConstraintEq(model.FieldPhase, model.TextValue("implement")),
						Completed: model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
					},
				},
				Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
			},
			When: model.ProcedureWhen{
				Goals:    codec.NonNilSlice[string]{"zebrafish"},
				Targets:  codec.NonNilSlice[string]{"zebrafish"},
				Signals:  codec.NonNilSlice[string]{"zebrafish"},
				Stage:    "implement",
				Requires: codec.NonNilSlice[string]{},
				Excludes: codec.NonNilSlice[string]{},
			},
			Actions: model.ProcedureActions{
				Stages:   codec.NonNilSlice[string]{"Run zebrafish smoke check"},
				Avoid:    codec.NonNilSlice[string]{},
				Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"zebrafish smoke ok"},
				Abort:   codec.NonNilSlice[string]{"zebrafish smoke error"},
				Verify:  codec.NonNilSlice[string]{"confirm zebrafish status"},
			},
			Pitfalls:            codec.NonNilSlice[string]{},
			EvidenceRefs:        codec.NonNilSlice[string]{"ref:zebrafish-1"},
			SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
	}
	if err := procObj.Validate(); err != nil {
		t.Fatalf("procObj.Validate: %v", err)
	}
	laneJSON, _ := json.Marshal(map[string]any{
		"execution_lane_id":    laneID.String(),
		"host_session_id":      "sess-1",
		"agent_id":             "codex",
		"host_lane_key":        "main",
		"status":               "active",
		"adapter_manifest_ids": []string{"codex-local-v1"},
		"operation_ids":        []string{opID.String()},
	})
	taskJSON, _ := json.Marshal(map[string]any{
		"task_id":           taskID.String(),
		"revision_id":       taskRevID.String(),
		"lifecycle":         "active",
		"canonical_goal":    "zebrafish deployment rollout",
		"request_root_refs": []string{"req:root-1"},
	})
	wsJSON, _ := json.Marshal(map[string]any{
		"workstream_id":               wsID.String(),
		"task_id":                     taskID.String(),
		"status":                      "active",
		"execution_lane_ids":          []string{laneID.String()},
		"active_episode_id":           epID.String(),
		"repository_instance_id":      repoID.String(),
		"active_worktree_instance_id": wtID.String(),
	})
	epJSON, _ := json.Marshal(epRec)
	cpJSON, _ := json.Marshal(cpRec)
	attJSON, _ := json.Marshal(attRec)
	bindJSON, _ := json.Marshal(map[string]any{
		"work_binding_revision_id": bindID.String(),
		"operation_id":             opID.String(),
		"assignment_status":        "resolved",
		"task_id":                  taskID.String(),
		"workstream_id":            wsID.String(),
		"episode_id":               epID.String(),
		"scope_effect_refs":        []string{},
	})
	procJSON, err := json.Marshal(procObj)
	if err != nil {
		t.Fatalf("marshal procedure: %v", err)
	}
	repoIDStr := repoID.String()
	wtIDStr := wtID.String()
	epIDStr := epID.String()
	taskIDStr := taskID.String()
	wsIDStr := wsID.String()
	if err := d.Store().WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoIDStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       int64(gitStat.Dev),
			CommonDirIno:       int64(gitStat.Ino),
			CurrentPath:        repoDir,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtIDStr,
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoIDStr,
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &repoDir,
			RecordedAtUS:     nowUS,
			PayloadJSON:      `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: laneID.String(),
			LaneRevision:    1,
			Status:          "active",
			LaneJSON:        string(laneJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID:    taskRevID.String(),
			TaskID:        taskIDStr,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "zebrafish deployment rollout",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   string(taskJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   wsRevID.String(),
			WorkstreamID: wsIDStr,
			IsCurrent:    true,
			TaskID:       taskIDStr,
			RepositoryID: &repoIDStr,
			WorktreeID:   &wtIDStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID:      attRevID.String(),
			AttemptID:       attID.String(),
			IsCurrent:       true,
			TaskID:          taskIDStr,
			WorkstreamID:    wsIDStr,
			EpisodeID:       &epIDStr,
			RepositoryID:    &repoIDStr,
			WorktreeID:      &wtIDStr,
			LifecycleStatus: "active",
			Actionable:      true,
			PayloadJSON:     string(attJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cpKey,
			EpisodeRevisionID: epRevID.String(),
			PayloadJSON:       string(cpJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:      epRevID.String(),
			EpisodeID:       epIDStr,
			IsCurrent:       true,
			TaskID:          taskIDStr,
			WorkstreamID:    wsIDStr,
			RepositoryID:    &repoIDStr,
			WorktreeID:      &wtIDStr,
			LifecycleStatus: string(model.EpisodeOpen),
			BoundaryStatus:  string(model.BoundaryProvisional),
			SourceWatermark: 10,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(epJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID:            bindID.String(),
			RecordKind:          "work_binding",
			ObjectID:            opID.String(),
			RevisionID:          bindID.String(),
			Generation:          1,
			IsCurrent:           true,
			PrimaryTaskID:       &taskIDStr,
			PrimaryWorkstreamID: &wsIDStr,
			EpisodeID:           &epIDStr,
			RepositoryID:        &repoIDStr,
			WorktreeID:          &wtIDStr,
			ResolutionState:     "resolved",
			RecordedAtUS:        nowUS,
			PayloadJSON:         string(bindJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRevID.String(),
			ProcedureID:      procID.String(),
			IsCurrent:        true,
			ScopeKind:        string(model.ScopeRepository),
			RepositoryID:     &repoIDStr,
			PublicationState: string(model.ProcedureActiveStable),
			Title:            procObj.Draft.Title,
			Summary:          procObj.Draft.Summary,
			CreatedAtUS:      nowUS,
			OccurredAtUS:     nowUS,
			IngestedAtUS:     nowUS,
			PayloadJSON:      string(procJSON),
		}); err != nil {
			return err
		}
		objKind := "procedure_revision"
		cur := "current"
		life := "active"
		auth := "objective_evidence"
		ct := string(model.ContentTrustObserved)
		comp := "complete"
		candID := procRevID.String()
		srcRef := procID.String()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "obj:" + procRevID.String(),
			RowVariant:            "object",
			CandidateID:           &candID,
			SourceRef:             &srcRef,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &life,
			Authority:             &auth,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &ct,
			CaptureCompleteness:   &comp,
			RepositoryID:          &repoIDStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  "Zebrafish Deployment Checklist Always run zebrafish smoke verification before rollout.",
		})
		return err
	}); err != nil {
		t.Fatalf("seed procedure: %v", err)
	}

	// 1. IssueMcpBinding via ClientHook (binding active execution anchor).
	hook, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientHook, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	agentCodex := "codex"
	bindResp, err := hook.RequestMcpBinding(context.Background(), ipc.McpBindingIssueCommand{
		SessionID: "sess-1",
		TurnID:    "turn-1",
		ToolUseID: "tool-1",
		AgentID:   &agentCodex,
		BoundCwd:  &repoDir,
		OriginalInput: model.McpToolInput{
			Action:    model.McpActionSearch,
			Workspace: "@active",
			Input:     "zebrafish",
			Refs:      codec.NonNilSlice[string]{},
		},
		LauncherProtocolRevision: 1,
	})
	if err != nil || !strings.HasPrefix(bindResp.BoundWorkspace, "@bound:v1:") {
		t.Fatalf("IssueMcpBinding: resp=%+v err=%v", bindResp, err)
	}

	// 2. McpCall(search) consuming the issued @bound:v1:... workspace + McpReturned over ClientMCP.
	mcpClient, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientMCP, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect mcp: %v", err)
	}
	defer mcpClient.Close()

	searchReqID := model.NewRequestID()
	searchResp, err := mcpClient.Call(context.Background(), searchReqID, ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action:    model.McpActionSearch,
				Workspace: bindResp.BoundWorkspace,
				Input:     "zebrafish",
				Refs:      codec.NonNilSlice[string]{},
			},
			ClientCwd: repoDir,
		},
	})
	if err != nil || searchResp.Kind != ipc.ResponseMcpResult || searchResp.McpResult == nil {
		t.Fatalf("McpCall(search): resp=%+v err=%v", searchResp, err)
	}
	if len(searchResp.McpResult.Items.Procedures) != 1 {
		t.Fatalf("expected 1 tracked procedure card in search result, got %+v", searchResp.McpResult)
	}

	readUsageStage := func() model.ProcedureUsageStage {
		t.Helper()
		var stage model.ProcedureUsageStage
		if err := d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM procedure_usages WHERE procedure_revision_id = ? AND is_current = 1`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, procRevID.String())
			if !stmt.Step() {
				t.Fatalf("no current procedure_usages row for %s", procRevID)
			}
			var u model.ProcedureUsageRevision
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
				return err
			}
			stage = u.Stage
			return nil
		}); err != nil {
			t.Fatalf("readUsageStage: %v", err)
		}
		return stage
	}
	if got := readUsageStage(); got != model.UsageStageRouted {
		t.Fatalf("usage stage before McpReturned = %q, want routed", got)
	}

	ackResp, err := mcpClient.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:        ipc.CommandMcpReturned,
		McpReturned: &ipc.McpReturnedCommand{RequestID: searchReqID},
	})
	if err != nil || ackResp.Kind != ipc.ResponseMcpReturned {
		t.Fatalf("McpReturned: resp=%+v err=%v", ackResp, err)
	}
	if got := readUsageStage(); got != model.UsageStageReturned {
		t.Fatalf("usage stage after McpReturned = %q, want returned", got)
	}

	// 3. RecallCue fail-closed on unpublished cue (even with valid ETC1 checksum).
	snap := d.RuntimeSnapshot()
	if snap == nil || snap.RecallCueGate != hostwire.RecallCueGateActive {
		t.Fatalf("expected RecallCueGate active on snapshot, got %+v", snap)
	}
	hwCue := hostwire.RecallCueSnapshot{
		SessionID:             "sess-unpub",
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           "codex:main",
		AdapterManifestID:     manifestID,
		RuntimeGeneration:     snap.Generation,
		RecallNeedHash:        hostwire.Digest32(sha256.Sum256([]byte("need-1"))),
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           time.Now().Add(time.Minute).UnixMicro(),
	}
	hwCue.Checksum = hwCue.ComputeChecksum()
	_, err = hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRecallCue,
		RecallCue: &ipc.RecallCueCommand{
			Action: ipc.RecallCueAuthorize,
			Snapshot: model.RecallCueSnapshot{
				SessionID:             hwCue.SessionID,
				ExecutionLaneID:       model.ExecutionLaneID(hwCue.ExecutionLaneID),
				HostLaneKey:           hwCue.HostLaneKey,
				AdapterManifestID:     hwCue.AdapterManifestID,
				RuntimeGeneration:     hwCue.RuntimeGeneration,
				RecallNeedHash:        [32]byte(hwCue.RecallNeedHash),
				PresentationAttemptID: model.PresentationAttemptID(hwCue.PresentationAttemptID),
				ExpiresAtUS:           hwCue.ExpiresAtUs,
				Checksum:              [32]byte(hwCue.Checksum),
			},
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("expected untrusted error for unpublished recall cue, got %v", err)
	}
}

func TestDaemonObserveSessionSourceAndImportAdmin(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{})

	// Create a realistic Codex rollout JSONL transcript under a sessions/ dir.
	sessDir := filepath.Join(env.home, ".codex", "sessions", "2026", "12", "25")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	sessID := "01950000-0000-7000-8000-000000000001"
	transcriptPath := filepath.Join(sessDir, "rollout-2026-12-25T00-00-00-"+sessID+".jsonl")
	wsDir := filepath.Join(env.root, "ws")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	lines := strings.Join([]string{
		fmt.Sprintf(`{"timestamp":"2026-12-25T00:00:00Z","type":"session_meta","payload":{"id":%q,"timestamp":"2026-12-25T00:00:00Z","cwd":%q,"originator":"codex_cli_rs"}}`, sessID, wsDir),
		`{"timestamp":"2026-12-25T00:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"hello evertrace"}}`,
		"",
	}, "\n")
	if err := os.WriteFile(transcriptPath, []byte(lines), 0o600); err != nil {
		t.Fatalf("write rollout: %v", err)
	}

	hook, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientHook, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	obsResp, err := hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:       sessID,
			TranscriptPath:  transcriptPath,
			FreshSessionCwd: &wsDir,
		},
	})
	if err != nil || obsResp.Kind != ipc.ResponseSessionSourceObserved || obsResp.SessionSourceObserved == nil {
		t.Fatalf("ObserveSessionSource: resp=%+v err=%v", obsResp, err)
	}

	// SessionImportAdmin over ClientCLI (RevokeAccess then QueueImport).
	cli, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	adminReqID := model.NewRequestID()
	admResp, err := cli.Call(context.Background(), adminReqID, ipc.Command{
		Kind: ipc.CommandSessionImportAdmin,
		SessionImportAdmin: &ipc.SessionImportAdminCommand{
			SessionID: sessID,
			Action:    ipc.SessionImportRevokeAccess,
		},
	})
	if err != nil || admResp.Kind != ipc.ResponseSessionImportAdmin || admResp.SessionImportAdmin == nil {
		t.Fatalf("SessionImportAdmin: resp=%+v err=%v", admResp, err)
	}
	// Idempotent replay with same request_id must succeed identically.
	replayResp, err := cli.Call(context.Background(), adminReqID, ipc.Command{
		Kind: ipc.CommandSessionImportAdmin,
		SessionImportAdmin: &ipc.SessionImportAdminCommand{
			SessionID: sessID,
			Action:    ipc.SessionImportRevokeAccess,
		},
	})
	if err != nil || replayResp.SessionImportAdmin == nil || replayResp.SessionImportAdmin.Status != admResp.SessionImportAdmin.Status {
		t.Fatalf("SessionImportAdmin replay: resp=%+v err=%v", replayResp, err)
	}
}

func TestDaemonRecoveryBarrierRequestRecoveryAndStartupReconcile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	env := newTestDaemonEnv(t, "")
	wtDir := filepath.Join(env.root, "repo-wt")
	if err := os.MkdirAll(wtDir, 0o700); err != nil {
		t.Fatalf("mkdir repo-wt: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", wtDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	targetFile := filepath.Join(wtDir, "hello.txt")
	if err := os.WriteFile(targetFile, []byte("line1\nline2\n"), 0o600); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-q", "-m", "init")
	// Introduce a tracked modification to capture.
	if err := os.WriteFile(targetFile, []byte("line1\nline2-modified\n"), 0o600); err != nil {
		t.Fatalf("modify hello.txt: %v", err)
	}

	// Pre-seed an orphaned pending recovery_bundle BEFORE daemon boot to verify startup reconciliation.
	orphanBundleID := model.NewRecoveryBundleID()
	orphanReqID := model.NewRecoveryCaptureRequestID()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	{
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatalf("pre-open store: %v", err)
		}
		var gitStat syscall.Stat_t
		if err := syscall.Lstat(filepath.Join(wtDir, ".git"), &gitStat); err != nil {
			_ = st.Close()
			t.Fatalf("stat .git: %v", err)
		}
		nowUS := time.Now().UnixMicro()
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       repoID.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       int64(gitStat.Dev),
				CommonDirIno:       int64(gitStat.Ino),
				CurrentPath:        wtDir,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID:       wtID.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     repoID.String(),
				Kind:             "main",
				Lifecycle:        "active",
				CurrentPath:      &wtDir,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{}`,
			}); err != nil {
				return err
			}
			return tx.UpsertRecoveryBundle(store.RecoveryBundle{
				BundleID:     orphanBundleID.String(),
				RequestID:    orphanReqID.String(),
				RepositoryID: repoID.String(),
				WorktreeID:   wtID.String(),
				Status:       string(recovery.StatusPending),
				CreatedAtUS:  nowUS - 10_000_000,
				MetadataJSON: `{}`,
			})
		}); err != nil {
			_ = st.Close()
			t.Fatalf("seed repo/worktree/orphan: %v", err)
		}
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{
		RecoveryAdapterManifestID: "manifest-rec-test",
	})

	// 1. Verify startup reconciled orphaned pending bundle -> timed_out.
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

	// 2. Seed a pending request bound to wtID and invoke CommandRecoveryBarrier over ClientHook.
	barReqID := model.NewRecoveryCaptureRequestID()
	pendingBid := model.NewRecoveryBundleID()
	if err := d.Store().WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID:     pendingBid.String(),
			RequestID:    barReqID.String(),
			RepositoryID: repoID.String(),
			WorktreeID:   wtID.String(),
			Status:       string(recovery.StatusPending),
			CreatedAtUS:  time.Now().UnixMicro(),
			MetadataJSON: `{"adapter_manifest_id":"manifest-rec-test","destructive_class":"git_reset_hard","command_digest":"cmd-1"}`,
		})
	}); err != nil {
		t.Fatalf("seed pending barrier request: %v", err)
	}

	hook, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientHook, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	loc := ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-rec-1",
		RecoveryCaptureRequestID: barReqID,
		PendingRevisionID:        model.NewRevisionID(),
	}
	term, err := hook.RequestRecoveryBarrier(context.Background(), loc)
	if err != nil {
		t.Fatalf("RequestRecoveryBarrier: %v", err)
	}
	if !term.Validate() || term.Status != ipc.RecoveryRequestComplete || term.RecoveryBundleID == nil {
		t.Fatalf("unexpected RecoveryTerminalResponse: %+v", term)
	}

	// Replay same barrier locator -> idempotent complete with same bundle ID.
	term2, err := hook.RequestRecoveryBarrier(context.Background(), loc)
	if err != nil || term2.RecoveryBundleID == nil || *term2.RecoveryBundleID != *term.RecoveryBundleID {
		t.Fatalf("RecoveryBarrier replay mismatch: %+v vs %+v, err=%v", term2, term, err)
	}

	// 3. Revert tracked file and apply captured patch via CommandRequestRecovery.
	runGit("checkout", "--", "hello.txt")
	cli, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientCLI, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	applyReqID := model.NewRequestID()
	applyResp, err := cli.Call(context.Background(), applyReqID, ipc.Command{
		Kind: ipc.CommandRequestRecovery,
		RequestRecovery: &ipc.RequestRecoveryCommand{
			RecoveryBundleID:         *term.RecoveryBundleID,
			TargetWorktreeInstanceID: wtID,
			ApplicationKind:          ipc.RecoveryApplicationPatch,
		},
	})
	if err != nil || applyResp.RecoveryAction == nil || !applyResp.RecoveryAction.Validate() {
		t.Fatalf("RequestRecovery: resp=%+v err=%v", applyResp, err)
	}
	if applyResp.RecoveryAction.ApplicationStatus == nil || *applyResp.RecoveryAction.ApplicationStatus != ipc.RecoveryApplicationApplied {
		t.Fatalf("expected patch applied, got %+v", applyResp.RecoveryAction)
	}
	restored, err := os.ReadFile(targetFile)
	if err != nil || string(restored) != "line1\nline2-modified\n" {
		t.Fatalf("restored file content = %q, err=%v", string(restored), err)
	}

	// Replay with same request_id -> Replayed=true.
	replayApply, err := cli.Call(context.Background(), applyReqID, ipc.Command{
		Kind: ipc.CommandRequestRecovery,
		RequestRecovery: &ipc.RequestRecoveryCommand{
			RecoveryBundleID:         *term.RecoveryBundleID,
			TargetWorktreeInstanceID: wtID,
			ApplicationKind:          ipc.RecoveryApplicationPatch,
		},
	})
	if err != nil || replayApply.RecoveryAction == nil || !replayApply.RecoveryAction.Replayed {
		t.Fatalf("RequestRecovery replay expected Replayed=true, got %+v, err=%v", replayApply, err)
	}

	// Unsupported ApplicationKind -> UnsupportedReason.
	unsupResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRequestRecovery,
		RequestRecovery: &ipc.RequestRecoveryCommand{
			RecoveryBundleID:         *term.RecoveryBundleID,
			TargetWorktreeInstanceID: wtID,
			ApplicationKind:          ipc.RecoveryApplicationMixed,
		},
	})
	if err != nil || unsupResp.RecoveryAction == nil ||
		unsupResp.RecoveryAction.UnsupportedReason == nil ||
		*unsupResp.RecoveryAction.UnsupportedReason != ipc.RecoveryUnsupportedApplicationKind {
		t.Fatalf("expected unsupported_application_kind, got %+v, err=%v", unsupResp, err)
	}
}

func TestDaemonTriggerDeepDreamAndHumanGovernanceAndBackupSanitizer(t *testing.T) {
	env := newTestDaemonEnv(t, "\n[llm]\nenabled = false\n")
	d, _, _ := startTestDaemon(t, env, Options{
		RecallCueAdapterManifestID: "manifest-sanitizer-test",
	})

	// 1. Unit verify hostwire.SanitizeSnapshotBytes strips recall cues while preserving ETRUN001 v4 validity.
	snap := d.RuntimeSnapshot()
	cue := hostwire.RecallCueSnapshot{
		SessionID:             "sess-san",
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           "codex:main",
		AdapterManifestID:     "manifest-sanitizer-test",
		RuntimeGeneration:     snap.Generation,
		RecallNeedHash:        hostwire.Digest32(sha256.Sum256([]byte("san"))),
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           time.Now().Add(time.Minute).UnixMicro(),
	}
	cue.Checksum = cue.ComputeChecksum()
	snap.RecallCues = []hostwire.RecallCueSnapshot{cue}
	rawSnap, err := snap.Encode()
	if err != nil {
		t.Fatalf("encode snap with cue: %v", err)
	}
	sanitizedBytes, err := hostwire.SanitizeSnapshotBytes(rawSnap)
	if err != nil {
		t.Fatalf("hostwire.SanitizeSnapshotBytes: %v", err)
	}
	if err := hostwire.ValidateSnapshotBytes(sanitizedBytes); err != nil {
		t.Fatalf("hostwire.ValidateSnapshotBytes: %v", err)
	}
	decodedSan, err := hostwire.DecodeSnapshot(sanitizedBytes)
	if err != nil || len(decodedSan.RecallCues) != 0 {
		t.Fatalf("expected RecallCues stripped in backup snapshot, got len=%d err=%v", len(decodedSan.RecallCues), err)
	}
	// Publish the snapshot with a live cue on disk so the quiesced backup test below
	// proves QuiesceForBackup calls our hostwire.SanitizeSnapshotBytes callback end-to-end!
	if err := snap.Publish(hostwire.SnapshotPath(d.DataDir())); err != nil {
		t.Fatalf("publish live snap with cue: %v", err)
	}

	cli, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientCLI, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	// 2. TriggerDeepDream when LLM disabled -> llm_unavailable + idempotent replay + conflict on different target.
	ddReqID := model.NewRequestID()
	ddResp, err := cli.Call(context.Background(), ddReqID, ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{},
	})
	if err != nil || ddResp.DeepDreamTriggered == nil || ddResp.DeepDreamTriggered.Status != ipc.DeepDreamLLMUnavailable {
		t.Fatalf("TriggerDeepDream(disabled): resp=%+v err=%v", ddResp, err)
	}
	ddReplay, err := cli.Call(context.Background(), ddReqID, ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{},
	})
	if err != nil || ddReplay.DeepDreamTriggered == nil || ddReplay.DeepDreamTriggered.Status != ipc.DeepDreamLLMUnavailable {
		t.Fatalf("TriggerDeepDream replay: resp=%+v err=%v", ddReplay, err)
	}
	otherRepo := model.NewRepositoryID()
	if _, err := cli.Call(context.Background(), ddReqID, ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: &otherRepo},
	}); err == nil {
		t.Fatalf("expected conflict when replaying TriggerDeepDream request_id with different repo")
	}

	// 3. HumanGovernance Read(State) & Read(Diagnostics).
	stateResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead,
			Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadState},
		},
	})
	if err != nil || stateResp.HumanGovernance == nil || stateResp.HumanGovernance.State == nil {
		t.Fatalf("HumanGovernance Read(State): resp=%+v err=%v", stateResp, err)
	}
	frontier := stateResp.HumanGovernance.State.Frontier

	diagResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead,
			Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadDiagnostics},
		},
	})
	if err != nil || diagResp.HumanGovernance == nil || diagResp.HumanGovernance.Diagnostics == nil || !diagResp.HumanGovernance.Diagnostics.Validate() {
		t.Fatalf("HumanGovernance Read(Diagnostics): resp=%+v err=%v", diagResp, err)
	}
	if len(diagResp.HumanGovernance.RegisteredHosts) != 3 {
		t.Fatalf("expected 3 registered hosts (codex, pi, agy), got %d", len(diagResp.HumanGovernance.RegisteredHosts))
	}

	// 4. HostCanary RPCs.
	canaryResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRunRegisteredHostCanary,
		RunRegisteredHostCanary: &ipc.RunRegisteredHostCanaryCommand{
			HostID: "codex_installed",
		},
	})
	if err != nil || canaryResp.HostCanary == nil || canaryResp.HostCanary.Status != ipc.HostCanaryUnavailable {
		t.Fatalf("RunRegisteredHostCanary(codex_installed): resp=%+v err=%v", canaryResp, err)
	}

	// 5. Enqueue CreateBackup via HumanGovernance (refresh frontier right before acting,
	// retrying on benign background frontier bump) -> scheduler executes quiesced backup with sanitizer!
	var backupReqID model.RequestID
	var bkAction *ipc.HumanActionResult
	for attempt := 0; attempt < 5; attempt++ {
		stResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{
			Kind: ipc.CommandHumanGovernance,
			HumanGovernance: &ipc.HumanGovernanceRequest{
				Operation: ipc.HumanGovernanceRead,
				Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadState},
			},
		})
		if err != nil || stResp.HumanGovernance == nil || stResp.HumanGovernance.State == nil {
			t.Fatalf("refresh Read(State): resp=%+v err=%v", stResp, err)
		}
		frontier = stResp.HumanGovernance.State.Frontier
		backupReqID = model.NewRequestID()
		bkResp, err := cli.Call(context.Background(), backupReqID, ipc.Command{
			Kind: ipc.CommandHumanGovernance,
			HumanGovernance: &ipc.HumanGovernanceRequest{
				Operation:        ipc.HumanGovernanceAct,
				ExpectedFrontier: frontier,
				Action:           &ipc.HumanActionRequest{Kind: ipc.HumanActionCreateBackup},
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

	// Wait for scheduler to finish the backup job and verify backed-up runtime snapshot was sanitized!
	backupDir := filepath.Join(d.DataDir(), "backups", "backup-"+backupReqID.String())
	deadline := time.Now().Add(5 * time.Second)
	var jobState string
	for time.Now().Before(deadline) {
		_ = d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			j, err := rx.GetJob(backupReqID.String())
			if err == nil {
				jobState = j.State
			}
			return nil
		})
		if jobState == "succeeded" || jobState == "failed" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if jobState != "succeeded" {
		t.Fatalf("expected quiesced backup job to succeed, got state=%q", jobState)
	}
	backedSnap, err := hostwire.LoadRuntimeSnapshot(filepath.Join(backupDir, store.RuntimeSnapshotRelPath))
	if err != nil {
		t.Fatalf("load backed-up runtime snapshot: %v", err)
	}
	if len(backedSnap.RecallCues) != 0 {
		t.Fatalf("expected backed-up runtime snapshot to have 0 recall cues (sanitized), got %d", len(backedSnap.RecallCues))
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
		n := startCount.Add(1)
		port := 18470 + int(n)
		return fmt.Sprintf("127.0.0.1:%d", port), func(ctx context.Context) error {
			shutdownCount.Add(1)
			dl, ok := ctx.Deadline()
			var rem time.Duration
			if ok {
				rem = time.Until(dl)
			}
			shutdownCalled <- rem
			return nil
		}, nil
	})

	d, _, _ := startTestDaemon(t, env, Options{WebLeaseStarter: starter})
	activeHash := d.ConfigManager().Admit().HashHex()

	// 1. Wrong config_hash -> Conflict.
	webBad, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientWeb, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect webBad: %v", err)
	}
	_, err = webBad.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: strings.Repeat("a", 64)},
	})
	_ = webBad.Close()
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected Conflict on config_hash mismatch, got %v", err)
	}

	// 2. Acquire active WebLease.
	web1, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientWeb, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect web1: %v", err)
	}
	resp1, err := web1.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: activeHash},
	})
	if err != nil || resp1.Kind != ipc.ResponseWebLeaseReady || resp1.WebLeaseReady == nil {
		t.Fatalf("WebLease #1: resp=%+v err=%v", resp1, err)
	}
	if resp1.WebLeaseReady.Port != 18471 || resp1.WebLeaseReady.URL != "http://127.0.0.1:18471/" {
		t.Fatalf("unexpected WebLeaseReady: %+v", resp1.WebLeaseReady)
	}

	// 3. Second concurrent WebLease MUST fail with Conflict.
	web2, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientWeb, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect web2: %v", err)
	}
	_, err = web2.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: activeHash},
	})
	_ = web2.Close()
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected Conflict on concurrent WebLease, got %v", err)
	}

	// 4. Close web1 UDS socket -> shutdown(2s) MUST fire immediately on EOF!
	closedAt := time.Now()
	_ = web1.Close()

	select {
	case rem := <-shutdownCalled:
		elapsed := time.Since(closedAt)
		if elapsed > 1*time.Second {
			t.Fatalf("WebLease shutdown took %v after UDS EOF, expected immediate", elapsed)
		}
		if rem <= 500*time.Millisecond || rem > 2500*time.Millisecond {
			t.Fatalf("WebLease shutdown context deadline remaining = %v, want ~2s", rem)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("WebLease shutdown was NOT called on UDS EOF")
	}

	// Wait briefly for slot release, then acquire a fresh WebLease.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && d.webLeases.Active() {
		time.Sleep(10 * time.Millisecond)
	}
	web3, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientWeb, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect web3: %v", err)
	}
	defer web3.Close()
	resp3, err := web3.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: activeHash},
	})
	if err != nil || resp3.WebLeaseReady == nil || resp3.WebLeaseReady.Port != 18472 {
		t.Fatalf("WebLease #2 after EOF release: resp=%+v err=%v", resp3, err)
	}
}

func TestDaemonMaintenanceStartupAndRuntimeBarrier(t *testing.T) {
	// Part A: --maintenance startup mode.
	envMaint := newTestDaemonEnv(t, "")
	dMaint, _, _ := startTestDaemon(t, envMaint, Options{Maintenance: true})

	cliM, err := ipc.Connect(context.Background(), dMaint.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect maintenance cli: %v", err)
	}
	defer cliM.Close()

	hResp, err := cliM.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil || hResp.Health == nil || hResp.Health.Mode != ipc.HealthModeMaintenance {
		t.Fatalf("startup --maintenance Health = %+v, err=%v", hResp, err)
	}
	if _, err := cliM.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead}); err == nil {
		t.Fatalf("expected ConfigRead to fail with maintenance_mode")
	} else if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorMaintenanceMode {
		t.Fatalf("ConfigRead err = %v, want maintenance_mode", err)
	}

	// Part B: Runtime MaintenanceBarrier quiesce on normal daemon.
	envNorm := newTestDaemonEnv(t, "")
	dNorm, _, _ := startTestDaemon(t, envNorm, Options{
		WebLeaseStarter: WebLeaseStarterFunc(func(_ context.Context, _ uint16) (string, func(context.Context) error, error) {
			return "127.0.0.1:18490", func(context.Context) error { return nil }, nil
		}),
	})

	entered := make(chan struct{})
	releaseBarrier := make(chan struct{})
	barrierDone := make(chan error, 1)
	go func() {
		barrierDone <- dNorm.Barrier().RunExclusive(context.Background(), scheduler.MaintenanceHooks{}, func(_ context.Context) error {
			close(entered)
			<-releaseBarrier
			return nil
		})
	}()
	<-entered

	cliN, err := ipc.Connect(context.Background(), dNorm.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect normal cli: %v", err)
	}
	defer cliN.Close()

	// Health bypasses dispatch gate and reports HealthModeMaintenance.
	hMaint, err := cliN.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil || hMaint.Health == nil || hMaint.Health.Mode != ipc.HealthModeMaintenance {
		t.Fatalf("runtime maintenance Health = %+v, err=%v", hMaint, err)
	}
	// Non-Health RPC rejected with maintenance_mode.
	if _, err := cliN.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead}); err == nil {
		t.Fatalf("expected ConfigRead rejected during runtime maintenance")
	} else if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorMaintenanceMode {
		t.Fatalf("runtime maintenance ConfigRead err = %v, want maintenance_mode", err)
	}
	// WebLease rejected during maintenance.
	webM, err := ipc.Connect(context.Background(), dNorm.SocketPath(), testBuildVersion, ipc.ClientWeb, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect webM: %v", err)
	}
	_, err = webM.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: dNorm.ConfigManager().Admit().HashHex()},
	})
	_ = webM.Close()
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorMaintenanceMode {
		t.Fatalf("runtime maintenance WebLease err = %v, want maintenance_mode", err)
	}

	close(releaseBarrier)
	if err := <-barrierDone; err != nil {
		t.Fatalf("barrierDone: %v", err)
	}

	// After barrier releases, normal mode resumes.
	hNorm, err := cliN.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil || hNorm.Health == nil || hNorm.Health.Mode != ipc.HealthModeNormal {
		t.Fatalf("post-maintenance Health = %+v, err=%v", hNorm, err)
	}
}

func TestDaemonBrowseOnlyVerifyJournalAndZeroGoroutineLeak(t *testing.T) {
	// 1. --browse-only boots in normal health mode with scheduler paused.
	envBrowse := newTestDaemonEnv(t, "")
	dBrowse, _, _ := startTestDaemon(t, envBrowse, Options{BrowseOnly: true, VerifyJournal: true})
	if !dBrowse.Scheduler().Paused() {
		t.Fatalf("expected scheduler paused in --browse-only mode")
	}
	cli, err := ipc.Connect(context.Background(), dBrowse.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect browse-only cli: %v", err)
	}
	hResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	_ = cli.Close()
	if err != nil || hResp.Health == nil || !hResp.Health.Validate() {
		t.Fatalf("--browse-only Health = %+v, err=%v", hResp, err)
	}

	// 2. --verify-journal fails closed when FTS5 parity is broken.
	envCorrupt := newTestDaemonEnv(t, "")
	{
		st, err := store.OpenWriter(envCorrupt.dataDir)
		if err != nil {
			t.Fatalf("open corrupt fixture store: %v", err)
		}
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID:                 "doc-parity-1",
				RowVariant:            "object",
				InstructionAuthority:  string(model.InstructionAuthorityNone),
				TimeDomain:            "none",
				RetrievalCompleteness: "complete",
				Text:                  "parity test document",
			}); err != nil {
				return err
			}
			// Deliberately break FTS5 parity.
			return tx.Conn().Exec(`DELETE FROM search_fts`)
		}); err != nil {
			_ = st.Close()
			t.Fatalf("corrupt FTS parity: %v", err)
		}
		_ = st.Close()
	}
	if dBad, err := Open(context.Background(), Options{
		ConfigPath:    envCorrupt.configPath,
		VerifyJournal: true,
		BuildVersion:  testBuildVersion,
		LookupEnv:     envCorrupt.lookupEnv,
		SignalCh:      make(chan os.Signal, 1),
	}); err == nil {
		dBad.Close()
		t.Fatalf("expected --verify-journal to reject broken FTS5 parity")
	}

	// 3. Goroutine leak check across full boot -> RPC -> SIGTERM teardown.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	envLeak := newTestDaemonEnv(t, "")
	sigCh := make(chan os.Signal, 2)
	dLeak, err := Open(context.Background(), Options{
		ConfigPath:         envLeak.configPath,
		BuildVersion:       testBuildVersion,
		LookupEnv:          envLeak.lookupEnv,
		SignalCh:           sigCh,
		ConfigPollInterval: 50 * time.Millisecond,
		WebLeaseStarter: WebLeaseStarterFunc(func(_ context.Context, _ uint16) (string, func(context.Context) error, error) {
			return "127.0.0.1:18499", func(context.Context) error { return nil }, nil
		}),
	})
	if err != nil {
		t.Fatalf("Open leak test daemon: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- dLeak.Serve(context.Background()) }()

	// Wait for listener and exercise Health + WebLease.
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

	// Trigger SIGTERM while WebLease is active to verify teardown cleans everything!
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

	// Poll briefly for exiting goroutines to finish unwinding.
	leakDeadline := time.Now().Add(2 * time.Second)
	var after int
	for time.Now().Before(leakDeadline) {
		runtime.GC()
		after = runtime.NumGoroutine()
		if after <= baseline {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after > baseline {
		t.Fatalf("goroutine leak detected: baseline=%d after=%d", baseline, after)
	}
}

func TestDaemonObserveCodexChildSessionWithAgentID(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	env := newTestDaemonEnv(t, "")
	codexHome := filepath.Join(env.root, "codex")
	sessDir := filepath.Join(codexHome, "sessions", "2026", "10", "17")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatalf("mkdir codex sessions: %v", err)
	}
	if err := os.Chmod(codexHome, 0o700); err != nil {
		t.Fatalf("chmod codexHome: %v", err)
	}

	workspace := filepath.Join(env.root, "workspace")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatalf("mkdir workspace: %v", err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", workspace}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q", "-b", "main")
	runGit("commit", "--allow-empty", "-qm", "source locator")
	wsCanon, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		t.Fatalf("EvalSymlinks(workspace): %v", err)
	}
	head := runGit("rev-parse", "HEAD")

	// Mark workspace trusted in CODEX_HOME/config.toml so ObserveSource tracks prospectively.
	trustTOML := fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", wsCanon)
	if err := os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte(trustTOML), 0o600); err != nil {
		t.Fatalf("write codex config.toml: %v", err)
	}

	origLookup := env.lookupEnv
	env.lookupEnv = func(k string) (string, bool) {
		if k == "CODEX_HOME" {
			return codexHome, true
		}
		return origLookup(k)
	}

	d, _, _ := startTestDaemon(t, env, Options{})

	rootThread := "019d0000-0000-7000-8000-0000000000c1"
	childThread := "019d0000-0000-7000-8000-0000000000c2"
	wrongThread := "019d0000-0000-7000-8000-0000000000c3"

	rootTranscript := filepath.Join(sessDir, "rollout-2026-10-17T00-00-00-"+rootThread+".jsonl")
	rootHeader := fmt.Sprintf(
		`{"timestamp":"2026-10-17T00:00:00Z","type":"session_meta","payload":{"id":%q,"session_id":%q,"cwd":%q,"git":{"commit_hash":%q}}}`+"\n",
		rootThread, rootThread, wsCanon, head,
	)
	if err := os.WriteFile(rootTranscript, []byte(rootHeader), 0o600); err != nil {
		t.Fatalf("write root rollout: %v", err)
	}

	childTranscript := filepath.Join(sessDir, "rollout-2026-10-17T00-00-00-"+childThread+".jsonl")
	childHeader := fmt.Sprintf(
		`{"timestamp":"2026-10-17T00:00:00Z","type":"session_meta","payload":{"id":%q,"session_id":%q,"cwd":%q,"git":{"commit_hash":%q}}}`+"\n",
		childThread, rootThread, wsCanon, head,
	)
	if err := os.WriteFile(childTranscript, []byte(childHeader), 0o600); err != nil {
		t.Fatalf("write child rollout: %v", err)
	}

	hook, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientHook, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	// 1. Observe root thread (agent_id = nil).
	rootResp, err := hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:      rootThread,
			TranscriptPath: rootTranscript,
		},
	})
	if err != nil || rootResp.Kind != ipc.ResponseSessionSourceObserved || rootResp.SessionSourceObserved == nil || !rootResp.SessionSourceObserved.Changed {
		t.Fatalf("root ObserveSessionSource: resp=%+v err=%v", rootResp, err)
	}

	// 2. Observe child thread (session_id = rootThread, agent_id = childThread).
	childResp, err := hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:      rootThread,
			AgentID:        &childThread,
			TranscriptPath: childTranscript,
		},
	})
	if err != nil || childResp.Kind != ipc.ResponseSessionSourceObserved || childResp.SessionSourceObserved == nil || !childResp.SessionSourceObserved.Changed {
		t.Fatalf("child ObserveSessionSource: resp=%+v err=%v", childResp, err)
	}

	// 3. Mismatched AgentID must still be rejected as invalid_input.
	_, err = hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:      rootThread,
			AgentID:        &wrongThread,
			TranscriptPath: childTranscript,
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorInvalidInput {
		t.Fatalf("expected invalid_input for mismatched AgentID, got %v", err)
	}

	// 4. Verify both root and child sessions were persisted under their own thread IDs with prospective origins.
	type checkCase struct {
		thread     string
		transcript string
	}
	for _, tc := range []checkCase{
		{thread: rootThread, transcript: rootTranscript},
		{thread: childThread, transcript: childTranscript},
	} {
		sourceKey := "session-rollout:" + tc.thread + ":" + tc.thread
		var (
			gotSessionID  string
			gotSourcePath string
			gotMetaJSON   string
			found         bool
		)
		if err := d.Store().WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT session_id, source_path, metadata_json FROM sessions WHERE source_key = ?`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, sourceKey)
			if stmt.Step() {
				found = true
				gotSessionID = stmt.ColumnText(0)
				gotSourcePath = stmt.ColumnText(1)
				gotMetaJSON = stmt.ColumnText(2)
			}
			return stmt.Err()
		}); err != nil {
			t.Fatalf("query session %s: %v", sourceKey, err)
		}
		if !found {
			t.Fatalf("expected session row for %s", sourceKey)
		}
		if gotSessionID != tc.thread {
			t.Fatalf("session_id for %s = %q, want %q (must use filename/child thread, not root)", sourceKey, gotSessionID, tc.thread)
		}
		if filepath.Base(gotSourcePath) != filepath.Base(tc.transcript) {
			t.Fatalf("source_path for %s = %q, want basename %q", sourceKey, gotSourcePath, filepath.Base(tc.transcript))
		}
		var meta importer.SessionMetadataBlob
		if err := json.Unmarshal([]byte(gotMetaJSON), &meta); err != nil {
			t.Fatalf("unmarshal metadata_json for %s: %v", sourceKey, err)
		}
		if meta.ProspectiveOrigin == nil || meta.ProspectiveOrigin.Closed || meta.ProspectiveOrigin.ObservedEnd != 0 || meta.ProspectiveOrigin.RecordStart == nil || *meta.ProspectiveOrigin.RecordStart != 0 {
			t.Fatalf("unexpected prospective_origin for %s: %+v", sourceKey, meta.ProspectiveOrigin)
		}
	}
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

func TestDaemonDynamicLogLevelAndDedupedConfigWatchRejection(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	logBuf := &syncLogBuffer{}
	d, _, _ := startTestDaemon(t, env, Options{
		ConfigPollInterval: 40 * time.Millisecond,
		LogWriter:          logBuf,
	})

	cli, err := ipc.Connect(context.Background(), d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	renderConfig := func(level string) string {
		return fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = %q\n", env.dataDir, level)
	}

	// 1. Dynamic log_level transitions via ConfigWrite: error -> info -> error.
	//    Only the "info" write should emit "configuration result".
	for _, level := range []string{"error", "info", "error"} {
		readResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
		if err != nil || readResp.ConfigDocument == nil {
			t.Fatalf("ConfigRead (%s): resp=%+v err=%v", level, readResp, err)
		}
		writeResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{
			Kind: ipc.CommandConfigWrite,
			ConfigWrite: &ipc.ConfigWriteCommand{
				Source:           renderConfig(level),
				ExpectedFileHash: readResp.ConfigDocument.FileHash,
			},
		})
		if err != nil || writeResp.ConfigReload == nil || writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
			t.Fatalf("ConfigWrite (%s): resp=%+v err=%v", level, writeResp, err)
		}
	}
	if got := strings.Count(logBuf.String(), "configuration result"); got != 1 {
		t.Fatalf("configuration result log count = %d, want 1\nlogs:\n%s", got, logBuf.String())
	}

	// 2. Write invalid TOML, trigger ConfigReload while still at error level -> Rejected,
	//    still suppressed at error level.
	if err := os.WriteFile(env.configPath, []byte("invalid["), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	rejResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || rejResp.ConfigReload == nil || rejResp.ConfigReload.Outcome != ipc.ConfigReloadRejected {
		t.Fatalf("ConfigReload invalid: resp=%+v err=%v", rejResp, err)
	}
	if got := strings.Count(logBuf.String(), "configuration result"); got != 1 {
		t.Fatalf("configuration result log count after error-level reload = %d, want 1\nlogs:\n%s", got, logBuf.String())
	}

	// 3. Restore valid config with log_level = "info" via ConfigReload -> Applied & observable.
	if err := os.WriteFile(env.configPath, []byte(renderConfig("info")), 0o600); err != nil {
		t.Fatalf("restore valid config: %v", err)
	}
	restoredResp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || restoredResp.ConfigReload == nil || restoredResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload restore: resp=%+v err=%v", restoredResp, err)
	}
	if got := strings.Count(logBuf.String(), "configuration result"); got != 2 {
		t.Fatalf("configuration result log count after info restore = %d, want 2\nlogs:\n%s", got, logBuf.String())
	}

	// 4. Write invalid TOML and verify background watcher logs "configuration watch rejected" ONCE,
	//    even across multiple poll ticks and an mtime touch with identical invalid content.
	if err := os.WriteFile(env.configPath, []byte("invalid["), 0o600); err != nil {
		t.Fatalf("write invalid watched config: %v", err)
	}
	waitForCount := func(substr string, want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Count(logBuf.String(), substr) >= want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %q count >= %d (got %d)\nlogs:\n%s",
			substr, want, strings.Count(logBuf.String(), substr), logBuf.String())
	}
	waitForCount("configuration watch rejected", 1)

	// Wait multiple poll intervals and also bump mtime on identical invalid content -> must stay deduped at 1.
	time.Sleep(200 * time.Millisecond)
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(env.configPath, future, future); err != nil {
		t.Fatalf("Chtimes invalid config: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if got := strings.Count(logBuf.String(), "configuration watch rejected"); got != 1 {
		t.Fatalf("configuration watch rejected count = %d, want 1 (must dedupe until recovery)\nlogs:\n%s", got, logBuf.String())
	}

	// 5. Recover via watched on-disk valid config changing log_level -> "warn":
	//    dynamic slog.LevelVar must update to Warn AND clear rejection dedupe state.
	if err := os.WriteFile(env.configPath, []byte(renderConfig("warn")), 0o600); err != nil {
		t.Fatalf("write warn recovery config: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if d.ConfigManager().Admit().Config().Runtime.LogLevel == config.LogLevelWarn && d.logLevel.Level() == slog.LevelWarn {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d.logLevel.Level() != slog.LevelWarn {
		t.Fatalf("dynamic slog.LevelVar = %v, want %v after watched reload", d.logLevel.Level(), slog.LevelWarn)
	}
	// At warn level, an explicit ConfigReload INFO "configuration result" must be suppressed.
	if _, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload}); err != nil {
		t.Fatalf("ConfigReload at warn level: %v", err)
	}
	if got := strings.Count(logBuf.String(), "configuration result"); got != 2 {
		t.Fatalf("configuration result log count at warn level = %d, want 2\nlogs:\n%s", got, logBuf.String())
	}

	// 6. Breaking config.toml again AFTER recovery must log "configuration watch rejected" a second time.
	if err := os.WriteFile(env.configPath, []byte("invalid["), 0o600); err != nil {
		t.Fatalf("write second invalid watched config: %v", err)
	}
	waitForCount("configuration watch rejected", 2)
}

func TestDaemonConcurrentConfigReloadBackupCreateAndHealth(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{
		BrowseOnly:         true,
		ConfigPollInterval: time.Hour,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const iters = 15
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// Worker 1: hot-reloads config.toml via UDS CommandConfigReload.
	wg.Add(1)
	go func() {
		defer wg.Done()
		cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
		if err != nil {
			errCh <- fmt.Errorf("connect reload cli: %w", err)
			return
		}
		defer cli.Close()
		for i := 0; i < iters; i++ {
			doc := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\n\n[search]\nget_token_budget = %d\n", env.dataDir, 200+i)
			if err := os.WriteFile(env.configPath, []byte(doc), 0o600); err != nil {
				errCh <- fmt.Errorf("write config iter %d: %w", i, err)
				return
			}
			resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
			if err != nil || resp.ConfigReload == nil || resp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
				errCh <- fmt.Errorf("ConfigReload iter %d: resp=%+v err=%v", i, resp, err)
				return
			}
		}
	}()

	// Worker 2: concurrently invokes HumanGovernance create_backup over UDS IPC.
	wg.Add(1)
	go func() {
		defer wg.Done()
		cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
		if err != nil {
			errCh <- fmt.Errorf("connect backup cli: %w", err)
			return
		}
		defer cli.Close()
		for i := 0; i < iters; i++ {
			stResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind: ipc.CommandHumanGovernance,
				HumanGovernance: &ipc.HumanGovernanceRequest{
					Operation: ipc.HumanGovernanceRead,
					Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadState},
				},
			})
			if err != nil || stResp.HumanGovernance == nil || stResp.HumanGovernance.State == nil {
				errCh <- fmt.Errorf("HumanReadState iter %d: resp=%+v err=%v", i, stResp, err)
				return
			}
			actResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind: ipc.CommandHumanGovernance,
				HumanGovernance: &ipc.HumanGovernanceRequest{
					Operation:        ipc.HumanGovernanceAct,
					ExpectedFrontier: stResp.HumanGovernance.State.Frontier,
					Action:           &ipc.HumanActionRequest{Kind: ipc.HumanActionCreateBackup},
				},
			})
			if err != nil || actResp.HumanGovernance == nil || actResp.HumanGovernance.Action == nil {
				errCh <- fmt.Errorf("CreateBackup iter %d: resp=%+v err=%v", i, actResp, err)
				return
			}
		}
	}()

	// Worker 3: concurrently polls CommandHealth + RuntimeSnapshot (both touch cfgMgr.Admit / d.snapMu).
	wg.Add(1)
	go func() {
		defer wg.Done()
		cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
		if err != nil {
			errCh <- fmt.Errorf("connect health cli: %w", err)
			return
		}
		defer cli.Close()
		for i := 0; i < iters*2; i++ {
			resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
			if err != nil || resp.Health == nil || resp.Health.EffectiveConfigHash == "" {
				errCh <- fmt.Errorf("Health iter %d: resp=%+v err=%v", i, resp, err)
				return
			}
			_ = d.RuntimeSnapshot()
		}
	}()

	// Worker 4: concurrently exercises publishRuntimeSnapshotFromRecall under cfgMgr.RunSerialized.
	wg.Add(1)
	go func() {
		defer wg.Done()
		baseSnap := d.RuntimeSnapshot()
		if baseSnap == nil {
			errCh <- fmt.Errorf("initial RuntimeSnapshot is nil")
			return
		}
		for i := 0; i < iters; i++ {
			cp := *baseSnap
			if err := d.publishRuntimeSnapshotFromRecall(&cp); err != nil {
				errCh <- fmt.Errorf("publishRuntimeSnapshotFromRecall iter %d: %w", i, err)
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

	// Post-round health check must succeed immediately with the active config hash.
	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("post-round connect: %v", err)
	}
	defer cli.Close()
	resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil || resp.Health == nil {
		t.Fatalf("post-round Health: resp=%+v err=%v", resp, err)
	}
	if resp.Health.EffectiveConfigHash != d.ConfigManager().Admit().HashHex() {
		t.Fatalf("post-round health hash=%s, want %s", resp.Health.EffectiveConfigHash, d.ConfigManager().Admit().HashHex())
	}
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

func TestDaemonMaintenanceModeBlocksConfigWatchAndWebUICallbacks(t *testing.T) {
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{
		Maintenance:        true,
		ConfigPollInterval: 20 * time.Millisecond,
	})

	ctx := context.Background()
	origHash := d.ConfigManager().Admit().HashHex()
	origSemLimit := d.Semaphore().Limit()
	snapPath := hostwire.SnapshotPath(d.DataDir())
	origSnapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read initial runtime snapshot: %v", err)
	}
	var origSnapStat syscall.Stat_t
	if err := syscall.Lstat(snapPath, &origSnapStat); err != nil {
		t.Fatalf("stat initial runtime snapshot: %v", err)
	}
	origMetaHash, origCurJSON, origLastAuditJSON, origAuditCount := readConfigAuditState(t, d.Store())

	// 1. Edit config.toml on disk while running in --maintenance mode.
	editedSrc := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"debug\"\n\n[llm]\nmax_concurrency = 7\n",
		env.dataDir,
	)
	atomicWriteFile(t, env.configPath, []byte(editedSrc))

	// Wait multiple poll intervals and also invoke watchConfigOnce directly.
	time.Sleep(180 * time.Millisecond)
	if res, skipped, wErr := d.watchConfigOnce(ctx); !skipped || res != nil || wErr != nil {
		t.Fatalf("watchConfigOnce in --maintenance = (%+v, skipped=%v, err=%v), want (nil, true, nil)", res, skipped, wErr)
	}

	// Verify WatchOnce did NOT reload config, overwrite hook-runtime-v1.json, or commit audit rows.
	if got := d.ConfigManager().Admit().HashHex(); got != origHash {
		t.Fatalf("active config hash mutated in --maintenance: got %s, want %s", got, origHash)
	}
	if got := d.Semaphore().Limit(); got != origSemLimit {
		t.Fatalf("semaphore limit mutated in --maintenance: got %d, want %d", got, origSemLimit)
	}
	afterSnapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read runtime snapshot after config edit: %v", err)
	}
	var afterSnapStat syscall.Stat_t
	if err := syscall.Lstat(snapPath, &afterSnapStat); err != nil {
		t.Fatalf("stat runtime snapshot after config edit: %v", err)
	}
	if !bytes.Equal(afterSnapBytes, origSnapBytes) || afterSnapStat.Ino != origSnapStat.Ino || afterSnapStat.Mtim != origSnapStat.Mtim {
		t.Fatalf("runtime/hook-runtime-v1.json was overwritten in --maintenance mode (ino %d->%d)", origSnapStat.Ino, afterSnapStat.Ino)
	}
	afterMetaHash, afterCurJSON, afterLastAuditJSON, afterAuditCount := readConfigAuditState(t, d.Store())
	if afterMetaHash != origMetaHash || afterCurJSON != origCurJSON || afterLastAuditJSON != origLastAuditJSON || afterAuditCount != origAuditCount {
		t.Fatalf("SQLite config/audit state mutated in --maintenance: count %d->%d", origAuditCount, afterAuditCount)
	}

	// 2. HealthStatus remains available and reports maintenance mode.
	mode, hash, err := d.HealthStatus(ctx)
	if err != nil || mode != string(ipc.HealthModeMaintenance) || hash != origHash {
		t.Fatalf("HealthStatus in --maintenance = (%q, %q, %v), want (%q, %q, nil)", mode, hash, err, ipc.HealthModeMaintenance, origHash)
	}

	// 3. Every non-Health WebUI callback on *Daemon MUST fail closed with maintenance_mode.
	rawSum := sha256.Sum256([]byte(editedSrc))
	fileHash := hex.EncodeToString(rawSum[:])

	_, err = d.ConfigRead(ctx)
	assertMaintenanceModeErr(t, "ConfigRead", err)
	_, err = d.ConfigWriteOptimistic(ctx, model.NewRequestID().String(), editedSrc, fileHash, config.ReloadSourceWeb)
	assertMaintenanceModeErr(t, "ConfigWriteOptimistic", err)
	_, err = d.ConfigReload(ctx, model.NewRequestID().String(), config.ReloadSourceWeb)
	assertMaintenanceModeErr(t, "ConfigReload", err)
	_, err = d.TriggerDeepDream(ctx, model.NewRequestID(), nil)
	assertMaintenanceModeErr(t, "TriggerDeepDream", err)
	_, err = d.QueueSessionImport(ctx, model.NewRequestID().String(), "sess-maint-1")
	assertMaintenanceModeErr(t, "QueueSessionImport", err)
	_, err = d.RevokeSessionAccess(ctx, model.NewRequestID().String(), "sess-maint-1")
	assertMaintenanceModeErr(t, "RevokeSessionAccess", err)
	_, err = d.RunRegisteredHostCanary(ctx, "codex_installed", nil)
	assertMaintenanceModeErr(t, "RunRegisteredHostCanary", err)

	// Re-verify zero mutations occurred across all rejected callbacks.
	if got := d.ConfigManager().Admit().HashHex(); got != origHash {
		t.Fatalf("active config hash mutated after rejected WebUI callbacks: got %s, want %s", got, origHash)
	}
	_, _, _, finalAuditCount := readConfigAuditState(t, d.Store())
	if finalAuditCount != origAuditCount {
		t.Fatalf("governance_audit_events count mutated after rejected WebUI callbacks: %d -> %d", origAuditCount, finalAuditCount)
	}
}

func TestDaemonMaintenanceBarrierBlocksWatchOnceAndWebUICallbacksUnderRace(t *testing.T) {
	env := newTestDaemonEnv(t, "\n[llm]\nenabled = false\n")
	d, _, _ := startTestDaemon(t, env, Options{
		BrowseOnly:         true,
		ConfigPollInterval: 20 * time.Millisecond,
	})

	ctx := context.Background()

	// Part 1: Deterministic barrier hold proves WatchOnce and all WebUI callbacks
	// are blocked while MaintenanceBarrier.RunExclusive is active, then resume cleanly.
	entered := make(chan struct{})
	releaseBarrier := make(chan struct{})
	barrierDone := make(chan error, 1)
	go func() {
		barrierDone <- d.Barrier().RunExclusive(ctx, scheduler.MaintenanceHooks{}, func(_ context.Context) error {
			close(entered)
			<-releaseBarrier
			return nil
		})
	}()
	<-entered
	barrierReleased := false
	defer func() {
		if !barrierReleased {
			close(releaseBarrier)
			<-barrierDone
		}
	}()

	origHash := d.ConfigManager().Admit().HashHex()
	snapPath := hostwire.SnapshotPath(d.DataDir())
	origSnapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read runtime snapshot: %v", err)
	}
	var origSnapStat syscall.Stat_t
	if err := syscall.Lstat(snapPath, &origSnapStat); err != nil {
		t.Fatalf("stat runtime snapshot: %v", err)
	}
	_, _, _, origAuditCount := readConfigAuditState(t, d.Store())

	editedSrc := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"debug\"\n\n[llm]\nenabled = false\nmax_concurrency = 6\n",
		env.dataDir,
	)
	atomicWriteFile(t, env.configPath, []byte(editedSrc))

	// Wait multiple poll intervals while the exclusive barrier is held.
	time.Sleep(150 * time.Millisecond)

	// HealthStatus must stay unblocked and report maintenance mode.
	mode, hash, err := d.HealthStatus(ctx)
	if err != nil || mode != string(ipc.HealthModeMaintenance) || hash != origHash {
		t.Fatalf("HealthStatus during barrier = (%q, %q, %v), want (%q, %q, nil)", mode, hash, err, ipc.HealthModeMaintenance, origHash)
	}

	// Config, runtime snapshot, and audit rows must be untouched while barrier is held.
	if got := d.ConfigManager().Admit().HashHex(); got != origHash {
		t.Fatalf("WatchOnce mutated config during MaintenanceBarrier: got %s, want %s", got, origHash)
	}
	afterSnapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read runtime snapshot during barrier: %v", err)
	}
	var afterSnapStat syscall.Stat_t
	if err := syscall.Lstat(snapPath, &afterSnapStat); err != nil {
		t.Fatalf("stat runtime snapshot during barrier: %v", err)
	}
	if !bytes.Equal(afterSnapBytes, origSnapBytes) || afterSnapStat.Ino != origSnapStat.Ino || afterSnapStat.Mtim != origSnapStat.Mtim {
		t.Fatalf("runtime/hook-runtime-v1.json changed during MaintenanceBarrier")
	}
	_, _, _, afterAuditCount := readConfigAuditState(t, d.Store())
	if afterAuditCount != origAuditCount {
		t.Fatalf("governance_audit_events changed during MaintenanceBarrier: %d -> %d", origAuditCount, afterAuditCount)
	}

	// All WebUI callbacks must immediately fail closed with maintenance_mode.
	rawSum := sha256.Sum256([]byte(editedSrc))
	fileHash := hex.EncodeToString(rawSum[:])
	_, err = d.ConfigRead(ctx)
	assertMaintenanceModeErr(t, "ConfigRead(barrier)", err)
	_, err = d.ConfigWriteOptimistic(ctx, model.NewRequestID().String(), editedSrc, fileHash, config.ReloadSourceWeb)
	assertMaintenanceModeErr(t, "ConfigWriteOptimistic(barrier)", err)
	_, err = d.ConfigReload(ctx, model.NewRequestID().String(), config.ReloadSourceWeb)
	assertMaintenanceModeErr(t, "ConfigReload(barrier)", err)
	_, err = d.TriggerDeepDream(ctx, model.NewRequestID(), nil)
	assertMaintenanceModeErr(t, "TriggerDeepDream(barrier)", err)
	_, err = d.QueueSessionImport(ctx, model.NewRequestID().String(), "sess-bar-1")
	assertMaintenanceModeErr(t, "QueueSessionImport(barrier)", err)
	_, err = d.RevokeSessionAccess(ctx, model.NewRequestID().String(), "sess-bar-1")
	assertMaintenanceModeErr(t, "RevokeSessionAccess(barrier)", err)
	_, err = d.RunRegisteredHostCanary(ctx, "codex_installed", nil)
	assertMaintenanceModeErr(t, "RunRegisteredHostCanary(barrier)", err)

	// Release barrier and verify the deferred on-disk config change is now picked up.
	barrierReleased = true
	close(releaseBarrier)
	if err := <-barrierDone; err != nil {
		t.Fatalf("RunExclusive: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d.ConfigManager().Admit().HashHex() != origHash && d.Semaphore().Limit() == 6 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d.Semaphore().Limit() != 6 {
		t.Fatalf("watcher did not apply deferred config edit after MaintenanceBarrier release (sem limit=%d)", d.Semaphore().Limit())
	}

	// Part 2: Concurrent -race stress test across RunQuiescedBackup / RunExclusive,
	// WatchOnce, all WebUI callbacks, and Health RPCs.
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
			if allowConfigRace && domErr.Code == model.ErrorConflict {
				return true
			}
			// Confined config reads reject concurrent parent-dir mtime changes (TOCTOU)
			// with config.ErrReloadInvalid while another worker atomically renames config.toml.
			if allowConfigRace && domErr.Code == model.ErrorInvalidInput &&
				strings.Contains(domErr.Message, config.ErrReloadInvalid.Error()) {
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

	// Worker 1: Interleaves real quiesced backups and RunExclusive maintenance windows.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer stopW.Store(true)
		hooks := scheduler.MaintenanceHooks{
			PauseRecall:             d.pauseRecallForMaintenance,
			ResumeRecall:            d.resumeRecallAfterMaintenance,
			QuiesceRecovery:         d.quiesceRecoveryForMaintenance,
			ResumeRecovery:          d.resumeRecoveryAfterMaintenance,
			SanitizeRuntimeSnapshot: hostwire.SanitizeSnapshotBytes,
			ValidateRuntimeSnapshot: hostwire.ValidateSnapshotBytes,
		}
		for i := 0; i < 12; i++ {
			if i%4 == 0 {
				if _, err := d.Barrier().RunQuiescedBackup(stressCtx, d.Store(), store.BackupOptions{
					JobID: fmt.Sprintf("race-backup-%d", i),
					NowUS: d.nowUS(),
				}, hooks); err != nil {
					errCh <- fmt.Errorf("RunQuiescedBackup iter %d: %w", i, err)
					return
				}
			} else {
				if err := d.Barrier().RunExclusive(stressCtx, hooks, func(_ context.Context) error {
					time.Sleep(10 * time.Millisecond)
					return nil
				}); err != nil {
					errCh <- fmt.Errorf("RunExclusive iter %d: %w", i, err)
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// Worker 2: Continuously rewrites config.toml atomically and exercises watchConfigOnce.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stopW.Load() && i < 200; i++ {
			doc := fmt.Sprintf(
				"config_version = 1\n\n[runtime]\ndata_dir = %q\n\n[llm]\nenabled = false\n\n[search]\nget_token_budget = %d\n",
				env.dataDir, 250+i,
			)
			tmp := fmt.Sprintf("%s.w2.%d.tmp", env.configPath, i)
			if err := os.WriteFile(tmp, []byte(doc), 0o600); err != nil {
				errCh <- fmt.Errorf("write tmp config %d: %w", i, err)
				return
			}
			if err := os.Rename(tmp, env.configPath); err != nil {
				_ = os.Remove(tmp)
				errCh <- fmt.Errorf("rename config %d: %w", i, err)
				return
			}
			if _, _, err := d.watchConfigOnce(stressCtx); err != nil &&
				!errors.Is(err, config.ErrReloadConflict) &&
				!errors.Is(err, config.ErrReloadInvalid) {
				errCh <- fmt.Errorf("watchConfigOnce %d: %w", i, err)
				return
			}
			time.Sleep(3 * time.Millisecond)
		}
	}()

	// Worker 3: Exercises WebUI config callbacks (ConfigRead, ConfigWriteOptimistic, ConfigReload).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stopW.Load() && i < 200; i++ {
			doc, err := d.ConfigRead(stressCtx)
			if !isAllowedStressErr(err, true) {
				errCh <- fmt.Errorf("ConfigRead %d: %w", i, err)
				return
			}
			if err == nil && doc != nil {
				nextSrc := fmt.Sprintf(
					"config_version = 1\n\n[runtime]\ndata_dir = %q\n\n[llm]\nenabled = false\n\n[search]\nget_token_budget = %d\n",
					env.dataDir, 500+i,
				)
				reqID := model.NewRequestID().String()
				if _, err := d.ConfigWriteOptimistic(
					stressCtx, reqID, nextSrc, doc.FileHash, config.ReloadSourceWeb,
				); !isAllowedStressErr(err, true) {
					errCh <- fmt.Errorf("ConfigWriteOptimistic %d: %w", i, err)
					return
				}
			}
			if _, err := d.ConfigReload(stressCtx, model.NewRequestID().String(), config.ReloadSourceWeb); !isAllowedStressErr(err, true) {
				errCh <- fmt.Errorf("ConfigReload %d: %w", i, err)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// Worker 4: Exercises WebUI mutator callbacks (TriggerDeepDream, QueueSessionImport,
	// RevokeSessionAccess, RunRegisteredHostCanary).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stopW.Load() && i < 150; i++ {
			if _, err := d.TriggerDeepDream(stressCtx, model.NewRequestID(), nil); !isAllowedStressErr(err, false) {
				errCh <- fmt.Errorf("TriggerDeepDream %d: %w", i, err)
				return
			}
			if _, err := d.QueueSessionImport(stressCtx, model.NewRequestID().String(), "sess-race-1"); !isAllowedStressErr(err, false) {
				errCh <- fmt.Errorf("QueueSessionImport %d: %w", i, err)
				return
			}
			if _, err := d.RevokeSessionAccess(stressCtx, model.NewRequestID().String(), "sess-race-1"); !isAllowedStressErr(err, false) {
				errCh <- fmt.Errorf("RevokeSessionAccess %d: %w", i, err)
				return
			}
			if _, err := d.RunRegisteredHostCanary(stressCtx, "codex_installed", nil); !isAllowedStressErr(err, false) {
				errCh <- fmt.Errorf("RunRegisteredHostCanary %d: %w", i, err)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// Worker 5: Continuously checks HealthStatus & UDS Health RPC remain responsive.
	wg.Add(1)
	go func() {
		defer wg.Done()
		cli, err := ipc.Connect(stressCtx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
		if err != nil {
			errCh <- fmt.Errorf("connect health cli: %w", err)
			return
		}
		defer cli.Close()
		for i := 0; !stopW.Load() && i < 300; i++ {
			if _, h, err := d.HealthStatus(stressCtx); err != nil || h == "" {
				errCh <- fmt.Errorf("HealthStatus %d: hash=%q err=%v", i, h, err)
				return
			}
			resp, err := cli.Call(stressCtx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
			if err != nil || resp.Health == nil || resp.Health.EffectiveConfigHash == "" {
				errCh <- fmt.Errorf("UDS Health %d: resp=%+v err=%v", i, resp, err)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	// Post-stress sanity check: daemon returns to normal mode with consistent active hash.
	postMode, postHash, err := d.HealthStatus(ctx)
	if err != nil || postMode != string(ipc.HealthModeNormal) || postHash != d.ConfigManager().Admit().HashHex() {
		t.Fatalf("post-stress HealthStatus = (%q, %q, %v), want normal/%s", postMode, postHash, err, d.ConfigManager().Admit().HashHex())
	}
}

func TestDaemonConfigIdempotencyValidationAndConflict(t *testing.T) {
	ctx := context.Background()
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{})

	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cli.Close()

	readResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || readResp.ConfigDocument == nil {
		t.Fatalf("ConfigRead: resp=%+v err=%v", readResp, err)
	}
	origFileHash := readResp.ConfigDocument.FileHash

	srcA := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"debug\"\n\n[llm]\nmax_concurrency = 3\n", env.dataDir)
	srcB := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"warn\"\n\n[llm]\nmax_concurrency = 4\n", env.dataDir)

	// 1. Initial ConfigWrite succeeds and records action='config_write' with request fingerprint.
	writeReqID := model.NewRequestID()
	writeResp, err := cli.Call(ctx, writeReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           srcA,
			ExpectedFileHash: origFileHash,
		},
	})
	if err != nil || writeResp.ConfigReload == nil || writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("initial ConfigWrite: resp=%+v err=%v", writeResp, err)
	}
	appliedHash := writeResp.ConfigReload.ActiveHash

	var (
		storedAction  string
		storedPayload persistedConfigReloadPayload
	)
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
	if storedAction != "config_write" ||
		storedPayload.Operation != config.ReloadOperationWrite ||
		storedPayload.SourceSHA256 != hex.EncodeToString(wantSrcSum[:]) ||
		storedPayload.ExpectedFileHash != origFileHash ||
		storedPayload.RequestFingerprint == "" {
		t.Fatalf("unexpected persisted config_write audit: action=%q payload=%+v", storedAction, storedPayload)
	}

	// 2. Identical retry with same request_id + source + expected_file_hash replays applied
	// even though on-disk config.toml now has a new raw SHA-256.
	replayResp, err := cli.Call(ctx, writeReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           srcA,
			ExpectedFileHash: origFileHash,
		},
	})
	if err != nil || replayResp.ConfigReload == nil ||
		replayResp.ConfigReload.Outcome != ipc.ConfigReloadApplied ||
		replayResp.ConfigReload.ActiveHash != appliedHash {
		t.Fatalf("identical ConfigWrite replay mismatch: resp=%+v err=%v", replayResp, err)
	}

	// 3. Reusing request_id with invalid TOML (even with bogus expected_file_hash) MUST fail with invalid_input.
	_, err = cli.Call(ctx, writeReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           "broken = [",
			ExpectedFileHash: strings.Repeat("0", 64),
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorInvalidInput {
		t.Fatalf("expected invalid_input for invalid TOML reusing request_id, got %v", err)
	}

	// 4. Reusing request_id with malformed expected_file_hash MUST fail with invalid_input.
	_, err = cli.Call(ctx, writeReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           srcA,
			ExpectedFileHash: "not-a-hex64-digest",
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorInvalidInput {
		t.Fatalf("expected invalid_input for malformed expected_file_hash reusing request_id, got %v", err)
	}

	// 5. Reusing request_id with different valid config body MUST fail with conflict.
	_, err = cli.Call(ctx, writeReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           srcB,
			ExpectedFileHash: origFileHash,
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict for differing body reusing request_id, got %v", err)
	}

	// 6. Reusing request_id with different valid expected_file_hash MUST fail with conflict.
	afterRead, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || afterRead.ConfigDocument == nil {
		t.Fatalf("ConfigRead after write: resp=%+v err=%v", afterRead, err)
	}
	for _, otherHash := range []string{strings.Repeat("0", 64), afterRead.ConfigDocument.FileHash} {
		_, err = cli.Call(ctx, writeReqID, ipc.Command{
			Kind: ipc.CommandConfigWrite,
			ConfigWrite: &ipc.ConfigWriteCommand{
				Source:           srcA,
				ExpectedFileHash: otherHash,
			},
		})
		if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
			t.Fatalf("expected conflict for differing expected_file_hash %q reusing request_id, got %v", otherHash, err)
		}
	}

	// 7. Cross-operation collision: ConfigReload reusing ConfigWrite request_id MUST fail with conflict.
	_, err = cli.Call(ctx, writeReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict when ConfigReload reuses ConfigWrite request_id, got %v", err)
	}

	// 8. ConfigReload commits action='config_reload', replays on ConfigReload, and conflicts on ConfigWrite.
	reloadReqID := model.NewRequestID()
	reloadResp, err := cli.Call(ctx, reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp.ConfigReload == nil || reloadResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload: resp=%+v err=%v", reloadResp, err)
	}
	reloadReplay, err := cli.Call(ctx, reloadReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadReplay.ConfigReload == nil ||
		reloadReplay.ConfigReload.Outcome != ipc.ConfigReloadApplied ||
		reloadReplay.ConfigReload.ActiveHash != reloadResp.ConfigReload.ActiveHash {
		t.Fatalf("ConfigReload replay mismatch: resp=%+v err=%v", reloadReplay, err)
	}
	_, err = cli.Call(ctx, reloadReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           srcB,
			ExpectedFileHash: afterRead.ConfigDocument.FileHash,
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict when ConfigWrite reuses ConfigReload request_id, got %v", err)
	}
	_, err = cli.Call(ctx, reloadReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           "broken = [",
			ExpectedFileHash: afterRead.ConfigDocument.FileHash,
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorInvalidInput {
		t.Fatalf("expected invalid_input when invalid ConfigWrite reuses ConfigReload request_id, got %v", err)
	}

	// 9. Backward compatibility: legacy config_reload audit row without fingerprint fields
	// still replays for ConfigReload, but MUST return conflict for ConfigWrite.
	legacyReqID := model.NewRequestID()
	legacyPayload, err := json.Marshal(struct {
		ActiveHash [32]byte             `json:"active_hash"`
		Outcome    config.ReloadOutcome `json:"outcome"`
	}{
		ActiveHash: appliedHash,
		Outcome:    config.ReloadOutcomeApplied,
	})
	if err != nil {
		t.Fatalf("marshal legacy payload: %v", err)
	}
	if err := d.Store().WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      "audit:legacy-config-reload",
			RequestID:    legacyReqID.String(),
			Actor:        "cli_admin",
			Action:       "config_reload",
			TargetKind:   "config",
			TargetID:     "config.toml",
			OccurredAtUS: time.Now().UnixMicro(),
			PayloadJSON:  string(legacyPayload),
		})
		return err
	}); err != nil {
		t.Fatalf("insert legacy audit row: %v", err)
	}
	legacyReplay, err := cli.Call(ctx, legacyReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || legacyReplay.ConfigReload == nil ||
		legacyReplay.ConfigReload.Outcome != ipc.ConfigReloadApplied ||
		legacyReplay.ConfigReload.ActiveHash != appliedHash {
		t.Fatalf("legacy ConfigReload replay failed: resp=%+v err=%v", legacyReplay, err)
	}
	_, err = cli.Call(ctx, legacyReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           srcB,
			ExpectedFileHash: afterRead.ConfigDocument.FileHash,
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict when ConfigWrite reuses legacy config_reload request_id, got %v", err)
	}

	// 10. Cross-subsystem request_id collision (non-config audit row) MUST fail with conflict
	// before modifying config.toml.
	otherActionReqID := model.NewRequestID()
	if err := d.Store().WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      "audit:other-subsystem-reqid",
			RequestID:    otherActionReqID.String(),
			Actor:        "cli_admin",
			Action:       "trigger_deep_dream",
			TargetKind:   "deep_dream",
			TargetID:     "global",
			OccurredAtUS: time.Now().UnixMicro(),
			PayloadJSON:  `{"status":"queued"}`,
		})
		return err
	}); err != nil {
		t.Fatalf("insert other-action audit row: %v", err)
	}
	_, err = cli.Call(ctx, otherActionReqID, ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           srcB,
			ExpectedFileHash: afterRead.ConfigDocument.FileHash,
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict when ConfigWrite reuses non-config request_id, got %v", err)
	}
	_, err = cli.Call(ctx, otherActionReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict when ConfigReload reuses non-config request_id, got %v", err)
	}

	// Verify config.toml and live active config were NEVER mutated by any invalid/conflicting request.
	diskBytes, err := os.ReadFile(env.configPath)
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	if string(diskBytes) != srcA {
		t.Fatalf("config.toml mutated by rejected/conflicting requests:\ngot:\n%s\nwant:\n%s", string(diskBytes), srcA)
	}
	if d.ConfigManager().Admit().Hash() != appliedHash {
		t.Fatalf("active config hash mutated after rejected/conflicting requests")
	}
}

func TestDaemonHotReloadRecoveryBudgetAndRecallPreservation(t *testing.T) {
	ctx := context.Background()
	const (
		recManifest  = "manifest-rec-reload-v1"
		cueManifest  = "manifest-cue-reload-v1"
		mib          = uint64(1 << 20)
		mibInt64     = int64(1 << 20)
	)
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{
		RecoveryAdapterManifestID:  recManifest,
		RecallCueAdapterManifestID: cueManifest,
		ConfigPollInterval:         time.Hour,
	})

	// Capture startup-cloned snapshot (mirrors recall.Worker's cached w.runtime).
	startupSnap := d.RuntimeSnapshot()
	if startupSnap == nil {
		t.Fatalf("expected non-nil startup RuntimeSnapshot")
	}
	if startupSnap.RecoveryPreflightTimeoutMs != 10_000 || startupSnap.RecoveryMaxBundleBytes != 256*mib {
		t.Fatalf(
			"unexpected startup recovery limits: timeoutMs=%d bundle=%d",
			startupSnap.RecoveryPreflightTimeoutMs,
			startupSnap.RecoveryMaxBundleBytes,
		)
	}

	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cli.Close()

	assertSnapAndBudget := func(
		label string,
		wantTimeoutMs uint32,
		wantBundleMiB, wantFileMiB, wantTotalMiB uint64,
		wantHash [32]byte,
		wantCueCount int,
	) {
		t.Helper()
		diskSnap, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(env.dataDir))
		if err != nil {
			t.Fatalf("%s: LoadRuntimeSnapshot: %v", label, err)
		}
		for name, s := range map[string]*hostwire.RuntimeSnapshot{
			"disk":   diskSnap,
			"memory": d.RuntimeSnapshot(),
		} {
			if s == nil {
				t.Fatalf("%s (%s): nil RuntimeSnapshot", label, name)
			}
			if s.RecoveryGate != hostwire.RecoveryGateActive || s.RecoveryAdapterManifestID != recManifest {
				t.Fatalf(
					"%s (%s): gate=%v manifest=%q, want active/%q",
					label, name, s.RecoveryGate, s.RecoveryAdapterManifestID, recManifest,
				)
			}
			if s.RecoveryPreflightTimeoutMs != wantTimeoutMs ||
				s.RecoveryMaxBundleBytes != wantBundleMiB*mib ||
				s.RecoveryMaxUntrackedFileBytes != wantFileMiB*mib ||
				s.RecoveryMaxUntrackedTotalBytes != wantTotalMiB*mib {
				t.Fatalf(
					"%s (%s): recovery limits = (%dms, %d/%d/%d), want (%dms, %d/%d/%d)",
					label, name,
					s.RecoveryPreflightTimeoutMs,
					s.RecoveryMaxBundleBytes, s.RecoveryMaxUntrackedFileBytes, s.RecoveryMaxUntrackedTotalBytes,
					wantTimeoutMs, wantBundleMiB*mib, wantFileMiB*mib, wantTotalMiB*mib,
				)
			}
			if s.EffectiveConfigHash != wantHash {
				t.Fatalf("%s (%s): EffectiveConfigHash mismatch", label, name)
			}
			if len(s.RecallCues) != wantCueCount {
				t.Fatalf("%s (%s): len(RecallCues) = %d, want %d", label, name, len(s.RecallCues), wantCueCount)
			}
		}

		gotBudget := d.recoverySvc.Budget()
		wantBudget := recovery.CaptureBudget{
			MaxBundleBytes:         int64(wantBundleMiB) * mibInt64,
			MaxUntrackedFileBytes:  int64(wantFileMiB) * mibInt64,
			MaxUntrackedTotalBytes: int64(wantTotalMiB) * mibInt64,
			MaxUntrackedFiles:      recovery.MaxUntrackedFiles,
			Timeout:                time.Duration(wantTimeoutMs) * time.Millisecond,
		}
		if gotBudget != wantBudget {
			t.Fatalf("%s: recoverySvc.Budget() = %+v, want %+v", label, gotBudget, wantBudget)
		}
	}

	// 1. Hot-reload valid TOML with max_untracked_file_mib (32) > max_untracked_total_mib (16).
	// Must clamp file cap to 16 MiB and preserve capture_timeout=3s & max_bundle_mib=64
	// in both hook-runtime-v1.json and live d.recoverySvc (never resetting to 15s / 8 MiB).
	cfgFileGtTotal := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n\n"+
			"[recovery]\ncapture_timeout = \"3s\"\nmax_bundle_mib = 64\n"+
			"max_untracked_file_mib = 32\nmax_untracked_total_mib = 16\n",
		env.dataDir,
	)
	if err := os.WriteFile(env.configPath, []byte(cfgFileGtTotal), 0o600); err != nil {
		t.Fatalf("write file>total config: %v", err)
	}
	reloadResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp.ConfigReload == nil || reloadResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload (file>total): resp=%+v err=%v", reloadResp, err)
	}
	hotHash := d.ConfigManager().Admit().Hash()
	assertSnapAndBudget("after file>total hot-reload", 3_000, 64, 16, 16, hotHash, 0)

	// Invalid SetBudget must fail and leave live budget unchanged.
	if err := d.recoverySvc.SetBudget(recovery.CaptureBudget{}); !errors.Is(err, recovery.ErrInvalidInput) {
		t.Fatalf("SetBudget(zero) err = %v, want ErrInvalidInput", err)
	}
	assertSnapAndBudget("after rejected SetBudget", 3_000, 64, 16, 16, hotHash, 0)

	// 2. publishRuntimeSnapshotFromRecall with a stale startup-cloned snapshot must publish
	// the new cue while preserving hot-reloaded recovery limits and active RecoveryGate.
	cue := hostwire.RecallCueSnapshot{
		SessionID:             "sess-rec-reload",
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           "codex:main",
		AdapterManifestID:     cueManifest,
		RuntimeGeneration:     startupSnap.Generation,
		RecallNeedHash:        hostwire.Digest32(sha256.Sum256([]byte("need-reload"))),
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           time.Now().Add(time.Minute).UnixMicro(),
	}
	cue.Seal()

	staleNext := *startupSnap
	staleNext.RecoveryGate = hostwire.RecoveryGateDisabled
	staleNext.RecoveryAdapterManifestID = ""
	staleNext.RecallCues = []hostwire.RecallCueSnapshot{cue}
	if err := d.publishRuntimeSnapshotFromRecall(&staleNext); err != nil {
		t.Fatalf("publishRuntimeSnapshotFromRecall(with cue): %v", err)
	}
	assertSnapAndBudget("after recall cue publish", 3_000, 64, 16, 16, hotHash, 1)

	// Clearing cues from recall worker must also keep hot-reloaded recovery limits intact.
	staleClear := *startupSnap
	staleClear.RecallCues = nil
	if err := d.publishRuntimeSnapshotFromRecall(&staleClear); err != nil {
		t.Fatalf("publishRuntimeSnapshotFromRecall(clear cues): %v", err)
	}
	assertSnapAndBudget("after recall cue clear", 3_000, 64, 16, 16, hotHash, 0)

	// 3. Hot-reload normal limits (file <= total) and verify both snapshot and recoverySvc update.
	cfgNormal := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n\n"+
			"[recovery]\ncapture_timeout = \"5s\"\nmax_bundle_mib = 128\n"+
			"max_untracked_file_mib = 8\nmax_untracked_total_mib = 64\n",
		env.dataDir,
	)
	if err := os.WriteFile(env.configPath, []byte(cfgNormal), 0o600); err != nil {
		t.Fatalf("write normal config: %v", err)
	}
	reloadResp2, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp2.ConfigReload == nil || reloadResp2.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload (normal): resp=%+v err=%v", reloadResp2, err)
	}
	hotHash2 := d.ConfigManager().Admit().Hash()
	assertSnapAndBudget("after normal hot-reload", 5_000, 128, 8, 64, hotHash2, 0)

	// 4. Concurrent hot-reload + recall snapshot publish + Budget reads must remain race-free
	// and never fall back to 15s / 8 MiB defaults.
	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			src := cfgFileGtTotal
			if i%2 == 1 {
				src = cfgNormal
			}
			tmp := fmt.Sprintf("%s.rec.%d.tmp", env.configPath, i)
			if err := os.WriteFile(tmp, []byte(src), 0o600); err != nil {
				errCh <- err
				return
			}
			if err := os.Rename(tmp, env.configPath); err != nil {
				errCh <- err
				return
			}
			if _, err := d.ConfigReload(ctx, model.NewRequestID().String(), config.ReloadSourceCli); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 12; i++ {
			cp := *startupSnap
			if i%2 == 0 {
				cp.RecallCues = []hostwire.RecallCueSnapshot{cue}
			}
			if err := d.publishRuntimeSnapshotFromRecall(&cp); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			b := d.recoverySvc.Budget()
			if b.Timeout != 3*time.Second && b.Timeout != 5*time.Second {
				errCh <- fmt.Errorf("unexpected fallback budget timeout: %+v", b)
				return
			}
			if s := d.RuntimeSnapshot(); s != nil {
				if s.RecoveryPreflightTimeoutMs != 3_000 && s.RecoveryPreflightTimeoutMs != 5_000 {
					errCh <- fmt.Errorf("unexpected snapshot timeoutMs=%d", s.RecoveryPreflightTimeoutMs)
					return
				}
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

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDaemonFIFOConfigWatchRejectionAndSIGTERMExit(t *testing.T) {
	env := newTestDaemonEnv(t, "")

	// 1. Direct unit check: configWatchRejectedKey must never block on a FIFO and must
	// still hash rejected regular files and reject symlinks cleanly.
	fifoUnit := filepath.Join(env.root, "unit.fifo")
	if err := syscall.Mkfifo(fifoUnit, 0o600); err != nil {
		t.Fatalf("Mkfifo unit: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(fifoUnit) })

	keyDone := make(chan string, 1)
	go func() {
		keyDone <- configWatchRejectedKey(fifoUnit)
	}()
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
	if err := os.WriteFile(regInvalid, rawInvalid, 0o600); err != nil {
		t.Fatalf("write invalid.toml: %v", err)
	}
	wantSum := sha256.Sum256(rawInvalid)
	if got := configWatchRejectedKey(regInvalid); got != "rejected:"+hex.EncodeToString(wantSum[:]) {
		t.Fatalf("configWatchRejectedKey(regular) = %q, want rejected:%x", got, wantSum)
	}

	symPath := filepath.Join(env.root, "link.toml")
	if err := os.Symlink(regInvalid, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if got := configWatchRejectedKey(symPath); got != "rejected:unreadable" {
		t.Fatalf("configWatchRejectedKey(symlink) = %q, want rejected:unreadable", got)
	}

	// 2. End-to-end: replace config.toml with a FIFO while daemon is serving, let the
	// background config watcher tick and log rejection, then verify SIGTERM exits cleanly
	// and unlinks the UDS socket without hanging on <-watchDone.
	var logs lockedLogBuffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	d, sigCh, errCh := startTestDaemon(t, env, Options{
		ConfigPollInterval: 50 * time.Millisecond,
		ShutdownGrace:      2 * time.Second,
		Logger:             logger,
	})

	if err := os.Remove(env.configPath); err != nil {
		t.Fatalf("remove config.toml: %v", err)
	}
	if err := syscall.Mkfifo(env.configPath, 0o600); err != nil {
		t.Fatalf("Mkfifo config.toml: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(env.configPath) })

	// Wait until the watcher actually processes the FIFO and logs rejection.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logs.String(), "configuration watch rejected") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), "configuration watch rejected") {
		t.Fatalf("expected config watcher to reject FIFO without blocking; logs:\n%s", logs.String())
	}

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
	// 1. S05: Periodic daemon loop evicts idle SQ8 vector arena RAM after DefaultIdleEvictTimeout.
	var clockMu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	env := newTestDaemonEnv(t, "\n[llm]\nenabled = false\n")
	d, _, _ := startTestDaemon(t, env, Options{
		BrowseOnly:         true,
		Clock:              clk,
		ConfigPollInterval: 20 * time.Millisecond,
	})

	ctx := context.Background()
	if err := d.Store().WithWriteTx(ctx, func(tx *store.Tx) error {
		objKind := "atom"
		srcKind := "object_projection"
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "atom:evict-1",
			RowVariant:            "object",
			ObjectKind:            &objKind,
			SourceKind:            &srcKind,
			InstructionAuthority:  "none",
			EventTimeUS:           clk().UnixMicro(),
			RecordedAtUS:          clk().UnixMicro(),
			TimeDomain:            "recorded",
			RetrievalCompleteness: "complete",
			Text:                  "evict test summary",
			UpdatedSeq:            tx.Seq(),
		}); err != nil {
			return err
		}
		return tx.UpsertVectors("test-emb", 4, []vector.UpsertEntry{{
			DocID:       "atom:evict-1",
			ContentHash: "h1",
			Embedding:   []float32{1, 0, 0, 0},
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

	// Advance clock past DefaultIdleEvictTimeout; periodic daemon watcher must evict arena to 0 B RAM.
	clockMu.Lock()
	curTime = curTime.Add(vector.DefaultIdleEvictTimeout + time.Second)
	clockMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !d.vecIdx.Stats().Loaded {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if d.vecIdx.Stats().Loaded {
		t.Fatalf("daemon did not evict idle SQ8 arena after idle timeout: stats=%+v", d.vecIdx.Stats())
	}

	// 2. H07/A15: HostCanaryService expands PI_CODING_AGENT_DIR=~/custom-pi cleanly.
	customPiSessions := filepath.Join(env.home, "custom-pi", "sessions")
	if err := os.MkdirAll(customPiSessions, 0o700); err != nil {
		t.Fatalf("mkdir custom pi sessions: %v", err)
	}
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

	// 3. S13-Option A: readVerifiedPeerCwd fails closed on invalid PID or mismatched UID.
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
