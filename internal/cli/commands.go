//go:build linux

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"evertrace/internal/adapter/codex"
	"evertrace/internal/buildinfo"
	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/mcp"
	"evertrace/internal/model"
	"evertrace/internal/store"

	"golang.org/x/sys/unix"
)

const (
	companionProbeTimeout  = 3 * time.Second
	companionMaxStdoutBytes = 128
)

// MigrateRunner executes `--migrate-v2` when wired by `cmd/evertrace/main.go`.
type MigrateRunner func(ctx context.Context, opts MigrateOptions, stdout, stderr io.Writer) error

// ExportRequest supplies resolved paths and selected refs to an injected ExportRunner.
type ExportRequest struct {
	ConfigPath string
	DataDir    string
	SocketPath string
	Refs       []string
}

// ExportRunner optionally overrides `--export` execution when wired via Deps.
type ExportRunner func(ctx context.Context, req ExportRequest, stdout, stderr io.Writer) error

// RestoreRequest supplies resolved offline restore inputs to an optional RestoreRunner.
type RestoreRequest struct {
	ConfigPath string
	DataDir    string
	BackupDir  string
	HookBinary string
	ConfigHash [32]byte
}

// RestoreRunner optionally overrides `--restore` execution.
type RestoreRunner func(ctx context.Context, req RestoreRequest, stdout, stderr io.Writer) error

// CompactRunner optionally overrides offline `--compact` execution.
type CompactRunner func(ctx context.Context, dataDir string, stdout, stderr io.Writer) error

// UpgradeRunner optionally overrides offline `--upgrade` execution.
type UpgradeRunner func(ctx context.Context, dataDir string, stdout, stderr io.Writer) error

// MCPRunner optionally overrides `--mcp` execution.
type MCPRunner func(ctx context.Context, configPath string, locator *HostLocator, stdin io.Reader, stdout, stderr io.Writer) error

// ExecFunc replaces the current process (or simulates exec in tests).
// A nil error with non-zero exitCode propagates the child's exit code cleanly.
type ExecFunc func(argv0 string, argv []string, envv []string) (int, error)

// Deps injects external callbacks and OS boundaries into the CLI runner so
// `internal/cli` compiles independently of Wave 2/4 packages and tests remain
// completely hermetic.
type Deps struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	LookupEnv      func(string) (string, bool)
	Environ        func() []string
	ExecutablePath func() (string, error)
	SystemctlPath  string
	Exec           ExecFunc
	Signals        <-chan os.Signal

	BuildVersion      string
	ProbeTimeout      time.Duration
	WebConnectTimeout time.Duration

	MigrateRunner MigrateRunner
	ExportRunner  ExportRunner
	RestoreRunner RestoreRunner
	CompactRunner CompactRunner
	UpgradeRunner UpgradeRunner
	MCPRunner     MCPRunner
}

type resolvedDeps struct {
	stdin             io.Reader
	stdout            io.Writer
	stderr            io.Writer
	lookupEnv         func(string) (string, bool)
	environ           func() []string
	executablePath    func() (string, error)
	systemctlPath     string
	execFn            ExecFunc
	signals           <-chan os.Signal
	buildVersion      string
	probeTimeout      time.Duration
	webConnectTimeout time.Duration

	migrateRunner MigrateRunner
	exportRunner  ExportRunner
	restoreRunner RestoreRunner
	compactRunner CompactRunner
	upgradeRunner UpgradeRunner
	mcpRunner     MCPRunner
}

func resolveDeps(d Deps) *resolvedDeps {
	r := &resolvedDeps{
		stdin:             d.Stdin,
		stdout:            d.Stdout,
		stderr:            d.Stderr,
		lookupEnv:         d.LookupEnv,
		environ:           d.Environ,
		executablePath:    d.ExecutablePath,
		systemctlPath:     d.SystemctlPath,
		execFn:            d.Exec,
		signals:           d.Signals,
		buildVersion:      d.BuildVersion,
		probeTimeout:      d.ProbeTimeout,
		webConnectTimeout: d.WebConnectTimeout,
		migrateRunner:     d.MigrateRunner,
		exportRunner:      d.ExportRunner,
		restoreRunner:     d.RestoreRunner,
		compactRunner:     d.CompactRunner,
		upgradeRunner:     d.UpgradeRunner,
		mcpRunner:         d.MCPRunner,
	}
	if r.stdin == nil {
		r.stdin = os.Stdin
	}
	if r.stdout == nil {
		r.stdout = os.Stdout
	}
	if r.stderr == nil {
		r.stderr = os.Stderr
	}
	if r.lookupEnv == nil {
		r.lookupEnv = os.LookupEnv
	}
	if r.environ == nil {
		r.environ = os.Environ
	}
	if r.executablePath == nil {
		r.executablePath = os.Executable
	}
	if r.systemctlPath == "" {
		r.systemctlPath = "/usr/bin/systemctl"
	}
	if r.execFn == nil {
		r.execFn = func(argv0 string, argv []string, envv []string) (int, error) {
			return 2, syscall.Exec(argv0, argv, envv)
		}
	}
	if r.buildVersion == "" {
		r.buildVersion = buildinfo.Version
	}
	if r.probeTimeout <= 0 {
		r.probeTimeout = companionProbeTimeout
	}
	if r.webConnectTimeout <= 0 {
		r.webConnectTimeout = 5 * time.Second
	}
	return r
}

type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *exitCodeError) Unwrap() error { return e.err }

// Main runs the EverTrace CLI with default production dependencies and returns
// the exact process exit code (0 on success, 1 on daemon child error, 2 on CLI
// argument, config, probe, or operation failure).
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return Run(context.Background(), args, Deps{
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	})
}

// Run parses args and dispatches the selected CLI mode using deps.
func Run(ctx context.Context, args []string, deps Deps) int {
	if ctx == nil {
		ctx = context.Background()
	}
	d := resolveDeps(deps)
	parsed, err := ParseArgs(args)
	if err != nil {
		fmt.Fprintf(d.stderr, "evertrace: %v\n", err)
		return 2
	}
	if err := dispatch(ctx, parsed, d); err != nil {
		var codeErr *exitCodeError
		if errors.As(err, &codeErr) {
			if codeErr.err != nil {
				fmt.Fprintf(d.stderr, "evertrace: %v\n", codeErr.err)
			}
			return codeErr.code
		}
		fmt.Fprintf(d.stderr, "evertrace: %v\n", err)
		return 2
	}
	return 0
}

func dispatch(ctx context.Context, a *Args, d *resolvedDeps) error {
	switch a.Mode {
	case ModeHelp:
		_, err := fmt.Fprintln(d.stdout, Usage())
		return err
	case ModeVersion:
		_, err := fmt.Fprintf(d.stdout, "evertrace %s\n", d.buildVersion)
		return err
	case ModeDaemon:
		return runDaemon(ctx, a.ConfigPath, a.Maintenance, d)
	case ModeConfigCheck:
		return runConfigCheck(a.ConfigPath, d)
	case ModeConfigShowEffective:
		return runConfigShowEffective(a.ConfigPath, d)
	case ModeConfigReload:
		return runConfigReload(ctx, a.ConfigPath, a.SocketPath, d)
	case ModeDoctor:
		return runDoctor(ctx, a.ConfigPath, a.RefreshHost, d)
	case ModeUpgrade:
		return runUpgrade(ctx, a.ConfigPath, d)
	case ModeCompact:
		return runCompact(ctx, a.ConfigPath, d)
	case ModeInstall:
		return runInstall(ctx, a.ConfigPath, a.InstallHost, a.InstallExecutable, a.LiveCanary, d)
	case ModeUninstall:
		return runUninstall(ctx, a.ConfigPath, a.UninstallHost, d)
	case ModeExport:
		return runExport(ctx, a.ConfigPath, a.ExportRefs, d)
	case ModeBackupCreate:
		return runBackup(ctx, a.ConfigPath, nil, d)
	case ModeBackupVerify:
		id := a.BackupJobID
		return runBackup(ctx, a.ConfigPath, &id, d)
	case ModeRestore:
		return runRestore(ctx, a.ConfigPath, a.RestoreBackupPath, d)
	case ModeMCP:
		return runMCP(ctx, a.ConfigPath, a.MCPHostLocator, d)
	case ModeWeb:
		return runWeb(ctx, a.ConfigPath, a.WebPort, d)
	case ModeAdminSession:
		return runAdminSession(ctx, a.ConfigPath, a.AdminSessionAction, a.AdminSessionID, d)
	case ModeAdminRepository:
		return runAdminRepository(ctx, a.ConfigPath, a, d)
	case ModeDeepDream:
		return runDeepDream(ctx, a.ConfigPath, a.DeepDreamRepoID, d)
	case ModeMigrateV2:
		return runMigrateV2(ctx, a.Migrate, d)
	default:
		return usageErr()
	}
}

// ProbeCompanionVersion validates that binaryPath is a regular non-symlink
// executable with safe permissions (owner root/euid, mode&0o022 == 0,
// mode&0o111 != 0) under non-symlink directories, then executes
// `<binaryPath> --version` with a cleared environment, /dev/null stdin & stderr,
// a 3-second hard timeout, and a 128-byte stdout cap, requiring exact match with
// expectedLine after stripping trailing `\r`/`\n`.
func ProbeCompanionVersion(ctx context.Context, binaryPath, expectedLine string) error {
	return probeCompanionVersionWithTimeout(ctx, binaryPath, expectedLine, companionProbeTimeout)
}

func probeCompanionVersionWithTimeout(ctx context.Context, binaryPath, expectedLine string, timeout time.Duration) error {
	probeFail := func(reason string) error {
		return fmt.Errorf("package companion version check failed: %s", reason)
	}
	if _, err := codex.PackageMetadata(binaryPath); err != nil {
		return probeFail("companion binary must be a regular non-symlink executable with safe permissions")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = companionProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, binaryPath, "--version")
	cmd.Env = []string{} // Strictly cleared environment (never inherits parent env).
	cmd.Stdin = nil      // /dev/null
	cmd.Stderr = io.Discard
	// Ensure Wait kills child promptly on timeout without hanging on inherited pipes.
	cmd.WaitDelay = 200 * time.Millisecond

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return probeFail("no version output")
	}
	if err := cmd.Start(); err != nil {
		return probeFail(fmt.Sprintf("cannot execute (%v)", err))
	}

	type readRes struct {
		data []byte
		err  error
	}
	readDone := make(chan readRes, 1)
	go func() {
		data, rErr := io.ReadAll(io.LimitReader(stdoutPipe, companionMaxStdoutBytes+1))
		readDone <- readRes{data: data, err: rErr}
	}()

	var res readRes
	select {
	case res = <-readDone:
	case <-probeCtx.Done():
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		<-readDone
		return probeFail("version probe exceeded 3 seconds")
	}

	if len(res.data) > companionMaxStdoutBytes {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return probeFail("version output exceeds 128 bytes")
	}
	if res.err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		if probeCtx.Err() != nil {
			return probeFail("version probe exceeded 3 seconds")
		}
		return probeFail("unreadable version output")
	}

	waitErr := cmd.Wait()
	if probeCtx.Err() != nil {
		return probeFail("version probe exceeded 3 seconds")
	}
	if waitErr != nil {
		return probeFail("version probe failed")
	}
	if !utf8.Valid(res.data) {
		return probeFail("version output is not UTF-8")
	}
	trimmed := strings.TrimRight(string(res.data), "\r\n")
	if trimmed != expectedLine {
		return probeFail(fmt.Sprintf("expected `%s`", expectedLine))
	}
	return nil
}

func verifyRegularNonSymlink(path string) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("not a regular non-symlink file")
	}
	return nil
}

func resolveSiblingBinary(d *resolvedDeps, name string) (string, error) {
	exe, err := d.executablePath()
	if err != nil {
		return "", fmt.Errorf("cannot locate current executable: %w", err)
	}
	if !filepath.IsAbs(exe) {
		return "", errors.New("current executable path is not absolute")
	}
	if err := verifyRegularNonSymlink(exe); err != nil {
		return "", fmt.Errorf("current executable is not a regular file: %w", err)
	}
	dir := filepath.Dir(exe)
	if dir == "" || dir == "." || dir == exe {
		return "", errors.New("no package directory")
	}
	sibling := filepath.Join(dir, name)
	if err := verifyRegularNonSymlink(sibling); err != nil {
		return "", fmt.Errorf("sibling %s is missing or not a regular file", name)
	}
	return sibling, nil
}

func runDaemon(ctx context.Context, cfgPath string, maintenance bool, d *resolvedDeps) error {
	probeErr := func(reason string) error {
		return fmt.Errorf("refusing to start a daemon that is not this package's evertraced: %s; no daemon was started", reason)
	}
	daemonPath, err := resolveSiblingBinary(d, "evertraced")
	if err != nil {
		return probeErr(err.Error())
	}
	expected := "evertraced " + d.buildVersion
	if err := probeCompanionVersionWithTimeout(ctx, daemonPath, expected, d.probeTimeout); err != nil {
		return probeErr(err.Error())
	}
	argv := []string{daemonPath}
	if cfgPath != "" {
		argv = append(argv, "--config", cfgPath)
	}
	if maintenance {
		argv = append(argv, "--maintenance")
	}
	code, execErr := d.execFn(daemonPath, argv, d.environ())
	if execErr != nil {
		return probeErr(fmt.Sprintf("replacing this process failed (%v)", execErr))
	}
	if code != 0 {
		return &exitCodeError{code: code}
	}
	return nil
}

func runConfigCheck(cfgPath string, d *resolvedDeps) error {
	if _, _, err := LoadEffectiveConfig(cfgPath, d.lookupEnv); err != nil {
		return err
	}
	_, err := fmt.Fprintln(d.stdout, "configuration is valid")
	return err
}

func runConfigShowEffective(cfgPath string, d *resolvedDeps) error {
	eff, _, err := LoadEffectiveConfig(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	rendered, err := eff.ToTOML()
	if err != nil {
		return err
	}
	_, err = io.WriteString(d.stdout, rendered)
	return err
}

func runConfigReload(ctx context.Context, cfgPath, explicitSocket string, d *resolvedDeps) error {
	socketPath := explicitSocket
	if socketPath == "" {
		eff, _, err := LoadEffectiveConfig(cfgPath, d.lookupEnv)
		if err != nil {
			return errors.New("cannot locate daemon from config; use --config-reload --socket /absolute/path")
		}
		dataDir, err := ResolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
		if err != nil {
			return err
		}
		socketPath = filepath.Join(dataDir, ipc.SocketRelPath)
	}
	client, err := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 10*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()

	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil {
		return err
	}
	if resp.Kind != ipc.ResponseConfigReload || resp.ConfigReload == nil {
		return errors.New("unexpected configuration response")
	}
	result := resp.ConfigReload
	pending := "none"
	if result.PendingHash != nil {
		pending = hex.EncodeToString(result.PendingHash[:])
	}
	fmt.Fprintf(
		d.stdout,
		"reload=%s active=%s pending=%s\n",
		formatReloadOutcome(result.Outcome),
		hex.EncodeToString(result.ActiveHash[:]),
		pending,
	)
	if result.Outcome == ipc.ConfigReloadRejected {
		return errors.New("configuration rejected; last-good remains active")
	}
	return nil
}

func daemonSocketFromConfig(cfgPath string, d *resolvedDeps) (string, string, error) {
	eff, _, err := LoadEffectiveConfig(cfgPath, d.lookupEnv)
	if err != nil {
		return "", "", err
	}
	dataDir, err := ResolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return "", "", err
	}
	return dataDir, filepath.Join(dataDir, ipc.SocketRelPath), nil
}

func runBackup(ctx context.Context, cfgPath string, verifyJobID *model.JobID, d *resolvedDeps) error {
	_, socketPath, err := daemonSocketFromConfig(cfgPath, d)
	if err != nil {
		return err
	}
	client, err := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 10*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()

	stateResp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead,
			Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadState},
		},
	})
	if err != nil {
		return err
	}
	if stateResp.Kind != ipc.ResponseHumanGovernance ||
		stateResp.HumanGovernance == nil ||
		stateResp.HumanGovernance.Kind != ipc.HumanGovRespState ||
		stateResp.HumanGovernance.State == nil {
		return errors.New("backup state unavailable; no job submitted")
	}
	frontier := stateResp.HumanGovernance.State.Frontier

	action := &ipc.HumanActionRequest{Kind: ipc.HumanActionCreateBackup}
	if verifyJobID != nil {
		action = &ipc.HumanActionRequest{
			Kind:        ipc.HumanActionVerifyBackup,
			BackupJobID: *verifyJobID,
		}
	}

	reqID := model.NewRequestID()
	actResp, err := client.Call(ctx, reqID, ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation:        ipc.HumanGovernanceAct,
			ExpectedFrontier: frontier,
			Action:           action,
		},
	})
	if err != nil {
		return fmt.Errorf("backup submission outcome unknown for job %s; inspect System jobs before retrying: %w", reqID, err)
	}
	if actResp.Kind != ipc.ResponseHumanGovernance || actResp.HumanGovernance == nil {
		return fmt.Errorf("unexpected backup response for job %s; inspect System before submitting again", reqID)
	}
	gov := actResp.HumanGovernance
	if gov.Kind == ipc.HumanGovRespAction && gov.Action != nil && gov.Action.Status == ipc.HumanActionApplied {
		queued := struct {
			Status        string  `json:"status"`
			JobID         *string `json:"job_id"`
			AuditEventRef *string `json:"audit_event_ref"`
		}{
			Status:        "queued",
			JobID:         gov.Action.CurrentRevisionRef,
			AuditEventRef: gov.Action.AuditEventRef,
		}
		raw, err := codec.MarshalCanonical(queued)
		if err != nil {
			return err
		}
		fmt.Fprintf(d.stdout, "%s\n", raw)
		fmt.Fprintln(d.stderr, "Job queued; completion has not been checked. Inspect this job in Web System or via evertrace --doctor.")
		return nil
	}
	if raw, err := codec.MarshalCanonical(*gov); err == nil {
		fmt.Fprintf(d.stdout, "%s\n", raw)
	}
	return errors.New("backup operation was not queued; inspect System before submitting again")
}

func runExport(ctx context.Context, cfgPath string, refs []string, d *resolvedDeps) error {
	resolvedCfg, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	dataDir, socketPath, err := daemonSocketFromConfig(resolvedCfg, d)
	if err != nil {
		return err
	}
	if d.exportRunner != nil {
		return d.exportRunner(ctx, ExportRequest{
			ConfigPath: resolvedCfg,
			DataDir:    dataDir,
			SocketPath: socketPath,
			Refs:       append([]string(nil), refs...),
		}, d.stdout, d.stderr)
	}

	sels := make(codec.NonNilSlice[ipc.HumanExportSelection], len(refs))
	for i, ref := range refs {
		sels[i] = ipc.HumanExportSelection{ObjectRef: ref}
	}
	req := &ipc.HumanGovernanceRequest{
		Operation:  ipc.HumanGovernanceExport,
		Selections: sels,
	}
	if !req.Validate() {
		return errors.New("invalid export selection")
	}

	client, err := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 35*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()

	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:            ipc.CommandHumanGovernance,
		HumanGovernance: req,
	})
	if err != nil {
		return fmt.Errorf("export outcome unknown; inspect %s before retrying: %w", filepath.Join(dataDir, "exports"), err)
	}
	if resp.Kind != ipc.ResponseHumanGovernance ||
		resp.HumanGovernance == nil ||
		resp.HumanGovernance.Kind != ipc.HumanGovRespExport ||
		resp.HumanGovernance.Export == nil {
		return errors.New("export outcome unknown; inspect exports before retrying")
	}
	raw, err := codec.MarshalCanonical(*resp.HumanGovernance.Export)
	if err != nil {
		return err
	}
	fmt.Fprintf(d.stdout, "%s\n", raw)
	if resp.HumanGovernance.Export.Status == ipc.HumanExportPublished {
		return nil
	}
	return errors.New("export did not report durable publication; inspect the reported result before retrying")
}

func runUpgrade(ctx context.Context, cfgPath string, d *resolvedDeps) error {
	resolvedCfg, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	absCfg, err := absPath(resolvedCfg)
	if err != nil {
		return err
	}
	eff, _, err := LoadEffectiveConfig(absCfg, d.lookupEnv)
	if err != nil {
		return err
	}
	dataDir, err := ResolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return err
	}
	if d.upgradeRunner != nil {
		return d.upgradeRunner(ctx, dataDir, d.stdout, d.stderr)
	}

	fmt.Fprintln(d.stdout, "scope=native_store")
	dbPath := filepath.Join(dataDir, "store", "evertrace.sqlite")
	if _, err := os.Lstat(dbPath); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(d.stdout, "upgrade=noop reason=empty_store")
		return nil
	} else if err != nil {
		return err
	}

	st, err := store.OpenWriter(dataDir)
	if err != nil {
		return err
	}
	verifyErr := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`PRAGMA quick_check`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if !stmt.Step() {
			if err := stmt.Err(); err != nil {
				return err
			}
			return errors.New("sqlite quick_check returned no rows")
		}
		if strings.ToLower(stmt.ColumnText(0)) != "ok" {
			return fmt.Errorf("sqlite quick_check failed: %s", stmt.ColumnText(0))
		}
		return nil
	})
	closeErr := st.Close()
	if verifyErr != nil {
		return verifyErr
	}
	if closeErr != nil {
		return closeErr
	}
	fmt.Fprintln(d.stdout, "upgrade=noop profile=EVS2")
	return nil
}

func runCompact(ctx context.Context, cfgPath string, d *resolvedDeps) error {
	resolvedCfg, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	absCfg, err := absPath(resolvedCfg)
	if err != nil {
		return err
	}
	eff, _, err := LoadEffectiveConfig(absCfg, d.lookupEnv)
	if err != nil {
		return err
	}
	dataDir, err := ResolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return err
	}
	if d.compactRunner != nil {
		return d.compactRunner(ctx, dataDir, d.stdout, d.stderr)
	}

	dbPath := filepath.Join(dataDir, "store", "evertrace.sqlite")
	var beforeBytes int64
	if info, err := os.Lstat(dbPath); err == nil {
		beforeBytes = info.Size()
	}
	st, err := store.OpenWriter(dataDir)
	if err != nil {
		return err
	}
	compactErr := st.Compact(ctx)
	closeErr := st.Close()
	if compactErr != nil {
		return compactErr
	}
	if closeErr != nil {
		return closeErr
	}
	var afterBytes int64
	if info, err := os.Lstat(dbPath); err == nil {
		afterBytes = info.Size()
	}
	fmt.Fprintln(d.stdout, "scope=native_store")
	fmt.Fprintf(d.stdout, "before_sqlite_bytes=%d\n", beforeBytes)
	fmt.Fprintf(d.stdout, "after_sqlite_bytes=%d\n", afterBytes)
	return nil
}

func runRestore(ctx context.Context, cfgPath, backupPath string, d *resolvedDeps) error {
	resolvedCfg, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	absCfg, err := absPath(resolvedCfg)
	if err != nil {
		return err
	}
	absBackup, err := absPath(backupPath)
	if err != nil {
		return err
	}
	eff, _, err := LoadEffectiveConfig(absCfg, d.lookupEnv)
	if err != nil {
		return err
	}
	dataDir, err := ResolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return err
	}
	hookPath, err := resolveSiblingBinary(d, "evertrace-hook")
	if err != nil {
		return fmt.Errorf("invalid installation directory: %w", err)
	}
	if _, err := codex.PackageMetadata(hookPath); err != nil {
		return fmt.Errorf("sibling evertrace-hook failed safety check: %w", err)
	}
	if d.restoreRunner != nil {
		return d.restoreRunner(ctx, RestoreRequest{
			ConfigPath: absCfg,
			DataDir:    dataDir,
			BackupDir:  absBackup,
			HookBinary: hookPath,
			ConfigHash: eff.Hash(),
		}, d.stdout, d.stderr)
	}

	res, err := store.RestoreOffline(ctx, store.RestoreOfflineOptions{
		DataDir:    dataDir,
		BackupDir:  absBackup,
		ConfigPath: absCfg,
		SanitizeRuntimeSnapshot: func(raw []byte) ([]byte, error) {
			snap, err := hostwire.DecodeSnapshot(raw)
			if err != nil {
				return nil, err
			}
			sanitized, err := snap.SanitizedForBackup()
			if err != nil {
				return nil, err
			}
			return sanitized.Encode()
		},
		ValidateRuntimeSnapshot: func(raw []byte) error {
			_, err := hostwire.DecodeSnapshot(raw)
			return err
		},
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(d.stdout, "restored=%s previous_root=%s\n", res.DataDir, res.RollbackDir)
	return nil
}

func runMCP(ctx context.Context, cfgPath string, locator *HostLocator, d *resolvedDeps) error {
	if d.mcpRunner != nil {
		return d.mcpRunner(ctx, cfgPath, locator, d.stdin, d.stdout, d.stderr)
	}
	_, socketPath, err := daemonSocketFromConfig(cfgPath, d)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	srv := mcp.NewServer(mcp.Options{
		SocketPath:   socketPath,
		ClientCwd:    cwd,
		BuildVersion: d.buildVersion,
		FrameTimeout: mcp.FrameTimeout,
	})
	defer srv.Close()
	return srv.Serve(ctx, d.stdin, d.stdout)
}

func runAdminSession(ctx context.Context, cfgPath string, action AdminSessionAction, sessionID string, d *resolvedDeps) error {
	_, socketPath, err := daemonSocketFromConfig(cfgPath, d)
	if err != nil {
		return err
	}
	wireAction := ipc.SessionImportQueueImport
	if action == AdminSessionRevoke {
		wireAction = ipc.SessionImportRevokeAccess
	}
	client, err := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()

	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandSessionImportAdmin,
		SessionImportAdmin: &ipc.SessionImportAdminCommand{
			SessionID: sessionID,
			Action:    wireAction,
		},
	})
	if err != nil {
		return err
	}
	if resp.Kind != ipc.ResponseSessionImportAdmin || resp.SessionImportAdmin == nil {
		return errors.New("unexpected session import admin response")
	}
	r := resp.SessionImportAdmin
	switch r.Status {
	case ipc.SessionImportQueued:
		fmt.Fprintln(d.stdout, "queued")
	case ipc.SessionImportRevoked:
		fmt.Fprintln(d.stdout, "revoked")
	case ipc.SessionImportNoDelta:
		fmt.Fprintln(d.stdout, "no_delta")
	case ipc.SessionImportPartial:
		if r.Partial == nil {
			return errors.New("unexpected partial session import response")
		}
		fmt.Fprintf(
			d.stdout,
			"partial changed=%d unavailable=%d remaining=%d; inspect source rows before retry\n",
			r.Partial.Changed,
			r.Partial.Unavailable,
			r.Partial.Remaining,
		)
	default:
		return errors.New("unexpected session import admin response")
	}
	return nil
}

func runAdminRepository(ctx context.Context, cfgPath string, a *Args, d *resolvedDeps) error {
	_, socketPath, err := daemonSocketFromConfig(cfgPath, d)
	if err != nil {
		return err
	}
	client, err := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 10*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()

	stateResp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead,
			Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadState},
		},
	})
	if err != nil {
		return err
	}
	if stateResp.Kind != ipc.ResponseHumanGovernance ||
		stateResp.HumanGovernance == nil ||
		stateResp.HumanGovernance.Kind != ipc.HumanGovRespState ||
		stateResp.HumanGovernance.State == nil {
		return errors.New("repository state unavailable")
	}
	frontier := stateResp.HumanGovernance.State.Frontier

	actResp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation:        ipc.HumanGovernanceAct,
			ExpectedFrontier: frontier,
			Action: &ipc.HumanActionRequest{
				Kind:                       ipc.HumanActionRepositoryAccess,
				RepositoryID:               a.AdminRepoID,
				ExpectedRepositoryRevision: a.AdminRepoExpected,
				AccessAction:               a.AdminRepoAction,
				WorktreeID:                 a.AdminRepoWorktreeID,
				InventoryRef:               a.AdminRepoInventory,
			},
		},
	})
	if err != nil {
		return err
	}
	if actResp.Kind != ipc.ResponseHumanGovernance ||
		actResp.HumanGovernance == nil ||
		actResp.HumanGovernance.Kind != ipc.HumanGovRespAction ||
		actResp.HumanGovernance.Action == nil {
		return errors.New("repository operation conflicted; refresh its exact revision")
	}
	res := actResp.HumanGovernance.Action
	raw, err := codec.MarshalCanonical(*res)
	if err != nil {
		return err
	}
	fmt.Fprintf(d.stdout, "%s\n", raw)
	if res.Status != ipc.HumanActionApplied && res.Status != ipc.HumanActionNoDelta {
		return errors.New("repository operation was not admitted")
	}
	return nil
}

func runDeepDream(ctx context.Context, cfgPath string, repoID *model.RepositoryID, d *resolvedDeps) error {
	_, socketPath, err := daemonSocketFromConfig(cfgPath, d)
	if err != nil {
		return err
	}
	client, err := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 10*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()

	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: repoID},
	})
	if err != nil {
		return err
	}
	if resp.Kind != ipc.ResponseDeepDreamTriggered || resp.DeepDreamTriggered == nil {
		return errors.New("unexpected deep dream response")
	}
	raw, err := codec.MarshalCanonical(*resp.DeepDreamTriggered)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(d.stdout, "%s\n", raw)
	return err
}

func runMigrateV2(ctx context.Context, opts MigrateOptions, d *resolvedDeps) error {
	if opts.SourceDir == "" {
		return rejectedErr(msgMigrateSourceReq)
	}
	if d.migrateRunner == nil {
		return errors.New("migrate-v2 runner is not wired in this build")
	}
	return d.migrateRunner(ctx, opts, d.stdout, d.stderr)
}
