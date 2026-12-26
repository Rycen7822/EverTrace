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
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/buildinfo"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/mcp"
	"evertrace/internal/model"
	"evertrace/internal/repo"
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

// ExecFunc replaces the current process (or simulates exec in tests).
// A nil error with non-zero exitCode propagates the child's exit code cleanly.
type ExecFunc func(argv0 string, argv []string, envv []string) (int, error)

// Deps injects external callbacks and OS boundaries into the CLI runner so
// tests remain completely hermetic.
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

var (
	errBoundedCmdPipe        = errors.New("bounded stdout pipe unavailable")
	errBoundedCmdStart       = errors.New("bounded command start failed")
	errBoundedCmdTimeout     = errors.New("bounded command timed out")
	errBoundedCmdOverflow    = errors.New("bounded command stdout overflow")
	errBoundedCmdRead        = errors.New("bounded command stdout unreadable")
	errBoundedCmdWait        = errors.New("bounded command wait failed")
	errBoundedCmdInvalidUTF8 = errors.New("bounded command stdout not valid UTF-8")
)

func runBoundedStdoutCommand(
	ctx context.Context,
	exe string,
	args []string,
	clearEnv bool,
	timeout time.Duration,
	maxBytes int,
) (int, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, exe, args...)
	if clearEnv {
		cmd.Env = []string{} // Strictly cleared environment (never inherits parent env).
	}
	cmd.Stdin = nil
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 200 * time.Millisecond

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return -1, nil, fmt.Errorf("%w: %v", errBoundedCmdPipe, err)
	}
	if err := cmd.Start(); err != nil {
		return -1, nil, fmt.Errorf("%w: %v", errBoundedCmdStart, err)
	}

	type readRes struct {
		data []byte
		err  error
	}
	readDone := make(chan readRes, 1)
	go func() {
		data, rErr := io.ReadAll(io.LimitReader(stdoutPipe, int64(maxBytes)+1))
		readDone <- readRes{data: data, err: rErr}
	}()

	var res readRes
	select {
	case res = <-readDone:
	case <-runCtx.Done():
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		<-readDone
		return -1, nil, errBoundedCmdTimeout
	}

	if len(res.data) > maxBytes {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return -1, nil, errBoundedCmdOverflow
	}
	if res.err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		if runCtx.Err() != nil {
			return -1, nil, errBoundedCmdTimeout
		}
		return -1, nil, fmt.Errorf("%w: %v", errBoundedCmdRead, res.err)
	}

	waitErr := cmd.Wait()
	if runCtx.Err() != nil {
		return -1, nil, errBoundedCmdTimeout
	}
	if !utf8.Valid(res.data) {
		return -1, nil, errBoundedCmdInvalidUTF8
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), res.data, nil
		}
		return -1, nil, fmt.Errorf("%w: %v", errBoundedCmdWait, waitErr)
	}
	return 0, res.data, nil
}

func probeCompanionVersionWithTimeout(ctx context.Context, binaryPath, expectedLine string, timeout time.Duration) error {
	probeFail := func(reason string) error {
		return fmt.Errorf("package companion version check failed: %s", reason)
	}
	if _, err := adapter.ValidatePackageBinary(binaryPath); err != nil {
		return probeFail("companion binary must be a regular non-symlink executable with safe permissions")
	}
	if timeout <= 0 {
		timeout = companionProbeTimeout
	}
	code, data, err := runBoundedStdoutCommand(ctx, binaryPath, []string{"--version"}, true, timeout, companionMaxStdoutBytes)
	if err != nil {
		switch {
		case errors.Is(err, errBoundedCmdPipe):
			return probeFail("no version output")
		case errors.Is(err, errBoundedCmdStart):
			return probeFail(fmt.Sprintf("cannot execute (%v)", err))
		case errors.Is(err, errBoundedCmdTimeout):
			return probeFail("version probe exceeded 3 seconds")
		case errors.Is(err, errBoundedCmdOverflow):
			return probeFail("version output exceeds 128 bytes")
		case errors.Is(err, errBoundedCmdRead):
			return probeFail("unreadable version output")
		case errors.Is(err, errBoundedCmdInvalidUTF8):
			return probeFail("version output is not UTF-8")
		default:
			return probeFail("version probe failed")
		}
	}
	if code != 0 {
		return probeFail("version probe failed")
	}
	trimmed := strings.TrimRight(string(data), "\r\n")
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
		dataDir, err := resolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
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

func resolveConfigAndDataDir(cfgPath string, d *resolvedDeps) (string, *config.EffectiveConfig, string, error) {
	resolvedCfg, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return "", nil, "", err
	}
	absCfg, err := absPath(resolvedCfg)
	if err != nil {
		return "", nil, "", err
	}
	eff, _, err := LoadEffectiveConfig(absCfg, d.lookupEnv)
	if err != nil {
		return "", nil, "", err
	}
	dataDir, err := resolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return "", nil, "", err
	}
	return absCfg, eff, dataDir, nil
}

func daemonSocketFromConfig(cfgPath string, d *resolvedDeps) (string, string, error) {
	eff, _, err := LoadEffectiveConfig(cfgPath, d.lookupEnv)
	if err != nil {
		return "", "", err
	}
	dataDir, err := resolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return "", "", err
	}
	return dataDir, filepath.Join(dataDir, ipc.SocketRelPath), nil
}

func readDaemonFrontier(ctx context.Context, client *ipc.LocalClient, unavailableMsg string) (uint64, error) {
	stateResp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead,
			Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadState},
		},
	})
	if err != nil {
		return 0, err
	}
	if stateResp.Kind != ipc.ResponseHumanGovernance ||
		stateResp.HumanGovernance == nil ||
		stateResp.HumanGovernance.Kind != ipc.HumanGovRespState ||
		stateResp.HumanGovernance.State == nil {
		return 0, errors.New(unavailableMsg)
	}
	return stateResp.HumanGovernance.State.Frontier, nil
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

	frontier, err := readDaemonFrontier(ctx, client, "backup state unavailable; no job submitted")
	if err != nil {
		return err
	}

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

	// Online daemon path first: respects running single-writer daemon via UDS.
	client, dialErr := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 35*time.Second)
	if dialErr == nil {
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
		return writeExportResult(d.stdout, resp.HumanGovernance.Export)
	}

	// Offline fallback via internal/governance.OpsService ONLY when no daemon is
	// listening on the socket AND a native SQLite store already exists at dataDir.
	if !isDaemonUnavailableDialErr(dialErr) {
		return dialErr
	}
	if _, statErr := os.Lstat(filepath.Join(dataDir, "store", "evertrace.sqlite")); statErr != nil {
		return dialErr
	}

	eff, _, err := LoadEffectiveConfig(resolvedCfg, d.lookupEnv)
	if err != nil {
		return err
	}
	st, err := store.OpenWriter(dataDir)
	if err != nil {
		return err
	}
	svc, err := governance.NewOpsService(st, governance.OpsServiceOptions{
		Config:        eff,
		ReadAuthority: repo.NewRetainedAuthorityWithEnv(d.lookupEnv),
	})
	if err != nil {
		_ = st.Close()
		return err
	}

	// CLI mode passes redactPath=false so result.Path retains the local export directory path.
	res := svc.Export(ctx, []ipc.HumanExportSelection(sels), false)
	closeErr := st.Close()
	if err := writeExportResult(d.stdout, res); err != nil {
		return err
	}
	return closeErr
}

func writeExportResult(stdout io.Writer, res *ipc.HumanExportResult) error {
	raw, err := codec.MarshalCanonical(*res)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "%s\n", raw); err != nil {
		return err
	}
	if res.Status == ipc.HumanExportPublished {
		return nil
	}
	return errors.New("export did not report durable publication; inspect the reported result before retrying")
}

func isDaemonUnavailableDialErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ECONNREFUSED)
}

func runUpgrade(ctx context.Context, cfgPath string, d *resolvedDeps) error {
	_, _, dataDir, err := resolveConfigAndDataDir(cfgPath, d)
	if err != nil {
		return err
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
	_, _, dataDir, err := resolveConfigAndDataDir(cfgPath, d)
	if err != nil {
		return err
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
	absCfg, _, dataDir, err := resolveConfigAndDataDir(cfgPath, d)
	if err != nil {
		return err
	}
	absBackup, err := absPath(backupPath)
	if err != nil {
		return err
	}
	hookPath, err := resolveSiblingBinary(d, "evertrace-hook")
	if err != nil {
		return fmt.Errorf("invalid installation directory: %w", err)
	}
	if _, err := adapter.ValidatePackageBinary(hookPath); err != nil {
		return fmt.Errorf("sibling evertrace-hook failed safety check: %w", err)
	}

	res, err := store.RestoreOffline(ctx, store.RestoreOfflineOptions{
		DataDir:                 dataDir,
		BackupDir:               absBackup,
		ConfigPath:              absCfg,
		SanitizeRuntimeSnapshot: hostwire.SanitizeSnapshotBytes,
		ValidateRuntimeSnapshot: hostwire.ValidateSnapshotBytes,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(d.stdout, "restored=%s previous_root=%s\n", res.DataDir, res.RollbackDir)
	return nil
}

func runMCP(ctx context.Context, cfgPath string, _ *HostLocator, d *resolvedDeps) error {
	// Convert broken stdout pipe into EPIPE errors strictly inside --mcp
	// (never leaking SIG_IGN across syscall.Exec in --daemon mode), so deferred
	// UDS cleanup runs and McpReturned is never sent after a failed stdout flush.
	signal.Ignore(syscall.SIGPIPE)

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

	frontier, err := readDaemonFrontier(ctx, client, "repository state unavailable")
	if err != nil {
		return err
	}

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
