//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/security"

	"golang.org/x/sys/unix"
)

const (
	// ManagedUnitHeader is the exact first-line ownership header required for
	// EverTrace managed systemd user units.
	ManagedUnitHeader = "# EverTrace managed user unit v1"

	// ManagedUnitName is the closed systemd user service unit filename.
	ManagedUnitName = "evertraced.service"

	// SystemdUnitTemplate matches packaging/systemd/evertraced.service.in byte-for-byte.
	SystemdUnitTemplate = `# EverTrace managed user unit v1
[Unit]
Description=EverTrace local daemon

[Service]
Type=simple
ExecStart=@DAEMON@ --config @CONFIG@
UMask=0077
# Backlog processing is a desktop background workload, not an all-core batch job.
CPUQuota=200%
CPUWeight=20
Nice=10
Restart=on-failure
RestartSec=2s
TimeoutStopSec=10s

[Install]
WantedBy=default.target
`

	systemdCommandTimeout  = 3 * time.Second
	systemdMaxOutputBytes  = 16 * 1024
)

// ServiceExitError reports a non-zero exit code from `systemctl --user`.
type ServiceExitError struct {
	Code int
}

func (e ServiceExitError) Error() string {
	return fmt.Sprintf("systemctl --user exited with status %d", e.Code)
}

// ServiceState snapshots the pre-transaction systemd unit enabled/active state
// used during rollback. Note that a unit in systemd `failed` state has
// Active == false so rollback NEVER restarts a previously failed unit.
type ServiceState struct {
	Enabled bool
	Active  bool
}

// ManagedInstallResult summarizes a committed install or uninstall transaction.
type ManagedInstallResult struct {
	ServiceAvailable bool
	Backups          []string
	ManualCommand    string
	HostHooksEnabled *bool
}

// ManagedInstallError describes a failed install/uninstall transaction along
// with any file paths deliberately preserved during rollback (e.g., concurrent
// user edits or remaining backups).
type ManagedInstallError struct {
	Stage     string
	Cause     error
	Preserved []string
}

func (e *ManagedInstallError) Error() string {
	if len(e.Preserved) == 0 {
		return fmt.Sprintf("install failed during %s: %v", e.Stage, e.Cause)
	}
	return fmt.Sprintf("install failed during %s: %v (preserved: %v)", e.Stage, e.Cause, e.Preserved)
}

func (e *ManagedInstallError) Unwrap() error { return e.Cause }

// QuoteSystemdPath escapes an absolute path for a systemd `ExecStart` argument
// (escaping `\`, `"`, `%`, `$` and enclosing in double quotes).
func QuoteSystemdPath(path string) (string, error) {
	if !filepath.IsAbs(path) || !utf8.ValidString(path) {
		return "", adapter.ErrInstallInvalidType
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return "", adapter.ErrInstallInvalidType
		}
	}
	var b strings.Builder
	b.Grow(len(path) + 2)
	b.WriteByte('"')
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '%':
			b.WriteString(`%%`)
		case '$':
			b.WriteString(`$$`)
		default:
			b.WriteByte(path[i])
		}
	}
	b.WriteByte('"')
	return b.String(), nil
}

// RenderSystemdUnit renders the managed systemd user unit file for daemonPath
// and configPath matching packaging/systemd/evertraced.service.in.
func RenderSystemdUnit(daemonPath, configPath string) ([]byte, error) {
	qDaemon, err := QuoteSystemdPath(daemonPath)
	if err != nil {
		return nil, err
	}
	qConfig, err := QuoteSystemdPath(configPath)
	if err != nil {
		return nil, err
	}
	rendered := strings.Replace(SystemdUnitTemplate, "@DAEMON@", qDaemon, 1)
	rendered = strings.Replace(rendered, "@CONFIG@", qConfig, 1)
	return []byte(rendered), nil
}

// IsManagedSystemdUnit reports whether data begins with the exact managed
// unit header line `# EverTrace managed user unit v1\n`.
func IsManagedSystemdUnit(data []byte) bool {
	return bytes.HasPrefix(data, []byte(ManagedUnitHeader+"\n"))
}

// ProbeUserService inspects systemd user service availability and pre-existing
// unit ownership/state under a bounded 3s / 16 KiB budget.
//
// If `systemctl` is absent (ENOENT), returns (false, nil, nil).
// If `evertraced.service` is already loaded from a different FragmentPath or
// when `!unitExists`, returns ErrInstallInvalidType (fail-closed).
// If `is-active` reports `"failed"`, ServiceState.Active is false so rollback
// NEVER restarts a failed unit.
func ProbeUserService(ctx context.Context, systemctlPath, unitPath string, unitExists bool) (bool, *ServiceState, error) {
	var st unix.Stat_t
	if err := unix.Lstat(systemctlPath, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil, nil
		}
		return false, nil, adapter.ErrInstallIO
	}
	if _, err := codex.PackageMetadata(systemctlPath); err != nil {
		return false, nil, err
	}

	code, fragment, err := runUserSystemctl(ctx, systemctlPath, "show", ManagedUnitName, "--property=FragmentPath", "--value")
	if err != nil {
		return false, nil, err
	}
	trimmedFrag := strings.TrimSpace(fragment)
	if code == 0 && trimmedFrag != "" && (!unitExists || trimmedFrag != unitPath) {
		return false, nil, adapter.ErrInstallInvalidType
	}
	if code != 0 {
		return false, nil, nil
	}

	var prev *ServiceState
	if unitExists {
		_, enabledOut, err := runUserSystemctl(ctx, systemctlPath, "is-enabled", ManagedUnitName)
		if err != nil {
			return false, nil, err
		}
		_, activeOut, err := runUserSystemctl(ctx, systemctlPath, "is-active", ManagedUnitName)
		if err != nil {
			return false, nil, err
		}
		enabledStr := strings.TrimSpace(enabledOut)
		activeStr := strings.TrimSpace(activeOut)
		if enabledStr != "enabled" && enabledStr != "disabled" {
			return false, nil, adapter.ErrInstallInvalidType
		}
		if activeStr != "active" && activeStr != "inactive" && activeStr != "failed" {
			return false, nil, adapter.ErrInstallInvalidType
		}
		// CRITICAL: `failed` maps to Active=false so rollback NEVER restarts a failed unit!
		prev = &ServiceState{
			Enabled: enabledStr == "enabled",
			Active:  activeStr == "active",
		}
	}
	return true, prev, nil
}

func requireUserService(ctx context.Context, systemctlPath string, args ...string) error {
	code, _, err := runUserSystemctl(ctx, systemctlPath, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return ServiceExitError{Code: code}
	}
	return nil
}

func runUserSystemctl(ctx context.Context, systemctlPath string, args ...string) (int, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, systemdCommandTimeout)
	defer cancel()

	fullArgs := append([]string{"--user"}, args...)
	cmd := exec.CommandContext(runCtx, systemctlPath, fullArgs...)
	cmd.Stdin = nil
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 200 * time.Millisecond

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return -1, "", adapter.ErrInstallIO
	}
	if err := cmd.Start(); err != nil {
		return -1, "", adapter.ErrInstallIO
	}

	type readRes struct {
		data []byte
		err  error
	}
	readDone := make(chan readRes, 1)
	go func() {
		data, rErr := io.ReadAll(io.LimitReader(stdoutPipe, systemdMaxOutputBytes+1))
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
		return -1, "", adapter.ErrInstallResourceExhausted
	}

	if len(res.data) > systemdMaxOutputBytes {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return -1, "", adapter.ErrInstallResourceExhausted
	}
	if res.err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		if runCtx.Err() != nil {
			return -1, "", adapter.ErrInstallResourceExhausted
		}
		return -1, "", adapter.ErrInstallIO
	}

	waitErr := cmd.Wait()
	if runCtx.Err() != nil {
		return -1, "", adapter.ErrInstallResourceExhausted
	}
	if !utf8.Valid(res.data) {
		return -1, "", adapter.ErrInstallInvalidType
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), string(res.data), nil
		}
		return -1, "", adapter.ErrInstallIO
	}
	return 0, string(res.data), nil
}

// ManagedTransactionSpec configures ExecuteManagedTransaction.
type ManagedTransactionSpec struct {
	DataRoot         string
	ConfigPath       string
	UnitPath         string
	CLIPath          string
	MCPPath          string
	HookPath         string
	DaemonPath       string
	SystemctlPath    string
	Uninstall        bool
	ManageService    bool
	HostHooksEnabled *bool
	UnitEditIndex    int // -1 when unit is not managed in edits
	UnitExists       bool
}

// ExecuteManagedTransaction coordinates service probe, package binary checks,
// runtime snapshot creation, transactional file publication, `systemctl --user`
// reload/enable/disable, and safe reverse-order rollback that NEVER clobbers
// concurrent user edits and NEVER restarts a previously `failed` systemd unit.
func ExecuteManagedTransaction(
	ctx context.Context,
	spec ManagedTransactionSpec,
	edits []*adapter.InstallFile,
	ensureRuntime func() error,
	postPublish func(),
) (*ManagedInstallResult, error) {
	var (
		serviceStarted   bool
		serviceAttempted bool
		previousService  *ServiceState
		stage            = "service probe"
	)

	run := func() (*ManagedInstallResult, error) {
		var serviceAvailable bool
		if spec.ManageService {
			avail, prev, err := ProbeUserService(ctx, spec.SystemctlPath, spec.UnitPath, spec.UnitExists)
			if err != nil {
				return nil, err
			}
			serviceAvailable = avail
			previousService = prev
		}

		if !spec.Uninstall {
			stage = "package assets"
			for _, bin := range []string{spec.CLIPath, spec.MCPPath, spec.DaemonPath, spec.HookPath} {
				if _, err := codex.PackageMetadata(bin); err != nil {
					return nil, err
				}
			}
			if err := adapter.EnsureInstallParent(spec.DataRoot); err != nil {
				return nil, err
			}
			stage = "runtime preparation"
			if ensureRuntime != nil {
				if err := ensureRuntime(); err != nil {
					return nil, err
				}
			}
		}

		if spec.ManageService && serviceAvailable && spec.Uninstall && spec.UnitExists {
			stage = "service removal"
			for _, edit := range edits {
				if err := revalidateOriginal(edit); err != nil {
					return nil, err
				}
			}
			serviceAttempted = true
			if err := requireUserService(ctx, spec.SystemctlPath, "disable", "--now", ManagedUnitName); err != nil {
				return nil, err
			}
		}

		stage = "configuration publication"
		for _, edit := range edits {
			if err := edit.Publish(); err != nil {
				return nil, err
			}
		}

		stage = "service publication"
		if spec.ManageService && serviceAvailable && ((spec.Uninstall && spec.UnitExists) || (!spec.Uninstall && !spec.UnitExists)) {
			for _, edit := range edits {
				if err := revalidateCurrent(edit); err != nil {
					return nil, err
				}
			}
			serviceAttempted = true
			if err := requireUserService(ctx, spec.SystemctlPath, "daemon-reload"); err != nil {
				return nil, err
			}
			if !spec.Uninstall {
				serviceStarted = true
				if err := requireUserService(ctx, spec.SystemctlPath, "enable", "--now", ManagedUnitName); err != nil {
					return nil, err
				}
			}
		}

		if postPublish != nil {
			postPublish()
		}

		qDaemon, err := adapter.ShellQuotePath(spec.DaemonPath)
		if err != nil {
			return nil, err
		}
		qConfig, err := adapter.ShellQuotePath(spec.ConfigPath)
		if err != nil {
			return nil, err
		}
		var backups []string
		for _, edit := range edits {
			if bp := edit.BackupPath(); bp != "" {
				backups = append(backups, bp)
			}
		}
		return &ManagedInstallResult{
			ServiceAvailable: serviceAvailable,
			Backups:          backups,
			ManualCommand:    qDaemon + " --config " + qConfig,
			HostHooksEnabled: spec.HostHooksEnabled,
		}, nil
	}

	res, err := run()
	if err == nil {
		return res, nil
	}

	// --- Safe Reverse-Order Rollback ---
	var preserved []string
	unitOwned := false
	if spec.UnitEditIndex >= 0 && spec.UnitEditIndex < len(edits) {
		unitEdit := edits[spec.UnitEditIndex]
		unitOwned = revalidateRollbackOwnership(unitEdit) == nil
	}

	rollbackComplete := true
	if serviceStarted {
		if !unitOwned || requireUserService(ctx, spec.SystemctlPath, "disable", "--now", ManagedUnitName) != nil {
			rollbackComplete = false
			preserved = append(preserved, spec.UnitPath)
		}
	}

	for i := len(edits) - 1; i >= 0; i-- {
		edit := edits[i]
		if rbErr := edit.Rollback(); rbErr != nil {
			rollbackComplete = false
			preserved = append(preserved, edit.Path())
		}
		if tp := edit.TempPath(); tp != "" {
			preserved = append(preserved, tp)
		}
		if bp := edit.BackupPath(); bp != "" {
			var st unix.Stat_t
			if unix.Fstatat(unix.AT_FDCWD, bp, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
				preserved = append(preserved, bp)
			}
		}
	}

	if serviceAttempted && unitOwned && rollbackComplete {
		if requireUserService(ctx, spec.SystemctlPath, "daemon-reload") != nil {
			preserved = append(preserved, spec.UnitPath)
		}
		if previousService != nil {
			enableAction := "disable"
			if previousService.Enabled {
				enableAction = "enable"
			}
			activeAction := "stop"
			if previousService.Active {
				activeAction = "start"
			}
			for _, action := range []string{enableAction, activeAction} {
				if requireUserService(ctx, spec.SystemctlPath, action, ManagedUnitName) != nil {
					preserved = append(preserved, spec.UnitPath)
				}
			}
		}
	} else if serviceAttempted {
		preserved = append(preserved, spec.UnitPath)
	}

	return nil, &ManagedInstallError{
		Stage:     stage,
		Cause:     err,
		Preserved: preserved,
	}
}

func revalidateOriginal(edit *adapter.InstallFile) error {
	var expected *security.FileIdentity
	if id, ok := edit.OriginalIdentity(); ok {
		idCopy := id
		expected = &idCopy
	}
	return edit.Revalidate(expected)
}

func revalidateCurrent(edit *adapter.InstallFile) error {
	if edit.IsUnchangedFromOriginal() {
		return revalidateOriginal(edit)
	}
	var expected *security.FileIdentity
	if id, ok := edit.PublishedIdentity(); ok {
		idCopy := id
		expected = &idCopy
	}
	return edit.Revalidate(expected)
}

func revalidateRollbackOwnership(edit *adapter.InstallFile) error {
	if edit.IsChanged() {
		var expected *security.FileIdentity
		if id, ok := edit.PublishedIdentity(); ok {
			idCopy := id
			expected = &idCopy
		}
		return edit.Revalidate(expected)
	}
	return revalidateOriginal(edit)
}
