//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/core/security"
	"evertrace/hosts/adapter"

	"golang.org/x/sys/unix"
)

const (
	ManagedUnitHeader = "# EverTrace managed user unit v1"

	ManagedUnitName = "evertraced.service"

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

	systemdCommandTimeout = 3 * time.Second
	systemdMaxOutputBytes = 16 * 1024
)

type ServiceExitError struct {
	Code int
}

func (e ServiceExitError) Error() string {
	return fmt.Sprintf("systemctl --user exited with status %d", e.Code)
}

type ServiceState struct {
	Enabled bool
	Active  bool
}

type ManagedInstallResult struct {
	ServiceAvailable bool
	Backups          []string
	ManualCommand    string
	HostHooksEnabled *bool
}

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

// QuoteSystemdPath quotes an absolute path per systemd.service(5) ExecStart=
// rules (doubling % specifiers and $ env prefixes in addition to \ and ").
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

func IsManagedSystemdUnit(data []byte) bool {
	return bytes.HasPrefix(data, []byte(ManagedUnitHeader+"\n"))
}

func ProbeUserService(ctx context.Context, systemctlPath, unitPath string, unitExists bool) (bool, *ServiceState, error) {
	var st unix.Stat_t
	if err := unix.Lstat(systemctlPath, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil, nil
		}
		return false, nil, adapter.ErrInstallIO
	}
	if _, err := adapter.ValidatePackageBinary(systemctlPath); err != nil {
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
	fullArgs := append([]string{"--user"}, args...)
	code, data, err := runBoundedStdoutCommand(ctx, systemctlPath, fullArgs, false, systemdCommandTimeout, systemdMaxOutputBytes)
	if err != nil {
		switch {
		case errors.Is(err, errBoundedCmdTimeout), errors.Is(err, errBoundedCmdOverflow):
			return -1, "", adapter.ErrInstallResourceExhausted
		case errors.Is(err, errBoundedCmdInvalidUTF8):
			return -1, "", adapter.ErrInstallInvalidType
		default:
			return -1, "", adapter.ErrInstallIO
		}
	}
	return code, string(data), nil
}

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
	UnitEdit         *adapter.InstallFile
	UnitExists       bool
}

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
				if _, err := adapter.ValidatePackageBinary(bin); err != nil {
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

	var preserved []string
	unitOwned := false
	if spec.UnitEdit != nil {
		unitOwned = revalidateRollbackOwnership(spec.UnitEdit) == nil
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
