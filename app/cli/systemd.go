//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/hosts/adapter"
)

const (
	ManagedUnitHeader = "# EverTrace managed user unit v1"
	ManagedUnitName   = "evertraced.service"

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

type ManagedInstallResult struct {
	ServiceAvailable bool
	Backups          []string
	ManualCommand    string
	HostHooksEnabled *bool
}

type ManagedInstallError struct {
	Stage string
	Cause error
}

func (e *ManagedInstallError) Error() string {
	return fmt.Sprintf("install failed during %s: %v", e.Stage, e.Cause)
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
	return []byte(strings.Replace(rendered, "@CONFIG@", qConfig, 1)), nil
}

func IsManagedSystemdUnit(data []byte) bool {
	return bytes.HasPrefix(data, []byte(ManagedUnitHeader+"\n"))
}

func inspectManagedUnit(unitPath string, expected []byte) (bool, error) {
	exists, err := adapter.DirExistsNoSymlink(filepath.Dir(unitPath))
	if err != nil || !exists {
		return false, err
	}
	f, err := adapter.OpenInstallFile(unitPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	orig, hasOrig := f.Original()
	if !hasOrig {
		return false, nil
	}
	if !IsManagedSystemdUnit(orig) || !bytes.Equal(orig, expected) {
		return false, adapter.ErrInstallInvalidType
	}
	return true, nil
}

func probeUserService(ctx context.Context, systemctlPath, unitPath string, unitExists bool) (bool, error) {
	if _, err := os.Lstat(systemctlPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, adapter.ErrInstallIO
	}
	if _, err := adapter.ValidatePackageBinary(systemctlPath); err != nil {
		return false, err
	}
	code, fragment, err := runUserSystemctl(ctx, systemctlPath, "show", ManagedUnitName, "--property=FragmentPath", "--value")
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, nil
	}
	if frag := strings.TrimSpace(fragment); frag != "" && (!unitExists || frag != unitPath) {
		return false, adapter.ErrInstallInvalidType
	}
	return true, nil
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

// applyInstallFile writes (via atomic temp+rename) or removes a single planned file,
// backing up any modified or deleted existing file.
func applyInstallFile(pf adapter.InstallPlanFile) (string, error) {
	parent := filepath.Dir(pf.Path)
	if pf.Delete {
		exists, err := adapter.DirExistsNoSymlink(parent)
		if err != nil || !exists {
			return "", err
		}
	} else if err := adapter.EnsureInstallParent(parent); err != nil {
		return "", err
	}
	f, err := adapter.OpenInstallFile(pf.Path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if pf.Mode != 0 {
		f.SetMode(pf.Mode)
	}
	if pf.Delete {
		f.SetDelete()
	} else {
		f.SetDesired(pf.Content)
	}
	if err := f.Publish(); err != nil {
		return "", err
	}
	return f.BackupPath(), nil
}
