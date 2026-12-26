package codex

import (
	"context"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
)

const (
	probeCommandTimeout = 3 * time.Second
	probeMaxOutputBytes = 16 * 1024
)

// ValidCLIVersion checks Codex CLI `--version` output (`"codex-cli <ver>"`,
// <= 128 bytes, no control characters).
func ValidCLIVersion(value string) bool {
	if !strings.HasPrefix(value, "codex-cli ") || len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// InstallHostProbeResult summarizes a live Codex binary probe.
type InstallHostProbeResult struct {
	ObservedVersion string
	HooksEnabled    bool
}

// ProbeInstallHost executes `<exe> --version` and `<exe> features list` with
// `CODEX_HOME=<hostHome>` under a 3s deadline and 16 KiB stdout cap, matching
// evertrace-codex/src/capabilities.rs:344-379.
func ProbeInstallHost(ctx context.Context, executable, hostHome string) (InstallHostProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := adapter.ValidateHostExecutable(executable); err != nil {
		return InstallHostProbeResult{}, err
	}
	if hostHome != "" && !hwcodex.ValidLexicalAbsolutePath(hostHome) {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}
	var extraEnv []string
	if hostHome != "" {
		extraEnv = []string{"CODEX_HOME=" + hostHome}
	}
	opts := adapter.ProbeCommandOpts{
		Timeout:        probeCommandTimeout,
		MaxBytes:       probeMaxOutputBytes,
		ExtraEnv:       extraEnv,
		FailOnOverflow: true,
		RequireUTF8:    true,
	}
	status, versionOut, err := adapter.RunBoundedProbeCommand(ctx, executable, []string{"--version"}, opts)
	if err != nil {
		return InstallHostProbeResult{}, err
	}
	version := strings.TrimSpace(versionOut)
	if status != 0 || !ValidCLIVersion(version) {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}

	status, featuresOut, err := adapter.RunBoundedProbeCommand(ctx, executable, []string{"features", "list"}, opts)
	if err != nil {
		return InstallHostProbeResult{}, err
	}
	if status != 0 {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}

	var matched []bool
	for _, line := range strings.Split(featuresOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] != "hooks" && fields[0] != "codex_hooks" {
			continue
		}
		switch fields[len(fields)-1] {
		case "true":
			matched = append(matched, true)
		case "false":
			matched = append(matched, false)
		}
	}
	if len(matched) != 1 {
		return InstallHostProbeResult{}, adapter.ErrInstallInvalidType
	}
	return InstallHostProbeResult{
		ObservedVersion: version,
		HooksEnabled:    matched[0],
	}, nil
}

// ProbeHost implements adapter.InstallAdapter.
func (*Adapter) ProbeHost(ctx context.Context, exe, configDir string) (adapter.HostProbe, error) {
	res, err := ProbeInstallHost(ctx, exe, configDir)
	if err != nil {
		return adapter.HostProbe{HostKind: adapter.HostCodex}, err
	}
	return adapter.HostProbe{
		HostKind:       adapter.HostCodex,
		ExecutablePath: exe,
		Version:        res.ObservedVersion,
		ConfigDir:      configDir,
		HooksSupported: true,
		HooksEnabled:   res.HooksEnabled,
		Capabilities: map[string]string{
			"hooks_enabled": strconv.FormatBool(res.HooksEnabled),
		},
	}, nil
}
