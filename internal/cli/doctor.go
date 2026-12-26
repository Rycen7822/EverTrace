//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/config"
	"evertrace/internal/ipc"
	"evertrace/internal/model"

	"golang.org/x/sys/unix"
)

func explainHostCheck(stderr io.Writer, simulatedLocalSmoke bool) {
	if simulatedLocalSmoke {
		fmt.Fprintln(stderr,
			"Antigravity (AGY) host refresh runs a simulated local smoke test by invoking "+
				"evertrace-hook directly with synthetic AGY events and verifying MCP binding "+
				"round-trips; it does not start Antigravity or observe live plugin loading/delivery. "+
				"Start a new Antigravity session to verify actual host delivery.",
		)
		return
	}
	fmt.Fprintln(stderr,
		"Live Host canary uses normal Host configuration/auth/provider and normal trust. "+
			"Existing third-party Hook/notify/MCP behavior is not guaranteed side-effect-free; "+
			"the fixed EverTrace task requests no business writes and changes no trust or installation.",
	)
}

func printCanary(stdout io.Writer, result ipc.HostCanaryDiagnostic, simulatedHint bool) {
	if result.SimulatedLocalSmoke || simulatedHint {
		fmt.Fprintf(
			stdout,
			"host_canary=%s mode=simulated_local_smoke simulated_delivery_observed=%t "+
				"mcp_claim_consumed=%t capture_receipt_observed=%t "+
				"live_host_delivery=unobserved; start a new Antigravity session to verify live delivery\n",
			formatCanaryStatus(result.Status),
			result.NativeDeliveryObserved,
			result.McpClaimConsumed,
			result.CaptureReceiptObserved,
		)
		return
	}
	fmt.Fprintf(
		stdout,
		"host_canary=%s native_delivery_observed=%t mcp_claim_consumed=%t capture_receipt_observed=%t\n",
		formatCanaryStatus(result.Status),
		result.NativeDeliveryObserved,
		result.McpClaimConsumed,
		result.CaptureReceiptObserved,
	)
}

// printLocalMetadata performs strictly read-only Lstat inspection without
// following symlinks or repairing permissions.
func printLocalMetadata(stdout io.Writer, label, path string, expectDir bool) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		fmt.Fprintf(stdout, "%s_metadata=unavailable\n", label)
		return
	}
	expectedType := st.Mode&unix.S_IFMT == unix.S_IFREG
	if expectDir {
		expectedType = st.Mode&unix.S_IFMT == unix.S_IFDIR
	}
	private := st.Mode&0o077 == 0
	fmt.Fprintf(
		stdout,
		"%s_metadata: expected_type=%t private=%t uid=%d (local metadata only)\n",
		label,
		expectedType,
		private,
		st.Uid,
	)
}

func printDaemonHealth(stdout io.Writer, health ipc.HealthResponse) {
	fmt.Fprintf(
		stdout,
		"protocol_version=%d mode=%s config_version=%d config_hash=%s algorithm_revision=%d\n",
		health.ProtocolVersion,
		formatHealthMode(health.Mode),
		health.ConfigVersion,
		health.EffectiveConfigHash,
		health.AlgorithmRevision,
	)
}

func printMaintenanceDoctor(stdout io.Writer, health ipc.HealthResponse) {
	if health.HostCanary != nil {
		printCanary(stdout, *health.HostCanary, false)
	} else {
		fmt.Fprintln(stdout, "host_canary=not_run: no current observation in this daemon")
	}
	fmt.Fprintln(stdout, "refresh: evertrace --doctor --refresh-host [--host codex|pi|agy] [/absolute/host]")
	printDaemonHealth(stdout, health)
	fmt.Fprintln(
		stdout,
		"current_diagnostics=deferred; live diagnostics unavailable during maintenance mode; local checks retained",
	)
}

// runDoctor performs strictly side-effect-free, zero-secret-leak diagnostics.
// It never repairs file permissions, never echoes raw invalid config text, and
// never executes any host binary unless --refresh-host is explicitly specified.
func runDoctor(ctx context.Context, cfgPath string, refresh *RefreshHostSpec, d *resolvedDeps) error {
	selectedConfig, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	printLocalMetadata(d.stdout, "config", selectedConfig, false)

	var cfgSt unix.Stat_t
	if err := unix.Lstat(selectedConfig, &cfgSt); err != nil ||
		cfgSt.Mode&unix.S_IFMT != unix.S_IFREG ||
		cfgSt.Size < 0 ||
		cfgSt.Size > config.MaxConfinedConfigBytes {
		fmt.Fprintln(d.stdout, "config=invalid_or_unreadable; daemon_location=unavailable; no repair attempted")
		return errors.New("configuration is not a bounded regular file")
	}

	rawCfg, err := config.ReadConfinedFile(selectedConfig, config.MaxConfinedConfigBytes)
	if err != nil {
		fmt.Fprintln(d.stdout, "config=invalid_or_unreadable; daemon_location=unavailable; no repair attempted")
		return errors.New("configuration invalid or unreadable")
	}
	effective, err := config.ParseTOML(string(rawCfg))
	if err != nil {
		// Deliberately discard TOML parse error text so secrets inside malformed
		// configuration files can never leak to stdout or stderr.
		fmt.Fprintln(d.stdout, "config=invalid_or_unreadable; daemon_location=unavailable; no repair attempted")
		return errors.New("configuration invalid or unreadable")
	}

	fmt.Fprintf(
		d.stdout,
		"config=valid config_version=%d config_hash=%s\n",
		effective.Config().ConfigVersion,
		effective.HashHex(),
	)

	dataDir, err := resolveDataDir(effective.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return err
	}

	for _, item := range []struct {
		label string
		path  string
	}{
		{"data_root", dataDir},
		{"store", filepath.Join(dataDir, "store")},
		{"spool", filepath.Join(dataDir, "spool")},
		{"cas", filepath.Join(dataDir, "cas")},
	} {
		printLocalMetadata(d.stdout, item.label, item.path, true)
	}
	fmt.Fprintln(d.stdout, "local_checks=metadata_only; native_content=not_checked; acceptance_a_f=not_run")

	socketPath := filepath.Join(dataDir, ipc.SocketRelPath)
	if refresh != nil {
		res, isAgy, err := runDoctorHostRefresh(ctx, socketPath, selectedConfig, dataDir, refresh, d)
		if err != nil {
			if code, ok := ipc.ErrorCodeOf(err); ok && code == model.ErrorMaintenanceMode {
				return fmt.Errorf("daemon is in maintenance mode; retry host refresh once maintenance completes: %w", err)
			}
			return err
		}
		printCanary(d.stdout, res, isAgy)
	}

	health, err := daemonHealthAnyMode(ctx, socketPath, d.buildVersion)
	if err != nil {
		fmt.Fprintln(d.stdout, "daemon=unavailable; protocol=unavailable; current_diagnostics=unavailable; local checks retained")
		return errors.New("daemon unavailable")
	}
	if health.Mode == ipc.HealthModeMaintenance {
		printMaintenanceDoctor(d.stdout, health)
		return nil
	}

	diag, hosts, err := daemonSystemDiagnostics(ctx, socketPath, d.buildVersion)
	if err != nil {
		if code, ok := ipc.ErrorCodeOf(err); ok && code == model.ErrorMaintenanceMode {
			if refreshed, rErr := daemonHealthAnyMode(ctx, socketPath, d.buildVersion); rErr == nil {
				health = refreshed
			}
			health.Mode = ipc.HealthModeMaintenance
			printMaintenanceDoctor(d.stdout, health)
			return nil
		}
		return err
	}

	if diag.Host != nil {
		printCanary(d.stdout, *diag.Host, false)
	} else {
		fmt.Fprintln(d.stdout, "host_canary=not_run: no current observation in this daemon")
	}
	for _, host := range hosts {
		fmt.Fprintf(
			d.stdout,
			"registered_host=%s label=%s wiring_verified=%t\n",
			host.HostID,
			host.Label,
			host.WiringVerified,
		)
	}
	fmt.Fprintln(d.stdout, "refresh: evertrace --doctor --refresh-host [--host codex|pi|agy] [/absolute/host]")
	printDaemonHealth(d.stdout, health)
	fmt.Fprintf(
		d.stdout,
		"diagnostics_config_hash=%s observed_at_us=%d; carriers are not an atomic snapshot\n",
		diag.ConfigHash,
		diag.ObservedAtUS,
	)

	tableNames := [4]string{"journal", "objects", "relations", "search"}
	for i := 0; i < len(tableNames) && i < len(diag.Tables); i++ {
		tbl := diag.Tables[i]
		fmt.Fprintf(
			d.stdout,
			"%s: schema=%s version=%s checkpoint=%s\n",
			tableNames[i],
			formatOptBool(tbl.SchemaMatches),
			formatOptUint64(tbl.Version),
			formatOptUint64(tbl.Checkpoint),
		)
	}
	for _, chk := range diag.Checks {
		var rem *uint64
		if chk.Limit != nil && chk.Count != nil {
			var v uint64
			if *chk.Limit > *chk.Count {
				v = *chk.Limit - *chk.Count
			}
			rem = &v
		}
		fmt.Fprintf(
			d.stdout,
			"%s=%s recorded=%s limit=%s remaining=%s\n",
			chk.Name,
			formatDiagState(chk.State),
			formatOptUint64(chk.Count),
			formatOptUint64(chk.Limit),
			formatOptUint64(rem),
		)
	}
	fmt.Fprintln(
		d.stdout,
		"metadata is not content integrity; failed jobs/backup counts are historical, not current global failure; daily usage is recorded usage, not next-request eligibility",
	)
	return nil
}

func runDoctorHostRefresh(
	ctx context.Context,
	socketPath, selectedConfig, dataDir string,
	refresh *RefreshHostSpec,
	d *resolvedDeps,
) (ipc.HostCanaryDiagnostic, bool, error) {
	home, hasHome := d.lookupEnv("HOME")
	agyHome, _ := d.lookupEnv("EVERTRACE_AGY_HOME")

	if refresh.Registered != nil {
		target := *refresh.Registered
		isAgy := target == HostAgy
		explainHostCheck(d.stderr, isAgy)
		var hostCfgOverride *string
		if isAgy && agyHome != "" {
			if !hasHome || home == "" {
				return ipc.HostCanaryDiagnostic{}, isAgy, errors.New("Host home unavailable")
			}
			geminiDir, err := agy.GeminiDirFromEnv(home, agyHome)
			if err != nil {
				return ipc.HostCanaryDiagnostic{}, isAgy, err
			}
			cfg := agy.ManagedMCPConfigPath(filepath.Join(geminiDir, "config"))
			hostCfgOverride = &cfg
		}
		res, err := daemonRunRegisteredHostCanary(ctx, socketPath, d.buildVersion, target.RegisteredHostID(), hostCfgOverride)
		return res, isAgy, err
	}

	if !hasHome || home == "" {
		return ipc.HostCanaryDiagnostic{}, false, errors.New("Host home unavailable")
	}
	codexHome, _ := d.lookupEnv("CODEX_HOME")
	piAgentDir, _ := d.lookupEnv("PI_CODING_AGENT_DIR")
	homes, err := ResolveHostHomes(home, codexHome, piAgentDir, agyHome)
	if err != nil {
		return ipc.HostCanaryDiagnostic{}, false, err
	}
	target := resolveRefreshTarget(ctx, refresh.Host, refresh.Executable, dataDir, selectedConfig, homes)
	isAgy := target == HostAgy
	explainHostCheck(d.stderr, isAgy)
	hostConfig, err := target.ConfigPath(homes)
	if err != nil {
		return ipc.HostCanaryDiagnostic{}, isAgy, err
	}
	res, err := daemonRunHostCanary(ctx, socketPath, d.buildVersion, refresh.Executable, hostConfig)
	return res, isAgy, err
}

func resolveRefreshTarget(
	ctx context.Context,
	explicit *HostTarget,
	executable, dataDir, configPath string,
	homes HostHomeRoots,
) HostTarget {
	if explicit != nil {
		return *explicit
	}
	var matched []HostTarget
	for _, target := range AllHostTargets {
		if targetMatchesInstalledExecutable(target, executable, dataDir, configPath, homes) {
			matched = append(matched, target)
		}
	}
	if len(matched) == 1 {
		return matched[0]
	}
	if detected, err := DetectHostTarget(ctx, executable, homes, nil); err == nil {
		return detected
	}
	return HostCodex
}

func targetMatchesInstalledExecutable(target HostTarget, executable, dataDir, configPath string, homes HostHomeRoots) bool {
	hostCfg, err := target.ConfigPath(homes)
	if err != nil {
		return false
	}
	var installedExe string
	switch target {
	case HostCodex:
		info, err := codex.InstalledWiringTargets(dataDir, configPath, hostCfg)
		if err != nil || info.HostExecutable == "" {
			return false
		}
		installedExe = info.HostExecutable
	case HostPi:
		info, err := pi.VerifyWiringDetailed(dataDir, configPath, hostCfg)
		if err != nil || info.HostExecutable == "" {
			return false
		}
		installedExe = info.HostExecutable
	case HostAgy:
		info, err := agy.InstalledWiringTargets(dataDir, configPath, hostCfg)
		if err != nil || info.HostExecutable == "" {
			return false
		}
		installedExe = info.HostExecutable
	default:
		return false
	}
	if installedExe == executable {
		return true
	}
	if target == HostAgy {
		return agy.IsManagedLanguageServerMatch(installedExe, executable, uint32(os.Geteuid()))
	}
	return false
}

func daemonHealth(ctx context.Context, socketPath, buildVersion string) (ipc.HealthResponse, error) {
	client, err := ipc.Connect(ctx, socketPath, buildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		return ipc.HealthResponse{}, err
	}
	defer client.Close()
	return client.Health(ctx)
}

func daemonHealthAnyMode(ctx context.Context, socketPath, buildVersion string) (ipc.HealthResponse, error) {
	client, err := ipc.Connect(ctx, socketPath, buildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		return ipc.HealthResponse{}, err
	}
	defer client.Close()
	return client.HealthAnyMode(ctx)
}

func daemonSystemDiagnostics(ctx context.Context, socketPath, buildVersion string) (ipc.HumanDiagnostics, []ipc.RegisteredHostInfo, error) {
	client, err := ipc.Connect(ctx, socketPath, buildVersion, ipc.ClientCLI, 10*time.Second)
	if err != nil {
		return ipc.HumanDiagnostics{}, nil, err
	}
	defer client.Close()
	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead,
			Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadDiagnostics},
		},
	})
	if err != nil {
		return ipc.HumanDiagnostics{}, nil, err
	}
	if resp.Kind != ipc.ResponseHumanGovernance ||
		resp.HumanGovernance == nil ||
		resp.HumanGovernance.Kind != ipc.HumanGovRespDiagnostics ||
		resp.HumanGovernance.Diagnostics == nil ||
		!resp.HumanGovernance.Diagnostics.Validate() {
		return ipc.HumanDiagnostics{}, nil, ipc.ErrUnexpectedMessage
	}
	return *resp.HumanGovernance.Diagnostics, resp.HumanGovernance.RegisteredHosts, nil
}

func daemonRunHostCanary(ctx context.Context, socketPath, buildVersion, hostExe, hostCfg string) (ipc.HostCanaryDiagnostic, error) {
	client, err := ipc.Connect(ctx, socketPath, buildVersion, ipc.ClientCLI, 35*time.Second)
	if err != nil {
		return ipc.HostCanaryDiagnostic{}, err
	}
	defer client.Close()
	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{
			HostExecutable: hostExe,
			HostConfig:     hostCfg,
		},
	})
	if err != nil {
		return ipc.HostCanaryDiagnostic{}, err
	}
	if resp.Kind != ipc.ResponseHostCanary || resp.HostCanary == nil || !resp.HostCanary.Validate() {
		return ipc.HostCanaryDiagnostic{}, ipc.ErrUnexpectedMessage
	}
	return *resp.HostCanary, nil
}

func daemonRunRegisteredHostCanary(ctx context.Context, socketPath, buildVersion, hostID string, hostCfg *string) (ipc.HostCanaryDiagnostic, error) {
	client, err := ipc.Connect(ctx, socketPath, buildVersion, ipc.ClientCLI, 35*time.Second)
	if err != nil {
		return ipc.HostCanaryDiagnostic{}, err
	}
	defer client.Close()
	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRunRegisteredHostCanary,
		RunRegisteredHostCanary: &ipc.RunRegisteredHostCanaryCommand{
			HostID:     hostID,
			HostConfig: hostCfg,
		},
	})
	if err != nil {
		return ipc.HostCanaryDiagnostic{}, err
	}
	if resp.Kind != ipc.ResponseHostCanary || resp.HostCanary == nil || !resp.HostCanary.Validate() {
		return ipc.HostCanaryDiagnostic{}, ipc.ErrUnexpectedMessage
	}
	return *resp.HostCanary, nil
}
