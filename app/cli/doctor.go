//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"

	"golang.org/x/sys/unix"
)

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
		formatPascalEnum(health.Mode),
		health.ConfigVersion,
		health.EffectiveConfigHash,
		health.AlgorithmRevision,
	)
}

func printMaintenanceDoctor(stdout io.Writer, health ipc.HealthResponse) {
	printDaemonHealth(stdout, health)
	fmt.Fprintln(
		stdout,
		"current_diagnostics=deferred; live diagnostics unavailable during maintenance mode; local checks retained",
	)
}

func runDoctor(ctx context.Context, cfgPath string, d *resolvedDeps) error {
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
	client, err := ipc.Connect(ctx, socketPath, d.buildVersion, ipc.ClientCLI, 10*time.Second)
	if err != nil {
		fmt.Fprintln(d.stdout, "daemon=unavailable; protocol=unavailable; current_diagnostics=unavailable; local checks retained")
		return errors.New("daemon unavailable")
	}
	defer client.Close()

	health, err := client.HealthAnyMode(ctx)
	if err != nil {
		fmt.Fprintln(d.stdout, "daemon=unavailable; protocol=unavailable; current_diagnostics=unavailable; local checks retained")
		return errors.New("daemon unavailable")
	}
	if health.Mode == ipc.HealthModeMaintenance {
		printMaintenanceDoctor(d.stdout, health)
		return nil
	}

	diag, hosts, err := callSystemDiagnostics(ctx, client)
	if err != nil {
		if code, ok := ipc.ErrorCodeOf(err); ok && code == model.ErrorMaintenanceMode {
			if refreshed, rErr := client.HealthAnyMode(ctx); rErr == nil {
				health = refreshed
			}
			health.Mode = ipc.HealthModeMaintenance
			printMaintenanceDoctor(d.stdout, health)
			return nil
		}
		return err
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
			formatOpt(tbl.SchemaMatches),
			formatOpt(tbl.Version),
			formatOpt(tbl.Checkpoint),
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
			formatPascalEnum(chk.State),
			formatOpt(chk.Count),
			formatOpt(chk.Limit),
			formatOpt(rem),
		)
	}
	fmt.Fprintln(
		d.stdout,
		"metadata is not content integrity; failed jobs/backup counts are historical, not current global failure; "+
			"daily usage is recorded usage, not next-request eligibility",
	)
	return nil
}

func daemonHealthAnyMode(ctx context.Context, socketPath, buildVersion string) (ipc.HealthResponse, error) {
	client, err := ipc.Connect(ctx, socketPath, buildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		return ipc.HealthResponse{}, err
	}
	defer client.Close()
	return client.HealthAnyMode(ctx)
}

func callSystemDiagnostics(ctx context.Context, client *ipc.LocalClient) (ipc.HumanDiagnostics, []ipc.RegisteredHostInfo, error) {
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
