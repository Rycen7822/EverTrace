//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"evertrace/core/config"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/agy"
	"evertrace/hosts/adapter/codex"
	"evertrace/hosts/adapter/pi"
	"evertrace/storage/store"
)

type HostHomeRoots = adapter.HostHomeRoots

func resolveCLIHostHomes(lookupEnv func(string) (string, bool), missingHomeMsg string) (HostHomeRoots, error) {
	home, ok := lookupEnv("HOME")
	if !ok || home == "" {
		return HostHomeRoots{}, errors.New(missingHomeMsg)
	}
	homes := adapter.ResolveHostHomes(lookupEnv)
	if homes.CodexHomeErr != nil {
		return HostHomeRoots{}, homes.CodexHomeErr
	}
	if homes.PiAgentDirErr != nil {
		return HostHomeRoots{}, homes.PiAgentDirErr
	}
	return homes, nil
}

func installAdapterFor(h adapter.HostKind) adapter.InstallAdapter {
	switch h {
	case adapter.HostCodex:
		return codex.New()
	case adapter.HostPi:
		return pi.New()
	case adapter.HostAgy:
		return agy.New()
	default:
		return nil
	}
}

func hostConfigDirAndPath(h adapter.HostKind, homes HostHomeRoots) (dir, cfgPath string, err error) {
	switch h {
	case HostCodex:
		return homes.CodexHome, filepath.Join(homes.CodexHome, "config.toml"), nil
	case HostPi:
		return homes.PiAgentDir, filepath.Join(homes.PiAgentDir, "mcp.json"), nil
	case HostAgy:
		if homes.GeminiConfigErr != nil {
			return "", "", homes.GeminiConfigErr
		}
		return homes.GeminiConfigDir, agy.ManagedMCPConfigPath(homes.GeminiConfigDir), nil
	default:
		return "", "", adapter.ErrInstallInvalidType
	}
}

func hostConfigPath(h adapter.HostKind, homes HostHomeRoots) (string, error) {
	_, p, err := hostConfigDirAndPath(h, homes)
	return p, err
}

func hookInstallNote(h adapter.HostKind) string {
	switch h {
	case HostCodex:
		return "wired_unobserved; review /hooks trust"
	case HostPi:
		return "wired_unobserved; restart pi or run /reload"
	case HostAgy:
		return "wired_unobserved; restart Antigravity or start a new agy session"
	default:
		return "wired_unobserved"
	}
}

func DetectHostTarget(ctx context.Context, executable string, homes HostHomeRoots, requested *HostTarget) (HostTarget, error) {
	if !filepath.IsAbs(executable) {
		return "", errors.New("Host executable must be an explicit absolute path")
	}
	if requested != nil && *requested == HostAgy && homes.GeminiConfigErr != nil {
		return "", homes.GeminiConfigErr
	}
	var matched []HostTarget
	for _, candidate := range []HostTarget{HostCodex, HostPi, HostAgy} {
		dir, _, err := hostConfigDirAndPath(candidate, homes)
		if err == nil {
			if _, err := installAdapterFor(candidate).ProbeHost(ctx, executable, dir); err == nil {
				matched = append(matched, candidate)
			}
		}
	}
	if requested != nil {
		target := *requested
		if len(matched) == 1 && matched[0] == target {
			return target, nil
		}
		var others []string
		for _, m := range matched {
			if m != target {
				others = append(others, m.String())
			}
		}
		if len(others) > 0 {
			return "", fmt.Errorf("host mismatch: executable probed as %s, expected %s", strings.Join(others, ", "), target)
		}
		return "", fmt.Errorf("host probe failed for %s executable", target)
	}
	switch len(matched) {
	case 1:
		return matched[0], nil
	case 0:
		if homes.GeminiConfigErr != nil {
			return "", homes.GeminiConfigErr
		}
		return "", errors.New("unsupported or invalid host executable: failed codex, pi, and agy probes")
	default:
		names := make([]string, len(matched))
		for i, m := range matched {
			names[i] = m.String()
		}
		return "", fmt.Errorf("ambiguous host executable: matched %s; pass --host", strings.Join(names, ", "))
	}
}

type HostInstallEnv struct {
	DataRoot  string
	Homes     HostHomeRoots
	Unit      string
	Config    string
	CLI       string
	MCP       string
	Hook      string
	Daemon    string
	Systemctl string
}

func HostInstallEnvFromDeps(cfgPath string, d *resolvedDeps) (*HostInstallEnv, error) {
	resolvedCfg, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return nil, err
	}
	absCfg, err := absPath(resolvedCfg)
	if err != nil {
		return nil, err
	}

	effective := config.DefaultEffectiveConfig()
	if _, statErr := os.Lstat(absCfg); statErr == nil {
		effective, _, err = LoadEffectiveConfig(absCfg, d.lookupEnv)
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}

	homes, err := resolveCLIHostHomes(d.lookupEnv, "HOME unavailable")
	if err != nil {
		return nil, err
	}
	home, _ := d.lookupEnv("HOME")
	configBase := filepath.Join(home, ".config")
	if xdgCfg, ok := d.lookupEnv("XDG_CONFIG_HOME"); ok && xdgCfg != "" {
		configBase = xdgCfg
	}
	unitPath, err := absPath(filepath.Join(configBase, "systemd", "user", ManagedUnitName))
	if err != nil {
		return nil, err
	}

	cliExe, err := d.executablePath()
	if err != nil {
		return nil, err
	}
	if err := verifyRegularNonSymlink(cliExe); err != nil {
		return nil, fmt.Errorf("installation executable is not a regular file: %w", err)
	}
	pkgDir := filepath.Dir(cliExe)
	if pkgDir == "" || pkgDir == "." || pkgDir == cliExe {
		return nil, errors.New("installation package directory unavailable")
	}
	dataRoot, err := resolveDataDir(effective.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return nil, err
	}

	return &HostInstallEnv{
		DataRoot:  dataRoot,
		Homes:     homes,
		Unit:      unitPath,
		Config:    absCfg,
		CLI:       cliExe,
		MCP:       filepath.Join(pkgDir, "evertrace-mcp"),
		Hook:      filepath.Join(pkgDir, "evertrace-hook"),
		Daemon:    filepath.Join(pkgDir, "evertraced"),
		Systemctl: d.systemctlPath,
	}, nil
}

type UnknownHostStatus struct {
	Host  HostTarget
	Cause error
}

type UninstallOutcome struct {
	Result           *ManagedInstallResult
	ServicePreserved bool
	UnknownHosts     []UnknownHostStatus
}

func InstallHostOffline(ctx context.Context, env *HostInstallEnv, target HostTarget, hostExecutable string) (*ManagedInstallResult, error) {
	eff, defaultCfg, err := prepareOfflineConfig(env.Config)
	if err != nil {
		return nil, err
	}
	return executeHostInstall(ctx, env, target, hostExecutable, defaultCfg, false, true, func() error {
		return EnsureRuntimeSnapshot(env.DataRoot, eff)
	})
}

func UninstallHostOffline(ctx context.Context, env *HostInstallEnv, target UninstallHostTarget) (*UninstallOutcome, error) {
	if _, _, err := prepareOfflineConfig(env.Config); err != nil {
		return nil, err
	}

	if single, ok := target.SingleHost(); ok {
		otherPresent := false
		var unknownHosts []UnknownHostStatus
		for _, other := range AllHostTargets {
			if other == single {
				continue
			}
			used, err := hostUsesSharedService(other, env)
			if err != nil {
				otherPresent = true
				unknownHosts = append(unknownHosts, UnknownHostStatus{Host: other, Cause: err})
			} else if used {
				otherPresent = true
			}
		}
		res, err := executeHostInstall(ctx, env, single, "", nil, true, !otherPresent, nil)
		if err != nil {
			return nil, err
		}
		return &UninstallOutcome{Result: res, ServicePreserved: otherPresent, UnknownHosts: unknownHosts}, nil
	}

	if env.Homes.GeminiConfigErr != nil {
		return nil, &ManagedInstallError{Stage: "host config", Cause: env.Homes.GeminiConfigErr}
	}
	var active []HostTarget
	for _, host := range AllHostTargets {
		if used, err := hostUsesSharedService(host, env); err == nil && used {
			active = append(active, host)
		}
	}
	if len(active) == 0 {
		active = append(active, HostCodex)
	}

	var (
		completed  []string
		backups    []string
		lastResult *ManagedInstallResult
	)
	for idx, host := range active {
		res, err := executeHostInstall(ctx, env, host, "", nil, true, idx+1 == len(active), nil)
		if err != nil {
			if len(completed) == 0 {
				return nil, err
			}
			return nil, fmt.Errorf(
				"uninstall failed on %s (%w); completed removals (not rolled back): [%s]; completed backups: %v",
				host, err, strings.Join(completed, ", "), backups,
			)
		}
		completed = append(completed, host.String())
		backups = append(backups, res.Backups...)
		lastResult = res
	}
	lastResult.Backups = backups
	return &UninstallOutcome{Result: lastResult, ServicePreserved: false}, nil
}

func executeHostInstall(
	ctx context.Context,
	env *HostInstallEnv,
	target HostTarget,
	hostExecutable string,
	defaultConfig []byte,
	uninstall bool,
	manageService bool,
	ensureRuntime func() error,
) (*ManagedInstallResult, error) {
	fail := func(stage string, err error) (*ManagedInstallResult, error) {
		return nil, &ManagedInstallError{Stage: stage, Cause: err}
	}
	adp := installAdapterFor(target)
	if adp == nil {
		return fail("host probe", adapter.ErrInstallInvalidType)
	}
	cfgDir, hostCfgPath, err := hostConfigDirAndPath(target, env.Homes)
	if err != nil {
		return fail("host config", err)
	}

	var hostHooksEnabled *bool
	if !uninstall {
		probe, err := adp.ProbeHost(ctx, hostExecutable, cfgDir)
		if err != nil {
			return fail("host probe", err)
		}
		if target == HostCodex {
			he := probe.HooksEnabled
			hostHooksEnabled = &he
		}
		for _, bin := range []string{env.CLI, env.MCP, env.Daemon, env.Hook} {
			if _, err := adapter.ValidatePackageBinary(bin); err != nil {
				return fail("package assets", err)
			}
		}
	}

	plan, err := adp.PlanInstall(adapter.ManagedInstallPaths{
		DataRoot:       env.DataRoot,
		ConfigPath:     env.Config,
		HostExecutable: hostExecutable,
		HostConfigDir:  cfgDir,
		HookBinary:     env.Hook,
		McpBinary:      env.MCP,
		DaemonBinary:   env.Daemon,
	}, uninstall)
	if err != nil {
		return fail("host wiring", err)
	}

	var (
		expectedUnit     []byte
		unitExists       bool
		serviceAvailable bool
	)
	if manageService {
		if filepath.Base(env.Unit) != ManagedUnitName {
			return fail("unit ownership", adapter.ErrInstallInvalidType)
		}
		if expectedUnit, err = RenderSystemdUnit(env.Daemon, env.Config); err != nil {
			return fail("unit ownership", err)
		}
		if unitExists, err = inspectManagedUnit(env.Unit, expectedUnit); err != nil {
			return fail("unit ownership", err)
		}
		if serviceAvailable, err = probeUserService(ctx, env.Systemctl, env.Unit, unitExists); err != nil {
			return fail("service probe", err)
		}
	}

	if !uninstall {
		if err := adapter.EnsureInstallParent(env.DataRoot); err != nil {
			return fail("runtime preparation", err)
		}
		if ensureRuntime != nil {
			if err := ensureRuntime(); err != nil {
				return fail("runtime preparation", err)
			}
		}
	}

	if manageService && serviceAvailable && uninstall && unitExists {
		if err := requireUserService(ctx, env.Systemctl, "disable", "--now", ManagedUnitName); err != nil {
			return fail("service removal", err)
		}
	}

	var fileOps []adapter.InstallPlanFile
	if manageService && !uninstall && len(defaultConfig) > 0 {
		fileOps = append(fileOps, adapter.InstallPlanFile{Path: env.Config, Mode: 0o600, Content: defaultConfig})
	}
	fileOps = append(fileOps, plan.Files...)
	if manageService {
		if uninstall && unitExists {
			fileOps = append(fileOps, adapter.InstallPlanFile{Path: env.Unit, Mode: 0o600, Delete: true})
		} else if !uninstall && !unitExists {
			fileOps = append(fileOps, adapter.InstallPlanFile{Path: env.Unit, Mode: 0o600, Content: expectedUnit})
		}
	}

	var backups []string
	for _, op := range fileOps {
		bp, err := applyInstallFile(op)
		if err != nil {
			return fail("configuration publication", err)
		}
		if bp != "" {
			backups = append(backups, bp)
		}
	}

	if manageService && serviceAvailable && ((uninstall && unitExists) || (!uninstall && !unitExists)) {
		if err := requireUserService(ctx, env.Systemctl, "daemon-reload"); err != nil {
			return fail("service publication", err)
		}
		if !uninstall {
			if err := requireUserService(ctx, env.Systemctl, "enable", "--now", ManagedUnitName); err != nil {
				return fail("service publication", err)
			}
		}
	}

	if uninstall {
		if target == HostPi {
			if extPath, err := pi.ManagedExtensionPath(hostCfgPath); err == nil {
				_ = os.Remove(filepath.Dir(extPath))
			}
		} else if target == HostAgy {
			if pluginDir, err := agy.ManagedPluginDir(hostCfgPath); err == nil {
				_ = os.Remove(filepath.Join(pluginDir, "rules"))
				_ = os.Remove(pluginDir)
			}
		}
	}

	qDaemon, err := adapter.ShellQuotePath(env.Daemon)
	if err != nil {
		return fail("manual command", err)
	}
	qConfig, err := adapter.ShellQuotePath(env.Config)
	if err != nil {
		return fail("manual command", err)
	}
	return &ManagedInstallResult{
		ServiceAvailable: serviceAvailable,
		Backups:          backups,
		ManualCommand:    qDaemon + " --config " + qConfig,
		HostHooksEnabled: hostHooksEnabled,
	}, nil
}

func hostUsesSharedService(target HostTarget, env *HostInstallEnv) (bool, error) {
	cfgPath, err := hostConfigPath(target, env.Homes)
	if err != nil {
		return false, err
	}
	adp := installAdapterFor(target)
	if adp == nil {
		return false, adapter.ErrInstallInvalidType
	}
	if _, err := adp.VerifyWiring(env.DataRoot, env.Config, cfgPath); err == nil {
		return true, nil
	}
	if adp.HasRemovableManagedWiring(env.DataRoot, env.Config, cfgPath) {
		return true, nil
	}
	if target == HostAgy && agy.HasServiceManagedWiring(env.DataRoot, env.Config, cfgPath) {
		return true, nil
	}
	parentExists, err := adapter.DirExistsNoSymlink(filepath.Dir(cfgPath))
	if err != nil || !parentExists {
		return false, err
	}
	if _, err := os.Lstat(cfgPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, adapter.ErrInstallIO
	}
	f, err := adapter.OpenInstallFile(cfgPath)
	if err != nil {
		return false, err
	}
	_ = f.Close()
	return false, nil
}

// prepareOfflineConfig validates an existing config (returning nil defaultCfg)
// or renders default config bytes when configPath does not yet exist.
func prepareOfflineConfig(configPath string) (*config.EffectiveConfig, []byte, error) {
	fail := func() error {
		return &ManagedInstallError{Stage: "configuration", Cause: adapter.ErrInstallInvalidType}
	}
	if _, err := os.Lstat(configPath); err == nil {
		eff, lErr := config.LoadFile(configPath)
		if lErr != nil {
			return nil, nil, fail()
		}
		return eff, nil, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fail()
	}
	eff := config.DefaultEffectiveConfig()
	rendered, err := eff.ToTOML()
	if err != nil {
		return nil, nil, fail()
	}
	return eff, []byte(rendered), nil
}

func EnsureRuntimeSnapshot(dataRoot string, eff *config.EffectiveConfig) error {
	snapshotPath := wire.SnapshotPath(dataRoot)
	if _, err := os.Lstat(snapshotPath); err == nil {
		if _, loadErr := wire.LoadRuntimeSnapshot(snapshotPath); loadErr != nil {
			return adapter.ErrInstallInvalidType
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return adapter.ErrInstallIO
	}

	lock, err := store.AcquireSiblingWriterLock(dataRoot)
	if err != nil {
		if errors.Is(err, store.ErrWriterAlreadyRunning) {
			return errors.New("daemon is running; stop daemon before offline runtime snapshot initialization")
		}
		return err
	}
	defer lock.Close()

	if _, err := os.Lstat(snapshotPath); err == nil {
		return adapter.ErrInstallInvalidType
	} else if !errors.Is(err, os.ErrNotExist) {
		return adapter.ErrInstallIO
	}
	snap, err := wire.ForDataDir(lock.DataDir(), 1, eff.Hash())
	if err != nil {
		return adapter.ErrInstallInvalidType
	}
	if err := snap.Publish(snapshotPath); err != nil {
		return adapter.ErrInstallIO
	}
	return nil
}

func runInstall(ctx context.Context, cfgPath string, requestedHost *HostTarget, hostExecutable string, d *resolvedDeps) error {
	if !filepath.IsAbs(hostExecutable) {
		return errors.New("Host executable must be an explicit absolute path")
	}
	envLayout, err := HostInstallEnvFromDeps(cfgPath, d)
	if err != nil {
		return err
	}
	target, err := DetectHostTarget(ctx, hostExecutable, envLayout.Homes, requestedHost)
	if err != nil {
		return err
	}
	result, err := InstallHostOffline(ctx, envLayout, target, hostExecutable)
	if err != nil {
		return err
	}

	fmt.Fprintf(d.stdout, "install: host=%s hook=%s systemd_available=%t\n", target, hookInstallNote(target), result.ServiceAvailable)
	if !result.ServiceAvailable {
		fmt.Fprintf(d.stdout, "manual daemon command (service not managed): %s\n", result.ManualCommand)
	}
	if result.HostHooksEnabled != nil && !*result.HostHooksEnabled {
		fmt.Fprintln(d.stdout, "hook=disabled_by_host; installation did not change host policy")
	}
	for _, backup := range result.Backups {
		fmt.Fprintf(d.stdout, "config_backup=%s\n", backup)
	}
	fmt.Fprintf(d.stdout, "data_preserved=%s\n", envLayout.DataRoot)
	return nil
}

func runUninstall(ctx context.Context, cfgPath string, target UninstallHostTarget, d *resolvedDeps) error {
	envLayout, err := HostInstallEnvFromDeps(cfgPath, d)
	if err != nil {
		return err
	}
	outcome, err := UninstallHostOffline(ctx, envLayout, target)
	if err != nil {
		return err
	}
	fmt.Fprintf(
		d.stdout,
		"uninstall: host=%s hook=unwired systemd_available=%t service_preserved=%t\n",
		target, outcome.Result.ServiceAvailable, outcome.ServicePreserved,
	)
	for _, unknown := range outcome.UnknownHosts {
		fmt.Fprintf(d.stdout, "warning: %s host wiring status unknown (%v); shared service preserved\n", unknown.Host, unknown.Cause)
	}
	if !outcome.Result.ServiceAvailable && !outcome.ServicePreserved {
		fmt.Fprintf(d.stdout, "manual daemon command (service not managed): %s\n", outcome.Result.ManualCommand)
	}
	for _, backup := range outcome.Result.Backups {
		fmt.Fprintf(d.stdout, "config_backup=%s\n", backup)
	}
	fmt.Fprintf(d.stdout, "data_preserved=%s\n", envLayout.DataRoot)
	return nil
}
