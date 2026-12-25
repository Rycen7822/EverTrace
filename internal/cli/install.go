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

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/store"

	"golang.org/x/sys/unix"
)

// HostHomeRoots holds resolved per-host configuration directories.
type HostHomeRoots struct {
	CodexHome       string
	PiAgentDir      string
	GeminiConfigDir string
	GeminiConfigErr error
}

// ResolveHostHomes computes absolute Codex, Pi, and Antigravity home roots from
// HOME and optional host environment overrides.
func ResolveHostHomes(home, codexHomeEnv, piAgentDirEnv, agyHomeEnv string) (HostHomeRoots, error) {
	if home == "" {
		return HostHomeRoots{}, errors.New("HOME unavailable")
	}
	var codexHome string
	if codexHomeEnv != "" {
		p, err := absPath(codexHomeEnv)
		if err != nil {
			return HostHomeRoots{}, err
		}
		codexHome = p
	} else {
		p, err := absPath(filepath.Join(home, ".codex"))
		if err != nil {
			return HostHomeRoots{}, err
		}
		codexHome = p
	}

	piAgentDir, err := pi.DefaultAgentDir(home, piAgentDirEnv)
	if err != nil {
		return HostHomeRoots{}, err
	}

	var geminiConfigDir string
	geminiDir, geminiErr := agy.GeminiDirFromEnv(home, agyHomeEnv)
	if geminiErr == nil {
		geminiConfigDir = filepath.Join(geminiDir, "config")
	}

	return HostHomeRoots{
		CodexHome:       codexHome,
		PiAgentDir:      piAgentDir,
		GeminiConfigDir: geminiConfigDir,
		GeminiConfigErr: geminiErr,
	}, nil
}

// ConfigPath returns the host's managed configuration file path.
func (h HostTarget) ConfigPath(homes HostHomeRoots) (string, error) {
	switch h {
	case HostCodex:
		return filepath.Join(homes.CodexHome, "config.toml"), nil
	case HostPi:
		return filepath.Join(homes.PiAgentDir, "mcp.json"), nil
	case HostAgy:
		if homes.GeminiConfigErr != nil {
			return "", homes.GeminiConfigErr
		}
		return agy.ManagedMCPConfigPath(homes.GeminiConfigDir), nil
	default:
		return "", adapter.ErrInstallInvalidType
	}
}

func (h HostTarget) hookInstallNote() string {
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

func (h HostTarget) probeHost(ctx context.Context, executable string, homes HostHomeRoots) bool {
	switch h {
	case HostCodex:
		_, err := codex.ProbeInstallHost(ctx, executable, homes.CodexHome)
		return err == nil
	case HostPi:
		_, err := pi.New().ProbeHost(ctx, executable, homes.PiAgentDir)
		return err == nil
	case HostAgy:
		if homes.GeminiConfigErr != nil {
			return false
		}
		_, err := agy.ProbeAgyHost(ctx, executable, homes.GeminiConfigDir)
		return err == nil
	default:
		return false
	}
}

// DetectHostTarget auto-detects or verifies the requested HostTarget for
// executable by probing Codex, Pi, and AGY, failing closed on mismatch,
// ambiguity, or unsupported executables.
func DetectHostTarget(ctx context.Context, executable string, homes HostHomeRoots, requested *HostTarget) (HostTarget, error) {
	if !filepath.IsAbs(executable) {
		return "", errors.New("Host executable must be an explicit absolute path")
	}
	if requested != nil && *requested == HostAgy && homes.GeminiConfigErr != nil {
		return "", homes.GeminiConfigErr
	}
	var matched []HostTarget
	for _, candidate := range []HostTarget{HostCodex, HostPi, HostAgy} {
		if candidate.probeHost(ctx, executable, homes) {
			matched = append(matched, candidate)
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

// HostInstallEnv captures all resolved filesystem paths used by offline
// multi-host install and uninstall transactions.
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

// HostInstallEnvFromDeps constructs HostInstallEnv from process/injected deps.
func HostInstallEnvFromDeps(cfgPath string, d *resolvedDeps) (*HostInstallEnv, error) {
	resolvedCfg, err := ResolveConfigPath(cfgPath, d.lookupEnv)
	if err != nil {
		return nil, err
	}
	absCfg, err := absPath(resolvedCfg)
	if err != nil {
		return nil, err
	}

	var effective *config.EffectiveConfig
	if _, statErr := os.Lstat(absCfg); statErr == nil {
		effective, _, err = LoadEffectiveConfig(absCfg, d.lookupEnv)
		if err != nil {
			return nil, err
		}
	} else if errors.Is(statErr, os.ErrNotExist) {
		effective = config.DefaultEffectiveConfig()
	} else {
		return nil, statErr
	}

	home, ok := d.lookupEnv("HOME")
	if !ok || home == "" {
		return nil, errors.New("HOME unavailable")
	}
	codexHome, _ := d.lookupEnv("CODEX_HOME")
	piAgentDir, _ := d.lookupEnv("PI_CODING_AGENT_DIR")
	agyHome, _ := d.lookupEnv("EVERTRACE_AGY_HOME")
	homes, err := ResolveHostHomes(home, codexHome, piAgentDir, agyHome)
	if err != nil {
		return nil, err
	}

	xdgCfg, hasXdg := d.lookupEnv("XDG_CONFIG_HOME")
	configBase := filepath.Join(home, ".config")
	if hasXdg && xdgCfg != "" {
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

	dataRoot, err := ResolveDataDir(effective.Config().Runtime.DataDir, d.lookupEnv)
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

// UnknownHostStatus records another host whose wiring state could not be
// safely determined during selective uninstall (forcing service preservation).
type UnknownHostStatus struct {
	Host  HostTarget
	Cause error
}

// UninstallOutcome summarizes a completed single-host or all-host uninstall.
type UninstallOutcome struct {
	Result           *ManagedInstallResult
	ServicePreserved bool
	UnknownHosts     []UnknownHostStatus
}

// MultiUninstallError reports a partial multi-host uninstall failure.
type MultiUninstallError struct {
	Cause            error
	FailedHost       *HostTarget
	CompletedHosts   []HostTarget
	CompletedBackups []string
}

func (e *MultiUninstallError) Error() string {
	if len(e.CompletedHosts) == 0 {
		return e.Cause.Error()
	}
	completed := make([]string, len(e.CompletedHosts))
	for i, h := range e.CompletedHosts {
		completed[i] = h.String()
	}
	failed := "unknown"
	if e.FailedHost != nil {
		failed = e.FailedHost.String()
	}
	return fmt.Sprintf(
		"uninstall failed on %s (%v); completed removals (not rolled back): [%s]; completed backups: %v",
		failed,
		e.Cause,
		strings.Join(completed, ", "),
		e.CompletedBackups,
	)
}

func (e *MultiUninstallError) Unwrap() error { return e.Cause }

// InstallHostOffline runs a complete transactional offline install for target
// including host probing, host config/wiring edits, config.toml creation (if
// absent), ETRUN001 v4 runtime snapshot publication, and systemd user unit v1
// management with full safe rollback on any failure.
func InstallHostOffline(ctx context.Context, env *HostInstallEnv, target HostTarget, hostExecutable string) (*ManagedInstallResult, error) {
	eff, configBytes, err := prepareOfflineConfig(env.Config)
	if err != nil {
		return nil, err
	}
	return executeHostTransaction(ctx, env, target, hostExecutable, configBytes, false, true, func() error {
		return EnsureRuntimeSnapshot(env.DataRoot, eff)
	})
}

// UninstallHostOffline runs selective single-host or `--host all` offline
// uninstallation. During selective uninstall, the shared `evertraced.service`
// unit is preserved whenever ANY other host remains wired (including disabled
// Pi entries) OR its status cannot be safely determined (permissions/corrupt/
// invalid env).
func UninstallHostOffline(ctx context.Context, env *HostInstallEnv, target UninstallHostTarget) (*UninstallOutcome, error) {
	_, configBytes, err := prepareOfflineConfig(env.Config)
	if err != nil {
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
		res, err := executeHostTransaction(ctx, env, single, "", configBytes, true, !otherPresent, nil)
		if err != nil {
			return nil, err
		}
		return &UninstallOutcome{
			Result:           res,
			ServicePreserved: otherPresent,
			UnknownHosts:     unknownHosts,
		}, nil
	}

	// UninstallHostTarget == UninstallAll
	if env.Homes.GeminiConfigErr != nil {
		return nil, &ManagedInstallError{
			Stage: "host config",
			Cause: env.Homes.GeminiConfigErr,
		}
	}
	var active []HostTarget
	for _, host := range AllHostTargets {
		if hostHasRemovableWiring(host, env) {
			active = append(active, host)
		}
	}
	if len(active) == 0 {
		active = append(active, HostCodex)
	}

	var (
		completedHosts []HostTarget
		backups        []string
		lastResult     *ManagedInstallResult
	)
	for idx, host := range active {
		manageService := idx+1 == len(active)
		res, err := executeHostTransaction(ctx, env, host, "", configBytes, true, manageService, nil)
		if err != nil {
			failed := host
			return nil, &MultiUninstallError{
				Cause:            err,
				FailedHost:       &failed,
				CompletedHosts:   completedHosts,
				CompletedBackups: backups,
			}
		}
		completedHosts = append(completedHosts, host)
		backups = append(backups, res.Backups...)
		lastResult = res
	}
	lastResult.Backups = backups
	return &UninstallOutcome{
		Result:           lastResult,
		ServicePreserved: false,
	}, nil
}

func executeHostTransaction(
	ctx context.Context,
	env *HostInstallEnv,
	target HostTarget,
	hostExecutable string,
	configBytes []byte,
	uninstall bool,
	manageService bool,
	ensureRuntime func() error,
) (*ManagedInstallResult, error) {
	if manageService && filepath.Base(env.Unit) != ManagedUnitName {
		return nil, &ManagedInstallError{Stage: "unit ownership", Cause: adapter.ErrInstallInvalidType}
	}

	hostCfgPath, err := target.ConfigPath(env.Homes)
	if err != nil {
		return nil, &ManagedInstallError{Stage: "host config", Cause: err}
	}

	// Step 1: Probe host executable BEFORE touching filesystem directories.
	var hostHooksEnabled *bool
	if !uninstall {
		switch target {
		case HostCodex:
			if _, err := codex.ValidateHostExecutable(hostExecutable); err != nil {
				return nil, &ManagedInstallError{Stage: "host probe", Cause: err}
			}
			probe, err := codex.ProbeInstallHost(ctx, hostExecutable, env.Homes.CodexHome)
			if err != nil {
				return nil, &ManagedInstallError{Stage: "host probe", Cause: err}
			}
			he := probe.HooksEnabled
			hostHooksEnabled = &he
		case HostPi:
			if _, err := pi.New().ProbeHost(ctx, hostExecutable, env.Homes.PiAgentDir); err != nil {
				return nil, &ManagedInstallError{Stage: "host probe", Cause: err}
			}
		case HostAgy:
			if _, err := agy.ProbeAgyHost(ctx, hostExecutable, env.Homes.GeminiConfigDir); err != nil {
				return nil, &ManagedInstallError{Stage: "host probe", Cause: err}
			}
		default:
			return nil, &ManagedInstallError{Stage: "host probe", Cause: adapter.ErrInstallInvalidType}
		}
	}

	// Step 2: Plan host wiring mutations via the Wave-1 host adapter.
	adapterPaths := adapter.ManagedInstallPaths{
		DataRoot:       env.DataRoot,
		ConfigPath:     env.Config,
		HostExecutable: hostExecutable,
		HookBinary:     env.Hook,
		McpBinary:      env.MCP,
		DaemonBinary:   env.Daemon,
	}
	var plan *adapter.InstallPlan
	switch target {
	case HostCodex:
		adapterPaths.HostConfigDir = env.Homes.CodexHome
		plan, err = codex.New().PlanInstall(adapterPaths, uninstall)
	case HostPi:
		adapterPaths.HostConfigDir = env.Homes.PiAgentDir
		plan, err = pi.New().PlanInstall(adapterPaths, uninstall)
	case HostAgy:
		adapterPaths.HostConfigDir = env.Homes.GeminiConfigDir
		plan, err = agy.PlanInstall(adapterPaths, uninstall)
	}
	if err != nil {
		return nil, &ManagedInstallError{Stage: "host wiring", Cause: err}
	}

	// Step 3: Ensure parent directories exist and open InstallFile handles
	// BEFORE ProbeUserService so concurrent edits during `systemctl show` are
	// caught via TOCTOU FileIdentity revalidation!
	var edits []*adapter.InstallFile
	closeEdits := func() {
		for _, e := range edits {
			_ = e.Close()
		}
	}
	defer closeEdits()

	unitEditIndex := -1
	unitExists := false

	// 3a. EverTrace config.toml (only created if absent on install; never overwritten).
	if manageService {
		cfgDir := filepath.Dir(env.Config)
		cfgDirExists, dirErr := adapter.DirExistsNoSymlink(cfgDir)
		if dirErr != nil {
			return nil, &ManagedInstallError{Stage: "configuration", Cause: dirErr}
		}
		if !uninstall && !cfgDirExists {
			if err := adapter.EnsureInstallParent(cfgDir); err != nil {
				return nil, &ManagedInstallError{Stage: "configuration", Cause: err}
			}
			cfgDirExists = true
		}
		if cfgDirExists {
			cfgFile, err := adapter.OpenInstallFile(env.Config)
			if err != nil {
				return nil, &ManagedInstallError{Stage: "configuration", Cause: err}
			}
			edits = append(edits, cfgFile)
			orig, hasOrig := cfgFile.Original()
			if hasOrig {
				if !bytes.Equal(orig, configBytes) {
					return nil, &ManagedInstallError{Stage: "configuration", Cause: adapter.ErrInstallInvalidType}
				}
				cfgFile.SetDesired(orig)
			} else if !uninstall {
				cfgFile.SetDesired(configBytes)
			} else {
				cfgFile.SetDelete()
			}
		}
	}

	// 3b. Host wiring files from adapter.InstallPlan.
	for _, pf := range plan.Files {
		parent := filepath.Dir(pf.Path)
		if !pf.Delete {
			if err := adapter.EnsureInstallParent(parent); err != nil {
				return nil, &ManagedInstallError{Stage: "host wiring", Cause: err}
			}
		}
		f, err := adapter.OpenInstallFile(pf.Path)
		if err != nil {
			return nil, &ManagedInstallError{Stage: "host wiring", Cause: err}
		}
		edits = append(edits, f)
		if pf.Mode != 0 {
			f.SetMode(pf.Mode)
		}
		if pf.Delete {
			f.SetDelete()
		} else {
			f.SetDesired(pf.Content)
		}
	}

	// 3c. Managed systemd user unit v1 (`evertraced.service`).
	if manageService {
		expectedUnit, err := RenderSystemdUnit(env.Daemon, env.Config)
		if err != nil {
			return nil, &ManagedInstallError{Stage: "unit ownership", Cause: err}
		}
		unitDir := filepath.Dir(env.Unit)
		unitDirExists, dirErr := adapter.DirExistsNoSymlink(unitDir)
		if dirErr != nil {
			return nil, &ManagedInstallError{Stage: "unit ownership", Cause: dirErr}
		}
		if !uninstall && !unitDirExists {
			if err := adapter.EnsureInstallParent(unitDir); err != nil {
				return nil, &ManagedInstallError{Stage: "unit ownership", Cause: err}
			}
			unitDirExists = true
		}
		if unitDirExists {
			unitFile, err := adapter.OpenInstallFile(env.Unit)
			if err != nil {
				return nil, &ManagedInstallError{Stage: "unit ownership", Cause: err}
			}
			unitEditIndex = len(edits)
			edits = append(edits, unitFile)
			origUnit, hasOrigUnit := unitFile.Original()
			if hasOrigUnit {
				// Refuse to overwrite or delete a hand-edited systemd unit!
				if !IsManagedSystemdUnit(origUnit) || !bytes.Equal(origUnit, expectedUnit) {
					return nil, &ManagedInstallError{Stage: "unit ownership", Cause: adapter.ErrInstallInvalidType}
				}
				unitExists = true
			}
			if uninstall {
				unitFile.SetDelete()
			} else {
				unitFile.SetDesired(expectedUnit)
			}
		}
	}

	postPublish := func() {
		if !uninstall {
			return
		}
		switch target {
		case HostPi:
			if extPath, err := pi.ManagedExtensionPath(hostCfgPath); err == nil {
				_ = os.Remove(filepath.Dir(extPath))
			}
		case HostAgy:
			if pluginDir, err := agy.ManagedPluginDir(hostCfgPath); err == nil {
				_ = os.Remove(filepath.Join(pluginDir, "rules"))
				_ = os.Remove(pluginDir)
			}
		}
	}

	return ExecuteManagedTransaction(
		ctx,
		ManagedTransactionSpec{
			DataRoot:         env.DataRoot,
			ConfigPath:       env.Config,
			UnitPath:         env.Unit,
			CLIPath:          env.CLI,
			MCPPath:          env.MCP,
			HookPath:         env.Hook,
			DaemonPath:       env.Daemon,
			SystemctlPath:    env.Systemctl,
			Uninstall:        uninstall,
			ManageService:    manageService,
			HostHooksEnabled: hostHooksEnabled,
			UnitEditIndex:    unitEditIndex,
			UnitExists:       unitExists,
		},
		edits,
		ensureRuntime,
		postPublish,
	)
}

// hostUsesSharedService returns (true, nil) if target has active/present wiring
// that depends on evertraced.service, (false, nil) if target is definitely
// unwired, and (false, err) if target's wiring status cannot be determined
// (invalid env, bad permissions, symlink, corrupt config — forcing callers to
// preserve evertraced.service fail-closed).
func hostUsesSharedService(target HostTarget, env *HostInstallEnv) (bool, error) {
	cfgPath, err := target.ConfigPath(env.Homes)
	if err != nil {
		return false, err
	}
	switch target {
	case HostCodex:
		if _, err := codex.InstalledWiringTargets(env.DataRoot, env.Config, cfgPath); err == nil {
			return true, nil
		}
		return probeHostFileUnwiredOrUnknown(cfgPath, func(raw []byte) bool {
			return strings.Contains(string(raw), codex.OwnedWiringBegin)
		})
	case HostPi:
		if _, err := pi.VerifyWiringDetailed(env.DataRoot, env.Config, cfgPath); err == nil {
			return true, nil
		}
		// Disabled Pi entry (`"enabled": false`) still counts as present!
		if _, err := pi.InspectMCPExposure(cfgPath); err == nil {
			return true, nil
		}
		return probeHostFileUnwiredOrUnknown(cfgPath, func(raw []byte) bool {
			return bytes.Contains(raw, []byte(`"evertrace"`))
		})
	case HostAgy:
		if _, err := agy.InstalledWiringTargets(env.DataRoot, env.Config, cfgPath); err == nil {
			return true, nil
		}
		if agy.HasServiceManagedWiring(env.DataRoot, env.Config, cfgPath) {
			return true, nil
		}
		pluginDir, err := agy.ManagedPluginDir(cfgPath)
		if err != nil {
			return false, err
		}
		exists, err := adapter.DirExistsNoSymlink(pluginDir)
		if err != nil {
			return false, err
		}
		if !exists {
			return false, nil
		}
		return probeHostFileUnwiredOrUnknown(cfgPath, func(raw []byte) bool {
			return bytes.Contains(raw, []byte(`"evertrace_memory"`))
		})
	default:
		return false, adapter.ErrInstallInvalidType
	}
}

// probeHostFileUnwiredOrUnknown checks whether cfgPath is cleanly absent or
// cleanly readable without EverTrace wiring. Permission errors, symlinks,
// unreadable parents, or suspected corrupt EverTrace entries return an error
// so selective uninstall preserves the shared systemd unit fail-closed.
func probeHostFileUnwiredOrUnknown(cfgPath string, looksManaged func([]byte) bool) (bool, error) {
	parent := filepath.Dir(cfgPath)
	parentExists, err := adapter.DirExistsNoSymlink(parent)
	if err != nil {
		return false, err
	}
	if !parentExists {
		return false, nil
	}
	var st unix.Stat_t
	if err := unix.Lstat(cfgPath, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, adapter.ErrInstallIO
	}
	f, err := adapter.OpenInstallFile(cfgPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	raw, exists := f.Original()
	if !exists {
		return false, nil
	}
	if looksManaged != nil && looksManaged(raw) {
		return true, nil
	}
	return false, nil
}

func hostHasRemovableWiring(target HostTarget, env *HostInstallEnv) bool {
	if used, err := hostUsesSharedService(target, env); err == nil && used {
		return true
	}
	cfgPath, err := target.ConfigPath(env.Homes)
	if err != nil {
		return false
	}
	switch target {
	case HostCodex:
		return codex.New().HasRemovableManagedWiring(env.DataRoot, env.Config, cfgPath)
	case HostAgy:
		return agy.HasRemovableManagedFiles(cfgPath)
	case HostPi:
		return pi.New().HasRemovableManagedWiring(env.DataRoot, env.Config, cfgPath)
	default:
		return false
	}
}

func prepareOfflineConfig(configPath string) (*config.EffectiveConfig, []byte, error) {
	fail := func() error {
		return &ManagedInstallError{Stage: "configuration", Cause: adapter.ErrInstallInvalidType}
	}
	var st unix.Stat_t
	err := unix.Lstat(configPath, &st)
	if err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size < 0 || st.Size > adapter.MaxInstallFileBytes {
			return nil, nil, fail()
		}
		raw, rErr := config.ReadConfinedFile(configPath, adapter.MaxInstallFileBytes)
		if rErr != nil {
			return nil, nil, fail()
		}
		eff, pErr := config.ParseTOML(string(raw))
		if pErr != nil {
			return nil, nil, fail()
		}
		return eff, raw, nil
	}
	if errors.Is(err, unix.ENOENT) {
		eff := config.DefaultEffectiveConfig()
		rendered, rErr := eff.ToTOML()
		if rErr != nil {
			return nil, nil, fail()
		}
		return eff, []byte(rendered), nil
	}
	return nil, nil, fail()
}

// EnsureRuntimeSnapshot verifies an existing ETRUN001 v4 runtime snapshot at
// `<dataRoot>/runtime/hook-runtime-v1.json` or atomically publishes an initial
// snapshot while holding SiblingWriterLock.
func EnsureRuntimeSnapshot(dataRoot string, eff *config.EffectiveConfig) error {
	snapshotPath := hostwire.SnapshotPath(dataRoot)
	var st unix.Stat_t
	err := unix.Lstat(snapshotPath, &st)
	if err == nil {
		if _, loadErr := hostwire.LoadRuntimeSnapshot(snapshotPath); loadErr != nil {
			return adapter.ErrInstallInvalidType
		}
		return nil
	}
	if !errors.Is(err, unix.ENOENT) {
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

	if err := unix.Lstat(snapshotPath, &st); err == nil {
		return adapter.ErrInstallInvalidType
	} else if !errors.Is(err, unix.ENOENT) {
		return adapter.ErrInstallIO
	}

	cfg := eff.Config()
	timeoutMs := cfg.Recovery.CaptureTimeout.Seconds() * 1000
	if timeoutMs == 0 {
		timeoutMs = 10_000
	}
	if timeoutMs > 120_000 {
		timeoutMs = 120_000
	}
	maxBundle := uint64(cfg.Recovery.MaxBundleMiB) << 20
	maxUntrackedTotal := uint64(cfg.Recovery.MaxUntrackedTotalMiB) << 20
	maxUntrackedFile := uint64(cfg.Recovery.MaxUntrackedFileMiB) << 20
	if maxUntrackedTotal > maxBundle {
		maxUntrackedTotal = maxBundle
	}
	// config.Validate explicitly allows max_untracked_file_mib > max_untracked_total_mib,
	// and a single file can never exceed the total untracked cap. Match
	// daemon.captureBudgetFromConfig clamping so valid configs stay installable.
	if maxUntrackedFile > maxUntrackedTotal {
		maxUntrackedFile = maxUntrackedTotal
	}
	snap, err := hostwire.ForDataDir(
		lock.DataDir(),
		1,
		hostwire.SpoolLimits{
			HighWatermarkBytes: 64 << 20,
			LowWatermarkBytes:  16 << 20,
			MaxMainFiles:       64,
			EmergencySlots:     4,
		},
		hostwire.RecoverySnapshotSettings{
			Gate:                   hostwire.RecoveryGateDisabled,
			PreflightTimeoutMs:     uint32(timeoutMs),
			EffectiveConfigHash:    eff.Hash(),
			ClassifierRevision:     hwcodex.RecoveryClassifierRevision,
			MaxBundleBytes:         maxBundle,
			MaxUntrackedFileBytes:  maxUntrackedFile,
			MaxUntrackedTotalBytes: maxUntrackedTotal,
			RecallCueGate:          hostwire.RecallCueGateDisabled,
		},
	)
	if err != nil {
		return adapter.ErrInstallInvalidType
	}
	if err := snap.Publish(snapshotPath); err != nil {
		return adapter.ErrInstallIO
	}
	return nil
}

func runInstall(
	ctx context.Context,
	cfgPath string,
	requestedHost *HostTarget,
	hostExecutable string,
	liveCanary bool,
	d *resolvedDeps,
) error {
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

	fmt.Fprintf(
		d.stdout,
		"install: host=%s hook=%s systemd_available=%t\n",
		target,
		target.hookInstallNote(),
		result.ServiceAvailable,
	)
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

	if !liveCanary {
		fmt.Fprintln(d.stdout, "host_canary=not_run: explicit --live-canary or evertrace --doctor --refresh-host required")
		return nil
	}

	explainHostCheck(d.stderr, target == HostAgy)
	socketPath := filepath.Join(envLayout.DataRoot, ipc.SocketRelPath)
	if _, err := daemonHealth(ctx, socketPath, d.buildVersion); err != nil {
		fmt.Fprintln(d.stdout, "host_canary=not_run: daemon unavailable; installation preserved")
		return nil
	}
	hostCfg, err := target.ConfigPath(envLayout.Homes)
	if err != nil {
		fmt.Fprintf(d.stdout, "host_canary=unavailable: %v; installation preserved\n", err)
		return nil
	}
	canary, err := daemonRunHostCanary(ctx, socketPath, d.buildVersion, hostExecutable, hostCfg)
	if err != nil {
		fmt.Fprintf(d.stdout, "host_canary=unavailable: %v; installation preserved\n", err)
		return nil
	}
	if canary.SimulatedLocalSmoke || target == HostAgy {
		fmt.Fprintf(
			d.stdout,
			"host_canary_simulated_local_smoke=%s; live Antigravity delivery requires a new session; independent capability gates unchanged\n",
			formatCanaryStatus(canary.Status),
		)
	} else {
		fmt.Fprintf(d.stdout, "host_canary=%s; independent capability gates unchanged\n", formatCanaryStatus(canary.Status))
	}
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
		target,
		outcome.Result.ServiceAvailable,
		outcome.ServicePreserved,
	)
	for _, unknown := range outcome.UnknownHosts {
		fmt.Fprintf(
			d.stdout,
			"warning: %s host wiring status unknown (%v); shared service preserved\n",
			unknown.Host,
			unknown.Cause,
		)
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
