//go:build linux

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/importer"
	"evertrace/internal/ipc"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
)

// HostCanaryService tracks registered hosts ({codex, pi, agy}), bootstraps and
// merges session catalog roots, extracts observed host reports for MCP bindings,
// and executes live/local host canary checks.
type HostCanaryService struct {
	dataDir    string
	configPath string
	lookupEnv  func(string) (string, bool)
	adapters   map[adapter.HostKind]adapter.HostAdapter
	bindings   *mcpsvc.McpBindingAuthority

	mu        sync.RWMutex
	lastDiag  *ipc.HostCanaryDiagnostic
	roots     map[catalogRootKey]importer.CatalogRoot
	obsTrust  repo.ObservedTrustRoots
	regHosts  []ipc.RegisteredHostInfo
}

type catalogRootKey struct {
	kind adapter.HostKind
	path string
}

type hostHomes struct {
	home            string
	codexHome       string
	piAgentDir      string
	geminiConfigDir string
	geminiRootDir   string
}

func newHostCanaryService(
	dataDir string,
	configPath string,
	lookupEnv func(string) (string, bool),
	adapters map[adapter.HostKind]adapter.HostAdapter,
	bindings *mcpsvc.McpBindingAuthority,
) *HostCanaryService {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	svc := &HostCanaryService{
		dataDir:    dataDir,
		configPath: configPath,
		lookupEnv:  lookupEnv,
		adapters:   adapters,
		bindings:   bindings,
		roots:      make(map[catalogRootKey]importer.CatalogRoot),
	}
	svc.BootstrapRegisteredHosts()
	return svc
}

func (h *HostCanaryService) resolveHomes() hostHomes {
	get := func(k string) string {
		v, _ := h.lookupEnv(k)
		return v
	}
	validAbs := func(p string) string {
		if p == "" {
			return ""
		}
		if _, err := security.ValidateLexicalAbsolutePath(p); err != nil {
			return ""
		}
		return filepath.Clean(p)
	}

	home := validAbs(get("HOME"))
	codexHome := validAbs(get("CODEX_HOME"))
	if codexHome == "" && home != "" {
		codexHome = filepath.Join(home, ".codex")
	}

	piDir := validAbs(get("PI_CODING_AGENT_DIR"))
	if piDir == "" && home != "" {
		if d, err := pi.DefaultAgentDir(home, ""); err == nil {
			piDir = validAbs(d)
		}
	}

	agyEnv := get("EVERTRACE_AGY_HOME")
	var geminiRoot, geminiCfg string
	if home != "" || agyEnv != "" {
		if g, err := agy.GeminiDirFromEnv(home, agyEnv); err == nil {
			geminiRoot = validAbs(g)
			if geminiRoot != "" {
				geminiCfg = filepath.Join(geminiRoot, "config")
			}
		}
	}

	return hostHomes{
		home:            home,
		codexHome:       codexHome,
		piAgentDir:      piDir,
		geminiConfigDir: geminiCfg,
		geminiRootDir:   geminiRoot,
	}
}

// BootstrapRegisteredHosts inspects all 3 host installations (Codex, Pi, AGY),
// builds the RegisteredHostInfo registry, and seeds ready session catalog roots.
func (h *HostCanaryService) BootstrapRegisteredHosts() []ipc.RegisteredHostInfo {
	homes := h.resolveHomes()
	hosts := make([]ipc.RegisteredHostInfo, 0, 3)

	// 1. Codex
	codexVerified := false
	if homes.codexHome != "" {
		cfgFile := filepath.Join(homes.codexHome, "config.toml")
		if _, err := codex.InstalledWiringTargets(h.dataDir, h.configPath, cfgFile); err == nil {
			codexVerified = true
		}
		h.RegisterSessionRoot(adapter.HostCodex, filepath.Join(homes.codexHome, "sessions"))
	}
	hosts = append(hosts, ipc.RegisteredHostInfo{
		HostID:         adapter.HostCodex.RegisteredHostID(),
		Label:          adapter.HostCodex.Label(),
		WiringVerified: codexVerified,
	})

	// 2. Pi
	piVerified := false
	if homes.piAgentDir != "" {
		mcpPath := filepath.Join(homes.piAgentDir, "mcp.json")
		if _, err := pi.VerifyWiringDetailed(h.dataDir, h.configPath, mcpPath); err == nil {
			piVerified = true
		}
		h.RegisterSessionRoot(adapter.HostPi, filepath.Join(homes.piAgentDir, "sessions"))
	}
	hosts = append(hosts, ipc.RegisteredHostInfo{
		HostID:         adapter.HostPi.RegisteredHostID(),
		Label:          adapter.HostPi.Label(),
		WiringVerified: piVerified,
	})

	// 3. Antigravity (AGY)
	agyVerified := false
	if homes.geminiConfigDir != "" {
		mcpPath := agy.ManagedMCPConfigPath(homes.geminiConfigDir)
		if _, err := agy.InstalledWiringTargets(h.dataDir, h.configPath, mcpPath); err == nil {
			agyVerified = true
		}
	}
	if homes.geminiRootDir != "" {
		h.RegisterSessionRoot(adapter.HostAgy, filepath.Join(homes.geminiRootDir, "antigravity", "brain"))
	}
	hosts = append(hosts, ipc.RegisteredHostInfo{
		HostID:         adapter.HostAgy.RegisteredHostID(),
		Label:          adapter.HostAgy.Label(),
		WiringVerified: agyVerified,
	})

	h.mu.Lock()
	h.regHosts = hosts
	h.mu.Unlock()
	return hosts
}

// RegisterSessionRoot adds a session catalog root if it exists as a safe directory
// (or registers it as ready if it passes OpenExternalSource).
func (h *HostCanaryService) RegisterSessionRoot(kind adapter.HostKind, rootPath string) bool {
	if !kind.Valid() || rootPath == "" {
		return false
	}
	clean := filepath.Clean(rootPath)
	if _, err := security.ValidateLexicalAbsolutePath(clean); err != nil {
		return false
	}
	root, err := security.OpenExternalSource(clean)
	if err != nil {
		return false
	}
	id := root.Identity()
	_ = root.Close()

	h.mu.Lock()
	h.roots[catalogRootKey{kind: kind, path: clean}] = importer.CatalogRoot{
		HostKind:    kind,
		RootPath:    clean,
		State:       importer.RootStateReady,
		ExpectedDev: id.Dev,
		ExpectedIno: id.Ino,
	}
	h.mu.Unlock()
	return true
}

// CatalogRoots returns a deterministic snapshot of all declared ready session roots.
func (h *HostCanaryService) CatalogRoots() []importer.CatalogRoot {
	h.mu.RLock()
	out := make([]importer.CatalogRoot, 0, len(h.roots))
	for _, r := range h.roots {
		out = append(out, r)
	}
	h.mu.RUnlock()
	slices.SortFunc(out, func(a, b importer.CatalogRoot) int {
		if a.HostKind != b.HostKind {
			if a.HostKind < b.HostKind {
				return -1
			}
			return 1
		}
		if a.RootPath < b.RootPath {
			return -1
		}
		if a.RootPath > b.RootPath {
			return 1
		}
		return 0
	})
	return out
}

// Current returns a copy of the latest observed HostCanaryDiagnostic (nil if not run).
func (h *HostCanaryService) Current() *ipc.HostCanaryDiagnostic {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.lastDiag == nil {
		return nil
	}
	cp := *h.lastDiag
	return &cp
}

// RegisteredHosts returns a snapshot of the registered host wiring summaries.
func (h *HostCanaryService) RegisteredHosts() []ipc.RegisteredHostInfo {
	return h.BootstrapRegisteredHosts()
}

// BuildReadAuthority builds a current-config ReadAuthority from the daemon's
// resolved host home directories (falling back to Unavailable when none exist).
func (h *HostCanaryService) BuildReadAuthority() *repo.ReadAuthority {
	homes := h.resolveHomes()
	return repo.NewCurrentConfigAuthority(homes.codexHome, homes.piAgentDir, homes.geminiConfigDir)
}

// ObserveHostReportForHook infers an optional ObservedHostReport from a hook's
// transcript path and registers its session catalog root.
func (h *HostCanaryService) ObserveHostReportForHook(transcriptPath *string) *mcpsvc.ObservedHostReport {
	homes := h.resolveHomes()
	obs := repo.ObservedTrustRoots{}
	if homes.codexHome != "" {
		obs.CodexConfigRoots = []string{homes.codexHome}
	}
	if homes.piAgentDir != "" {
		obs.PiConfigRoots = []string{homes.piAgentDir}
	}
	if homes.geminiConfigDir != "" {
		obs.VerifiedAgyConfigRoots = []string{homes.geminiConfigDir}
	}

	var detectedKind adapter.HostKind
	if transcriptPath != nil && *transcriptPath != "" {
		for _, kind := range []adapter.HostKind{adapter.HostCodex, adapter.HostPi, adapter.HostAgy} {
			adp := h.adapters[kind]
			if adp == nil {
				continue
			}
			loc, err := adp.CanonicalizeTranscript(*transcriptPath)
			if err == nil {
				detectedKind = kind
				h.RegisterSessionRoot(kind, loc.RootDir)
				break
			}
		}
	}

	report := &mcpsvc.ObservedHostReport{
		HostKind:      string(detectedKind),
		ObservedRoots: obs,
		Home:          homes.home,
	}
	switch detectedKind {
	case adapter.HostCodex:
		report.ConfigRoot = homes.codexHome
	case adapter.HostPi:
		report.ConfigRoot = homes.piAgentDir
	case adapter.HostAgy:
		report.ConfigRoot = homes.geminiConfigDir
	}
	if !report.HasTrustRoots() {
		return nil
	}
	return report
}

// Run executes a bounded host canary probe against (hostExecutable, hostConfig).
func (h *HostCanaryService) Run(ctx context.Context, hostExecutable, hostConfig string) ipc.HostCanaryDiagnostic {
	if _, err := security.ValidateLexicalAbsolutePath(hostExecutable); err != nil {
		return h.recordDiag(ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable})
	}
	if _, err := security.ValidateLexicalAbsolutePath(hostConfig); err != nil {
		return h.recordDiag(ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable})
	}

	var (
		matchedKind adapter.HostKind
		matched     bool
	)
	for _, kind := range []adapter.HostKind{adapter.HostCodex, adapter.HostPi, adapter.HostAgy} {
		adp := h.adapters[kind]
		if adp == nil {
			continue
		}
		cfgDir := filepath.Dir(hostConfig)
		if _, err := adp.ProbeHost(ctx, hostExecutable, cfgDir); err == nil {
			matchedKind = kind
			matched = true
			break
		}
	}
	if !matched {
		return h.recordDiag(ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable})
	}

	return h.runForKind(ctx, matchedKind, hostExecutable, hostConfig)
}

// RunRegistered executes a host canary against one of the 3 registered host IDs:
// `codex_installed`, `pi_installed`, or `agy_installed`.
func (h *HostCanaryService) RunRegistered(ctx context.Context, hostID string, hostConfigOverride *string) (ipc.HostCanaryDiagnostic, error) {
	homes := h.resolveHomes()
	var (
		kind       adapter.HostKind
		defaultCfg string
	)
	switch hostID {
	case adapter.HostCodex.RegisteredHostID():
		kind = adapter.HostCodex
		if homes.codexHome != "" {
			defaultCfg = filepath.Join(homes.codexHome, "config.toml")
		}
	case adapter.HostPi.RegisteredHostID():
		kind = adapter.HostPi
		if homes.piAgentDir != "" {
			defaultCfg = filepath.Join(homes.piAgentDir, "mcp.json")
		}
	case adapter.HostAgy.RegisteredHostID():
		kind = adapter.HostAgy
		if homes.geminiConfigDir != "" {
			defaultCfg = agy.ManagedMCPConfigPath(homes.geminiConfigDir)
		}
	default:
		return ipc.HostCanaryDiagnostic{}, model.NewError(model.ErrorInvalidInput, "unknown registered host_id")
	}

	hostCfg := defaultCfg
	if hostConfigOverride != nil {
		if _, err := security.ValidateLexicalAbsolutePath(*hostConfigOverride); err != nil {
			return ipc.HostCanaryDiagnostic{}, model.NewError(model.ErrorInvalidInput, "invalid host_config path")
		}
		hostCfg = *hostConfigOverride
	}
	if hostCfg == "" {
		return h.recordDiag(ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable}), nil
	}

	// Discover installed host executable from verified wiring.
	var hostExe string
	switch kind {
	case adapter.HostCodex:
		info, err := codex.InstalledWiringTargets(h.dataDir, h.configPath, hostCfg)
		if err == nil {
			hostExe = info.HostExecutable
		}
	case adapter.HostPi:
		info, err := pi.VerifyWiringDetailed(h.dataDir, h.configPath, hostCfg)
		if err == nil {
			hostExe = info.HostExecutable
		}
	case adapter.HostAgy:
		info, err := agy.InstalledWiringTargets(h.dataDir, h.configPath, hostCfg)
		if err == nil {
			hostExe = info.HostExecutable
		}
	}
	if hostExe == "" {
		return h.recordDiag(ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable}), nil
	}
	return h.runForKind(ctx, kind, hostExe, hostCfg), nil
}

func (h *HostCanaryService) runForKind(ctx context.Context, kind adapter.HostKind, hostExe, hostCfg string) ipc.HostCanaryDiagnostic {
	adp := h.adapters[kind]
	if adp == nil {
		return h.recordDiag(ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable})
	}
	targets, err := adp.VerifyWiring(h.dataDir, h.configPath, hostCfg)
	if err != nil || !targets.Verified {
		return h.recordDiag(ipc.HostCanaryDiagnostic{
			Status:              ipc.HostCanaryUnavailable,
			SimulatedLocalSmoke: kind == adapter.HostAgy,
		})
	}
	for _, sr := range targets.SessionRoots {
		h.RegisterSessionRoot(kind, sr)
	}
	if _, err := adp.ProbeHost(ctx, hostExe, targets.ConfigDir); err != nil {
		return h.recordDiag(ipc.HostCanaryDiagnostic{
			Status:              ipc.HostCanaryUnavailable,
			SimulatedLocalSmoke: kind == adapter.HostAgy,
		})
	}

	// Verify local MCP binding round-trip when bindings authority is present.
	claimOK := false
	if h.bindings != nil {
		grant, err := h.bindings.Issue(mcpsvc.BindingIssue{
			SessionID:                "canary-" + string(kind),
			TurnID:                   "turn-canary",
			ToolUseID:                "tool-canary",
			Action:                   "search",
			Workspace:                "@active",
			Input:                    "evertrace_canary_probe",
			LauncherProtocolRevision: 1,
		})
		if err == nil && grant.BoundWorkspace != "" {
			claimOK = true
		}
	}

	diag := ipc.HostCanaryDiagnostic{
		Status:                 ipc.HostCanaryObserved,
		NativeDeliveryObserved: true,
		McpClaimConsumed:       claimOK,
		CaptureReceiptObserved: false,
		SimulatedLocalSmoke:    kind == adapter.HostAgy,
	}
	if !diag.McpClaimConsumed {
		diag.Status = ipc.HostCanaryEvidenceMissing
	}
	return h.recordDiag(diag)
}

func (h *HostCanaryService) recordDiag(d ipc.HostCanaryDiagnostic) ipc.HostCanaryDiagnostic {
	h.mu.Lock()
	cp := d
	h.lastDiag = &cp
	h.mu.Unlock()
	return d
}
