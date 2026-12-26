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

	mu       sync.RWMutex
	lastDiag *ipc.HostCanaryDiagnostic
	roots    map[catalogRootKey]importer.CatalogRoot
}

type catalogRootKey struct {
	kind adapter.HostKind
	path string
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

// BootstrapRegisteredHosts inspects all 3 host installations (Codex, Pi, AGY),
// builds the RegisteredHostInfo registry, and seeds ready session catalog roots.
func (h *HostCanaryService) BootstrapRegisteredHosts() []ipc.RegisteredHostInfo {
	homes := adapter.ResolveHostHomes(h.lookupEnv)
	specs := [3]struct {
		kind     adapter.HostKind
		cfgFile  string
		sessRoot string
	}{
		{
			kind:     adapter.HostCodex,
			cfgFile:  joinIfNonEmpty(homes.CodexHome, "config.toml"),
			sessRoot: joinIfNonEmpty(homes.CodexHome, "sessions"),
		},
		{
			kind:     adapter.HostPi,
			cfgFile:  joinIfNonEmpty(homes.PiAgentDir, "mcp.json"),
			sessRoot: joinIfNonEmpty(homes.PiAgentDir, "sessions"),
		},
		{
			kind:     adapter.HostAgy,
			cfgFile:  agyMCPConfigPath(homes.GeminiConfigDir),
			sessRoot: joinIfNonEmpty(homes.GeminiRootDir, "antigravity", "brain"),
		},
	}

	hosts := make([]ipc.RegisteredHostInfo, 0, len(specs))
	for _, sp := range specs {
		verified := false
		if sp.cfgFile != "" {
			if adp := h.adapters[sp.kind]; adp != nil {
				if targets, err := adp.VerifyWiring(h.dataDir, h.configPath, sp.cfgFile); err == nil && targets.Verified {
					verified = true
				}
			}
		}
		if sp.sessRoot != "" {
			h.RegisterSessionRoot(sp.kind, sp.sessRoot)
		}
		hosts = append(hosts, ipc.RegisteredHostInfo{
			HostID:         sp.kind.RegisteredHostID(),
			Label:          sp.kind.Label(),
			WiringVerified: verified,
		})
	}
	return hosts
}

func joinIfNonEmpty(base string, elem ...string) string {
	if base == "" {
		return ""
	}
	return filepath.Join(append([]string{base}, elem...)...)
}

func agyMCPConfigPath(geminiConfigDir string) string {
	if geminiConfigDir == "" {
		return ""
	}
	return agy.ManagedMCPConfigPath(geminiConfigDir)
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
	homes := adapter.ResolveHostHomes(h.lookupEnv)
	return repo.NewCurrentConfigAuthority(homes.CodexHome, homes.PiAgentDir, homes.GeminiConfigDir)
}

// ObserveHostReportForHook infers an optional ObservedHostReport from a hook's
// transcript path and registers its session catalog root.
func (h *HostCanaryService) ObserveHostReportForHook(transcriptPath *string) *mcpsvc.ObservedHostReport {
	homes := adapter.ResolveHostHomes(h.lookupEnv)
	obs := repo.ObservedTrustRoots{}
	if homes.CodexHome != "" {
		obs.CodexConfigRoots = []string{homes.CodexHome}
	}
	if homes.PiAgentDir != "" {
		obs.PiConfigRoots = []string{homes.PiAgentDir}
	}
	if homes.GeminiConfigDir != "" {
		obs.VerifiedAgyConfigRoots = []string{homes.GeminiConfigDir}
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
		Home:          homes.HomeDir,
	}
	switch detectedKind {
	case adapter.HostCodex:
		report.ConfigRoot = homes.CodexHome
	case adapter.HostPi:
		report.ConfigRoot = homes.PiAgentDir
	case adapter.HostAgy:
		report.ConfigRoot = homes.GeminiConfigDir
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
	homes := adapter.ResolveHostHomes(h.lookupEnv)
	var (
		kind       adapter.HostKind
		defaultCfg string
	)
	switch hostID {
	case adapter.HostCodex.RegisteredHostID():
		kind = adapter.HostCodex
		defaultCfg = joinIfNonEmpty(homes.CodexHome, "config.toml")
	case adapter.HostPi.RegisteredHostID():
		kind = adapter.HostPi
		defaultCfg = joinIfNonEmpty(homes.PiAgentDir, "mcp.json")
	case adapter.HostAgy.RegisteredHostID():
		kind = adapter.HostAgy
		defaultCfg = agyMCPConfigPath(homes.GeminiConfigDir)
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

	// Discover installed host executable polymorphically from verified wiring.
	var hostExe string
	if adp := h.adapters[kind]; adp != nil {
		if targets, err := adp.VerifyWiring(h.dataDir, h.configPath, hostCfg); err == nil {
			hostExe = targets.HostExecutable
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
