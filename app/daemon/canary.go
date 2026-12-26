//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"sync"

	"evertrace/app/mcp"
	"evertrace/core/security"
	"evertrace/edge/ipc"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/agy"
	"evertrace/hosts/importer"
	"evertrace/hosts/repo"
)

type HostRegistry struct {
	dataDir    string
	configPath string
	lookupEnv  func(string) (string, bool)
	adapters   map[adapter.HostKind]adapter.HostAdapter

	mu    sync.RWMutex
	roots map[catalogRootKey]importer.CatalogRoot
}

type catalogRootKey struct {
	kind adapter.HostKind
	path string
}

func newHostRegistry(
	dataDir string,
	configPath string,
	lookupEnv func(string) (string, bool),
	adapters map[adapter.HostKind]adapter.HostAdapter,
) *HostRegistry {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	svc := &HostRegistry{
		dataDir:    dataDir,
		configPath: configPath,
		lookupEnv:  lookupEnv,
		adapters:   adapters,
		roots:      make(map[catalogRootKey]importer.CatalogRoot),
	}
	svc.BootstrapRegisteredHosts()
	return svc
}

func (h *HostRegistry) BootstrapRegisteredHosts() []ipc.RegisteredHostInfo {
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

func (h *HostRegistry) RegisterSessionRoot(kind adapter.HostKind, rootPath string) bool {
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

func (h *HostRegistry) CatalogRoots() []importer.CatalogRoot {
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

func (h *HostRegistry) RegisteredHosts() []ipc.RegisteredHostInfo {
	return h.BootstrapRegisteredHosts()
}

func (h *HostRegistry) BuildReadAuthority() *repo.ReadAuthority {
	homes := adapter.ResolveHostHomes(h.lookupEnv)
	return repo.NewCurrentConfigAuthority(homes.CodexHome, homes.PiAgentDir, homes.GeminiConfigDir)
}

func (h *HostRegistry) ObserveHostReportForHook(transcriptPath *string) *mcp.ObservedHostReport {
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

	report := &mcp.ObservedHostReport{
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
