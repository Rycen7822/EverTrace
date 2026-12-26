// Package codex implements the EverTrace Layer-2 host adapter for Codex,
// covering rollout session discovery, streaming record classification,
// session_index.jsonl and read-only state_5.sqlite enrichment, lossless
// surgical TOML install/uninstall via pelletier/go-toml/v2 unstable spans,
// host capability probing, trust readback, and finite-assets inventory.
package codex

import (
	"sync"

	"evertrace/internal/adapter"
	"evertrace/internal/sqliteutil"
)

const (
	// SourceFormat is the canonical Codex rollout JSONL source format tag.
	SourceFormat = "codex_rollout_jsonl_v1"

	// LayoutRevision is the canonical Codex sessions directory layout tag.
	LayoutRevision = "codex_session_jsonl_v1"

	// LocalManifestID is the default unobserved Codex adapter manifest ID.
	LocalManifestID = "codex_local_v1"

	// EligibleEventManifest is the eligible event manifest reference for Codex.
	EligibleEventManifest = "codex_host_events_v1"

	// MaxRecordBytes caps single-line header/record reads at 64 KiB.
	MaxRecordBytes = 64 * 1024

	// TailScanCapBytes caps live append newline probing at 16 MiB + 1.
	TailScanCapBytes int64 = 16*1024*1024 + 1

	maxCachedStatePools = 4
)

// Adapter implements adapter.HostAdapter for Codex. The zero value is ready to use.
type Adapter struct {
	mu        sync.Mutex
	poolOrder []string
	pools     map[string]*sqliteutil.PooledRO
}

var (
	_ adapter.HostAdapter           = (*Adapter)(nil)
	_ adapter.SessionAdapter        = (*Adapter)(nil)
	_ adapter.InstallAdapter        = (*Adapter)(nil)
	_ adapter.TrustInventoryAdapter = (*Adapter)(nil)
)

// New constructs a Codex HostAdapter.
func New() *Adapter {
	return &Adapter{}
}

// Close releases any cached read-only SQLite pools held for state_5.sqlite.
func (a *Adapter) Close() error {
	a.mu.Lock()
	pools := a.pools
	a.pools = nil
	a.poolOrder = nil
	a.mu.Unlock()

	var firstErr error
	for _, p := range pools {
		if err := p.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (a *Adapter) stateDBPool(dbPath string) (*sqliteutil.PooledRO, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pools == nil {
		a.pools = make(map[string]*sqliteutil.PooledRO, maxCachedStatePools)
	}
	if p, ok := a.pools[dbPath]; ok {
		return p, nil
	}
	p, err := sqliteutil.OpenPooledRO(dbPath, 4, stateDBBusyTimeoutMs)
	if err != nil {
		return nil, err
	}
	if len(a.poolOrder) >= maxCachedStatePools {
		evict := a.poolOrder[0]
		a.poolOrder = a.poolOrder[1:]
		if old := a.pools[evict]; old != nil {
			_ = old.Close()
		}
		delete(a.pools, evict)
	}
	a.pools[dbPath] = p
	a.poolOrder = append(a.poolOrder, dbPath)
	return p, nil
}

// Kind implements adapter.SessionAdapter / InstallAdapter / TrustInventoryAdapter / HookAdapter / RecoveryAdapter.
func (*Adapter) Kind() adapter.HostKind { return adapter.HostCodex }

// SourceFormat implements adapter.SessionAdapter.
func (*Adapter) SourceFormat() string { return SourceFormat }

// LayoutRevision implements adapter.SessionAdapter.
func (*Adapter) LayoutRevision() string { return LayoutRevision }

// AllowCorruptLineGaps implements adapter.SessionAdapter (Codex fails closed on corrupt lines).
func (*Adapter) AllowCorruptLineGaps() bool { return false }

// OversizedRecordCap implements adapter.SessionAdapter (Codex oversized scanning is uncapped).
func (*Adapter) OversizedRecordCap() int64 { return 0 }

// TailScanCap implements adapter.SessionAdapter.
func (*Adapter) TailScanCap() int64 { return TailScanCapBytes }

// ExtractEntryID implements adapter.SessionAdapter (Codex rollouts do not use Pi entry IDs).
func (*Adapter) ExtractEntryID([]byte) (string, bool) { return "", false }

// SanitizeForSurface implements adapter.SessionAdapter.
// Codex records require no host-specific stripping; oversized surfaces are dropped unchanged.
func (*Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	if maxBytes <= 0 || len(protected) == 0 || len(protected) > maxBytes {
		return nil, false
	}
	return protected, false
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
