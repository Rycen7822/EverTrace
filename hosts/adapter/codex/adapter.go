package codex

import (
	"sync"

	"evertrace/hosts/adapter"
	"evertrace/storage/sqlite"
)

const (
	SourceFormat = "codex_rollout_jsonl_v1"

	LayoutRevision = "codex_session_jsonl_v1"

	LocalManifestID = "codex_local_v1"

	EligibleEventManifest = "codex_host_events_v1"

	MaxRecordBytes = 64 * 1024

	TailScanCapBytes int64 = 16*1024*1024 + 1

	maxCachedStatePools = 4
)

type Adapter struct {
	mu    sync.Mutex
	pools *sqlite.MultiPool
}

var (
	_ adapter.HostAdapter           = (*Adapter)(nil)
	_ adapter.SessionAdapter        = (*Adapter)(nil)
	_ adapter.InstallAdapter        = (*Adapter)(nil)
	_ adapter.TrustInventoryAdapter = (*Adapter)(nil)
)

func New() *Adapter {
	return &Adapter{
		pools: sqlite.NewMultiPool(maxCachedStatePools, stateDBBusyTimeoutMs),
	}
}

func (a *Adapter) Close() error {
	a.mu.Lock()
	pools := a.pools
	a.pools = nil
	a.mu.Unlock()
	if pools == nil {
		return nil
	}
	return pools.Close()
}

func (a *Adapter) stateDBPool(dbPath string) (*sqlite.PooledRO, error) {
	a.mu.Lock()
	if a.pools == nil {
		a.pools = sqlite.NewMultiPool(maxCachedStatePools, stateDBBusyTimeoutMs)
	}
	pools := a.pools
	a.mu.Unlock()
	return pools.Get(dbPath)
}

func (*Adapter) Kind() adapter.HostKind { return adapter.HostCodex }

func (*Adapter) SourceFormat() string { return SourceFormat }

func (*Adapter) LayoutRevision() string { return LayoutRevision }

func (*Adapter) AllowCorruptLineGaps() bool { return false }

func (*Adapter) OversizedRecordCap() int64 { return 0 }

func (*Adapter) TailScanCap() int64 { return TailScanCapBytes }

func (*Adapter) ExtractEntryID([]byte) (string, bool) { return "", false }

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
