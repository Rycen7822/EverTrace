package repo

import (
	"context"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
)

const (
	maxTrustCacheEntries     = 16
	maxConfinedTrustFileSize = 256 * 1024
)

func allowsWorkspacePolicyWithHome(cfg *config.SessionImportConfig, workspace, home string) bool {
	if cfg == nil {
		return true
	}
	if workspace == "" {
		return cfg.AllowsOptionalWorkspacePathWithHome(nil, home)
	}
	return cfg.AllowsWorkspacePathWithHome(workspace, home)
}

func CombineTrust(left, right model.TrustEvidence) model.TrustEvidence {
	canonPath := left.CanonicalRepositoryPath
	if canonPath == "" {
		canonPath = right.CanonicalRepositoryPath
	}
	for _, priority := range []model.TrustState{model.TrustUntrusted, model.TrustTrusted} {
		if left.State == priority || right.State == priority {
			var refs []string
			if left.State == priority {
				refs = append(refs, left.EvidenceRefs...)
			}
			if right.State == priority {
				refs = append(refs, right.EvidenceRefs...)
			}
			return model.TrustEvidence{
				State:                   priority,
				CanonicalRepositoryPath: canonPath,
				EvidenceRefs:            refs,
			}
		}
	}
	refs := make([]string, 0, len(left.EvidenceRefs)+len(right.EvidenceRefs))
	refs = append(refs, left.EvidenceRefs...)
	refs = append(refs, right.EvidenceRefs...)
	return model.TrustEvidence{
		State:                   model.TrustUnknown,
		CanonicalRepositoryPath: canonPath,
		EvidenceRefs:            refs,
	}
}

func unknownTrustEvidence() model.TrustEvidence {
	return model.TrustEvidence{State: model.TrustUnknown}
}

type trustFileCacheKey struct {
	root string
	name string
}

type trustFileStamp struct {
	rootDev  uint64
	rootIno  uint64
	rootMode uint32
	file     security.FileIdentity
}

type cachedTrustFile struct {
	stamp    trustFileStamp
	bytes    []byte
	identity security.FileIdentity
}

var trustCache struct {
	mu      sync.Mutex
	entries map[trustFileCacheKey]cachedTrustFile
}

func ResetTrustCaches() {
	trustCache.mu.Lock()
	clear(trustCache.entries)
	trustCache.mu.Unlock()
}

func evictTrustCache(key trustFileCacheKey) {
	trustCache.mu.Lock()
	delete(trustCache.entries, key)
	trustCache.mu.Unlock()
}

func ancestorsAreRealDirs(path string, allowMissing bool) bool {
	ok, err := adapter.AncestorsAreRealDirs(path, allowMissing)
	return err == nil && ok
}

func readCachedOwnedTrustFile(ctx context.Context, adapterRoot, fileName string) ([]byte, security.FileIdentity, bool) {
	if ctx != nil && ctx.Err() != nil {
		return nil, security.FileIdentity{}, false
	}
	normDir, ok := wire.NormalizeLexicalAbsolute(adapterRoot)
	key := trustFileCacheKey{root: normDir, name: fileName}
	if !ok || !ancestorsAreRealDirs(normDir, false) {
		evictTrustCache(key)
		return nil, security.FileIdentity{}, false
	}
	var rootSt, fileSt unix.Stat_t
	euid := uint32(os.Geteuid())
	if security.LstatNoEINTR(normDir, &rootSt) != nil ||
		!isSafeOwnedStat(&rootSt, unix.S_IFDIR, euid) ||
		security.LstatNoEINTR(filepath.Join(normDir, fileName), &fileSt) != nil ||
		!isSafeOwnedStat(&fileSt, unix.S_IFREG, euid) {
		evictTrustCache(key)
		return nil, security.FileIdentity{}, false
	}

	stamp := trustFileStamp{
		rootDev:  rootSt.Dev,
		rootIno:  rootSt.Ino,
		rootMode: rootSt.Mode,
		file:     security.FileIdentityFromStat(&fileSt),
	}
	trustCache.mu.Lock()
	if hit, found := trustCache.entries[key]; found && hit.stamp == stamp {
		trustCache.mu.Unlock()
		return hit.bytes, hit.identity, true
	}
	trustCache.mu.Unlock()

	data, id, exists, err := ReadSafeOptionalOwnedFile(normDir, fileName, maxConfinedTrustFileSize)
	if err != nil || !exists {
		evictTrustCache(key)
		return nil, security.FileIdentity{}, false
	}
	stamp.file = id
	trustCache.mu.Lock()
	if trustCache.entries == nil {
		trustCache.entries = make(map[trustFileCacheKey]cachedTrustFile, maxTrustCacheEntries)
	}
	if _, exists := trustCache.entries[key]; !exists && len(trustCache.entries) >= maxTrustCacheEntries {
		clear(trustCache.entries)
	}
	trustCache.entries[key] = cachedTrustFile{stamp: stamp, bytes: data, identity: id}
	trustCache.mu.Unlock()
	return data, id, true
}
