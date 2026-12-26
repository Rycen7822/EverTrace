package ops

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/hosts/repo"
	"evertrace/memory/search"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	opsAlgorithmRevision uint32 = 1
	opsMaxWireRefBytes          = 512
	opsMaxPageLimit             = 64

	opsJobKindPhysicalNormalization = "physical_normalization"
	opsJobKindBackupCreate          = "quiesced_backup_create_v1"
	opsJobKindBackupVerify          = "quiesced_backup_verify_v1"
	opsJobKindBackupAlgorithm       = "quiesced_backup_v1"
	opsJobKindCollectGarbage        = "two_pass_gc_v1"
	opsJobKindCompact               = "store_compact_v1"
)

// ExportCASReader is a deprecated zero-implementation compatibility interface kept
// only until app/web drops its unused casReader field.
type ExportCASReader interface {
	ReadProtectedSource(ctx context.Context, rec store.SourceRecord, maxBytes uint64) ([]byte, error)
}

type Options struct {
	Config           *config.EffectiveConfig
	ConfigManager    *config.Manager
	RuntimeSnapshot  *wire.RuntimeSnapshot
	ReadAuthority    *repo.ReadAuthority
	SchedulerPaused  bool
	RegisteredHosts  []ipc.RegisteredHostInfo
	RerankFunc       RerankFunc
	CASReader        ExportCASReader // Deprecated: unused; kept for app/web/server.go compat.
	VitalitySyncHook func(store.MemoryVitality)
	Clock            func() time.Time
}

type Service struct {
	store *store.Store
	clock func() time.Time

	mu               sync.RWMutex
	cfg              *config.EffectiveConfig
	cfgMgr           *config.Manager
	runtimeSnapshot  *wire.RuntimeSnapshot
	authority        *repo.ReadAuthority
	schedulerPaused  bool
	registeredHosts  []ipc.RegisteredHostInfo
	retriever        *search.HumanRetriever
	rerankFunc       RerankFunc
	vitalitySyncHook func(store.MemoryVitality)
}

func NewService(st *store.Store, opts Options) (*Service, error) {
	if st == nil {
		return nil, model.NewError(model.ErrorInvalidInput, "store is required")
	}
	cfg := opts.Config
	if cfg == nil && opts.ConfigManager != nil {
		cfg = opts.ConfigManager.Admit()
	}
	if cfg == nil {
		cfg = config.DefaultEffectiveConfig()
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	var hosts []ipc.RegisteredHostInfo
	if len(opts.RegisteredHosts) > 0 {
		hosts = append([]ipc.RegisteredHostInfo(nil), opts.RegisteredHosts...)
	}
	svc := &Service{
		store:            st,
		clock:            clk,
		cfg:              cfg,
		cfgMgr:           opts.ConfigManager,
		runtimeSnapshot:  opts.RuntimeSnapshot,
		authority:        opts.ReadAuthority,
		schedulerPaused:  opts.SchedulerPaused,
		registeredHosts:  hosts,
		rerankFunc:       opts.RerankFunc,
		vitalitySyncHook: opts.VitalitySyncHook,
	}
	svc.retriever = NewHybridSearchBackend(st, HybridSearchBackendOptions{
		ConfigProvider: func() config.Config { return svc.activeConfig().Config() },
		Clock:          clk,
	})
	return svc, nil
}

func (s *Service) SetConfig(cfg *config.EffectiveConfig) {
	if cfg == nil {
		return
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Service) SetRuntimeSnapshot(snap *wire.RuntimeSnapshot) {
	s.mu.Lock()
	s.runtimeSnapshot = snap
	s.mu.Unlock()
}

func (s *Service) SetSchedulerPaused(paused bool) {
	s.mu.Lock()
	s.schedulerPaused = paused
	s.mu.Unlock()
}

func (s *Service) SetRegisteredHosts(hosts []ipc.RegisteredHostInfo) {
	s.mu.Lock()
	s.registeredHosts = append([]ipc.RegisteredHostInfo(nil), hosts...)
	s.mu.Unlock()
}

func (s *Service) SetReadAuthority(auth *repo.ReadAuthority) {
	s.mu.Lock()
	s.authority = auth
	s.mu.Unlock()
}

func (s *Service) SetSearchBackend(retriever *search.HumanRetriever) {
	s.mu.Lock()
	s.retriever = retriever
	s.mu.Unlock()
}

// SetVitalitySyncHook wires an optional post-commit callback invoked after
// WakeMemory commits a memory_vitality row (never called inside WriteTx).
func (s *Service) SetVitalitySyncHook(fn func(store.MemoryVitality)) {
	s.mu.Lock()
	s.vitalitySyncHook = fn
	s.mu.Unlock()
}

func (s *Service) notifyVitalitySync(v store.MemoryVitality) {
	s.mu.RLock()
	fn := s.vitalitySyncHook
	s.mu.RUnlock()
	if fn != nil {
		fn(v)
	}
}

func (s *Service) ConfigStatus() (activeHash string, pendingHash *string, restartRequired bool) {
	s.mu.RLock()
	mgr := s.cfgMgr
	cfg := s.cfg
	s.mu.RUnlock()

	if mgr != nil {
		active, pending := mgr.Status()
		activeHash = hex.EncodeToString(active[:])
		if pending != nil {
			p := hex.EncodeToString(pending[:])
			pendingHash = &p
			restartRequired = true
		}
		return activeHash, pendingHash, restartRequired
	}
	if cfg != nil {
		return cfg.HashHex(), nil, false
	}
	return config.DefaultEffectiveConfig().HashHex(), nil, false
}

func (s *Service) activeConfig() *config.EffectiveConfig {
	s.mu.RLock()
	mgr := s.cfgMgr
	cfg := s.cfg
	s.mu.RUnlock()
	if mgr != nil {
		if admitted := mgr.Admit(); admitted != nil {
			return admitted
		}
	}
	if cfg != nil {
		return cfg
	}
	return config.DefaultEffectiveConfig()
}

func (s *Service) activeConfigHashBytes() [32]byte {
	return s.activeConfig().Hash()
}

func (s *Service) snapshotRuntime() *wire.RuntimeSnapshot {
	s.mu.RLock()
	snap := s.runtimeSnapshot
	s.mu.RUnlock()
	return snap
}

func (s *Service) isSchedulerPaused() bool {
	s.mu.RLock()
	paused := s.schedulerPaused
	s.mu.RUnlock()
	return paused
}

func (s *Service) snapshotRegisteredHosts() []ipc.RegisteredHostInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.registeredHosts) == 0 {
		return []ipc.RegisteredHostInfo{}
	}
	return append([]ipc.RegisteredHostInfo(nil), s.registeredHosts...)
}

func (s *Service) effectiveAuthority() *repo.ReadAuthority {
	s.mu.RLock()
	auth := s.authority
	s.mu.RUnlock()
	if auth == nil {
		return nil
	}
	cfg := s.activeConfig().Config()
	return auth.WithConfigPolicy(&cfg.SessionImport)
}

func (s *Service) opsNowUS() int64 {
	return s.clock().UnixMicro()
}

func (s *Service) ReadState(ctx context.Context) (*ipc.ObjectReadState, error) {
	var meta *store.StoreMeta
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		meta, err = rx.GetStoreMeta()
		return err
	}); err != nil {
		return nil, opsMapStoreErr(err)
	}
	id, err := s.readDataIdentity(meta)
	if err != nil {
		return nil, err
	}
	activeHash, _, _ := s.ConfigStatus()
	return &ipc.ObjectReadState{
		Frontier:            opsUint64(meta.SeqCounter),
		DataIdentity:        id,
		EffectiveConfigHash: activeHash,
	}, nil
}

func (s *Service) readDataIdentity(meta *store.StoreMeta) (ipc.ReadDataIdentity, error) {
	var st unix.Stat_t
	if err := unix.Lstat(s.store.DBPath(), &st); err != nil {
		return ipc.ReadDataIdentity{}, model.NewError(model.ErrorInternal, "failed to stat store database")
	}
	inc := uint64(1)
	if meta != nil {
		inc = 1 + opsUint64(meta.ObjectDeletionGeneration) + opsUint64(meta.ScopePurgeGeneration)
	}
	return ipc.ReadDataIdentity{
		DatabaseDevice: st.Dev,
		DatabaseInode:  st.Ino,
		Incarnation:    inc,
	}, nil
}

func (s *Service) assessBlockedRepositories(ctx context.Context, repoIDs []model.RepositoryID) (map[model.RepositoryID]struct{}, error) {
	blocked := make(map[model.RepositoryID]struct{})
	if len(repoIDs) == 0 {
		return blocked, nil
	}
	adapter := &opsStoreGateAdapter{store: s.store, clock: s.clock}
	if auth := s.effectiveAuthority(); auth != nil {
		b, toRevoke, err := repo.AssessRepositoryReads(ctx, adapter, repoIDs, auth, nil)
		if err != nil {
			return nil, opsMapStoreErr(err)
		}
		if len(toRevoke) > 0 {
			if _, revErr := repo.RecordTrustRevocations(ctx, adapter, toRevoke, s.opsNowUS()); revErr != nil {
				return nil, opsMapStoreErr(revErr)
			}
		}
		return b, nil
	}
	rawIDs := make([]string, len(repoIDs))
	for i, id := range repoIDs {
		rawIDs[i] = id.String()
	}
	pol := s.activeConfig().Config().SessionImport
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		states, err := store.GetRepositoryGateStates(rx, rawIDs)
		if err != nil {
			return err
		}
		for _, id := range repoIDs {
			st := states[id.String()]
			if st.Blocked() {
				blocked[id] = struct{}{}
				continue
			}
			if st.Repository.CurrentPath != "" && !pol.AllowsOptionalWorkspacePath(&st.Repository.CurrentPath) {
				blocked[id] = struct{}{}
			}
		}
		return nil
	}); err != nil {
		return nil, opsMapStoreErr(err)
	}
	return blocked, nil
}

type opsStoreGateAdapter struct {
	store *store.Store
	clock func() time.Time
}

func (a *opsStoreGateAdapter) LoadRepositoryGateState(
	ctx context.Context,
	ids []model.RepositoryID,
) (map[model.RepositoryID]repo.RepositoryGateState, error) {
	out := make(map[model.RepositoryID]repo.RepositoryGateState, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rawIDs := make([]string, len(ids))
	for i, id := range ids {
		rawIDs[i] = id.String()
	}
	err := a.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		states, err := store.GetRepositoryGateStates(rx, rawIDs)
		if err != nil {
			return err
		}
		for _, id := range ids {
			st, ok := states[id.String()]
			if !ok {
				continue
			}
			if st.Repository == nil {
				if st.Purged {
					out[id] = repo.RepositoryGateState{
						Repository: repo.RepositoryInstance{RepositoryID: id},
						Purged:     true,
					}
				}
				continue
			}
			r := st.Repository
			inst := repo.RepositoryInstance{
				RepositoryID:        id,
				RepositoryRevision:  uint32(max(r.RepositoryRevision, 1)),
				CurrentPath:         r.CurrentPath,
				UserDisabled:        r.UserDisabled,
				RecordedAtUs:        r.RecordedAtUS,
				CommonDirFilesystem: &repo.FilesystemIdentity{Device: uint64(r.CommonDirDev), Inode: uint64(r.CommonDirIno)},
			}
			if r.TrustRevoked {
				inst.CapabilityState = &repo.RepositoryCapabilityState{TrustRevoked: true}
			}
			out[id] = repo.RepositoryGateState{Repository: inst, Purged: st.Purged}
		}
		return nil
	})
	return out, err
}

func (a *opsStoreGateAdapter) MarkTrustRevoked(ctx context.Context, repoID model.RepositoryID, recordedAtUs int64) error {
	if recordedAtUs <= 0 && a.clock != nil {
		recordedAtUs = a.clock().UnixMicro()
	}
	return a.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.MarkRepositoryTrustRevoked(repoID.String(), recordedAtUs)
		return err
	})
}

type opsNoopRollback struct {
	outcome *ipc.HumanActionResult
}

func (e *opsNoopRollback) Error() string { return "ops: noop rollback" }

func opsMapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	var domErr *model.DomainError
	if errors.As(err, &domErr) {
		return domErr
	}
	switch {
	case errors.Is(err, store.ErrInvalidInput):
		return model.NewError(model.ErrorInvalidInput, err.Error())
	case errors.Is(err, store.ErrNotFound):
		return model.NewError(model.ErrorNotFound, err.Error())
	case errors.Is(err, store.ErrConflict):
		return model.NewError(model.ErrorConflict, err.Error())
	case errors.Is(err, store.ErrStoreCorrupt):
		return model.NewError(model.ErrorStoreCorrupt, err.Error())
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return model.NewError(model.ErrorResourceExhausted, err.Error())
	default:
		return model.NewError(model.ErrorInternal, err.Error())
	}
}

func opsPathBasename(p string) *string {
	cleaned := strings.TrimRight(p, "/")
	if cleaned == "" {
		return nil
	}
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == "/" {
		return nil
	}
	return &base
}

func opsLoadDeviceKey(dataDir string) *security.DeviceKey {
	if dataDir == "" {
		return nil
	}
	key, err := security.NewDeviceKeyStore(filepath.Join(dataDir, "keys")).TryLoad()
	if err != nil {
		return nil
	}
	return key
}

func opsQuerySingleInt64(conn *sqlite3.Conn, query string, args ...any) (int64, error) {
	v, err := sqlite.QuerySingleInt64(conn, query, args...)
	if errors.Is(err, sqlite.ErrNotFound) {
		return 0, nil
	}
	return v, err
}

func opsQueryStrings(conn *sqlite3.Conn, query string, args ...any) ([]string, error) {
	return sqlite.QueryAll(conn, query, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, args...)
}

func opsPtr[T any](v T) *T { return &v }

func opsUint64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

func opsNewUUIDv7() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", model.NewError(model.ErrorInternal, "uuid v7 generation failed")
	}
	return u.String(), nil
}

func opsValidWireRef(s string) bool {
	return len(s) > 0 && len(s) <= opsMaxWireRefBytes && !codec.HasControlRune(s)
}
