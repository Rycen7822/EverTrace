package ops

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
	"golang.org/x/sys/unix"
)

const (
	opsAlgorithmRevision uint32 = 1
	opsMaxWireRefBytes          = 512
	opsMaxPageLimit             = 64

	opsJobKindPhysicalNormalization = "physical_normalization"
	opsJobKindCapabilityInventory   = "capability_inventory_v1"
	opsJobKindBackupCreate          = "quiesced_backup_create_v1"
	opsJobKindBackupVerify          = "quiesced_backup_verify_v1"
	opsJobKindBackupAlgorithm       = "quiesced_backup_v1"
	opsJobKindCollectGarbage        = "two_pass_gc_v1"
	opsJobKindCompact               = "store_compact_v1"
)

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
	HostCanary       *ipc.HostCanaryDiagnostic
	SearchBackend    SearchBackend
	RerankFunc       RerankFunc
	CASReader        ExportCASReader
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
	hostCanary       *ipc.HostCanaryDiagnostic
	searchBackend    SearchBackend
	defaultSearch    SearchBackend
	rerankFunc       RerankFunc
	casReader        ExportCASReader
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
	var canary *ipc.HostCanaryDiagnostic
	if opts.HostCanary != nil {
		cp := *opts.HostCanary
		canary = &cp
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
		hostCanary:       canary,
		searchBackend:    opts.SearchBackend,
		rerankFunc:       opts.RerankFunc,
		casReader:        opts.CASReader,
		vitalitySyncHook: opts.VitalitySyncHook,
	}
	svc.defaultSearch = NewHybridSearchBackend(st, HybridSearchBackendOptions{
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

func (s *Service) SetConfigManager(mgr *config.Manager) {
	var admitted *config.EffectiveConfig
	if mgr != nil {
		admitted = mgr.Admit()
	}
	s.mu.Lock()
	s.cfgMgr = mgr
	if admitted != nil {
		s.cfg = admitted
	}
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

func (s *Service) SetHostCanary(diag *ipc.HostCanaryDiagnostic) {
	s.mu.Lock()
	if diag == nil {
		s.hostCanary = nil
	} else {
		cp := *diag
		s.hostCanary = &cp
	}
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

func (s *Service) SetSearchBackend(backend SearchBackend) {
	s.mu.Lock()
	s.searchBackend = backend
	s.mu.Unlock()
}

func (s *Service) SetRerankFunc(fn RerankFunc) {
	s.mu.Lock()
	s.rerankFunc = fn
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

func (s *Service) snapshotHostCanary() *ipc.HostCanaryDiagnostic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.hostCanary == nil {
		return nil
	}
	cp := *s.hostCanary
	return &cp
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
	auth := s.effectiveAuthority()
	if auth != nil {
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
	states, err := adapter.LoadRepositoryGateState(ctx, repoIDs)
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	pol := s.activeConfig().Config().SessionImport
	for _, id := range repoIDs {
		st, ok := states[id]
		if !ok || !repo.RepositoryReadGate(st.Repository, st.Purged) {
			blocked[id] = struct{}{}
			continue
		}
		if st.Repository.CurrentPath != "" && !pol.AllowsOptionalWorkspacePath(&st.Repository.CurrentPath) {
			blocked[id] = struct{}{}
		}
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
		states, err := rx.GetRepositoryGateStates(rawIDs)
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
				RepositoryID:       id,
				RepositoryRevision: uint32(max(r.RepositoryRevision, 1)),
				CurrentPath:        r.CurrentPath,
				UserDisabled:       r.UserDisabled,
				RecordedAtUs:       r.RecordedAtUS,
				CommonDirFilesystem: &repo.FilesystemIdentity{
					Device: uint64(r.CommonDirDev),
					Inode:  uint64(r.CommonDirIno),
				},
			}
			if r.TrustRevoked || r.RevalidatedInventoryID != nil {
				cs := &repo.RepositoryCapabilityState{
					TrustRevoked: r.TrustRevoked,
				}
				if r.RevalidatedInventoryID != nil {
					if jid, parseErr := model.ParseJobID(*r.RevalidatedInventoryID); parseErr == nil {
						cs.RevalidatedInventoryRef = &jid
					}
				}
				inst.CapabilityState = cs
			}
			out[id] = repo.RepositoryGateState{
				Repository: inst,
				Purged:     st.Purged,
			}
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

func (e *opsNoopRollback) Error() string { return "governance: noop rollback" }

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
