package governance

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	opsAlgorithmRevision uint32 = 1
	opsMaxWireRefBytes          = 512
	opsMaxPageLimit             = 64

	// Job kind constants matching Rust evertrace-store and schema_v2_final.sql.
	opsJobKindPhysicalNormalization = "physical_normalization"
	opsJobKindCapabilityInventory   = "capability_inventory_v1"
	opsJobKindBackupCreate          = "quiesced_backup_create_v1"
	opsJobKindBackupVerify          = "quiesced_backup_verify_v1"
	opsJobKindBackupAlgorithm       = "quiesced_backup_v1"
	opsJobKindCollectGarbage        = "two_pass_gc_v1"
	opsJobKindCompact               = "store_compact_v1"
)

// ExportCASReader optionally supplies protected raw source bytes for
// source_records during selective export.
type ExportCASReader interface {
	ReadProtectedSource(ctx context.Context, rec store.SourceRecord, maxBytes uint64) ([]byte, error)
}

// OpsServiceOptions configures OpsService (Governance Shard G2).
type OpsServiceOptions struct {
	Config          *config.EffectiveConfig
	ConfigManager   *config.Manager
	RuntimeSnapshot *hostwire.RuntimeSnapshot
	ReadAuthority   *repo.ReadAuthority
	SchedulerPaused bool
	RegisteredHosts []ipc.RegisteredHostInfo
	HostCanary      *ipc.HostCanaryDiagnostic
	SearchBackend   SearchBackend
	RerankFunc      RerankFunc
	CASReader       ExportCASReader
	Clock           func() time.Time
}

// OpsService owns Governance Shard G2 operations:
//   - System diagnostics (all 36 checks + browse-only + normalization fold + daily LLM usage)
//   - Selective confined export (1..64 items, ConfinedRoot + RENAME_NOREPLACE, lock-free 64 KiB streaming, Web path redaction)
//   - Repository access overview/enable/disable/rescan, 2-phase forget/purge preview & execute, 1-click wake, maintenance jobs
//   - Human-oriented WebUI search facade with pluggable SearchBackend and strictly post-authorization RerankFunc isolation
type OpsService struct {
	store *store.Store
	clock func() time.Time

	mu              sync.RWMutex
	cfg             *config.EffectiveConfig
	cfgMgr          *config.Manager
	runtimeSnapshot *hostwire.RuntimeSnapshot
	authority       *repo.ReadAuthority
	schedulerPaused bool
	registeredHosts []ipc.RegisteredHostInfo
	hostCanary      *ipc.HostCanaryDiagnostic
	searchBackend   SearchBackend
	rerankFunc      RerankFunc
	casReader       ExportCASReader
}

// NewOpsService constructs a thread-safe OpsService bound to st.
func NewOpsService(st *store.Store, opts OpsServiceOptions) (*OpsService, error) {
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
	return &OpsService{
		store:           st,
		clock:           clk,
		cfg:             cfg,
		cfgMgr:          opts.ConfigManager,
		runtimeSnapshot: opts.RuntimeSnapshot,
		authority:       opts.ReadAuthority,
		schedulerPaused: opts.SchedulerPaused,
		registeredHosts: hosts,
		hostCanary:      canary,
		searchBackend:   opts.SearchBackend,
		rerankFunc:      opts.RerankFunc,
		casReader:       opts.CASReader,
	}, nil
}

// Store returns the underlying single-writer store handle.
func (s *OpsService) Store() *store.Store { return s.store }

// SetConfig updates the active EffectiveConfig snapshot atomically.
func (s *OpsService) SetConfig(cfg *config.EffectiveConfig) {
	if cfg == nil {
		return
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// SetRuntimeSnapshot updates the active ETRUN001 runtime snapshot metadata.
func (s *OpsService) SetRuntimeSnapshot(snap *hostwire.RuntimeSnapshot) {
	s.mu.Lock()
	s.runtimeSnapshot = snap
	s.mu.Unlock()
}

// SetSchedulerPaused updates whether background scheduling is paused (--browse-only).
func (s *OpsService) SetSchedulerPaused(paused bool) {
	s.mu.Lock()
	s.schedulerPaused = paused
	s.mu.Unlock()
}

// SetHostCanary updates the latest observed host canary diagnostic.
func (s *OpsService) SetHostCanary(diag *ipc.HostCanaryDiagnostic) {
	s.mu.Lock()
	if diag == nil {
		s.hostCanary = nil
	} else {
		cp := *diag
		s.hostCanary = &cp
	}
	s.mu.Unlock()
}

// SetRegisteredHosts updates the registered host summary list.
func (s *OpsService) SetRegisteredHosts(hosts []ipc.RegisteredHostInfo) {
	s.mu.Lock()
	s.registeredHosts = append([]ipc.RegisteredHostInfo(nil), hosts...)
	s.mu.Unlock()
}

// SetReadAuthority updates the RepositoryReadAuthority used for access gating.
func (s *OpsService) SetReadAuthority(auth *repo.ReadAuthority) {
	s.mu.Lock()
	s.authority = auth
	s.mu.Unlock()
}

// SetSearchBackend wires a pluggable SearchBackend (e.g. internal/search in Wave 3/4).
func (s *OpsService) SetSearchBackend(backend SearchBackend) {
	s.mu.Lock()
	s.searchBackend = backend
	s.mu.Unlock()
}

// SetRerankFunc wires a pluggable post-authorization RerankFunc.
func (s *OpsService) SetRerankFunc(fn RerankFunc) {
	s.mu.Lock()
	s.rerankFunc = fn
	s.mu.Unlock()
}

// ConfigStatus returns the active config hash, optional pending restart hash,
// and whether a daemon restart is pending (e.g., after runtime.data_dir change).
func (s *OpsService) ConfigStatus() (activeHash string, pendingHash *string, restartRequired bool) {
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

func (s *OpsService) activeConfig() *config.EffectiveConfig {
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

func (s *OpsService) activeConfigHashBytes() [32]byte {
	return s.activeConfig().Hash()
}

func (s *OpsService) snapshotRuntime() *hostwire.RuntimeSnapshot {
	s.mu.RLock()
	snap := s.runtimeSnapshot
	s.mu.RUnlock()
	return snap
}

func (s *OpsService) isSchedulerPaused() bool {
	s.mu.RLock()
	paused := s.schedulerPaused
	s.mu.RUnlock()
	return paused
}

func (s *OpsService) snapshotRegisteredHosts() []ipc.RegisteredHostInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.registeredHosts) == 0 {
		return []ipc.RegisteredHostInfo{}
	}
	return append([]ipc.RegisteredHostInfo(nil), s.registeredHosts...)
}

func (s *OpsService) snapshotHostCanary() *ipc.HostCanaryDiagnostic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.hostCanary == nil {
		return nil
	}
	cp := *s.hostCanary
	return &cp
}

func (s *OpsService) effectiveAuthority() *repo.ReadAuthority {
	s.mu.RLock()
	auth := s.authority
	s.mu.RUnlock()
	if auth == nil {
		return nil
	}
	cfg := s.activeConfig().Config()
	pol := &repo.SessionImportPolicy{
		OptInOnly:    cfg.SessionImport.OptInOnly,
		IncludePaths: cfg.SessionImport.IncludePaths,
		ExcludePaths: cfg.SessionImport.ExcludePaths,
	}
	return auth.WithPolicy(pol).WithGateStore(&opsStoreGateAdapter{store: s.store, clock: s.clock})
}

func (s *OpsService) opsNowUS() int64 {
	return s.clock().UnixMicro()
}

// ReadState returns the current read frontier, database (dev, ino, incarnation)
// identity, and active effective config hash.
func (s *OpsService) ReadState(ctx context.Context) (*ipc.ObjectReadState, error) {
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

func (s *OpsService) readDataIdentity(meta *store.StoreMeta) (ipc.ReadDataIdentity, error) {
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

// assessBlockedRepositories evaluates durable repository read gates
// (!purged && !user_disabled && !trust_revoked) AND (when ReadAuthority is configured)
// live 3-stage host trust, persisting sticky trust_revoked=true if Untrusted is observed.
func (s *OpsService) assessBlockedRepositories(ctx context.Context, repoIDs []model.RepositoryID) (map[model.RepositoryID]struct{}, error) {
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
	// Neutral store-only gate when no host authority is attached: check durable gates & policy.
	states, err := adapter.LoadRepositoryGateState(ctx, repoIDs)
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	cfg := s.activeConfig().Config()
	pol := &repo.SessionImportPolicy{
		OptInOnly:    cfg.SessionImport.OptInOnly,
		IncludePaths: cfg.SessionImport.IncludePaths,
		ExcludePaths: cfg.SessionImport.ExcludePaths,
	}
	for _, id := range repoIDs {
		st, ok := states[id]
		if !ok || !repo.RepositoryReadGate(st.Repository, st.Purged) {
			blocked[id] = struct{}{}
			continue
		}
		if st.Repository.CurrentPath != "" && !pol.AllowsWorkspacePath(st.Repository.CurrentPath) {
			blocked[id] = struct{}{}
		}
	}
	return blocked, nil
}

// opsStoreGateAdapter bridges *store.Store to repo.RepositoryGateStore.
type opsStoreGateAdapter struct {
	store *store.Store
	clock func() time.Time
}

func (a *opsStoreGateAdapter) LoadRepositoryGateState(ctx context.Context, ids []model.RepositoryID) (map[model.RepositoryID]repo.RepositoryGateState, error) {
	out := make(map[model.RepositoryID]repo.RepositoryGateState, len(ids))
	err := a.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, id := range ids {
			purged, err := rx.IsRepositoryPurged(id.String())
			if err != nil {
				return err
			}
			r, err := rx.GetRepository(id.String())
			if errors.Is(err, store.ErrNotFound) {
				if purged {
					out[id] = repo.RepositoryGateState{
						Repository: repo.RepositoryInstance{RepositoryID: id},
						Purged:     true,
					}
				}
				continue
			}
			if err != nil {
				return err
			}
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
				Purged:     purged,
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
		purged, err := tx.IsRepositoryPurged(repoID.String())
		if err != nil || purged {
			return err
		}
		r, err := tx.GetRepository(repoID.String())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if r.TrustRevoked {
			return nil
		}
		prev := r.RepositoryRevision
		r.PredecessorRevision = &prev
		r.RepositoryRevision = prev + 1
		r.TrustRevoked = true
		r.RecordedAtUS = recordedAtUs
		r.UpdatedSeq = tx.Seq()
		return tx.UpsertRepository(*r)
	})
}

// opsNoopRollback wraps a non-error governance action outcome (Conflict, NoDelta,
// Unavailable) so WithWriteTx rolls back cleanly without bumping store_meta.seq_counter.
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

func opsNewUUIDv7() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", model.NewError(model.ErrorInternal, "uuid v7 generation failed")
	}
	return u.String(), nil
}

func opsValidWireRef(s string) bool {
	if len(s) == 0 || len(s) > opsMaxWireRefBytes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func opsPtr[T any](v T) *T { return &v }

func opsUint64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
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

func opsQuerySingleInt64(conn *sqlite3.Conn, query string, args ...any) (int64, error) {
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if err := opsBindArgs(stmt, args); err != nil {
		return 0, err
	}
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, nil
	}
	return stmt.ColumnInt64(0), nil
}

func opsQueryStrings(conn *sqlite3.Conn, query string, args ...any) ([]string, error) {
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	if err := opsBindArgs(stmt, args); err != nil {
		return nil, err
	}
	out := make([]string, 0)
	for stmt.Step() {
		out = append(out, stmt.ColumnText(0))
	}
	return out, stmt.Err()
}

func opsExecSQL(conn *sqlite3.Conn, query string, args ...any) error {
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if err := opsBindArgs(stmt, args); err != nil {
		return err
	}
	return stmt.Exec()
}

func opsBindArgs(stmt *sqlite3.Stmt, args []any) error {
	for i, arg := range args {
		idx := i + 1
		switch v := arg.(type) {
		case nil:
			stmt.BindNull(idx)
		case string:
			stmt.BindText(idx, v)
		case *string:
			if v == nil {
				stmt.BindNull(idx)
			} else {
				stmt.BindText(idx, *v)
			}
		case int:
			stmt.BindInt64(idx, int64(v))
		case int64:
			stmt.BindInt64(idx, v)
		case uint64:
			stmt.BindInt64(idx, int64(v))
		case bool:
			if v {
				stmt.BindInt64(idx, 1)
			} else {
				stmt.BindInt64(idx, 0)
			}
		case []byte:
			stmt.BindBlob(idx, v)
		default:
			return fmt.Errorf("governance: unsupported SQL bind type %T", arg)
		}
	}
	return nil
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

func opsPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n*2 - 1)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('?')
	}
	return b.String()
}
