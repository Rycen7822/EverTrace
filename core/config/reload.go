package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"evertrace/core/security"
	"github.com/google/uuid"
)

const (
	MaxEditableConfigBytes = 128 * 1024
	MaxConfinedConfigBytes = 1 << 20
	confinedReadTimeout    = time.Second
)

var (
	ErrReloadInvalid  = errors.New("config: configuration input is unavailable or invalid")
	ErrReloadConflict = errors.New("config: configuration file changed externally")
	ErrReloadBusy     = errors.New("config: configuration publication is busy")
)

type ReloadOutcome string

const (
	ReloadOutcomeApplied         ReloadOutcome = "applied"
	ReloadOutcomeRestartRequired ReloadOutcome = "restart_required"
	ReloadOutcomeRejected        ReloadOutcome = "rejected"
	ReloadOutcomePrepared        ReloadOutcome = "prepared"
)

type ReloadSource string

const (
	ReloadSourceStartup ReloadSource = "startup"
	ReloadSourceCli     ReloadSource = "cli"
	ReloadSourceWeb     ReloadSource = "web"
	ReloadSourceWatcher ReloadSource = "watcher"
)

type ReloadOperation string

const (
	ReloadOperationReload ReloadOperation = "config_reload"
	ReloadOperationWrite  ReloadOperation = "config_write"
)

type ReloadRequest struct {
	RequestID        string
	Operation        ReloadOperation
	SourceSHA256     string
	ExpectedFileHash string
}

func (r ReloadRequest) Fingerprint() string {
	op := r.Operation
	if op == "" {
		op = ReloadOperationReload
	}
	h := sha256.New()
	_, _ = h.Write([]byte("evertrace.config_request.v1\x00"))
	_, _ = h.Write([]byte(op))
	_, _ = h.Write([]byte{'\x00'})
	_, _ = h.Write([]byte(r.SourceSHA256))
	_, _ = h.Write([]byte{'\x00'})
	_, _ = h.Write([]byte(r.ExpectedFileHash))
	return hex.EncodeToString(h.Sum(nil))
}

type ReloadResult struct {
	ActiveHash  [32]byte
	PendingHash *[32]byte
	Outcome     ReloadOutcome
}

type ReloadAudit struct {
	RequestID           string
	Operation           ReloadOperation `json:"Operation,omitempty"`
	SourceSHA256        string          `json:"SourceSHA256,omitempty"`
	ExpectedFileHash    string          `json:"ExpectedFileHash,omitempty"`
	RequestFingerprint  string          `json:"RequestFingerprint,omitempty"`
	ConfigVersion       uint32
	EffectiveConfigHash [32]byte
	PreviousConfigHash  [32]byte
	Outcome             ReloadOutcome
	Source              ReloadSource
	Actor               string
}

type ReloadCallback func(cfg *EffectiveConfig)

type ManagerHooks struct {
	// ReplayAudit returns a previously committed ReloadResult on matching RequestID+Operation+fingerprint,
	// (nil, nil) if absent, or ErrReloadConflict when RequestID was committed with a different payload.
	ReplayAudit     func(ctx context.Context, req ReloadRequest) (*ReloadResult, error)
	Prepare         func(ctx context.Context, prev, next *EffectiveConfig) error
	PublishRuntime  func(ctx context.Context, cfg *EffectiveConfig) error
	RollbackRuntime func(ctx context.Context, prev *EffectiveConfig) error
	ApplyConfig     func(cfg *EffectiveConfig)
	CommitAudit     func(ctx context.Context, audit ReloadAudit) error
}

type observedFile struct {
	identity security.FileIdentity
	bytes    []byte
}

func observedEqual(a, b *observedFile) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.identity == b.identity && bytes.Equal(a.bytes, b.bytes)
}

type Manager struct {
	configPath string
	hooks      ManagerHooks

	serial    sync.Mutex
	admission sync.RWMutex

	stateMu     sync.Mutex
	active      *EffectiveConfig
	pendingHash *[32]byte

	observed *observedFile

	cbMu      sync.Mutex
	callbacks []ReloadCallback

	beforeWriteLockReRead func()
	beforeRenameReRead    func()
}

func NewManager(configPath string, initial *EffectiveConfig, hooks ManagerHooks, callbacks ...ReloadCallback) (*Manager, error) {
	if configPath == "" || initial == nil {
		return nil, ErrReloadInvalid
	}
	absPath, err := filepath.Abs(configPath)
	if err != nil {
		return nil, ErrReloadInvalid
	}
	m := &Manager{
		configPath: absPath,
		hooks:      hooks,
		active:     initial,
		callbacks:  append([]ReloadCallback(nil), callbacks...),
	}
	if obs, err := readConfinedConfig(context.Background(), absPath); err == nil {
		m.observed = obs
	}
	return m, nil
}

func (m *Manager) ConfigPath() string { return m.configPath }

func (m *Manager) OnReload(cb ReloadCallback) {
	if cb == nil {
		return
	}
	m.cbMu.Lock()
	m.callbacks = append(m.callbacks, cb)
	m.cbMu.Unlock()
}

func (m *Manager) Admit() *EffectiveConfig {
	m.admission.RLock()
	m.stateMu.Lock()
	cfg := m.active
	m.stateMu.Unlock()
	m.admission.RUnlock()
	return cfg
}

func (m *Manager) Pin() (*EffectiveConfig, func()) {
	m.admission.RLock()
	m.stateMu.Lock()
	cfg := m.active
	m.stateMu.Unlock()
	var once sync.Once
	return cfg, func() {
		once.Do(m.admission.RUnlock)
	}
}

func (m *Manager) Status() ([32]byte, *[32]byte) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	activeHash := m.active.Hash()
	var pending *[32]byte
	if m.pendingHash != nil {
		cp := *m.pendingHash
		pending = &cp
	}
	return activeHash, pending
}

func (m *Manager) RunSerialized(fn func() error) error {
	m.serial.Lock()
	defer m.serial.Unlock()
	return fn()
}

func (m *Manager) Initialize(ctx context.Context, previousHash *[32]byte) error {
	m.serial.Lock()
	defer m.serial.Unlock()

	cfg := m.Admit()
	input, err := readConfinedConfig(ctx, m.configPath)
	if err != nil {
		return ErrReloadInvalid
	}
	if !utf8.Valid(input.bytes) {
		return ErrReloadInvalid
	}
	parsed, err := ParseTOML(string(input.bytes))
	if err != nil || parsed.Hash() != cfg.Hash() {
		return ErrReloadInvalid
	}
	prev := cfg.Hash()
	if previousHash != nil {
		prev = *previousHash
	}
	reRead, err := readConfinedConfig(ctx, m.configPath)
	if err != nil || !observedEqual(reRead, input) {
		return ErrReloadInvalid
	}
	if m.hooks.PublishRuntime != nil {
		if err := m.hooks.PublishRuntime(ctx, cfg); err != nil {
			return ErrReloadInvalid
		}
	}
	if m.hooks.CommitAudit != nil {
		audit := ReloadAudit{
			ConfigVersion:       cfg.Config().ConfigVersion,
			EffectiveConfigHash: cfg.Hash(),
			PreviousConfigHash:  prev,
			Outcome:             ReloadOutcomeApplied,
			Source:              ReloadSourceStartup,
			Actor:               currentActor(),
		}
		if err := m.hooks.CommitAudit(ctx, audit); err != nil {
			return err
		}
	}
	m.observed = input
	return nil
}

// WatchOnce polls the named configuration path (not an opened inode) so atomic renames trigger reload.
// Returns (nil, nil) if the file has not changed since the last observed state.
func (m *Manager) WatchOnce(ctx context.Context) (*ReloadResult, error) {
	m.serial.Lock()
	defer m.serial.Unlock()

	input, err := readConfinedConfig(ctx, m.configPath)
	if err != nil {
		input = nil
	}
	if observedEqual(m.observed, input) {
		return nil, nil
	}
	res, err := m.reloadLocked(ctx, ReloadSourceWatcher, ReloadRequest{Operation: ReloadOperationReload})
	if err != nil {
		return nil, err
	}
	return &res, nil
}

func (m *Manager) Reload(ctx context.Context, source ReloadSource) (ReloadResult, error) {
	return m.ReloadWithRequestID(ctx, source, "")
}

func (m *Manager) ReloadWithRequestID(ctx context.Context, source ReloadSource, requestID string) (ReloadResult, error) {
	m.serial.Lock()
	defer m.serial.Unlock()

	req := ReloadRequest{
		RequestID: requestID,
		Operation: ReloadOperationReload,
	}
	if replayed, err := m.replayedAudit(ctx, req); err != nil || replayed != nil {
		if err != nil {
			return ReloadResult{}, err
		}
		return *replayed, nil
	}
	return m.reloadLocked(ctx, source, req)
}

// ReadEditable returns the UTF-8 config text (<=128 KiB) and raw file SHA-256 hex (not EffectiveConfig.Hash()).
func (m *Manager) ReadEditable(ctx context.Context) (string, string, error) {
	file, err := readConfinedConfig(ctx, m.configPath)
	if err != nil {
		return "", "", ErrReloadInvalid
	}
	if len(file.bytes) > MaxEditableConfigBytes || !utf8.Valid(file.bytes) {
		return "", "", ErrReloadInvalid
	}
	return string(file.bytes), rawFileSHA256Hex(file.bytes), nil
}

func (m *Manager) WriteOptimistic(ctx context.Context, source, expectedRawFileSHA256 string) (ReloadResult, error) {
	return m.WriteOptimisticWithSource(ctx, source, expectedRawFileSHA256, ReloadSourceWeb, "")
}

func (m *Manager) WriteOptimisticWithSource(
	ctx context.Context,
	source string,
	expectedRawFileSHA256 string,
	reloadSource ReloadSource,
	requestID string,
) (ReloadResult, error) {
	if len(source) > MaxEditableConfigBytes || !utf8.ValidString(source) || !isLowerHex64(expectedRawFileSHA256) {
		return ReloadResult{}, ErrReloadInvalid
	}
	if _, err := ParseTOML(source); err != nil {
		return ReloadResult{}, ErrReloadInvalid
	}

	m.serial.Lock()
	defer m.serial.Unlock()

	req := ReloadRequest{
		RequestID:        requestID,
		Operation:        ReloadOperationWrite,
		SourceSHA256:     rawFileSHA256Hex([]byte(source)),
		ExpectedFileHash: expectedRawFileSHA256,
	}
	if replayed, err := m.replayedAudit(ctx, req); err != nil || replayed != nil {
		if err != nil {
			return ReloadResult{}, err
		}
		return *replayed, nil
	}
	previous, err := readConfinedConfig(ctx, m.configPath)
	if err != nil {
		return ReloadResult{}, ErrReloadInvalid
	}
	if rawFileSHA256Hex(previous.bytes) != expectedRawFileSHA256 {
		return ReloadResult{}, ErrReloadConflict
	}

	parentDir := filepath.Dir(m.configPath)
	baseName := filepath.Base(m.configPath)
	if baseName == "" || baseName == "." || baseName == "/" {
		return ReloadResult{}, ErrReloadInvalid
	}
	parent, err := security.OpenConfinedBasic(parentDir)
	if err != nil {
		return ReloadResult{}, ErrReloadInvalid
	}
	defer func() { _ = parent.Close() }()

	tmpID, err := uuid.NewV7()
	if err != nil {
		return ReloadResult{}, ErrReloadInvalid
	}
	tmpPath := filepath.Join(parent.Path(), fmt.Sprintf(".%s.%s.tmp", baseName, tmpID.String()))
	targetPath := filepath.Join(parent.Path(), baseName)

	tmpFile, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ReloadResult{}, ErrReloadInvalid
	}
	prepareErr := func() error {
		if err := tmpFile.Chmod(0o600); err != nil {
			return ErrReloadInvalid
		}
		if _, err := tmpFile.Write([]byte(source)); err != nil {
			return ErrReloadInvalid
		}
		if err := tmpFile.Sync(); err != nil {
			return ErrReloadInvalid
		}
		if err := tmpFile.Close(); err != nil {
			return ErrReloadInvalid
		}
		tmpFile = nil
		if err := parent.RevalidateStable(); err != nil {
			return ErrReloadInvalid
		}
		if m.beforeRenameReRead != nil {
			m.beforeRenameReRead()
		}
		curr, err := readConfinedConfig(ctx, m.configPath)
		if err != nil {
			return ErrReloadInvalid
		}
		if !observedEqual(curr, previous) {
			return ErrReloadConflict
		}
		return nil
	}()
	if tmpFile != nil {
		_ = tmpFile.Close()
	}
	if prepareErr != nil {
		_ = os.Remove(tmpPath)
		return ReloadResult{}, prepareErr
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return ReloadResult{}, ErrReloadInvalid
	}
	if dir, err := os.Open(parent.Path()); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return m.reloadLocked(ctx, reloadSource, req)
}

func (m *Manager) replayedAudit(ctx context.Context, req ReloadRequest) (*ReloadResult, error) {
	if req.RequestID == "" || m.hooks.ReplayAudit == nil {
		return nil, nil
	}
	return m.hooks.ReplayAudit(ctx, req)
}

func newReloadAudit(
	req ReloadRequest,
	cfgVersion uint32,
	effHash, prevHash [32]byte,
	outcome ReloadOutcome,
	source ReloadSource,
) ReloadAudit {
	audit := ReloadAudit{
		RequestID:           req.RequestID,
		Operation:           req.Operation,
		SourceSHA256:        req.SourceSHA256,
		ExpectedFileHash:    req.ExpectedFileHash,
		ConfigVersion:       cfgVersion,
		EffectiveConfigHash: effHash,
		PreviousConfigHash:  prevHash,
		Outcome:             outcome,
		Source:              source,
		Actor:               currentActor(),
	}
	if req.RequestID != "" {
		audit.RequestFingerprint = req.Fingerprint()
	}
	return audit
}

func (m *Manager) reloadLocked(ctx context.Context, source ReloadSource, req ReloadRequest) (ReloadResult, error) {
	m.stateMu.Lock()
	old := m.active
	m.pendingHash = nil
	m.stateMu.Unlock()

	input, readErr := readConfinedConfig(ctx, m.configPath)
	var candidate *EffectiveConfig
	if readErr == nil && utf8.Valid(input.bytes) {
		if parsed, err := ParseTOML(string(input.bytes)); err == nil {
			candidate = parsed
		}
	}
	if candidate == nil {
		if m.hooks.CommitAudit != nil {
			audit := newReloadAudit(
				req,
				old.Config().ConfigVersion,
				old.Hash(),
				old.Hash(),
				ReloadOutcomeRejected,
				source,
			)
			if err := m.hooks.CommitAudit(ctx, audit); err != nil {
				return ReloadResult{}, err
			}
		}
		if readErr == nil {
			m.observed = input
		} else {
			m.observed = nil
		}
		return ReloadResult{
			ActiveHash:  old.Hash(),
			PendingHash: nil,
			Outcome:     ReloadOutcomeRejected,
		}, nil
	}

	if candidate.Config().Runtime.DataDir != old.Config().Runtime.DataDir {
		candHash := candidate.Hash()
		if m.hooks.CommitAudit != nil {
			audit := newReloadAudit(
				req,
				candidate.Config().ConfigVersion,
				candHash,
				old.Hash(),
				ReloadOutcomeRestartRequired,
				source,
			)
			if err := m.hooks.CommitAudit(ctx, audit); err != nil {
				return ReloadResult{}, err
			}
		}
		m.stateMu.Lock()
		pendingCopy := candHash
		m.pendingHash = &pendingCopy
		m.stateMu.Unlock()
		m.observed = input
		resPending := candHash
		return ReloadResult{
			ActiveHash:  old.Hash(),
			PendingHash: &resPending,
			Outcome:     ReloadOutcomeRestartRequired,
		}, nil
	}

	if m.hooks.Prepare != nil {
		if err := m.hooks.Prepare(ctx, old, candidate); err != nil {
			return ReloadResult{}, ErrReloadInvalid
		}
	}

	appliedAudit := newReloadAudit(
		req,
		candidate.Config().ConfigVersion,
		candidate.Hash(),
		old.Hash(),
		ReloadOutcomeApplied,
		source,
	)

	m.admission.Lock()
	if m.beforeWriteLockReRead != nil {
		m.beforeWriteLockReRead()
	}
	reRead, err := readConfinedConfig(ctx, m.configPath)
	if err != nil {
		m.admission.Unlock()
		return ReloadResult{}, ErrReloadInvalid
	}
	if !observedEqual(reRead, input) {
		m.admission.Unlock()
		return ReloadResult{}, ErrReloadConflict
	}
	if m.hooks.PublishRuntime != nil {
		if err := m.hooks.PublishRuntime(ctx, candidate); err != nil {
			m.admission.Unlock()
			return ReloadResult{}, ErrReloadInvalid
		}
	}

	m.stateMu.Lock()
	m.active = candidate
	m.stateMu.Unlock()
	if m.hooks.ApplyConfig != nil {
		m.hooks.ApplyConfig(candidate)
	}

	if m.hooks.CommitAudit != nil {
		if err := m.hooks.CommitAudit(ctx, appliedAudit); err != nil {
			if m.hooks.RollbackRuntime != nil {
				_ = m.hooks.RollbackRuntime(ctx, old)
			}
			m.stateMu.Lock()
			m.active = old
			m.stateMu.Unlock()
			if m.hooks.ApplyConfig != nil {
				m.hooks.ApplyConfig(old)
			}
			rejectedAudit := ReloadAudit{
				Operation:           req.Operation,
				ConfigVersion:       candidate.Config().ConfigVersion,
				EffectiveConfigHash: candidate.Hash(),
				PreviousConfigHash:  old.Hash(),
				Outcome:             ReloadOutcomeRejected,
				Source:              source,
				Actor:               currentActor(),
			}
			_ = m.hooks.CommitAudit(ctx, rejectedAudit)
			m.admission.Unlock()
			return ReloadResult{}, err
		}
	}

	m.stateMu.Lock()
	m.pendingHash = nil
	m.stateMu.Unlock()
	m.observed = input
	m.admission.Unlock()

	m.invokeCallbacks(candidate)

	return ReloadResult{
		ActiveHash:  candidate.Hash(),
		PendingHash: nil,
		Outcome:     ReloadOutcomeApplied,
	}, nil
}

func (m *Manager) invokeCallbacks(cfg *EffectiveConfig) {
	m.cbMu.Lock()
	cbs := append([]ReloadCallback(nil), m.callbacks...)
	m.cbMu.Unlock()
	for _, cb := range cbs {
		cb(cfg)
	}
}

func readConfinedConfig(ctx context.Context, path string) (*observedFile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, confinedReadTimeout)
		defer cancel()
	}
	parentDir := filepath.Dir(path)
	baseName := filepath.Base(path)
	if baseName == "" || baseName == "." || baseName == "/" {
		return nil, ErrReloadInvalid
	}
	root, err := security.OpenConfinedBasic(parentDir)
	if err != nil {
		return nil, ErrReloadInvalid
	}
	defer func() { _ = root.Close() }()

	limits := security.ReadLimits{
		SingleFileRemaining:     MaxConfinedConfigBytes,
		UntrackedTotalRemaining: MaxConfinedConfigBytes,
		BundleRemaining:         MaxConfinedConfigBytes,
	}
	data, id, err := root.ReadFile(ctx, baseName, limits)
	if err != nil {
		return nil, ErrReloadInvalid
	}
	return &observedFile{identity: id, bytes: data}, nil
}

func rawFileSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func currentActor() string {
	return fmt.Sprintf("uid:%d", os.Getuid())
}
