package web

import (
	"bytes"
	"container/list"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/google/uuid"
)

const (
	fieldsCacheMax = 512
	fieldsCacheTTL = 30 * time.Second
)

// Options configures the embedded in-daemon WebUI HTTP server.
type Options struct {
	Store         *store.Store
	ConfigManager *config.Manager
	Review        *governance.ReviewService
	Ops           *governance.OpsService
	Forgetting    *forgetting.Engine
	CASReader     governance.ExportCASReader
	Clock         func() time.Time

	// Port configures the default listening port (defaults to DefaultPort = 18473).
	// Pass port 0 to Start(0) for an ephemeral loopback port.
	Port uint16

	// Pluggable callbacks for Wave 4 daemon wiring.
	HealthStatus            func(ctx context.Context) (mode string, configHash string, err error)
	TriggerDeepDream        func(ctx context.Context, repoID *model.RepositoryID) (*ipc.DeepDreamTriggerResponse, error)
	QueueSessionImport      func(ctx context.Context, requestID, sessionID string) (*ipc.SessionImportAdminResponse, error)
	RevokeSessionAccess     func(ctx context.Context, requestID, sessionID string) (*ipc.SessionImportAdminResponse, error)
	RunRegisteredHostCanary func(ctx context.Context, hostID string) (*ipc.HostCanaryDiagnostic, error)
	ConfigRead              func(ctx context.Context) (*ipc.ConfigDocumentResponse, error)
	ConfigWriteOptimistic   func(ctx context.Context, requestID, source, expectedFileHash string) (*ipc.ConfigReloadResponse, error)
	ConfigReload            func(ctx context.Context, requestID string) (*ipc.ConfigReloadResponse, error)
}

// Server is the hardened loopback-only embedded Go HTTP server for EverTrace WebUI.
type Server struct {
	store      *store.Store
	cfgMgr     *config.Manager
	review     *governance.ReviewService
	ops        *governance.OpsService
	forgetting *forgetting.Engine
	casReader  governance.ExportCASReader
	clock      func() time.Time
	templates  *template.Template

	healthStatus          func(ctx context.Context) (string, string, error)
	triggerDeepDream      func(ctx context.Context, repoID *model.RepositoryID) (*ipc.DeepDreamTriggerResponse, error)
	queueSessionImport    func(ctx context.Context, requestID, sessionID string) (*ipc.SessionImportAdminResponse, error)
	revokeSessionAccess   func(ctx context.Context, requestID, sessionID string) (*ipc.SessionImportAdminResponse, error)
	runHostCanary         func(ctx context.Context, hostID string) (*ipc.HostCanaryDiagnostic, error)
	configRead            func(ctx context.Context) (*ipc.ConfigDocumentResponse, error)
	configWriteOptimistic func(ctx context.Context, requestID, source, expectedFileHash string) (*ipc.ConfigReloadResponse, error)
	configReload          func(ctx context.Context, requestID string) (*ipc.ConfigReloadResponse, error)

	mu           sync.RWMutex
	port         uint16
	allowedHosts map[string]bool
	cookie       string
	httpSrv      *http.Server
	listener     net.Listener
	configHash   string

	sessionMu sync.Mutex
	session   *webSession

	cacheEpoch atomic.Uint64
	cacheMu    sync.Mutex
	cacheMap   map[string]*list.Element
	cacheLRU   *list.List
}

type fieldsCacheEntry struct {
	key      string
	storedAt time.Time
	value    any
}

// NewServer constructs an embedded WebUI server backed directly by Store,
// ConfigManager, ReviewService, and OpsService.
func NewServer(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, model.NewError(model.ErrorInvalidInput, "web: store is required")
	}
	tmpls, err := ParseTemplates()
	if err != nil {
		return nil, fmt.Errorf("web: parse templates: %w", err)
	}
	clk := opts.Clock
	if clk == nil {
		clk = time.Now
	}
	rev := opts.Review
	if rev == nil {
		rev = governance.NewReviewService(opts.Store, governance.WithReviewClock(clk))
	}
	ops := opts.Ops
	if ops == nil {
		ops, err = governance.NewOpsService(opts.Store, governance.OpsServiceOptions{
			ConfigManager: opts.ConfigManager,
			CASReader:     opts.CASReader,
			Clock:         clk,
		})
		if err != nil {
			return nil, fmt.Errorf("web: create ops service: %w", err)
		}
	}
	port := opts.Port
	if port == 0 {
		port = DefaultPort
	}
	activeHash, _, _ := ops.ConfigStatus()
	s := &Server{
		store:                 opts.Store,
		cfgMgr:                opts.ConfigManager,
		review:                rev,
		ops:                   ops,
		forgetting:            opts.Forgetting,
		casReader:             opts.CASReader,
		clock:                 clk,
		templates:             tmpls,
		healthStatus:          opts.HealthStatus,
		triggerDeepDream:      opts.TriggerDeepDream,
		queueSessionImport:    opts.QueueSessionImport,
		revokeSessionAccess:   opts.RevokeSessionAccess,
		runHostCanary:         opts.RunRegisteredHostCanary,
		configRead:            opts.ConfigRead,
		configWriteOptimistic: opts.ConfigWriteOptimistic,
		configReload:          opts.ConfigReload,
		configHash:            activeHash,
		cacheMap:              make(map[string]*list.Element),
		cacheLRU:              list.New(),
	}
	s.setPortLocked(port)
	return s, nil
}

func (s *Server) setPortLocked(port uint16) {
	pStr := strconv.Itoa(int(port))
	s.port = port
	s.allowedHosts = map[string]bool{
		"127.0.0.1:" + pStr: true,
		"localhost:" + pStr: true,
	}
	s.cookie = "evertrace_web_" + pStr
}

func (s *Server) now() time.Time {
	return s.clock()
}

// Port returns the server's configured or bound TCP port.
func (s *Server) Port() uint16 {
	s.mu.RLock()
	p := s.port
	s.mu.RUnlock()
	return p
}

// Addr returns the bound loopback host:port string.
func (s *Server) Addr() string {
	return fmt.Sprintf("127.0.0.1:%d", s.Port())
}

// URL returns the canonical loopback URL for the server.
func (s *Server) URL() string {
	return fmt.Sprintf("http://127.0.0.1:%d/", s.Port())
}

// Handler returns the http.Handler implementing all 29 routes and security checks.
func (s *Server) Handler() http.Handler {
	return s
}

// Start binds strictly to 127.0.0.1:<port> (pass port 0 for an ephemeral port),
// starts serving in the background with a 16-connection cap, and returns the
// bound loopback URL. Call Shutdown(ctx) to tear down cleanly on WebLease EOF.
func (s *Server) Start(port uint16) (string, error) {
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", fmt.Errorf("web: listen 127.0.0.1:%d: %w", port, err)
	}
	if err := s.StartOnListener(ln); err != nil {
		_ = ln.Close()
		return "", err
	}
	return s.URL(), nil
}

// StartOnListener attaches to an existing loopback TCP listener (strictly 127.0.0.1),
// enforces the 16-connection cap, and starts serving asynchronously.
func (s *Server) StartOnListener(ln net.Listener) error {
	boundPort, err := validateLoopbackAddr(ln.Addr())
	if err != nil {
		return err
	}
	limited := newLimitedListener(ln, maxConcurrentConns)
	httpSrv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: ordinaryTimeout,
		ReadTimeout:       ordinaryTimeout,
		WriteTimeout:      slowTimeout,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	s.mu.Lock()
	if s.httpSrv != nil {
		s.mu.Unlock()
		return model.NewError(model.ErrorConflict, "web server already running")
	}
	s.setPortLocked(boundPort)
	s.httpSrv = httpSrv
	s.listener = limited
	s.mu.Unlock()

	go func() {
		_ = httpSrv.Serve(limited)
	}()
	return nil
}

// Serve binds strictly to 127.0.0.1:<port> and blocks until Shutdown or error.
func (s *Server) Serve(port uint16) error {
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("web: listen 127.0.0.1:%d: %w", port, err)
	}
	boundPort, err := validateLoopbackAddr(ln.Addr())
	if err != nil {
		_ = ln.Close()
		return err
	}
	limited := newLimitedListener(ln, maxConcurrentConns)
	httpSrv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: ordinaryTimeout,
		ReadTimeout:       ordinaryTimeout,
		WriteTimeout:      slowTimeout,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	s.mu.Lock()
	if s.httpSrv != nil {
		s.mu.Unlock()
		_ = ln.Close()
		return model.NewError(model.ErrorConflict, "web server already running")
	}
	s.setPortLocked(boundPort)
	s.httpSrv = httpSrv
	s.listener = limited
	s.mu.Unlock()

	err = httpSrv.Serve(limited)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server, destroys the in-memory session,
// clears caches, and closes the TCP listener (used for WebLease EOF teardown).
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.listener
	s.httpSrv = nil
	s.listener = nil
	s.mu.Unlock()

	s.destroySession()

	if srv != nil {
		return srv.Shutdown(ctx)
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// --- Fields Cache (512 entries, 30s TTL, epoch-invalidated) ---

func (s *Server) clearFieldsCache() {
	s.cacheEpoch.Add(1)
	s.cacheMu.Lock()
	s.cacheMap = make(map[string]*list.Element)
	s.cacheLRU = list.New()
	s.cacheMu.Unlock()
}

func (s *Server) bumpCacheEpoch(newConfigHash string) {
	s.mu.Lock()
	if newConfigHash != "" {
		s.configHash = newConfigHash
	}
	s.mu.Unlock()
	s.clearFieldsCache()
}

func (s *Server) cacheKey(prefix, ref string, id ipc.ReadDataIdentity) string {
	s.mu.RLock()
	cfgHash := s.configHash
	s.mu.RUnlock()
	return fmt.Sprintf("%d|%s|%d:%d:%d|%s|%s",
		s.cacheEpoch.Load(), cfgHash, id.DatabaseDevice, id.DatabaseInode, id.Incarnation, prefix, ref)
}

func (s *Server) getCached(key string) (any, bool) {
	now := s.now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	el, ok := s.cacheMap[key]
	if !ok {
		return nil, false
	}
	entry := el.Value.(*fieldsCacheEntry)
	if now.Sub(entry.storedAt) >= fieldsCacheTTL {
		s.cacheLRU.Remove(el)
		delete(s.cacheMap, key)
		return nil, false
	}
	s.cacheLRU.MoveToFront(el)
	return entry.value, true
}

func (s *Server) putCached(key string, val any) {
	now := s.now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if el, ok := s.cacheMap[key]; ok {
		entry := el.Value.(*fieldsCacheEntry)
		entry.storedAt = now
		entry.value = val
		s.cacheLRU.MoveToFront(el)
		return
	}
	el := s.cacheLRU.PushFront(&fieldsCacheEntry{key: key, storedAt: now, value: val})
	s.cacheMap[key] = el
	if s.cacheLRU.Len() > fieldsCacheMax {
		tail := s.cacheLRU.Back()
		if tail != nil {
			old := tail.Value.(*fieldsCacheEntry)
			delete(s.cacheMap, old.key)
			s.cacheLRU.Remove(tail)
		}
	}
}

// --- Rendering & HTTP Response Helpers ---

func (s *Server) renderTemplate(name string, data any) (string, error) {
	var buf bytes.Buffer
	if err := s.templates.ExecuteTemplate(&buf, name, data); err != nil {
		return "", fmt.Errorf("web: execute template %s: %w", name, err)
	}
	return buf.String(), nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	applySecurityHeaders(w.Header())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal"}`))
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeStatusOnly(w http.ResponseWriter, status int) {
	applySecurityHeaders(w.Header())
	w.WriteHeader(status)
}

func mapDomainError(err error) (int, string) {
	if err == nil {
		return http.StatusOK, ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout, "read_deadline"
	}
	var domErr *model.DomainError
	if errors.As(err, &domErr) {
		switch domErr.Code {
		case model.ErrorInvalidInput:
			return http.StatusBadRequest, "invalid_input"
		case model.ErrorConflict:
			return http.StatusConflict, "conflict"
		case model.ErrorUntrusted:
			return http.StatusForbidden, "untrusted"
		case model.ErrorNotFound:
			return http.StatusNotFound, "not_found"
		case model.ErrorResourceExhausted:
			return http.StatusRequestEntityTooLarge, "resource_exhausted"
		case model.ErrorMaintenanceMode:
			return http.StatusServiceUnavailable, "maintenance_mode"
		}
	}
	if errors.Is(err, store.ErrInvalidInput) || errors.Is(err, config.ErrReloadInvalid) {
		return http.StatusBadRequest, "invalid_input"
	}
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound, "not_found"
	}
	if errors.Is(err, store.ErrConflict) || errors.Is(err, config.ErrReloadConflict) {
		return http.StatusConflict, "conflict"
	}
	return http.StatusServiceUnavailable, "daemon_unavailable"
}

// mapUncertainWriteError matches server.py:_run_uncertain_on_transport: explicit
// domain errors propagate their HTTP status; transport/unknown internal failures
// return HTTP 200 {"status":"unknown","request_id":...} and never auto-retry.
func mapUncertainWriteError(err error, requestID any) (int, any) {
	var domErr *model.DomainError
	if errors.As(err, &domErr) {
		switch domErr.Code {
		case model.ErrorInvalidInput, model.ErrorConflict, model.ErrorUntrusted,
			model.ErrorNotFound, model.ErrorMaintenanceMode:
			status, code := mapDomainError(err)
			return status, map[string]string{"error": code}
		}
	}
	if errors.Is(err, store.ErrInvalidInput) || errors.Is(err, config.ErrReloadInvalid) {
		return http.StatusBadRequest, map[string]string{"error": "invalid_input"}
	}
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound, map[string]string{"error": "not_found"}
	}
	if errors.Is(err, store.ErrConflict) || errors.Is(err, config.ErrReloadConflict) {
		return http.StatusConflict, map[string]string{"error": "conflict"}
	}
	return http.StatusOK, map[string]any{
		"status":     "unknown",
		"request_id": requestID,
	}
}

func newUUIDv7String() string {
	u, err := uuid.NewV7()
	if err != nil {
		return ""
	}
	return u.String()
}

func (s *Server) activeConfigHash() string {
	active, _, _ := s.ops.ConfigStatus()
	if active != "" {
		return active
	}
	if s.cfgMgr != nil {
		h, _ := s.cfgMgr.Status()
		return hex.EncodeToString(h[:])
	}
	return config.DefaultEffectiveConfig().HashHex()
}

func (s *Server) readCurrentState(ctx context.Context) (*ipc.ObjectReadState, error) {
	return s.ops.ReadState(ctx)
}
