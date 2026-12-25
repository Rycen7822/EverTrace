//go:build linux

package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

// PeerCredentials holds kernel-observed SO_PEERCRED identity (never client-supplied).
type PeerCredentials struct {
	PID int32
	UID uint32
	GID uint32
}

// PendingMcpReturn associates a transmitted search request with the exact
// procedure revisions returned on that connection.
type PendingMcpReturn struct {
	RequestID   model.RequestID
	RevisionIDs []model.RevisionID
}

// ConnContext carries server-observed per-connection identity and state.
type ConnContext struct {
	ConnID      uint64
	ClientKind  ClientKind
	BuildID     string
	MaxFrame    uint32
	PeerCred    *PeerCredentials
	VerifiedWeb bool
	McpReturned *PendingMcpReturn
}

// CommandHandler handles authenticated UDS RPC commands on LocalServer.
type CommandHandler interface {
	HandleCommand(ctx context.Context, cc *ConnContext, reqID model.RequestID, cmd Command) (Response, error)
	OnMcpReturned(ctx context.Context, cc *ConnContext, reqID model.RequestID, originalReqID model.RequestID, revs []model.RevisionID) error
	OnWebLease(ctx context.Context, cc *ConnContext, req WebLeaseCommand, release <-chan struct{}) (WebLeaseReadyResponse, error)
}

// Handlers is a lightweight function-struct adapter implementing CommandHandler.
type Handlers struct {
	Handle    func(ctx context.Context, cc *ConnContext, reqID model.RequestID, cmd Command) (Response, error)
	McpReturn func(ctx context.Context, cc *ConnContext, reqID model.RequestID, originalReqID model.RequestID, revs []model.RevisionID) error
	WebLease  func(ctx context.Context, cc *ConnContext, req WebLeaseCommand, release <-chan struct{}) (WebLeaseReadyResponse, error)
}

func (h Handlers) HandleCommand(ctx context.Context, cc *ConnContext, reqID model.RequestID, cmd Command) (Response, error) {
	if h.Handle == nil {
		return Response{}, model.NewError(model.ErrorInternal, "command handler not configured")
	}
	return h.Handle(ctx, cc, reqID, cmd)
}

func (h Handlers) OnMcpReturned(ctx context.Context, cc *ConnContext, reqID model.RequestID, originalReqID model.RequestID, revs []model.RevisionID) error {
	if h.McpReturn == nil {
		return nil
	}
	return h.McpReturn(ctx, cc, reqID, originalReqID, revs)
}

func (h Handlers) OnWebLease(ctx context.Context, cc *ConnContext, req WebLeaseCommand, release <-chan struct{}) (WebLeaseReadyResponse, error) {
	if h.WebLease == nil {
		return WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, "web lease handler not configured")
	}
	return h.WebLease(ctx, cc, req, release)
}

// ServerOptions configures LocalServer timeouts, limits, and build identity.
type ServerOptions struct {
	BuildID         string
	FrameTimeout    time.Duration
	WebReadTimeout  time.Duration
	ConnectionLimit int
	ShutdownGrace   time.Duration
}

// DefaultServerOptions returns production defaults matching the Go v2 UDS spec.
func DefaultServerOptions(buildID string) ServerOptions {
	return ServerOptions{
		BuildID:         buildID,
		FrameTimeout:    DefaultFrameTimeout,
		WebReadTimeout:  DefaultWebReadTimeout,
		ConnectionLimit: DefaultConnectionLimit,
		ShutdownGrace:   ShutdownGrace,
	}
}

func (o ServerOptions) normalized() ServerOptions {
	if o.FrameTimeout <= 0 {
		o.FrameTimeout = DefaultFrameTimeout
	}
	if o.WebReadTimeout <= 0 {
		o.WebReadTimeout = DefaultWebReadTimeout
	}
	if o.ConnectionLimit <= 0 {
		o.ConnectionLimit = DefaultConnectionLimit
	}
	if o.ShutdownGrace <= 0 {
		o.ShutdownGrace = ShutdownGrace
	}
	return o
}

// LocalServer serves evertraced-v1.sock with private permissions, SO_PEERCRED
// auth, ClientKind authorization, bounded concurrency, and graceful shutdown.
type LocalServer struct {
	listener   *net.UnixListener
	socketPath string
	identity   socketIdentity
	options    ServerOptions
	nextConnID atomic.Uint64

	closeOnce sync.Once
	closeErr  error
}

// BindServer prepares <dataDir>/runtime (0700), performs TOCTOU-protected stale
// socket cleanup, and binds <dataDir>/runtime/evertraced-v1.sock with mode 0600.
func BindServer(dataDir string, options ServerOptions) (*LocalServer, error) {
	if !ValidBuildID(options.BuildID) {
		return nil, ErrInvalidBuildID
	}
	opts := options.normalized()
	canonicalDataDir, err := prepareDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	runtimeDir := filepath.Join(canonicalDataDir, "runtime")
	if err := ensureRuntimeDir(runtimeDir); err != nil {
		return nil, err
	}
	sockPath := filepath.Join(runtimeDir, SocketFilename)
	if err := prepareSocketPath(sockPath); err != nil {
		return nil, err
	}
	ln, id, err := listenUnixPrivate(sockPath)
	if err != nil {
		return nil, err
	}
	return &LocalServer{
		listener:   ln,
		socketPath: sockPath,
		identity:   id,
		options:    opts,
	}, nil
}

// SocketPath returns the bound absolute Unix-domain socket path.
func (s *LocalServer) SocketPath() string { return s.socketPath }

// Close closes the listener and removes the socket file ONLY if its on-disk
// (dev, ino, uid) still matches this server instance's bound identity.
func (s *LocalServer) Close() error {
	s.closeOnce.Do(func() {
		lnErr := s.listener.Close()
		if errors.Is(lnErr, net.ErrClosed) {
			lnErr = nil
		}
		cleanErr := unlinkSocketIfOwned(s.socketPath, s.identity)
		if cleanErr != nil {
			s.closeErr = cleanErr
		} else {
			s.closeErr = lnErr
		}
	})
	return s.closeErr
}

// Serve accepts connections until ctx is cancelled, pushes ServerStopping to
// idle clients, waits up to ShutdownGrace for active calls to drain, and cleans
// up the socket safely.
func (s *LocalServer) Serve(ctx context.Context, handler CommandHandler) error {
	if handler == nil {
		return errors.New("ipc: nil command handler")
	}
	sem := make(chan struct{}, s.options.ConnectionLimit)
	var (
		wg      sync.WaitGroup
		connsMu sync.Mutex
		conns   = make(map[uint64]*net.UnixConn)
	)

	stopAccept := context.AfterFunc(ctx, func() {
		_ = s.listener.SetDeadline(aLongTimeAgo)
	})
	defer stopAccept()

	var acceptErr error
	for {
		select {
		case <-ctx.Done():
			goto drain
		case sem <- struct{}{}:
		}

		if ctx.Err() != nil {
			<-sem
			goto drain
		}

		conn, err := s.listener.AcceptUnix()
		if err != nil {
			<-sem
			if ctx.Err() != nil {
				goto drain
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			acceptErr = err
			goto drain
		}

		connID := s.nextConnID.Add(1)
		connsMu.Lock()
		conns[connID] = conn
		connsMu.Unlock()

		wg.Add(1)
		go func(id uint64, c *net.UnixConn) {
			defer func() {
				connsMu.Lock()
				delete(conns, id)
				connsMu.Unlock()
				_ = c.Close()
				<-sem
				wg.Done()
			}()
			s.handleConnection(ctx, id, c, handler)
		}(connID, conn)
	}

drain:
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	timer := time.NewTimer(s.options.ShutdownGrace)
	select {
	case <-done:
		timer.Stop()
	case <-timer.C:
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
		<-done
	}

	closeErr := s.Close()
	if acceptErr != nil {
		return acceptErr
	}
	return closeErr
}

func (s *LocalServer) handleConnection(
	shutdownCtx context.Context,
	connID uint64,
	conn *net.UnixConn,
	handler CommandHandler,
) {
	// 1. Handshake phase (strict FrameTimeout from byte 0).
	var first ClientEnvelope
	if err := ReadFrameDeadline(conn, MaxFrameBytes, s.options.FrameTimeout, &first); err != nil {
		if !errors.Is(err, ErrFrameClosed) {
			_ = s.sendWireError(conn, frameErrorCode(err), nil, MaxFrameBytes)
		}
		return
	}
	if first.Kind != ClientEnvelopeHandshake || first.Handshake == nil {
		var reqID *model.RequestID
		if first.Command != nil {
			id := first.Command.RequestID
			reqID = &id
		}
		_ = s.sendWireError(conn, model.ErrorInvalidInput, reqID, MaxFrameBytes)
		return
	}
	hs := first.Handshake
	if hs.ProtocolVersion != ProtocolVersion {
		_ = s.sendWireError(conn, model.ErrorProtocolMismatch, nil, MaxFrameBytes)
		return
	}
	if hs.MaxFrame == 0 || !ValidBuildID(hs.BuildID) || !hs.ClientKind.Valid() {
		_ = s.sendWireError(conn, model.ErrorInvalidInput, nil, MaxFrameBytes)
		return
	}

	// 2. Kernel SO_PEERCRED inspection (server-observed only).
	var peerCred *PeerCredentials
	if cred, err := security.ReadPeerCred(conn); err == nil && cred.PID > 0 {
		peerCred = &PeerCredentials{
			PID: cred.PID,
			UID: cred.UID,
			GID: cred.GID,
		}
	}

	// Web clients require matching EUID AND exact server build_id; failures
	// silently close the connection without emitting HandshakeAck.
	verifiedWeb := false
	if hs.ClientKind == ClientWeb {
		if peerCred == nil || peerCred.UID != effectiveUID() || hs.BuildID != s.options.BuildID {
			return
		}
		verifiedWeb = true
	}

	negotiatedMax := hs.MaxFrame
	if negotiatedMax > uint32(MaxFrameBytes) {
		negotiatedMax = uint32(MaxFrameBytes)
	}

	ack := ServerEnvelope{
		Kind: ServerEnvelopeHandshakeAck,
		HandshakeAck: &HandshakeAck{
			ProtocolVersion: ProtocolVersion,
			BuildID:         s.options.BuildID,
			MaxFrame:        negotiatedMax,
		},
	}
	if _, err := EncodeFrame(ack, int(negotiatedMax)); err != nil {
		_ = s.sendWireError(conn, model.ErrorResourceExhausted, nil, MaxFrameBytes)
		return
	}
	if err := WriteFrameDeadline(conn, ack, int(negotiatedMax), s.options.FrameTimeout); err != nil {
		return
	}

	baseCtx := ConnContext{
		ConnID:      connID,
		ClientKind:  hs.ClientKind,
		BuildID:     hs.BuildID,
		MaxFrame:    negotiatedMax,
		PeerCred:    peerCred,
		VerifiedWeb: verifiedWeb,
	}

	var pendingMcp []PendingMcpReturn

	// 3. Command loop.
	for {
		var msg ClientEnvelope
		var readErr error
		if hs.ClientKind == ClientCLI || hs.ClientKind == ClientMCP || hs.ClientKind == ClientWeb {
			readErr = ReadFrameAfterIdle(shutdownCtx, conn, int(negotiatedMax), s.options.FrameTimeout, &msg)
		} else {
			// Short-lived Hook connections enforce FrameTimeout from byte 0 while still
			// delivering ServerStopping if shutdown occurs before a frame arrives.
			readErr = readHookFrame(shutdownCtx, conn, int(negotiatedMax), s.options.FrameTimeout, &msg)
		}
		if readErr != nil {
			if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
				_ = s.sendServerStopping(conn, int(negotiatedMax))
				return
			}
			if errors.Is(readErr, ErrFrameClosed) {
				return
			}
			_ = s.sendWireError(conn, frameErrorCode(readErr), nil, int(negotiatedMax))
			return
		}

		if msg.Kind != ClientEnvelopeCommand || msg.Command == nil {
			_ = s.sendWireError(conn, model.ErrorInvalidInput, nil, int(negotiatedMax))
			return
		}
		reqID := msg.Command.RequestID
		cmd := msg.Command.Command

		if !cmd.Validate() {
			if err := s.sendWireError(conn, model.ErrorInvalidInput, &reqID, int(negotiatedMax)); err != nil {
				return
			}
			continue
		}
		if !cmd.AllowedFor(baseCtx.ClientKind, baseCtx.VerifiedWeb) {
			if err := s.sendWireError(conn, model.ErrorUntrusted, &reqID, int(negotiatedMax)); err != nil {
				return
			}
			continue
		}

		cc := baseCtx

		// Special control flow: WebLease holds the connection until peer EOF or daemon shutdown.
		if cmd.Kind == CommandWebLease {
			s.handleWebLease(shutdownCtx, conn, &cc, reqID, *cmd.WebLease, int(negotiatedMax), handler)
			return
		}

		// Per-connection pending_mcp_returns tracking.
		if cmd.Kind == CommandMcpReturned {
			origID := cmd.McpReturned.RequestID
			idx := findPendingMcpReturn(pendingMcp, origID)
			if cc.ClientKind != ClientMCP || idx < 0 {
				if err := s.sendWireError(conn, model.ErrorUntrusted, &reqID, int(negotiatedMax)); err != nil {
					return
				}
				continue
			}
			entry := pendingMcp[idx]
			pendingMcp = append(pendingMcp[:idx], pendingMcp[idx+1:]...)
			cc.McpReturned = &entry

			if err := handler.OnMcpReturned(shutdownCtx, &cc, reqID, entry.RequestID, entry.RevisionIDs); err != nil {
				code, ok := ErrorCodeOf(err)
				if !ok {
					code = model.ErrorInternal
				}
				if wErr := s.sendWireError(conn, code, &reqID, int(negotiatedMax)); wErr != nil {
					return
				}
				continue
			}
			respEnv := ServerEnvelope{
				Kind: ServerEnvelopeResponse,
				Response: &ResponseEnvelope{
					RequestID: reqID,
					Response:  Response{Kind: ResponseMcpReturned},
				},
			}
			if err := WriteFrameDeadline(conn, respEnv, int(negotiatedMax), s.options.FrameTimeout); err != nil {
				return
			}
			continue
		}

		// Any command other than McpCall / McpReturned clears pending MCP receipts.
		if cmd.Kind != CommandMcpCall {
			pendingMcp = pendingMcp[:0]
		}

		isMcpSearch := cmd.Kind == CommandMcpCall && cmd.McpCall.Input.Action == model.McpActionSearch

		// Dispatch according to durable write survival vs cancellable read semantics.
		var (
			resp       Response
			handlerErr error
			closeConn  bool
		)
		switch {
		case cmd.IsDurable():
			// Durable writes run to completion even if the client disconnects or shutdown begins.
			resp, handlerErr = handler.HandleCommand(context.WithoutCancel(shutdownCtx), &cc, reqID, cmd)
		case cmd.IsCancellableRead(cc.ClientKind):
			resp, handlerErr, closeConn = s.runCancellableRead(shutdownCtx, conn, &cc, reqID, cmd, int(negotiatedMax), handler)
			if closeConn {
				return
			}
		default:
			resp, handlerErr = handler.HandleCommand(shutdownCtx, &cc, reqID, cmd)
		}

		if handlerErr != nil {
			code, ok := ErrorCodeOf(handlerErr)
			if !ok {
				code = model.ErrorInternal
			}
			if err := s.sendWireError(conn, code, &reqID, int(negotiatedMax)); err != nil {
				return
			}
			continue
		}

		var queuedReturn *PendingMcpReturn
		if isMcpSearch {
			queuedReturn = ExtractPendingMcpReturn(reqID, resp)
		}

		respEnv := ServerEnvelope{
			Kind: ServerEnvelopeResponse,
			Response: &ResponseEnvelope{
				RequestID: reqID,
				Response:  resp,
			},
		}
		if _, err := EncodeFrame(respEnv, int(negotiatedMax)); err != nil {
			if wErr := s.sendWireError(conn, model.ErrorResourceExhausted, &reqID, int(negotiatedMax)); wErr != nil {
				return
			}
			continue
		}
		if err := WriteFrameDeadline(conn, respEnv, int(negotiatedMax), s.options.FrameTimeout); err != nil {
			return
		}
		if queuedReturn != nil {
			if len(pendingMcp) >= MaxPendingMcpReturns {
				pendingMcp = append(pendingMcp[:0], pendingMcp[1:]...)
			}
			pendingMcp = append(pendingMcp, *queuedReturn)
		}
	}
}

func (s *LocalServer) runCancellableRead(
	shutdownCtx context.Context,
	conn *net.UnixConn,
	cc *ConnContext,
	reqID model.RequestID,
	cmd Command,
	maxFrame int,
	handler CommandHandler,
) (Response, error, bool) {
	opCtx, cancelOp := context.WithCancel(shutdownCtx)
	defer cancelOp()

	type opResult struct {
		resp Response
		err  error
	}
	opDone := make(chan opResult, 1)
	go func() {
		r, e := handler.HandleCommand(opCtx, cc, reqID, cmd)
		opDone <- opResult{resp: r, err: e}
	}()

	type probeResult struct {
		n   int
		err error
	}
	probeDone := make(chan probeResult, 1)
	_ = conn.SetReadDeadline(time.Time{})
	go func() {
		var b [1]byte
		n, err := conn.Read(b[:])
		probeDone <- probeResult{n: n, err: err}
	}()

	stopProbe := func() probeResult {
		_ = conn.SetReadDeadline(aLongTimeAgo)
		pr := <-probeDone
		_ = conn.SetReadDeadline(time.Time{})
		return pr
	}

	timer := time.NewTimer(s.options.WebReadTimeout)
	defer timer.Stop()

	select {
	case pr := <-probeDone:
		cancelOp()
		<-opDone
		if pr.n > 0 {
			// Illegal pipelined byte during in-flight read.
			_ = s.sendWireError(conn, model.ErrorInvalidInput, &reqID, maxFrame)
		}
		return Response{}, nil, true

	case <-shutdownCtx.Done():
		cancelOp()
		stopProbe()
		<-opDone
		return Response{}, nil, true

	case <-timer.C:
		cancelOp()
		stopProbe()
		<-opDone
		_ = s.sendWireError(conn, model.ErrorResourceExhausted, &reqID, maxFrame)
		return Response{}, nil, true

	case res := <-opDone:
		pr := stopProbe()
		if pr.n > 0 {
			// Client pipelined an illegal extra byte right as handler finished.
			_ = s.sendWireError(conn, model.ErrorInvalidInput, &reqID, maxFrame)
			return Response{}, nil, true
		}
		if pr.err != nil {
			var ne net.Error
			if !errors.As(pr.err, &ne) || !ne.Timeout() {
				// Peer closed connection while handler was finishing.
				return Response{}, nil, true
			}
		}
		return res.resp, res.err, false
	}
}

func (s *LocalServer) handleWebLease(
	shutdownCtx context.Context,
	conn *net.UnixConn,
	cc *ConnContext,
	reqID model.RequestID,
	req WebLeaseCommand,
	maxFrame int,
	handler CommandHandler,
) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() {
		releaseOnce.Do(func() { close(release) })
	}
	defer closeRelease()

	ready, err := handler.OnWebLease(shutdownCtx, cc, req, release)
	if err != nil {
		code, ok := ErrorCodeOf(err)
		if !ok {
			code = model.ErrorInternal
		}
		_ = s.sendWireError(conn, code, &reqID, maxFrame)
		return
	}
	if !ready.Validate() {
		_ = s.sendWireError(conn, model.ErrorInternal, &reqID, maxFrame)
		return
	}

	respEnv := ServerEnvelope{
		Kind: ServerEnvelopeResponse,
		Response: &ResponseEnvelope{
			RequestID: reqID,
			Response: Response{
				Kind:          ResponseWebLeaseReady,
				WebLeaseReady: &ready,
			},
		},
	}
	if err := WriteFrameDeadline(conn, respEnv, maxFrame, s.options.FrameTimeout); err != nil {
		return
	}

	// Block until peer EOF/crash, illegal pipelined bytes, or daemon shutdown.
	var (
		mu      sync.Mutex
		waiting = true
	)
	_ = conn.SetReadDeadline(time.Time{})
	stop := context.AfterFunc(shutdownCtx, func() {
		mu.Lock()
		if waiting {
			_ = conn.SetReadDeadline(aLongTimeAgo)
		}
		mu.Unlock()
	})

	var b [1]byte
	n, readErr := conn.Read(b[:])

	mu.Lock()
	waiting = false
	mu.Unlock()
	stop()
	_ = conn.SetReadDeadline(time.Time{})

	// Release the in-process HTTP lease immediately before returning or notifying.
	closeRelease()

	if shutdownCtx.Err() != nil {
		var ne net.Error
		if n == 0 && errors.As(readErr, &ne) && ne.Timeout() {
			_ = s.sendServerStopping(conn, maxFrame)
			return
		}
	}
	if n > 0 {
		_ = s.sendWireError(conn, model.ErrorInvalidInput, nil, maxFrame)
	}
}

func readHookFrame(
	shutdownCtx context.Context,
	conn *net.UnixConn,
	maxPayload int,
	frameTimeout time.Duration,
	dst any,
) error {
	if err := shutdownCtx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(frameTimeout)
	var (
		mu      sync.Mutex
		reading = true
	)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(shutdownCtx, func() {
		mu.Lock()
		if reading {
			_ = conn.SetReadDeadline(aLongTimeAgo)
		}
		mu.Unlock()
	})

	err := ReadFrame(conn, maxPayload, dst)

	mu.Lock()
	reading = false
	mu.Unlock()
	stop()
	_ = conn.SetReadDeadline(time.Time{})

	if err != nil && shutdownCtx.Err() != nil && errors.Is(err, ErrFrameTimeout) {
		return shutdownCtx.Err()
	}
	return err
}

func (s *LocalServer) sendWireError(conn *net.UnixConn, code model.ErrorCode, reqID *model.RequestID, maxFrame int) error {
	env := ServerEnvelope{
		Kind: ServerEnvelopeError,
		Error: &WireError{
			Code:      code,
			RequestID: reqID,
		},
	}
	return WriteFrameDeadline(conn, env, maxFrame, s.options.FrameTimeout)
}

func (s *LocalServer) sendServerStopping(conn *net.UnixConn, maxFrame int) error {
	env := ServerEnvelope{
		Kind: ServerEnvelopeNotification,
		Notification: &NotificationEnvelope{
			Notification: NotificationServerStopping,
		},
	}
	return WriteFrameDeadline(conn, env, maxFrame, s.options.FrameTimeout)
}

func findPendingMcpReturn(queue []PendingMcpReturn, reqID model.RequestID) int {
	for i := range queue {
		if queue[i].RequestID == reqID {
			return i
		}
	}
	return -1
}

// IsTrackedProcedureCard reports whether an MCP search procedure card is
// explicitly marked `usage_tracked: true` in its JSON payload text, matching
// mcpsvc.ExtractProcedureDeliveryAck.
func IsTrackedProcedureCard(card McpItem) bool {
	if card.Text == nil || *card.Text == "" {
		return false
	}
	var probe struct {
		UsageTracked bool `json:"usage_tracked"`
	}
	if err := json.Unmarshal([]byte(*card.Text), &probe); err != nil {
		return false
	}
	return probe.UsageTracked
}

// ExtractPendingMcpReturn extracts the server-owned PendingMcpReturn entry for
// a Search response ONLY when 1..=2 procedure cards are marked
// `usage_tracked: true` with valid RFC9562 RevisionIDs in ObjectRevisionRef.
func ExtractPendingMcpReturn(reqID model.RequestID, resp Response) *PendingMcpReturn {
	if resp.Kind != ResponseMcpResult || resp.McpResult == nil {
		return nil
	}
	env := resp.McpResult
	if env.RequestID != reqID || len(env.Items.Procedures) == 0 || len(env.Items.Procedures) > 2 {
		return nil
	}
	revs := make([]model.RevisionID, 0, len(env.Items.Procedures))
	seen := make(map[model.RevisionID]struct{}, len(env.Items.Procedures))
	for _, proc := range env.Items.Procedures {
		if !IsTrackedProcedureCard(proc) || proc.ObjectRevisionRef == nil {
			continue
		}
		rev, err := model.ParseRevisionID(*proc.ObjectRevisionRef)
		if err != nil {
			continue
		}
		if _, dup := seen[rev]; dup {
			continue
		}
		seen[rev] = struct{}{}
		revs = append(revs, rev)
	}
	if len(revs) == 0 || len(revs) > 2 {
		return nil
	}
	return &PendingMcpReturn{
		RequestID:   reqID,
		RevisionIDs: revs,
	}
}
