//go:build linux

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"time"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

// LocalClient is a single-connection UDS client supporting Cli, Hook, Mcp, and
// Web handshakes, verified socket identity checks, and WebLease holding.
type LocalClient struct {
	conn           *net.UnixConn
	socketPath     string
	clientKind     ClientKind
	negotiatedMax  int
	frameTimeout   time.Duration
	serverBuildID  string
	socketIdentity *socketIdentity
}

// Connect dials socketPath, enforces client-kind directory/socket/SO_PEERCRED
// verification, and performs the protocol v1 Handshake/HandshakeAck exchange.
func Connect(
	ctx context.Context,
	socketPath string,
	buildID string,
	kind ClientKind,
	frameTimeout time.Duration,
) (*LocalClient, error) {
	if !ValidBuildID(buildID) {
		return nil, ErrInvalidBuildID
	}
	if !kind.Valid() {
		return nil, ErrInvalidNegotiation
	}
	if frameTimeout <= 0 {
		frameTimeout = DefaultFrameTimeout
	}

	var preID *socketIdentity
	switch kind {
	case ClientWeb:
		runtimeDir := filepath.Dir(socketPath)
		if err := checkPrivateDir(runtimeDir); err != nil {
			return nil, err
		}
		dataDir := filepath.Dir(runtimeDir)
		if err := checkPrivateDir(dataDir); err != nil {
			return nil, err
		}
		id, err := checkPrivateSocket(socketPath)
		if err != nil {
			return nil, err
		}
		preID = &id
	case ClientHook:
		id, err := checkPrivateSocket(socketPath)
		if err != nil {
			return nil, err
		}
		preID = &id
	}

	deadline := effectiveDeadline(ctx, frameTimeout)
	dialer := net.Dialer{Deadline: deadline}
	rawConn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrTimeout
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, ErrTimeout
		}
		return nil, fmt.Errorf("ipc: connect unix socket: %w", err)
	}
	uconn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return nil, ErrInvalidSocket
	}

	// Post-dial TOCTOU + SO_PEERCRED verification for Web and Hook clients.
	if preID != nil {
		if kind == ClientWeb {
			cred, err := security.ReadPeerCred(uconn)
			if err != nil || cred.UID != effectiveUID() {
				_ = uconn.Close()
				return nil, ErrSocketReplaced
			}
		}
		curID, err := checkPrivateSocket(socketPath)
		if err != nil || curID != *preID {
			_ = uconn.Close()
			return nil, ErrSocketReplaced
		}
	}

	hsEnv := ClientEnvelope{
		Kind: ClientEnvelopeHandshake,
		Handshake: &Handshake{
			ProtocolVersion: ProtocolVersion,
			ClientKind:      kind,
			BuildID:         buildID,
			MaxFrame:        uint32(MaxFrameBytes),
		},
	}
	if err := WriteFrameAtDeadline(uconn, hsEnv, MaxFrameBytes, effectiveDeadline(ctx, frameTimeout)); err != nil {
		_ = uconn.Close()
		return nil, mapClientErr(err)
	}

	var ackEnv ServerEnvelope
	if err := ReadFrameAtDeadline(uconn, MaxFrameBytes, effectiveDeadline(ctx, frameTimeout), &ackEnv); err != nil {
		_ = uconn.Close()
		return nil, mapClientErr(err)
	}

	switch ackEnv.Kind {
	case ServerEnvelopeHandshakeAck:
		ack := ackEnv.HandshakeAck
		if ack == nil ||
			ack.ProtocolVersion != ProtocolVersion ||
			ack.MaxFrame == 0 ||
			ack.MaxFrame > uint32(MaxFrameBytes) ||
			!ValidBuildID(ack.BuildID) ||
			(kind == ClientWeb && ack.BuildID != buildID) {
			_ = uconn.Close()
			return nil, ErrInvalidNegotiation
		}
		return &LocalClient{
			conn:           uconn,
			socketPath:     socketPath,
			clientKind:     kind,
			negotiatedMax:  int(ack.MaxFrame),
			frameTimeout:   frameTimeout,
			serverBuildID:  ack.BuildID,
			socketIdentity: preID,
		}, nil
	case ServerEnvelopeError:
		_ = uconn.Close()
		if ackEnv.Error == nil {
			return nil, ErrUnexpectedMessage
		}
		return nil, *ackEnv.Error
	default:
		_ = uconn.Close()
		return nil, ErrUnexpectedMessage
	}
}

// NegotiatedMax returns the negotiated maximum frame payload size in bytes.
func (c *LocalClient) NegotiatedMax() int { return c.negotiatedMax }

// ServerBuildID returns the build_id echoed in HandshakeAck.
func (c *LocalClient) ServerBuildID() string { return c.serverBuildID }

// Close closes the underlying Unix-domain connection.
func (c *LocalClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Call sends a single Command and reads its matching Response or WireError.
// For ClientHook, socket (dev, ino, uid) identity is re-verified after receiving
// the response to prevent post-connect socket replacement attacks.
func (c *LocalClient) Call(ctx context.Context, reqID model.RequestID, cmd Command) (Response, error) {
	if err := reqID.Validate(); err != nil {
		return Response{}, err
	}
	env := ClientEnvelope{
		Kind: ClientEnvelopeCommand,
		Command: &CommandEnvelope{
			RequestID: reqID,
			Command:   cmd,
		},
	}
	if err := WriteFrameAtDeadline(c.conn, env, c.negotiatedMax, effectiveDeadline(ctx, c.frameTimeout)); err != nil {
		return Response{}, mapClientErr(err)
	}

	var reply ServerEnvelope
	if err := ReadFrameAtDeadline(c.conn, c.negotiatedMax, effectiveDeadline(ctx, c.frameTimeout), &reply); err != nil {
		return Response{}, mapClientErr(err)
	}

	switch reply.Kind {
	case ServerEnvelopeResponse:
		if reply.Response == nil || reply.Response.RequestID != reqID {
			return Response{}, ErrRequestIDMismatch
		}
		if err := c.verifyHookSocket(); err != nil {
			return Response{}, err
		}
		return reply.Response.Response, nil
	case ServerEnvelopeError:
		if reply.Error == nil {
			return Response{}, ErrUnexpectedMessage
		}
		if reply.Error.RequestID == nil || *reply.Error.RequestID != reqID {
			return Response{}, ErrRequestIDMismatch
		}
		return Response{}, *reply.Error
	default:
		return Response{}, ErrUnexpectedMessage
	}
}

// ReadNotification waits for an asynchronous server frame (such as ServerStopping)
// until ctx cancels or the peer closes.
func (c *LocalClient) ReadNotification(ctx context.Context) (ServerEnvelope, error) {
	var env ServerEnvelope
	if err := ReadFrameAfterIdle(ctx, c.conn, c.negotiatedMax, c.frameTimeout, &env); err != nil {
		return ServerEnvelope{}, err
	}
	return env, nil
}

// HealthAnyMode sends Command::Health and validates structural invariants
// across all valid operating modes (Normal and Maintenance).
func (c *LocalClient) HealthAnyMode(ctx context.Context) (HealthResponse, error) {
	resp, err := c.Call(ctx, model.NewRequestID(), Command{Kind: CommandHealth})
	if err != nil {
		return HealthResponse{}, err
	}
	if resp.Kind != ResponseHealth || resp.Health == nil {
		return HealthResponse{}, ErrUnexpectedMessage
	}
	if !resp.Health.ValidateAnyMode() {
		return HealthResponse{}, ErrInvalidHealth
	}
	return *resp.Health, nil
}

// Health sends Command::Health and validates that the daemon reports normal readiness.
func (c *LocalClient) Health(ctx context.Context) (HealthResponse, error) {
	health, err := c.HealthAnyMode(ctx)
	if err != nil {
		return HealthResponse{}, err
	}
	if !health.Validate() {
		return HealthResponse{}, ErrInvalidHealth
	}
	return health, nil
}

// RequestRecoveryBarrier executes a validated RecoveryBarrier RPC and verifies
// the terminal response matches the request locator.
func (c *LocalClient) RequestRecoveryBarrier(ctx context.Context, loc RecoveryBarrierLocator) (RecoveryTerminalResponse, error) {
	if !loc.Validate() {
		return RecoveryTerminalResponse{}, model.NewError(model.ErrorInvalidInput, "invalid recovery barrier locator")
	}
	resp, err := c.Call(ctx, model.NewRequestID(), Command{
		Kind:            CommandRecoveryBarrier,
		RecoveryBarrier: &loc,
	})
	if err != nil {
		if code, ok := ErrorCodeOf(err); ok && code == model.ErrorUntrusted {
			return RecoveryTerminalResponse{}, fmt.Errorf("%w: %v", ErrNotAdmitted, err)
		}
		return RecoveryTerminalResponse{}, err
	}
	if resp.Kind != ResponseRecoveryTerminal || resp.RecoveryTerminal == nil {
		return RecoveryTerminalResponse{}, ErrInvalidRecoveryTerminal
	}
	term := *resp.RecoveryTerminal
	if !term.Validate() ||
		term.RecoveryCaptureRequestID != loc.RecoveryCaptureRequestID ||
		term.PendingRevisionID != loc.PendingRevisionID {
		return RecoveryTerminalResponse{}, ErrInvalidRecoveryTerminal
	}
	return term, nil
}

// RequestMcpBinding sends IssueMcpBinding over the hook channel.
func (c *LocalClient) RequestMcpBinding(ctx context.Context, req McpBindingIssueCommand) (McpBindingIssuedResponse, error) {
	resp, err := c.Call(ctx, model.NewRequestID(), Command{
		Kind:            CommandIssueMcpBinding,
		IssueMcpBinding: &req,
	})
	if err != nil {
		return McpBindingIssuedResponse{}, err
	}
	if resp.Kind != ResponseMcpBindingIssued || resp.McpBindingIssued == nil {
		return McpBindingIssuedResponse{}, ErrUnexpectedMessage
	}
	return *resp.McpBindingIssued, nil
}

// ObserveSessionSource validates and sends ObserveSessionSource over the hook channel.
func (c *LocalClient) ObserveSessionSource(ctx context.Context, req ObserveSessionSourceCommand) (SessionSourceObservedResponse, error) {
	if !req.Validate() {
		return SessionSourceObservedResponse{}, model.NewError(model.ErrorInvalidInput, "invalid observe session source command")
	}
	resp, err := c.Call(ctx, model.NewRequestID(), Command{
		Kind:                 CommandObserveSessionSource,
		ObserveSessionSource: &req,
	})
	if err != nil {
		return SessionSourceObservedResponse{}, err
	}
	if resp.Kind != ResponseSessionSourceObserved || resp.SessionSourceObserved == nil {
		return SessionSourceObservedResponse{}, ErrUnexpectedMessage
	}
	return *resp.SessionSourceObserved, nil
}

// RecallCueSession executes the 2-phase single-connection recall cue protocol:
// Authorize -> local expiry check & emit callback -> Outcome.
// Returns true if the cue was emitted and accepted.
func (c *LocalClient) RecallCueSession(
	ctx context.Context,
	snap model.RecallCueSnapshot,
	emit func(model.RecallCueSnapshot) PresentationAttemptState,
) (bool, error) {
	if err := snap.Validate(); err != nil {
		return false, err
	}
	authResp, err := c.Call(ctx, model.NewRequestID(), Command{
		Kind: CommandRecallCue,
		RecallCue: &RecallCueCommand{
			Action:   RecallCueAuthorize,
			Snapshot: snap,
		},
	})
	if err != nil {
		if _, ok := ErrorCodeOf(err); ok {
			return false, fmt.Errorf("%w: %v", ErrNotAdmitted, err)
		}
		return false, err
	}
	if authResp.Kind != ResponseRecallCue || authResp.RecallCue == nil || authResp.RecallCue.Status != RecallCueStatusAuthorized {
		return false, ErrUnexpectedMessage
	}

	nowUS := time.Now().UnixMicro()
	var outcome PresentationAttemptState
	if snap.ExpiresAtUS > nowUS && emit != nil {
		outcome = emit(snap)
	} else {
		outcome = PresentationFailedPreEmit
	}
	if !outcome.IsValidHookOutcome() {
		return false, model.NewError(model.ErrorInvalidInput, "invalid recall cue hook outcome")
	}

	outResp, err := c.Call(ctx, model.NewRequestID(), Command{
		Kind: CommandRecallCue,
		RecallCue: &RecallCueCommand{
			Action:   RecallCueOutcome,
			Snapshot: snap,
			Outcome:  outcome,
		},
	})
	if err != nil {
		return false, err
	}
	if outResp.Kind != ResponseRecallCue || outResp.RecallCue == nil || outResp.RecallCue.Status != RecallCueStatusOutcomeAccepted {
		return false, ErrUnexpectedMessage
	}
	return outcome == PresentationEmitted, nil
}

// HoldWebLease requests an on-demand in-process WebUI HTTP listener on the
// daemon and monitors the UDS connection until the daemon stops or the client
// calls Close (which immediately releases the lease).
func (c *LocalClient) HoldWebLease(
	ctx context.Context,
	port uint16,
	configHash string,
) (WebLeaseReadyResponse, <-chan error, error) {
	cmd := WebLeaseCommand{Port: port, ConfigHash: configHash}
	if !cmd.Validate() {
		return WebLeaseReadyResponse{}, nil, model.NewError(model.ErrorInvalidInput, "invalid web_lease config_hash")
	}
	resp, err := c.Call(ctx, model.NewRequestID(), Command{
		Kind:     CommandWebLease,
		WebLease: &cmd,
	})
	if err != nil {
		return WebLeaseReadyResponse{}, nil, err
	}
	if resp.Kind != ResponseWebLeaseReady || resp.WebLeaseReady == nil || !resp.WebLeaseReady.Validate() {
		return WebLeaseReadyResponse{}, nil, ErrUnexpectedMessage
	}
	ready := *resp.WebLeaseReady

	done := make(chan error, 1)
	go func() {
		var notif ServerEnvelope
		err := ReadFrameAfterIdle(ctx, c.conn, c.negotiatedMax, c.frameTimeout, &notif)
		if err == nil && notif.Kind == ServerEnvelopeNotification &&
			notif.Notification != nil &&
			notif.Notification.Notification == NotificationServerStopping {
			done <- nil
			return
		}
		if errors.Is(err, ErrFrameClosed) || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
			done <- nil
			return
		}
		done <- err
	}()
	return ready, done, nil
}

func (c *LocalClient) verifyHookSocket() error {
	if c.clientKind != ClientHook || c.socketIdentity == nil {
		return nil
	}
	curID, err := checkPrivateSocket(c.socketPath)
	if err != nil || curID != *c.socketIdentity {
		return ErrSocketReplaced
	}
	return nil
}

func effectiveDeadline(ctx context.Context, fallback time.Duration) time.Time {
	now := time.Now()
	d := now.Add(fallback)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(d) {
		return ctxDeadline
	}
	return d
}

func mapClientErr(err error) error {
	if errors.Is(err, ErrFrameTimeout) {
		return ErrTimeout
	}
	return err
}
