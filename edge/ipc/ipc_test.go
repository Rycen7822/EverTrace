//go:build linux

package ipc

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"

	"golang.org/x/sys/unix"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "et-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startTestServer(t *testing.T, opts ServerOptions, handler CommandHandler) (*LocalServer, context.CancelFunc, func() error) {
	t.Helper()
	srv, err := BindServer(shortTempDir(t), opts)
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var (
		errMu  sync.Mutex
		srvErr error
	)
	go func() {
		err := srv.Serve(ctx, handler)
		errMu.Lock()
		srvErr = err
		errMu.Unlock()
		close(done)
	}()
	wait := func() error {
		select {
		case <-done:
			errMu.Lock()
			defer errMu.Unlock()
			return srvErr
		case <-time.After(3 * time.Second):
			t.Errorf("server did not shut down in time")
			return ErrTimeout
		}
	}
	t.Cleanup(func() { cancel(); _ = wait() })
	return srv, cancel, wait
}

func mustConnect(t *testing.T, sock, buildID string, kind ClientKind) *LocalClient {
	t.Helper()
	cli, err := Connect(context.Background(), sock, buildID, kind, time.Second)
	if err != nil {
		t.Fatalf("Connect(%s): %v", kind, err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func rawDialSendRead(t *testing.T, sock string, send func(net.Conn)) (ServerEnvelope, error) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer c.Close()
	send(c)
	var env ServerEnvelope
	err = ReadFrameDeadline(c, MaxFrameBytes, time.Second, &env)
	return env, err
}

func testHealthHandler() Handlers {
	hex64 := strings.Repeat("a", 64)
	return Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			if cmd.Kind == CommandHealth {
				return Response{
					Kind: ResponseHealth,
					Health: &HealthResponse{
						ProtocolVersion: ProtocolVersion, Mode: HealthModeNormal,
						ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1,
					},
				}, nil
			}
			return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
		},
	}
}

func TestSocketPermissionsStaleCleanupAndTOCTOUClose(t *testing.T) {
	dataDir := shortTempDir(t)
	opts := DefaultServerOptions("build-1")
	srv, err := BindServer(dataDir, opts)
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}

	for _, dir := range []string{dataDir, filepath.Join(dataDir, "runtime")} {
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o777 != 0o700 {
			t.Fatalf("%s mode=%o err=%v, want 0700 dir", dir, st.Mode&0o777, err)
		}
	}
	var sockSt unix.Stat_t
	if err := unix.Lstat(srv.SocketPath(), &sockSt); err != nil || sockSt.Mode&unix.S_IFMT != unix.S_IFSOCK || sockSt.Mode&0o777 != 0o600 {
		t.Fatalf("sock mode=%o err=%v, want 0600 sock", sockSt.Mode&0o777, err)
	}
	if _, err := BindServer(dataDir, opts); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second BindServer = %v, want ErrAlreadyRunning", err)
	}

	_ = srv.listener.Close()
	srv2, err := BindServer(dataDir, opts)
	if err != nil {
		t.Fatalf("BindServer over stale socket: %v", err)
	}
	origPath := srv2.SocketPath()
	_ = srv2.listener.Close()
	if err := os.Rename(origPath, origPath+".old"); err != nil {
		t.Fatalf("rename old sock: %v", err)
	}
	srv3, err := BindServer(dataDir, opts)
	if err != nil {
		t.Fatalf("BindServer srv3: %v", err)
	}
	defer srv3.Close()

	var srv3St, afterSt unix.Stat_t
	if err := unix.Lstat(origPath, &srv3St); err != nil || srv3St.Ino == srv2.identity.Ino {
		t.Fatalf("srv3 sock lstat = (ino=%d vs %d, err=%v)", srv3St.Ino, srv2.identity.Ino, err)
	}
	if err := srv2.Close(); err != nil {
		t.Fatalf("srv2.Close: %v", err)
	}
	if err := unix.Lstat(origPath, &afterSt); err != nil || afterSt.Ino != srv3St.Ino || afterSt.Dev != srv3St.Dev {
		t.Fatalf("srv2.Close disrupted replaced socket: err=%v", err)
	}

	badDir := shortTempDir(t)
	badRuntime := filepath.Join(badDir, "runtime")
	if err := os.Mkdir(badRuntime, 0o755); err != nil {
		t.Fatalf("mkdir badRuntime: %v", err)
	}
	_ = os.Chmod(badRuntime, 0o755)
	if _, err := BindServer(badDir, opts); !errors.Is(err, ErrInvalidRuntimeDirectory) {
		t.Fatalf("permissive runtime dir = %v, want ErrInvalidRuntimeDirectory", err)
	}
}

func TestHandshakeValidationPeerCredAndWebBuildID(t *testing.T) {
	var seenCred atomic.Pointer[PeerCredentials]
	h := testHealthHandler()
	origHandle := h.Handle
	h.Handle = func(ctx context.Context, cc *ConnContext, reqID model.RequestID, cmd Command) (Response, error) {
		if cc.PeerCred != nil {
			cp := *cc.PeerCred
			seenCred.Store(&cp)
		}
		return origHandle(ctx, cc, reqID, cmd)
	}

	srv, _, _ := startTestServer(t, DefaultServerOptions("ver-exact-1"), h)

	cli := mustConnect(t, srv.SocketPath(), "other-cli-build", ClientCLI)
	if health, err := cli.Health(context.Background()); err != nil || !health.Validate() {
		t.Fatalf("CLI Health: %+v err=%v", health, err)
	}
	if cred := seenCred.Load(); cred == nil || cred.PID != int32(os.Getpid()) || cred.UID != uint32(os.Geteuid()) {
		t.Fatalf("unexpected SO_PEERCRED: %+v", cred)
	}

	webCli := mustConnect(t, srv.SocketPath(), "ver-exact-1", ClientWeb)
	if _, err := webCli.Health(context.Background()); err != nil {
		t.Fatalf("verified Web health: %v", err)
	}

	if reply, err := rawDialSendRead(t, srv.SocketPath(), func(c net.Conn) {
		_ = WriteFrameDeadline(c, ClientEnvelope{
			Kind:      ClientEnvelopeHandshake,
			Handshake: &Handshake{ProtocolVersion: ProtocolVersion, ClientKind: ClientWeb, BuildID: "wrong-build-id", MaxFrame: MaxFrameBytes},
		}, MaxFrameBytes, time.Second)
	}); !errors.Is(err, ErrFrameClosed) {
		t.Fatalf("mismatched Web build_id expected ErrFrameClosed, got reply=%#v err=%v", reply, err)
	}

	preID := model.NewRequestID()
	for _, tc := range []struct {
		name      string
		send      func(net.Conn)
		wantCode  model.ErrorCode
		wantReqID *model.RequestID
	}{
		{
			"version_mismatch",
			func(c net.Conn) {
				_ = WriteFrameDeadline(c, ClientEnvelope{
					Kind:      ClientEnvelopeHandshake,
					Handshake: &Handshake{ProtocolVersion: 99, ClientKind: ClientCLI, BuildID: "v1", MaxFrame: MaxFrameBytes},
				}, MaxFrameBytes, time.Second)
			},
			model.ErrorProtocolMismatch, nil,
		},
		{
			"pre_handshake_cmd",
			func(c net.Conn) {
				_ = WriteFrameDeadline(c, ClientEnvelope{
					Kind:    ClientEnvelopeCommand,
					Command: &CommandEnvelope{RequestID: preID, Command: Command{Kind: CommandHealth}},
				}, MaxFrameBytes, time.Second)
			},
			model.ErrorInvalidInput, &preID,
		},
		{
			"oversize_frame",
			func(c net.Conn) {
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(MaxFrameBytes+1))
				_, _ = c.Write(hdr[:])
			},
			model.ErrorResourceExhausted, nil,
		},
	} {
		env, err := rawDialSendRead(t, srv.SocketPath(), tc.send)
		if err != nil || env.Kind != ServerEnvelopeError || env.Error == nil || env.Error.Code != tc.wantCode {
			t.Fatalf("%s: got (%#v, %v), want error code %s", tc.name, env, err, tc.wantCode)
		}
		if tc.wantReqID != nil && (env.Error.RequestID == nil || *env.Error.RequestID != *tc.wantReqID) {
			t.Fatalf("%s: reqID=%v, want %s", tc.name, env.Error.RequestID, *tc.wantReqID)
		}
	}
}

func TestClientKindAuthorizationMatrix(t *testing.T) {
	hex64 := strings.Repeat("b", 64)
	srv, _, _ := startTestServer(t, DefaultServerOptions("auth-v1"), Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			switch cmd.Kind {
			case CommandHealth:
				return Response{Kind: ResponseHealth, Health: &HealthResponse{ProtocolVersion: 1, Mode: HealthModeNormal, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1}}, nil
			case CommandConfigReload:
				return Response{Kind: ResponseConfigReload, ConfigReload: &ConfigReloadResponse{Outcome: ConfigReloadApplied}}, nil
			case CommandObserveSessionSource:
				return Response{Kind: ResponseSessionSourceObserved, SessionSourceObserved: &SessionSourceObservedResponse{}}, nil
			default:
				return Response{}, nil
			}
		},
	})

	for _, tc := range []struct {
		name string
		kind ClientKind
		cmd  Command
	}{
		{"Hook->ConfigReload", ClientHook, Command{Kind: CommandConfigReload}},
		{"CLI->McpCall", ClientCLI, Command{Kind: CommandMcpCall, McpCall: &McpCallCommand{
			Input: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}}, ClientCwd: "/tmp",
		}}},
		{"CLI->WebLease", ClientCLI, Command{Kind: CommandWebLease, WebLease: &WebLeaseCommand{Port: 0, ConfigHash: hex64}}},
		{"Web->ConfigReload", ClientWeb, Command{Kind: CommandConfigReload}},
		{"MCP->ObserveSessionSource", ClientMCP, Command{Kind: CommandObserveSessionSource, ObserveSessionSource: &ObserveSessionSourceCommand{SessionID: "s1", TranscriptPath: "/tmp/t.jsonl"}}},
	} {
		cli := mustConnect(t, srv.SocketPath(), "auth-v1", tc.kind)
		_, err := cli.Call(context.Background(), model.NewRequestID(), tc.cmd)
		if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
			t.Fatalf("%s got %v, want untrusted", tc.name, err)
		}
	}
}

func TestIdleVsPartialFrameTimeout(t *testing.T) {
	srv, _, _ := startTestServer(t, ServerOptions{
		BuildID: "timeout-v1", FrameTimeout: 150 * time.Millisecond, WebReadTimeout: 2 * time.Second,
		ConnectionLimit: 8, ShutdownGrace: time.Second,
	}, testHealthHandler())

	cli := mustConnect(t, srv.SocketPath(), "timeout-v1", ClientCLI)
	time.Sleep(300 * time.Millisecond)
	if _, err := cli.Health(context.Background()); err != nil {
		t.Fatalf("Health after idle failed: %v", err)
	}
	if _, err := cli.conn.Write([]byte{0x00}); err != nil {
		t.Fatalf("write partial byte: %v", err)
	}
	var errEnv ServerEnvelope
	if err := ReadFrameDeadline(cli.conn, MaxFrameBytes, time.Second, &errEnv); err != nil ||
		errEnv.Kind != ServerEnvelopeError || errEnv.Error == nil || errEnv.Error.Code != model.ErrorInvalidInput {
		t.Fatalf("partial frame timeout = (%#v, %v), want invalid_input", errEnv, err)
	}
}

func TestReadCancellationVsDurableWriteSurvival(t *testing.T) {
	readStarted, readCanceled := make(chan struct{}, 2), make(chan struct{}, 2)
	durableStarted, durableCompleted := make(chan struct{}, 1), make(chan struct{}, 1)
	readCmd := Command{
		Kind:            CommandHumanGovernance,
		HumanGovernance: &HumanGovernanceRequest{Operation: HumanGovernanceRead, Read: &HumanReadRequest{Kind: HumanReadState}},
	}
	h := Handlers{
		Handle: func(ctx context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			switch cmd.Kind {
			case CommandHumanGovernance:
				readStarted <- struct{}{}
				<-ctx.Done()
				readCanceled <- struct{}{}
				return Response{}, model.NewError(model.ErrorInternal, "cancelled")
			case CommandTriggerDeepDream:
				durableStarted <- struct{}{}
				time.Sleep(150 * time.Millisecond)
				if ctx.Err() != nil {
					return Response{}, model.NewError(model.ErrorInternal, "durable write was unexpectedly cancelled")
				}
				durableCompleted <- struct{}{}
				return Response{
					Kind:               ResponseDeepDreamTriggered,
					DeepDreamTriggered: &DeepDreamTriggerResponse{Status: DeepDreamQueued, QueuedJobIDs: codec.NonNilSlice[model.JobID]{model.NewJobID()}},
				}, nil
			default:
				return Response{}, nil
			}
		},
	}

	srv, _, _ := startTestServer(t, ServerOptions{
		BuildID: "cancel-v1", FrameTimeout: time.Second, WebReadTimeout: 250 * time.Millisecond,
		ConnectionLimit: 8, ShutdownGrace: time.Second,
	}, h)

	cli1 := mustConnect(t, srv.SocketPath(), "cancel-v1", ClientCLI)
	_ = WriteFrameDeadline(cli1.conn, ClientEnvelope{Kind: ClientEnvelopeCommand, Command: &CommandEnvelope{RequestID: model.NewRequestID(), Command: readCmd}}, MaxFrameBytes, time.Second)
	<-readStarted
	_ = cli1.Close()
	select {
	case <-readCanceled:
	case <-time.After(time.Second):
		t.Fatal("read handler was NOT cancelled on peer EOF")
	}

	cli2 := mustConnect(t, srv.SocketPath(), "cancel-v1", ClientCLI)
	_ = WriteFrameDeadline(cli2.conn, ClientEnvelope{Kind: ClientEnvelopeCommand, Command: &CommandEnvelope{RequestID: model.NewRequestID(), Command: readCmd}}, MaxFrameBytes, time.Second)
	<-readStarted
	_, _ = cli2.conn.Write([]byte{'X'})
	var pipeErr ServerEnvelope
	if err := ReadFrameDeadline(cli2.conn, MaxFrameBytes, time.Second, &pipeErr); err != nil ||
		pipeErr.Kind != ServerEnvelopeError || pipeErr.Error == nil || pipeErr.Error.Code != model.ErrorInvalidInput {
		t.Fatalf("pipelined byte = (%#v, %v), want invalid_input", pipeErr, err)
	}
	<-readCanceled

	cli3 := mustConnect(t, srv.SocketPath(), "cancel-v1", ClientCLI)
	if _, err := cli3.Call(context.Background(), model.NewRequestID(), readCmd); err == nil {
		t.Fatal("expected WebReadTimeout error")
	} else if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorResourceExhausted {
		t.Fatalf("expected resource_exhausted on WebReadTimeout, got %v", err)
	}
	<-readCanceled

	cli4 := mustConnect(t, srv.SocketPath(), "cancel-v1", ClientCLI)
	_ = WriteFrameDeadline(cli4.conn, ClientEnvelope{
		Kind:    ClientEnvelopeCommand,
		Command: &CommandEnvelope{RequestID: model.NewRequestID(), Command: Command{Kind: CommandTriggerDeepDream, TriggerDeepDream: &TriggerDeepDreamCommand{}}},
	}, MaxFrameBytes, time.Second)
	<-durableStarted
	_ = cli4.Close()
	select {
	case <-durableCompleted:
	case <-time.After(time.Second):
		t.Fatal("durable write did NOT survive client disconnect")
	}
}

func TestWebLeaseReleaseOnEOFAndShutdown(t *testing.T) {
	hex64 := strings.Repeat("e", 64)
	var leaseActive atomic.Bool
	releasedCh := make(chan struct{}, 2)

	srv, cancelSrv, srvDone := startTestServer(t, DefaultServerOptions("web-v1"), Handlers{
		WebLease: func(_ context.Context, cc *ConnContext, req WebLeaseCommand, release <-chan struct{}) (WebLeaseReadyResponse, error) {
			if !cc.VerifiedWeb {
				return WebLeaseReadyResponse{}, model.NewError(model.ErrorUntrusted, "unverified web")
			}
			if !leaseActive.CompareAndSwap(false, true) {
				return WebLeaseReadyResponse{}, model.NewError(model.ErrorConflict, "lease already active")
			}
			go func() {
				<-release
				leaseActive.Store(false)
				releasedCh <- struct{}{}
			}()
			port := req.Port
			if port == 0 {
				port = 18473
			}
			return WebLeaseReadyResponse{Port: port, URL: "http://127.0.0.1:18473/"}, nil
		},
	})

	w1 := mustConnect(t, srv.SocketPath(), "web-v1", ClientWeb)
	ready, done1, err := w1.HoldWebLease(context.Background(), 18473, hex64)
	if err != nil || ready.Port != 18473 || ready.URL != "http://127.0.0.1:18473/" {
		t.Fatalf("first HoldWebLease = (%+v, %v)", ready, err)
	}

	w2 := mustConnect(t, srv.SocketPath(), "web-v1", ClientWeb)
	if _, _, err := w2.HoldWebLease(context.Background(), 18474, hex64); err == nil {
		t.Fatal("expected second concurrent WebLease to conflict")
	} else if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict, got %v", err)
	}

	_ = w1.Close()
	select {
	case <-releasedCh:
	case <-time.After(time.Second):
		t.Fatal("WebLease was not released after client EOF")
	}
	<-done1

	w3 := mustConnect(t, srv.SocketPath(), "web-v1", ClientWeb)
	_, done3, err := w3.HoldWebLease(context.Background(), 0, hex64)
	if err != nil {
		t.Fatalf("w3 HoldWebLease: %v", err)
	}
	cancelSrv()
	select {
	case <-releasedCh:
	case <-time.After(time.Second):
		t.Fatal("WebLease was not released on daemon shutdown")
	}
	if err := <-done3; err != nil {
		t.Fatalf("w3 expected clean ServerStopping, got %v", err)
	}
	if err := srvDone(); err != nil {
		t.Fatalf("server shutdown error: %v", err)
	}
}

func TestGracefulServerStoppingNotification(t *testing.T) {
	srv, cancelSrv, srvDone := startTestServer(t, DefaultServerOptions("stop-v1"), Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, _ Command) (Response, error) {
			return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
		},
	})

	idleCli := mustConnect(t, srv.SocketPath(), "stop-v1", ClientCLI)
	notifCh, errCh := make(chan ServerEnvelope, 1), make(chan error, 1)
	go func() {
		var env ServerEnvelope
		if err := ReadFrameAfterIdle(context.Background(), idleCli.conn, idleCli.negotiatedMax, idleCli.frameTimeout, &env); err != nil {
			errCh <- err
			return
		}
		notifCh <- env
	}()

	time.Sleep(50 * time.Millisecond)
	cancelSrv()
	select {
	case env := <-notifCh:
		if env.Kind != ServerEnvelopeNotification || env.Notification == nil || env.Notification.Notification != NotificationServerStopping {
			t.Fatalf("expected server_stopping, got %#v", env)
		}
	case err := <-errCh:
		t.Fatalf("ReadNotification error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive ServerStopping notification")
	}
	if err := srvDone(); err != nil {
		t.Fatalf("server exit err: %v", err)
	}
}

func TestDuplicateHandshakeInvalidWireAndHookHelpers(t *testing.T) {
	srv, _, _ := startTestServer(t, DefaultServerOptions("hook-v1"), Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			switch cmd.Kind {
			case CommandIssueMcpBinding:
				return Response{
					Kind:             ResponseMcpBindingIssued,
					McpBindingIssued: &McpBindingIssuedResponse{BoundWorkspace: "@bound:v1:" + model.NewRequestID().String(), ExpiresAtUS: time.Now().Add(5 * time.Second).UnixMicro()},
				}, nil
			case CommandObserveSessionSource:
				return Response{Kind: ResponseSessionSourceObserved, SessionSourceObserved: &SessionSourceObservedResponse{Changed: true}}, nil
			default:
				return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	})

	cli := mustConnect(t, srv.SocketPath(), "hook-v1", ClientCLI)
	_ = WriteFrameDeadline(cli.conn, ClientEnvelope{
		Kind:      ClientEnvelopeHandshake,
		Handshake: &Handshake{ProtocolVersion: ProtocolVersion, ClientKind: ClientCLI, BuildID: "hook-v1", MaxFrame: MaxFrameBytes},
	}, MaxFrameBytes, time.Second)
	var dupErr ServerEnvelope
	if err := ReadFrameDeadline(cli.conn, MaxFrameBytes, time.Second, &dupErr); err != nil ||
		dupErr.Kind != ServerEnvelopeError || dupErr.Error == nil || dupErr.Error.Code != model.ErrorInvalidInput {
		t.Fatalf("duplicate handshake = (%#v, %v), want invalid_input", dupErr, err)
	}

	hook := mustConnect(t, srv.SocketPath(), "hook-v1", ClientHook)
	binding, err := hook.RequestMcpBinding(context.Background(), McpBindingIssueCommand{
		SessionID: "s1", TurnID: "t1", ToolUseID: "u1", LauncherProtocolRevision: 1,
		OriginalInput: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}},
	})
	if err != nil || !strings.HasPrefix(binding.BoundWorkspace, "@bound:v1:") {
		t.Fatalf("RequestMcpBinding: %+v err=%v", binding, err)
	}
	if obs, err := hook.ObserveSessionSource(context.Background(), ObserveSessionSourceCommand{SessionID: "s1", TranscriptPath: "/tmp/rollout.jsonl"}); err != nil || !obs.Changed {
		t.Fatalf("ObserveSessionSource: %+v err=%v", obs, err)
	}
}

func TestConnectionLimitAndConcurrentClientsRace(t *testing.T) {
	srv, _, _ := startTestServer(t, ServerOptions{
		BuildID: "stress-v1", FrameTimeout: 2 * time.Second, WebReadTimeout: 2 * time.Second,
		ConnectionLimit: 4, ShutdownGrace: time.Second,
	}, testHealthHandler())

	kinds := []ClientKind{ClientCLI, ClientHook, ClientMCP, ClientWeb}
	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cli, err := Connect(context.Background(), srv.SocketPath(), "stress-v1", kinds[idx%4], 2*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			defer cli.Close()
			if _, err := cli.Health(context.Background()); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent client failed: %v", err)
	}
}

func TestHealthAnyModeAndValidateMaintenance(t *testing.T) {
	hex64 := strings.Repeat("b", 64)
	normal := HealthResponse{ProtocolVersion: ProtocolVersion, Mode: HealthModeNormal, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1}
	maint := normal
	maint.Mode = HealthModeMaintenance
	if !normal.Validate() || !normal.ValidateAnyMode() || maint.Validate() || !maint.ValidateAnyMode() {
		t.Fatalf("health mode validation invariant failed: normal=%+v maint=%+v", normal, maint)
	}

	for i, tc := range []HealthResponse{
		{ProtocolVersion: ProtocolVersion, Mode: HealthMode("bogus"), ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1},
		{ProtocolVersion: 99, Mode: HealthModeMaintenance, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1},
		{ProtocolVersion: ProtocolVersion, Mode: HealthModeMaintenance, ConfigVersion: 2, EffectiveConfigHash: hex64, AlgorithmRevision: 1},
		{ProtocolVersion: ProtocolVersion, Mode: HealthModeMaintenance, ConfigVersion: 1, EffectiveConfigHash: "short", AlgorithmRevision: 1},
		{ProtocolVersion: ProtocolVersion, Mode: HealthModeMaintenance, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 0},
	} {
		if tc.ValidateAnyMode() || tc.Validate() {
			t.Fatalf("badHealths[%d] unexpectedly validated: %+v", i, tc)
		}
	}

	var curHealth atomic.Pointer[HealthResponse]
	curHealth.Store(&maint)
	srv, _, _ := startTestServer(t, DefaultServerOptions("ver-maint-1"), Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			if cmd.Kind == CommandHealth {
				h := *curHealth.Load()
				return Response{Kind: ResponseHealth, Health: &h}, nil
			}
			return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
		},
	})

	cli := mustConnect(t, srv.SocketPath(), "ver-maint-1", ClientCLI)
	if _, err := cli.Health(context.Background()); !errors.Is(err, ErrInvalidHealth) {
		t.Fatalf("Health() during maintenance = %v, want ErrInvalidHealth", err)
	}
	if got, err := cli.HealthAnyMode(context.Background()); err != nil || got.Mode != HealthModeMaintenance ||
		got.EffectiveConfigHash != hex64 || got.AlgorithmRevision != 1 {
		t.Fatalf("HealthAnyMode() = (%+v, %v)", got, err)
	}
	corrupt := maint
	corrupt.EffectiveConfigHash = "not-hex64"
	curHealth.Store(&corrupt)
	if _, err := cli.HealthAnyMode(context.Background()); !errors.Is(err, ErrInvalidHealth) {
		t.Fatalf("HealthAnyMode() with corrupt hash = %v, want ErrInvalidHealth", err)
	}
}
