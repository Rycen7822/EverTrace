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

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/model"

	"golang.org/x/sys/unix"
)

// shortTempDir allocates a short /tmp/et-* directory so runtime/evertraced-v1.sock
// always stays well below Linux's 108-byte sun_path limit.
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
	dataDir := shortTempDir(t)
	srv, err := BindServer(dataDir, opts)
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
	t.Cleanup(func() {
		cancel()
		_ = wait()
	})
	return srv, cancel, wait
}

func testHealthHandler() Handlers {
	hex64 := strings.Repeat("a", 64)
	return Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			if cmd.Kind == CommandHealth {
				return Response{
					Kind: ResponseHealth,
					Health: &HealthResponse{
						ProtocolVersion:     ProtocolVersion,
						Mode:                HealthModeNormal,
						ConfigVersion:       1,
						EffectiveConfigHash: hex64,
						AlgorithmRevision:   1,
					},
				}, nil
			}
			return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
		},
	}
}

func TestResolveDataDir(t *testing.T) {
	env := map[string]string{
		"ET_ROOT": "/var/lib/evertrace",
		"REL_VAR": "relative/path",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	cases := []struct {
		raw  string
		home string
		want string
		ok   bool
	}{
		{"/abs/dir", "/home/u", "/abs/dir", true},
		{"~", "/home/u", "/home/u", true},
		{"~/.evertrace", "/home/u", "/home/u/.evertrace", true},
		{"$ET_ROOT", "/home/u", "/var/lib/evertrace", true},
		{"$ET_ROOT/data", "/home/u", "/var/lib/evertrace/data", true},
		{"${ET_ROOT}/data", "/home/u", "/var/lib/evertrace/data", true},
		{"", "/home/u", "", false},
		{"relative/dir", "/home/u", "", false},
		{"~", "", "", false},
		{"$REL_VAR/data", "/home/u", "", false},
		{"${ET_ROOT}bad", "/home/u", "", false},
		{"${1BAD}/data", "/home/u", "", false},
		{"/abs/\x00bad", "/home/u", "", false},
	}
	for _, tc := range cases {
		got, err := ResolveDataDir(tc.raw, tc.home, lookup)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("ResolveDataDir(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("ResolveDataDir(%q) = %q, expected error", tc.raw, got)
		}
	}
}

func TestSocketPermissionsStaleCleanupAndTOCTOUClose(t *testing.T) {
	dataDir := shortTempDir(t)
	opts := DefaultServerOptions("build-1")
	srv, err := BindServer(dataDir, opts)
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}

	// Verify 0700 on dataDir & runtimeDir, 0600 on socket.
	for _, dir := range []string{dataDir, filepath.Join(dataDir, "runtime")} {
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil {
			t.Fatalf("lstat %s: %v", dir, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o777 != 0o700 {
			t.Fatalf("%s mode=%o, want 0700 dir", dir, st.Mode&0o777)
		}
	}
	var sockSt unix.Stat_t
	if err := unix.Lstat(srv.SocketPath(), &sockSt); err != nil {
		t.Fatalf("lstat sock: %v", err)
	}
	if sockSt.Mode&unix.S_IFMT != unix.S_IFSOCK || sockSt.Mode&0o777 != 0o600 {
		t.Fatalf("sock mode=%o, want 0600 sock", sockSt.Mode&0o777)
	}

	// Live socket must reject a second BindServer with ErrAlreadyRunning.
	if _, err := BindServer(dataDir, opts); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second BindServer = %v, want ErrAlreadyRunning", err)
	}

	// Close listener WITHOUT unlinking so socket becomes stale on disk.
	_ = srv.listener.Close()

	// New BindServer must detect ECONNREFUSED, verify (dev,ino,uid), clean up, and bind.
	srv2, err := BindServer(dataDir, opts)
	if err != nil {
		t.Fatalf("BindServer over stale socket: %v", err)
	}

	// Now simulate TOCTOU replacement: close srv2's listener, rename away its
	// socket (keeping its inode allocated so the kernel cannot immediately reuse
	// the exact same inode number on ext4), bind srv3 at the same path (distinct
	// inode), then verify srv2.Close() does NOT unlink srv3's socket!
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

	var srv3St unix.Stat_t
	if err := unix.Lstat(origPath, &srv3St); err != nil {
		t.Fatalf("lstat srv3 sock: %v", err)
	}
	if srv3St.Ino == srv2.identity.Ino {
		t.Fatalf("test setup error: srv3 reused srv2 inode %d", srv3St.Ino)
	}

	if err := srv2.Close(); err != nil {
		t.Fatalf("srv2.Close: %v", err)
	}

	// srv3's socket MUST still exist with identical inode!
	var afterSt unix.Stat_t
	if err := unix.Lstat(origPath, &afterSt); err != nil {
		t.Fatalf("srv2.Close deleted replaced socket! lstat err=%v", err)
	}
	if afterSt.Ino != srv3St.Ino || afterSt.Dev != srv3St.Dev {
		t.Fatalf("socket identity unexpectedly changed")
	}

	// Permissive runtime dir (0755) must be rejected.
	badDir := shortTempDir(t)
	badRuntime := filepath.Join(badDir, "runtime")
	if err := os.Mkdir(badRuntime, 0o755); err != nil {
		t.Fatalf("mkdir badRuntime: %v", err)
	}
	if err := os.Chmod(badRuntime, 0o755); err != nil {
		t.Fatalf("chmod badRuntime: %v", err)
	}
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

	opts := DefaultServerOptions("ver-exact-1")
	srv, _, _ := startTestServer(t, opts, h)

	// 1. Valid CLI client succeeds and server observes SO_PEERCRED matching our PID/UID.
	cli, err := Connect(context.Background(), srv.SocketPath(), "other-cli-build", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("CLI connect: %v", err)
	}
	health, err := cli.Health(context.Background())
	if err != nil || !health.Validate() {
		t.Fatalf("CLI Health: %+v err=%v", health, err)
	}
	_ = cli.Close()

	cred := seenCred.Load()
	if cred == nil || cred.PID != int32(os.Getpid()) || cred.UID != uint32(os.Geteuid()) {
		t.Fatalf("unexpected SO_PEERCRED: %+v", cred)
	}

	// 2. Web client with mismatched build_id MUST be silently closed (NO ack, NO WireError).
	rawConn, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer rawConn.Close()
	badWebHS := ClientEnvelope{
		Kind: ClientEnvelopeHandshake,
		Handshake: &Handshake{
			ProtocolVersion: ProtocolVersion,
			ClientKind:      ClientWeb,
			BuildID:         "wrong-build-id",
			MaxFrame:        MaxFrameBytes,
		},
	}
	if err := WriteFrameDeadline(rawConn, badWebHS, MaxFrameBytes, time.Second); err != nil {
		t.Fatalf("write bad web handshake: %v", err)
	}
	var reply ServerEnvelope
	err = ReadFrameDeadline(rawConn, MaxFrameBytes, time.Second, &reply)
	if !errors.Is(err, ErrFrameClosed) {
		t.Fatalf("mismatched Web build_id expected silent EOF (ErrFrameClosed), got reply=%#v err=%v", reply, err)
	}

	// 3. Web client with exact matching build_id succeeds.
	webCli, err := Connect(context.Background(), srv.SocketPath(), "ver-exact-1", ClientWeb, time.Second)
	if err != nil {
		t.Fatalf("verified Web connect: %v", err)
	}
	if _, err := webCli.Health(context.Background()); err != nil {
		t.Fatalf("verified Web health: %v", err)
	}
	_ = webCli.Close()

	// 4. Protocol version mismatch returns WireError(protocol_mismatch).
	rawConn2, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatalf("dial rawConn2: %v", err)
	}
	defer rawConn2.Close()
	_ = WriteFrameDeadline(rawConn2, ClientEnvelope{
		Kind: ClientEnvelopeHandshake,
		Handshake: &Handshake{
			ProtocolVersion: 99,
			ClientKind:      ClientCLI,
			BuildID:         "v1",
			MaxFrame:        MaxFrameBytes,
		},
	}, MaxFrameBytes, time.Second)
	var errEnv ServerEnvelope
	if err := ReadFrameDeadline(rawConn2, MaxFrameBytes, time.Second, &errEnv); err != nil {
		t.Fatalf("read version mismatch err: %v", err)
	}
	if errEnv.Kind != ServerEnvelopeError || errEnv.Error == nil || errEnv.Error.Code != model.ErrorProtocolMismatch {
		t.Fatalf("expected protocol_mismatch, got %#v", errEnv)
	}

	// 5. Command before handshake returns WireError(invalid_input) with request_id.
	rawConn3, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatalf("dial rawConn3: %v", err)
	}
	defer rawConn3.Close()
	preID := model.NewRequestID()
	_ = WriteFrameDeadline(rawConn3, ClientEnvelope{
		Kind:    ClientEnvelopeCommand,
		Command: &CommandEnvelope{RequestID: preID, Command: Command{Kind: CommandHealth}},
	}, MaxFrameBytes, time.Second)
	var preErr ServerEnvelope
	if err := ReadFrameDeadline(rawConn3, MaxFrameBytes, time.Second, &preErr); err != nil {
		t.Fatalf("read pre-handshake err: %v", err)
	}
	if preErr.Kind != ServerEnvelopeError || preErr.Error == nil ||
		preErr.Error.Code != model.ErrorInvalidInput || preErr.Error.RequestID == nil || *preErr.Error.RequestID != preID {
		t.Fatalf("expected invalid_input with reqID=%s, got %#v", preID, preErr)
	}

	// 6. Oversize frame returns WireError(resource_exhausted).
	rawConn4, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatalf("dial rawConn4: %v", err)
	}
	defer rawConn4.Close()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(MaxFrameBytes+1))
	_, _ = rawConn4.Write(hdr[:])
	var ovErr ServerEnvelope
	if err := ReadFrameDeadline(rawConn4, MaxFrameBytes, time.Second, &ovErr); err != nil {
		t.Fatalf("read oversize err: %v", err)
	}
	if ovErr.Kind != ServerEnvelopeError || ovErr.Error == nil || ovErr.Error.Code != model.ErrorResourceExhausted {
		t.Fatalf("expected resource_exhausted, got %#v", ovErr)
	}
}

func TestClientKindAuthorizationMatrix(t *testing.T) {
	hex64 := strings.Repeat("b", 64)
	h := Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			switch cmd.Kind {
			case CommandHealth:
				return Response{Kind: ResponseHealth, Health: &HealthResponse{ProtocolVersion: 1, Mode: HealthModeNormal, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1}}, nil
			case CommandConfigRead:
				return Response{Kind: ResponseConfigDocument, ConfigDocument: &ConfigDocumentResponse{Source: "", FileHash: hex64}}, nil
			case CommandObserveSessionSource:
				return Response{Kind: ResponseSessionSourceObserved, SessionSourceObserved: &SessionSourceObservedResponse{Changed: false}}, nil
			default:
				return Response{}, nil
			}
		},
	}

	srv, _, _ := startTestServer(t, DefaultServerOptions("auth-v1"), h)

	// Hook attempting Cli command ConfigRead -> WireError(untrusted).
	hookCli, err := Connect(context.Background(), srv.SocketPath(), "auth-v1", ClientHook, time.Second)
	if err != nil {
		t.Fatalf("hook connect: %v", err)
	}
	defer hookCli.Close()
	_, err = hookCli.Call(context.Background(), model.NewRequestID(), Command{Kind: CommandConfigRead})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("Hook->ConfigRead got %v, want untrusted", err)
	}

	// CLI attempting McpCall -> WireError(untrusted).
	cli, err := Connect(context.Background(), srv.SocketPath(), "auth-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("cli connect: %v", err)
	}
	defer cli.Close()
	_, err = cli.Call(context.Background(), model.NewRequestID(), Command{
		Kind: CommandMcpCall,
		McpCall: &McpCallCommand{
			Input: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}}, ClientCwd: "/tmp",
		},
	})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("CLI->McpCall got %v, want untrusted", err)
	}

	// CLI attempting WebLease -> WireError(untrusted).
	_, err = cli.Call(context.Background(), model.NewRequestID(), Command{
		Kind:     CommandWebLease,
		WebLease: &WebLeaseCommand{Port: 0, ConfigHash: hex64},
	})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("CLI->WebLease got %v, want untrusted", err)
	}

	// Web attempting ConfigRead (now in-process, retired from UDS Web) -> WireError(untrusted).
	webCli, err := Connect(context.Background(), srv.SocketPath(), "auth-v1", ClientWeb, time.Second)
	if err != nil {
		t.Fatalf("web connect: %v", err)
	}
	defer webCli.Close()
	_, err = webCli.Call(context.Background(), model.NewRequestID(), Command{Kind: CommandConfigRead})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("Web->ConfigRead got %v, want untrusted", err)
	}

	// MCP attempting ObserveSessionSource -> WireError(untrusted).
	mcpCli, err := Connect(context.Background(), srv.SocketPath(), "auth-v1", ClientMCP, time.Second)
	if err != nil {
		t.Fatalf("mcp connect: %v", err)
	}
	defer mcpCli.Close()
	_, err = mcpCli.Call(context.Background(), model.NewRequestID(), Command{
		Kind:                 CommandObserveSessionSource,
		ObserveSessionSource: &ObserveSessionSourceCommand{SessionID: "s1", TranscriptPath: "/tmp/t.jsonl"},
	})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("MCP->ObserveSessionSource got %v, want untrusted", err)
	}
}

func TestIdleVsPartialFrameTimeout(t *testing.T) {
	opts := ServerOptions{
		BuildID:         "timeout-v1",
		FrameTimeout:    150 * time.Millisecond,
		WebReadTimeout:  2 * time.Second,
		ConnectionLimit: 8,
		ShutdownGrace:   time.Second,
	}
	srv, _, _ := startTestServer(t, opts, testHealthHandler())

	// Persistent CLI connection idles LONGER than FrameTimeout (300ms > 150ms) and still succeeds!
	cli, err := Connect(context.Background(), srv.SocketPath(), "timeout-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cli.Close()
	time.Sleep(300 * time.Millisecond)
	if _, err := cli.Health(context.Background()); err != nil {
		t.Fatalf("Health after idle failed: %v", err)
	}

	// Partial frame (byte 0 sent, rest withheld) MUST time out at FrameTimeout and return WireError(invalid_input).
	if _, err := cli.conn.Write([]byte{0x00}); err != nil {
		t.Fatalf("write partial byte: %v", err)
	}
	var errEnv ServerEnvelope
	if err := ReadFrameDeadline(cli.conn, MaxFrameBytes, time.Second, &errEnv); err != nil {
		t.Fatalf("expected wire error on partial frame timeout, got %v", err)
	}
	if errEnv.Kind != ServerEnvelopeError || errEnv.Error == nil || errEnv.Error.Code != model.ErrorInvalidInput {
		t.Fatalf("expected invalid_input on partial frame timeout, got %#v", errEnv)
	}
}

func TestReadCancellationVsDurableWriteSurvival(t *testing.T) {
	hex64 := strings.Repeat("c", 64)
	readStarted := make(chan struct{}, 2)
	readCanceled := make(chan struct{}, 2)
	durableStarted := make(chan struct{}, 1)
	durableCompleted := make(chan struct{}, 1)

	h := Handlers{
		Handle: func(ctx context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			switch cmd.Kind {
			case CommandConfigRead:
				readStarted <- struct{}{}
				<-ctx.Done()
				readCanceled <- struct{}{}
				return Response{}, model.NewError(model.ErrorInternal, "cancelled")
			case CommandTriggerDeepDream:
				durableStarted <- struct{}{}
				// Simulate slow durable commit AFTER peer disconnects.
				time.Sleep(150 * time.Millisecond)
				if ctx.Err() != nil {
					return Response{}, model.NewError(model.ErrorInternal, "durable write was unexpectedly cancelled")
				}
				durableCompleted <- struct{}{}
				return Response{
					Kind: ResponseDeepDreamTriggered,
					DeepDreamTriggered: &DeepDreamTriggerResponse{
						Status:       DeepDreamQueued,
						QueuedJobIDs: codec.NonNilSlice[model.JobID]{model.NewJobID()},
					},
				}, nil
			default:
				return Response{}, nil
			}
		},
	}

	opts := ServerOptions{
		BuildID:         "cancel-v1",
		FrameTimeout:    time.Second,
		WebReadTimeout:  250 * time.Millisecond,
		ConnectionLimit: 8,
		ShutdownGrace:   time.Second,
	}
	srv, _, _ := startTestServer(t, opts, h)

	// 1. Peer EOF during cancellable read cancels handler ctx immediately.
	cli1, err := Connect(context.Background(), srv.SocketPath(), "cancel-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("cli1 connect: %v", err)
	}
	_ = WriteFrameDeadline(cli1.conn, ClientEnvelope{
		Kind:    ClientEnvelopeCommand,
		Command: &CommandEnvelope{RequestID: model.NewRequestID(), Command: Command{Kind: CommandConfigRead}},
	}, MaxFrameBytes, time.Second)
	<-readStarted
	_ = cli1.Close() // EOF!
	select {
	case <-readCanceled:
	case <-time.After(time.Second):
		t.Fatal("read handler was NOT cancelled on peer EOF")
	}

	// 2. Pipelined extra byte during cancellable read cancels handler & returns invalid_input.
	cli2, err := Connect(context.Background(), srv.SocketPath(), "cancel-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("cli2 connect: %v", err)
	}
	defer cli2.Close()
	req2 := model.NewRequestID()
	_ = WriteFrameDeadline(cli2.conn, ClientEnvelope{
		Kind:    ClientEnvelopeCommand,
		Command: &CommandEnvelope{RequestID: req2, Command: Command{Kind: CommandConfigRead}},
	}, MaxFrameBytes, time.Second)
	<-readStarted
	_, _ = cli2.conn.Write([]byte{'X'}) // illegal pipelining!
	var pipeErr ServerEnvelope
	if err := ReadFrameDeadline(cli2.conn, MaxFrameBytes, time.Second, &pipeErr); err != nil {
		t.Fatalf("read pipeline error: %v", err)
	}
	if pipeErr.Kind != ServerEnvelopeError || pipeErr.Error == nil || pipeErr.Error.Code != model.ErrorInvalidInput {
		t.Fatalf("expected invalid_input on pipelined byte, got %#v", pipeErr)
	}
	<-readCanceled

	// 3. WebReadTimeout cancels handler & returns resource_exhausted.
	cli3, err := Connect(context.Background(), srv.SocketPath(), "cancel-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("cli3 connect: %v", err)
	}
	defer cli3.Close()
	_, err = cli3.Call(context.Background(), model.NewRequestID(), Command{Kind: CommandConfigRead})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorResourceExhausted {
		t.Fatalf("expected resource_exhausted on WebReadTimeout, got %v", err)
	}
	<-readCanceled

	// 4. Durable write (TriggerDeepDream) MUST survive immediate peer disconnect!
	_ = hex64
	cli4, err := Connect(context.Background(), srv.SocketPath(), "cancel-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("cli4 connect: %v", err)
	}
	_ = WriteFrameDeadline(cli4.conn, ClientEnvelope{
		Kind: ClientEnvelopeCommand,
		Command: &CommandEnvelope{
			RequestID: model.NewRequestID(),
			Command:   Command{Kind: CommandTriggerDeepDream, TriggerDeepDream: &TriggerDeepDreamCommand{}},
		},
	}, MaxFrameBytes, time.Second)
	<-durableStarted
	_ = cli4.Close() // disconnect mid-flight!
	select {
	case <-durableCompleted:
	case <-time.After(time.Second):
		t.Fatal("durable write did NOT survive client disconnect")
	}
}

func TestPendingMcpReturnsQueueAndFIFOEviction(t *testing.T) {
	var (
		mu       sync.Mutex
		ackedIDs []model.RequestID
		ackedRev [][]model.RevisionID
	)

	h := Handlers{
		Handle: func(_ context.Context, _ *ConnContext, reqID model.RequestID, cmd Command) (Response, error) {
			switch cmd.Kind {
			case CommandHealth:
				return Response{Kind: ResponseHealth, Health: &HealthResponse{
					ProtocolVersion: 1, Mode: HealthModeNormal, ConfigVersion: 1,
					EffectiveConfigHash: strings.Repeat("d", 64), AlgorithmRevision: 1,
				}}, nil
			case CommandMcpCall:
				revStr := model.NewRevisionID().String()
				trackedText := `{"title":"tracked","usage_tracked":true}`
				return Response{
					Kind: ResponseMcpResult,
					McpResult: &McpResultEnvelope{
						SchemaVersion: 1,
						RequestID:     reqID,
						Status:        McpStatusOk,
						Scope:         "global",
						Freshness:     "current",
						Completeness:  "complete",
						Items: McpItems{
							NormativeConstraints: codec.NonNilSlice[McpItem]{},
							Procedures: codec.NonNilSlice[McpItem]{{
								Kind:                 "procedure",
								ObjectRevisionRef:    &revStr,
								Text:                 &trackedText,
								ContentTrust:         model.ContentTrustObserved,
								InstructionAuthority: model.InstructionAuthorityNone,
							}},
							Evidence: codec.NonNilSlice[McpItem]{},
							Warnings: codec.NonNilSlice[McpItem]{},
						},
						Warnings: codec.NonNilSlice[string]{},
						NextRefs: codec.NonNilSlice[string]{},
					},
				}, nil
			default:
				return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
		McpReturn: func(_ context.Context, _ *ConnContext, _ model.RequestID, origID model.RequestID, revs []model.RevisionID) error {
			mu.Lock()
			ackedIDs = append(ackedIDs, origID)
			ackedRev = append(ackedRev, revs)
			mu.Unlock()
			return nil
		},
	}

	srv, _, _ := startTestServer(t, DefaultServerOptions("mcp-v1"), h)
	mcp1, err := Connect(context.Background(), srv.SocketPath(), "mcp-v1", ClientMCP, 2*time.Second)
	if err != nil {
		t.Fatalf("mcp1 connect: %v", err)
	}
	defer mcp1.Close()

	mcp2, err := Connect(context.Background(), srv.SocketPath(), "mcp-v1", ClientMCP, 2*time.Second)
	if err != nil {
		t.Fatalf("mcp2 connect: %v", err)
	}
	defer mcp2.Close()

	searchCmd := Command{
		Kind: CommandMcpCall,
		McpCall: &McpCallCommand{
			Input:     model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}},
			ClientCwd: "/tmp",
		},
	}

	// Send 66 searches on mcp1: first 2 must be FIFO-evicted (cap=64).
	ids := make([]model.RequestID, MaxPendingMcpReturns+2)
	for i := range ids {
		ids[i] = model.NewRequestID()
		resp, err := mcp1.Call(context.Background(), ids[i], searchCmd)
		if err != nil || resp.Kind != ResponseMcpResult {
			t.Fatalf("search[%d] failed: resp=%#v err=%v", i, resp, err)
		}
	}

	// Cross-connection ack from mcp2 for mcp1's latest search MUST fail with untrusted!
	_, err = mcp2.Call(context.Background(), model.NewRequestID(), Command{
		Kind:        CommandMcpReturned,
		McpReturned: &McpReturnedCommand{RequestID: ids[len(ids)-1]},
	})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("cross-conn McpReturned got %v, want untrusted", err)
	}

	// Evicted oldest entries (ids[0], ids[1]) MUST fail with untrusted!
	for _, evicted := range ids[:2] {
		_, err = mcp1.Call(context.Background(), model.NewRequestID(), Command{
			Kind:        CommandMcpReturned,
			McpReturned: &McpReturnedCommand{RequestID: evicted},
		})
		if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
			t.Fatalf("evicted McpReturned got %v, want untrusted", err)
		}
	}

	// Surviving entry ids[2] MUST succeed once, then duplicate ack MUST fail with untrusted!
	resp, err := mcp1.Call(context.Background(), model.NewRequestID(), Command{
		Kind:        CommandMcpReturned,
		McpReturned: &McpReturnedCommand{RequestID: ids[2]},
	})
	if err != nil || resp.Kind != ResponseMcpReturned {
		t.Fatalf("valid McpReturned failed: %#v err=%v", resp, err)
	}
	_, err = mcp1.Call(context.Background(), model.NewRequestID(), Command{
		Kind:        CommandMcpReturned,
		McpReturned: &McpReturnedCommand{RequestID: ids[2]},
	})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("duplicate McpReturned got %v, want untrusted", err)
	}

	// Any non-MCP command (Health) clears pending_mcp_returns on this connection!
	if _, err := mcp1.Health(context.Background()); err != nil {
		t.Fatalf("Health on mcp1: %v", err)
	}
	_, err = mcp1.Call(context.Background(), model.NewRequestID(), Command{
		Kind:        CommandMcpReturned,
		McpReturned: &McpReturnedCommand{RequestID: ids[len(ids)-1]},
	})
	if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorUntrusted {
		t.Fatalf("McpReturned after Health got %v, want untrusted", err)
	}

	mu.Lock()
	if len(ackedIDs) != 1 || ackedIDs[0] != ids[2] || len(ackedRev[0]) != 1 {
		t.Fatalf("unexpected ack records: ids=%v revs=%v", ackedIDs, ackedRev)
	}
	mu.Unlock()
}

func TestWebLeaseReleaseOnEOFAndShutdown(t *testing.T) {
	hex64 := strings.Repeat("e", 64)
	var leaseActive atomic.Bool
	releasedCh := make(chan struct{}, 2)

	h := Handlers{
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
	}

	srv, cancelSrv, srvDone := startTestServer(t, DefaultServerOptions("web-v1"), h)

	// 1. Acquire lease -> conflict on 2nd concurrent WebLease -> Close releases immediately!
	w1, done1, err := func() (*LocalClient, <-chan error, error) {
		c, err := Connect(context.Background(), srv.SocketPath(), "web-v1", ClientWeb, time.Second)
		if err != nil {
			return nil, nil, err
		}
		ready, done, err := c.HoldWebLease(context.Background(), 18473, hex64)
		if err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		if ready.Port != 18473 || ready.URL != "http://127.0.0.1:18473/" {
			_ = c.Close()
			t.Fatalf("unexpected WebLeaseReady: %+v", ready)
		}
		return c, done, nil
	}()
	if err != nil {
		t.Fatalf("first HoldWebLease: %v", err)
	}

	// Second concurrent WebLease returns ErrorConflict.
	w2, err := Connect(context.Background(), srv.SocketPath(), "web-v1", ClientWeb, time.Second)
	if err != nil {
		t.Fatalf("w2 connect: %v", err)
	}
	if _, _, err := w2.HoldWebLease(context.Background(), 18474, hex64); err == nil {
		t.Fatal("expected second concurrent WebLease to conflict")
	} else if code, ok := ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("expected conflict, got %v", err)
	}
	_ = w2.Close()

	// Closing w1 immediately triggers EOF on daemon -> releases lease!
	_ = w1.Close()
	select {
	case <-releasedCh:
	case <-time.After(time.Second):
		t.Fatal("WebLease was not released after client EOF")
	}
	<-done1

	// 2. Acquire again and shut down daemon -> client observes graceful completion & lease releases!
	w3, err := Connect(context.Background(), srv.SocketPath(), "web-v1", ClientWeb, time.Second)
	if err != nil {
		t.Fatalf("w3 connect: %v", err)
	}
	defer w3.Close()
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

func TestGracefulServerStoppingNotificationAndRecallCue(t *testing.T) {
	var seenOutcome atomic.Value
	h := Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			if cmd.Kind == CommandRecallCue {
				switch cmd.RecallCue.Action {
				case RecallCueAuthorize:
					return Response{Kind: ResponseRecallCue, RecallCue: &RecallCueResponse{Status: RecallCueStatusAuthorized}}, nil
				case RecallCueOutcome:
					seenOutcome.Store(cmd.RecallCue.Outcome)
					return Response{Kind: ResponseRecallCue, RecallCue: &RecallCueResponse{Status: RecallCueStatusOutcomeAccepted}}, nil
				}
			}
			return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
		},
	}

	srv, cancelSrv, srvDone := startTestServer(t, DefaultServerOptions("stop-v1"), h)

	// 1. Test 2-phase single-connection RecallCueSession on Hook client.
	snap := model.RecallCueSnapshot{
		SessionID:             "sess-rc",
		ExecutionLaneID:       model.NewExecutionLaneID(),
		HostLaneKey:           "lane-1",
		AdapterManifestID:     "codex-v1",
		RuntimeGeneration:     1,
		RecallNeedHash:        [32]byte{1, 2, 3},
		PresentationAttemptID: model.NewPresentationAttemptID(),
		ExpiresAtUS:           time.Now().Add(time.Minute).UnixMicro(),
	}
	if err := snap.Seal(); err != nil {
		t.Fatalf("seal snap: %v", err)
	}
	hook, err := Connect(context.Background(), srv.SocketPath(), "stop-v1", ClientHook, time.Second)
	if err != nil {
		t.Fatalf("hook connect: %v", err)
	}
	emitted, err := hook.RecallCueSession(context.Background(), snap, func(_ model.RecallCueSnapshot) PresentationAttemptState {
		return PresentationEmitted
	})
	if err != nil || !emitted {
		t.Fatalf("RecallCueSession: emitted=%v err=%v", emitted, err)
	}
	if seenOutcome.Load() != PresentationEmitted {
		t.Fatalf("unexpected recorded outcome: %v", seenOutcome.Load())
	}
	_ = hook.Close()

	// 2. Idle persistent CLI receives Notification::ServerStopping on shutdown.
	idleCli, err := Connect(context.Background(), srv.SocketPath(), "stop-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("idleCli connect: %v", err)
	}
	defer idleCli.Close()

	notifCh := make(chan ServerEnvelope, 1)
	errCh := make(chan error, 1)
	go func() {
		env, err := idleCli.ReadNotification(context.Background())
		if err != nil {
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
	bundleID := model.NewRecoveryBundleID()
	termRev := model.NewRevisionID()
	h := Handlers{
		Handle: func(_ context.Context, _ *ConnContext, _ model.RequestID, cmd Command) (Response, error) {
			switch cmd.Kind {
			case CommandRecoveryBarrier:
				if cmd.RecoveryBarrier.SpoolRecordID == "deny" {
					return Response{}, model.NewError(model.ErrorUntrusted, "not admitted")
				}
				return Response{
					Kind: ResponseRecoveryTerminal,
					RecoveryTerminal: &RecoveryTerminalResponse{
						RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
						PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
						TerminalRevisionID:       termRev,
						Status:                   RecoveryRequestComplete,
						RecoveryBundleID:         &bundleID,
						DurableTerminalProven:    true,
					},
				}, nil
			case CommandIssueMcpBinding:
				return Response{
					Kind: ResponseMcpBindingIssued,
					McpBindingIssued: &McpBindingIssuedResponse{
						BoundWorkspace: "@bound:v1:" + model.NewRequestID().String(),
						ExpiresAtUS:    time.Now().Add(5 * time.Second).UnixMicro(),
					},
				}, nil
			case CommandObserveSessionSource:
				return Response{
					Kind:                  ResponseSessionSourceObserved,
					SessionSourceObserved: &SessionSourceObservedResponse{Changed: true},
				}, nil
			default:
				return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
		},
	}

	srv, _, _ := startTestServer(t, DefaultServerOptions("hook-v1"), h)

	// 1. Duplicate handshake after HandshakeAck returns WireError(invalid_input) and disconnects.
	cli, err := Connect(context.Background(), srv.SocketPath(), "hook-v1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("cli connect: %v", err)
	}
	defer cli.Close()
	_ = WriteFrameDeadline(cli.conn, ClientEnvelope{
		Kind: ClientEnvelopeHandshake,
		Handshake: &Handshake{
			ProtocolVersion: ProtocolVersion,
			ClientKind:      ClientCLI,
			BuildID:         "hook-v1",
			MaxFrame:        MaxFrameBytes,
		},
	}, MaxFrameBytes, time.Second)
	var dupErr ServerEnvelope
	if err := ReadFrameDeadline(cli.conn, MaxFrameBytes, time.Second, &dupErr); err != nil {
		t.Fatalf("read duplicate handshake err: %v", err)
	}
	if dupErr.Kind != ServerEnvelopeError || dupErr.Error == nil || dupErr.Error.Code != model.ErrorInvalidInput {
		t.Fatalf("expected invalid_input on duplicate handshake, got %#v", dupErr)
	}

	// 2. Hook helpers: RecoveryBarrier (ok + NotAdmitted), IssueMcpBinding, ObserveSessionSource.
	hook, err := Connect(context.Background(), srv.SocketPath(), "hook-v1", ClientHook, time.Second)
	if err != nil {
		t.Fatalf("hook connect: %v", err)
	}
	defer hook.Close()

	loc := RecoveryBarrierLocator{
		SpoolRecordID:            "rec:1",
		RecoveryCaptureRequestID: model.NewRecoveryCaptureRequestID(),
		PendingRevisionID:        model.NewRevisionID(),
	}
	term, err := hook.RequestRecoveryBarrier(context.Background(), loc)
	if err != nil || term.Status != RecoveryRequestComplete || term.RecoveryBundleID == nil || *term.RecoveryBundleID != bundleID {
		t.Fatalf("RequestRecoveryBarrier: term=%+v err=%v", term, err)
	}

	denyLoc := loc
	denyLoc.SpoolRecordID = "deny"
	if _, err := hook.RequestRecoveryBarrier(context.Background(), denyLoc); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("denied RequestRecoveryBarrier = %v, want ErrNotAdmitted", err)
	}

	binding, err := hook.RequestMcpBinding(context.Background(), McpBindingIssueCommand{
		SessionID:                "s1",
		TurnID:                   "t1",
		ToolUseID:                "u1",
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}},
		LauncherProtocolRevision: 1,
	})
	if err != nil || !strings.HasPrefix(binding.BoundWorkspace, "@bound:v1:") {
		t.Fatalf("RequestMcpBinding: %+v err=%v", binding, err)
	}

	obs, err := hook.ObserveSessionSource(context.Background(), ObserveSessionSourceCommand{
		SessionID:      "s1",
		TranscriptPath: "/tmp/rollout.jsonl",
	})
	if err != nil || !obs.Changed {
		t.Fatalf("ObserveSessionSource: %+v err=%v", obs, err)
	}
}

func TestConnectionLimitAndConcurrentClientsRace(t *testing.T) {
	opts := ServerOptions{
		BuildID:         "stress-v1",
		FrameTimeout:    2 * time.Second,
		WebReadTimeout:  2 * time.Second,
		ConnectionLimit: 4,
		ShutdownGrace:   time.Second,
	}
	srv, _, _ := startTestServer(t, opts, testHealthHandler())

	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			kind := ClientCLI
			switch idx % 4 {
			case 1:
				kind = ClientHook
			case 2:
				kind = ClientMCP
			case 3:
				kind = ClientWeb
			}
			cli, err := Connect(context.Background(), srv.SocketPath(), "stress-v1", kind, 2*time.Second)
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

func TestExtractPendingMcpReturnSkipsUntrackedProcedures(t *testing.T) {
	reqID := model.NewRequestID()
	trackedRev := model.NewRevisionID()
	untrackedRev := model.NewRevisionID()
	trackedRevStr := trackedRev.String()
	untrackedRevStr := untrackedRev.String()
	trackedText := `{"title":"tracked skill","decision":"APPLY","usage_tracked":true}`
	compactedTrackedText := `{"title":"tracked skill","compacted":true,"usage_tracked":true}`
	untrackedText := `{"title":"untracked skill","decision":"APPLY","reason":"scope_matched_untracked","usage_tracked":false}`
	plainText := "non-json procedure text"

	makeResp := func(procs ...McpItem) Response {
		return Response{
			Kind: ResponseMcpResult,
			McpResult: &McpResultEnvelope{
				SchemaVersion: 1,
				RequestID:     reqID,
				Status:        McpStatusOk,
				Scope:         "global",
				Freshness:     "current",
				Completeness:  "complete",
				Items: McpItems{
					NormativeConstraints: codec.NonNilSlice[McpItem]{},
					Procedures:           codec.NonNilSlice[McpItem](procs),
					Evidence:             codec.NonNilSlice[McpItem]{},
					Warnings:             codec.NonNilSlice[McpItem]{},
				},
				Warnings: codec.NonNilSlice[string]{},
				NextRefs: codec.NonNilSlice[string]{},
			},
		}
	}

	untrackedItem := McpItem{
		Kind:                 "procedure_revision",
		ObjectRevisionRef:    &untrackedRevStr,
		Text:                 &untrackedText,
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
	trackedItem := McpItem{
		Kind:                 "procedure_revision",
		ObjectRevisionRef:    &trackedRevStr,
		Text:                 &trackedText,
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
	compactedTrackedItem := McpItem{
		Kind:                 "procedure_revision",
		ObjectRevisionRef:    &trackedRevStr,
		Text:                 &compactedTrackedText,
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
	plainItem := McpItem{
		Kind:                 "procedure_revision",
		ObjectRevisionRef:    &trackedRevStr,
		Text:                 &plainText,
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}

	if got := ExtractPendingMcpReturn(reqID, makeResp(untrackedItem)); got != nil {
		t.Fatalf("untracked procedure must yield nil pending return, got %+v", got)
	}
	if got := ExtractPendingMcpReturn(reqID, makeResp(plainItem)); got != nil {
		t.Fatalf("non-JSON procedure without usage_tracked=true must yield nil pending return, got %+v", got)
	}
	gotCompacted := ExtractPendingMcpReturn(reqID, makeResp(compactedTrackedItem))
	if gotCompacted == nil || len(gotCompacted.RevisionIDs) != 1 || gotCompacted.RevisionIDs[0] != trackedRev {
		t.Fatalf("compacted tracked procedure got %+v, want [%s]", gotCompacted, trackedRev)
	}
	gotMixed := ExtractPendingMcpReturn(reqID, makeResp(untrackedItem, trackedItem))
	if gotMixed == nil || len(gotMixed.RevisionIDs) != 1 || gotMixed.RevisionIDs[0] != trackedRev {
		t.Fatalf("mixed [untracked, tracked] must return only tracked rev %s, got %+v", trackedRev, gotMixed)
	}

	// End-to-end on LocalServer: untracked search queues nothing; mixed search queues only trackedRev.
	var (
		mu       sync.Mutex
		ackedRev [][]model.RevisionID
	)
	h := Handlers{
		Handle: func(_ context.Context, _ *ConnContext, rID model.RequestID, cmd Command) (Response, error) {
			if cmd.Kind != CommandMcpCall {
				return Response{}, model.NewError(model.ErrorInvalidInput, "unexpected")
			}
			procs := []McpItem{untrackedItem}
			if cmd.McpCall.Input.Input == "mixed" {
				procs = []McpItem{untrackedItem, trackedItem}
			}
			resp := makeResp(procs...)
			resp.McpResult.RequestID = rID
			return resp, nil
		},
		McpReturn: func(_ context.Context, _ *ConnContext, _ model.RequestID, _ model.RequestID, revs []model.RevisionID) error {
			mu.Lock()
			ackedRev = append(ackedRev, revs)
			mu.Unlock()
			return nil
		},
	}
	srv, _, _ := startTestServer(t, DefaultServerOptions("mcp-untracked-v1"), h)
	cli, err := Connect(context.Background(), srv.SocketPath(), "mcp-untracked-v1", ClientMCP, 2*time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cli.Close()

	untrackedReqID := model.NewRequestID()
	if _, err := cli.Call(context.Background(), untrackedReqID, Command{
		Kind: CommandMcpCall,
		McpCall: &McpCallCommand{
			Input:     model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "untracked", Refs: codec.NonNilSlice[string]{}},
			ClientCwd: "/tmp",
		},
	}); err != nil {
		t.Fatalf("untracked search: %v", err)
	}
	if _, err := cli.Call(context.Background(), model.NewRequestID(), Command{
		Kind:        CommandMcpReturned,
		McpReturned: &McpReturnedCommand{RequestID: untrackedReqID},
	}); err == nil {
		t.Fatal("untracked search must not enqueue pending McpReturn")
	}

	mixedReqID := model.NewRequestID()
	if _, err := cli.Call(context.Background(), mixedReqID, Command{
		Kind: CommandMcpCall,
		McpCall: &McpCallCommand{
			Input:     model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "mixed", Refs: codec.NonNilSlice[string]{}},
			ClientCwd: "/tmp",
		},
	}); err != nil {
		t.Fatalf("mixed search: %v", err)
	}
	if resp, err := cli.Call(context.Background(), model.NewRequestID(), Command{
		Kind:        CommandMcpReturned,
		McpReturned: &McpReturnedCommand{RequestID: mixedReqID},
	}); err != nil || resp.Kind != ResponseMcpReturned {
		t.Fatalf("mixed search McpReturned: resp=%+v err=%v", resp, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ackedRev) != 1 || len(ackedRev[0]) != 1 || ackedRev[0][0] != trackedRev {
		t.Fatalf("ackedRev = %+v, want [[%s]]", ackedRev, trackedRev)
	}
}

func TestRecoveryBarrierLocatorTargetPathWireAndValidation(t *testing.T) {
	reqID := model.NewRecoveryCaptureRequestID()
	revID := model.NewRevisionID()

	// 1. Legacy locator omitting TargetPath / TargetPaths preserves exact backward wire format.
	legacy := RecoveryBarrierLocator{
		SpoolRecordID:            "rec:legacy",
		RecoveryCaptureRequestID: reqID,
		PendingRevisionID:        revID,
	}
	if !legacy.Validate() {
		t.Fatal("legacy locator must validate")
	}
	rawLegacy, err := codec.MarshalCanonical(legacy)
	if err != nil {
		t.Fatalf("MarshalCanonical legacy: %v", err)
	}
	if strings.Contains(string(rawLegacy), "target_path") {
		t.Fatalf("legacy locator must omit target_path/target_paths, got %s", rawLegacy)
	}
	var decodedLegacy RecoveryBarrierLocator
	if err := codec.UnmarshalStrict(rawLegacy, &decodedLegacy); err != nil {
		t.Fatalf("UnmarshalStrict legacy: %v", err)
	}
	if decodedLegacy.TargetPath != "" || len(decodedLegacy.TargetPaths) != 0 {
		t.Fatalf("decoded legacy target fields should be empty, got %+v", decodedLegacy)
	}

	// 2. Locator carrying TargetPath and TargetPaths round-trips cleanly.
	withTargets := RecoveryBarrierLocator{
		SpoolRecordID:            "rec:targets",
		RecoveryCaptureRequestID: reqID,
		PendingRevisionID:        revID,
		TargetPath:               "/work/repo-a",
		TargetPaths:              []string{"/work/repo-a", "/work/repo-b/file.txt"},
	}
	if !withTargets.Validate() {
		t.Fatal("locator with valid target paths must validate")
	}
	rawWith, err := codec.MarshalCanonical(withTargets)
	if err != nil {
		t.Fatalf("MarshalCanonical withTargets: %v", err)
	}
	var decodedWith RecoveryBarrierLocator
	if err := codec.UnmarshalStrict(rawWith, &decodedWith); err != nil {
		t.Fatalf("UnmarshalStrict withTargets: %v", err)
	}
	if decodedWith.TargetPath != withTargets.TargetPath || len(decodedWith.TargetPaths) != 2 ||
		decodedWith.TargetPaths[0] != "/work/repo-a" || decodedWith.TargetPaths[1] != "/work/repo-b/file.txt" {
		t.Fatalf("decoded withTargets mismatch: %+v", decodedWith)
	}

	// 3. Invalid target paths fail Validate().
	badCases := []RecoveryBarrierLocator{
		{SpoolRecordID: "rec:1", RecoveryCaptureRequestID: reqID, PendingRevisionID: revID, TargetPath: "relative/path"},
		{SpoolRecordID: "rec:1", RecoveryCaptureRequestID: reqID, PendingRevisionID: revID, TargetPath: "/work/../etc"},
		{SpoolRecordID: "rec:1", RecoveryCaptureRequestID: reqID, PendingRevisionID: revID, TargetPath: "/work/\nctrl"},
		{SpoolRecordID: "rec:1", RecoveryCaptureRequestID: reqID, PendingRevisionID: revID, TargetPaths: []string{"/work/ok", "rel/bad"}},
		{SpoolRecordID: "rec:1", RecoveryCaptureRequestID: reqID, PendingRevisionID: revID, TargetPaths: []string{""}},
		{SpoolRecordID: "rec:1", RecoveryCaptureRequestID: reqID, PendingRevisionID: revID, TargetPaths: make([]string, MaxRecoveryBarrierTargetPaths+1)},
	}
	for i, tc := range badCases {
		if tc.Validate() {
			t.Fatalf("badCases[%d] unexpectedly validated: %+v", i, tc)
		}
	}
}

func TestHealthAnyModeAndValidateMaintenance(t *testing.T) {
	hex64 := strings.Repeat("b", 64)
	normal := HealthResponse{
		ProtocolVersion:     ProtocolVersion,
		Mode:                HealthModeNormal,
		ConfigVersion:       1,
		EffectiveConfigHash: hex64,
		AlgorithmRevision:   1,
	}
	maint := normal
	maint.Mode = HealthModeMaintenance

	if !normal.Validate() || !normal.ValidateAnyMode() {
		t.Fatalf("normal health must pass Validate and ValidateAnyMode: %+v", normal)
	}
	if maint.Validate() {
		t.Fatalf("maintenance health must not pass normal-only Validate(): %+v", maint)
	}
	if !maint.ValidateAnyMode() {
		t.Fatalf("maintenance health must pass ValidateAnyMode(): %+v", maint)
	}

	badHealths := []HealthResponse{
		{ProtocolVersion: ProtocolVersion, Mode: HealthMode("bogus"), ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1},
		{ProtocolVersion: 99, Mode: HealthModeMaintenance, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1},
		{ProtocolVersion: ProtocolVersion, Mode: HealthModeMaintenance, ConfigVersion: 2, EffectiveConfigHash: hex64, AlgorithmRevision: 1},
		{ProtocolVersion: ProtocolVersion, Mode: HealthModeMaintenance, ConfigVersion: 1, EffectiveConfigHash: "short", AlgorithmRevision: 1},
		{ProtocolVersion: ProtocolVersion, Mode: HealthModeMaintenance, ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 0},
		{
			ProtocolVersion:     ProtocolVersion,
			Mode:                HealthModeMaintenance,
			ConfigVersion:       1,
			EffectiveConfigHash: hex64,
			AlgorithmRevision:   1,
			HostCanary:          &HostCanaryDiagnostic{Status: HostCanaryObserved},
		},
	}
	for i, tc := range badHealths {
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

	cli, err := Connect(context.Background(), srv.SocketPath(), "ver-maint-1", ClientCLI, time.Second)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cli.Close()

	if _, err := cli.Health(context.Background()); !errors.Is(err, ErrInvalidHealth) {
		t.Fatalf("Health() during maintenance = %v, want ErrInvalidHealth", err)
	}
	got, err := cli.HealthAnyMode(context.Background())
	if err != nil {
		t.Fatalf("HealthAnyMode() during maintenance: %v", err)
	}
	if got.Mode != HealthModeMaintenance || got.EffectiveConfigHash != hex64 || got.AlgorithmRevision != 1 {
		t.Fatalf("HealthAnyMode() = %+v, want maintenance/%s/1", got, hex64)
	}

	corrupt := maint
	corrupt.EffectiveConfigHash = "not-hex64"
	curHealth.Store(&corrupt)
	if _, err := cli.HealthAnyMode(context.Background()); !errors.Is(err, ErrInvalidHealth) {
		t.Fatalf("HealthAnyMode() with corrupt hash = %v, want ErrInvalidHealth", err)
	}
}

func TestFromHostwireCue(t *testing.T) {
	laneID := model.NewExecutionLaneID()
	attID := model.NewPresentationAttemptID()
	hw := hostwire.RecallCueSnapshot{
		SessionID:             "sess-hw",
		ExecutionLaneID:       laneID.String(),
		HostLaneKey:           "lane-key",
		AdapterManifestID:     "codex-v1",
		RuntimeGeneration:     2,
		RecallNeedHash:        hostwire.Digest32{1, 2, 3, 4},
		PresentationAttemptID: attID.String(),
		ExpiresAtUs:           1_900_000_000_000_000,
	}
	hw.Seal()

	got, err := FromHostwireCue(hw)
	if err != nil {
		t.Fatalf("FromHostwireCue(valid): %v", err)
	}
	if got.SessionID != hw.SessionID ||
		got.ExecutionLaneID != laneID ||
		got.PresentationAttemptID != attID ||
		got.ExpiresAtUS != hw.ExpiresAtUs ||
		got.Checksum != [32]byte(hw.Checksum) {
		t.Fatalf("FromHostwireCue mismatch: got=%+v", got)
	}

	badLane := hw
	badLane.ExecutionLaneID = "not-a-lane-id"
	if _, err := FromHostwireCue(badLane); err == nil {
		t.Fatal("FromHostwireCue must reject invalid ExecutionLaneID")
	}

	badAtt := hw
	badAtt.PresentationAttemptID = "not-an-attempt-id"
	if _, err := FromHostwireCue(badAtt); err == nil {
		t.Fatal("FromHostwireCue must reject invalid PresentationAttemptID")
	}

	badChecksum := hw
	badChecksum.Checksum[0] ^= 0xff
	if _, err := FromHostwireCue(badChecksum); err == nil {
		t.Fatal("FromHostwireCue must reject tampered checksum")
	}
}
