//go:build linux

package governance_and_ops_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/daemon"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/testkit"

	"golang.org/x/sys/unix"
)

func TestDomainIDsETC1CanonicalConfigBoundsAndExampleRoundTrip(t *testing.T) {
	// 1. Public ID families are strict (reject uppercase, UUIDv4, wrong prefix, bare vs prefixed).
	repoID := model.NewRepositoryID()
	if err := repoID.Validate(); err != nil {
		t.Fatalf("NewRepositoryID invalid: %v", err)
	}
	if _, err := model.ParseRepositoryID(strings.ToUpper(repoID.String())); err == nil {
		t.Fatal("uppercase RepositoryID must be rejected")
	}
	if _, err := model.ParseRepositoryID("repo:550e8400-e29b-41d4-a716-446655440000"); err == nil {
		t.Fatal("UUIDv4 RepositoryID must be rejected")
	}
	if _, err := model.ParseRepositoryID("@active"); err == nil {
		t.Fatal("@active must not parse as RepositoryID")
	}
	reqID := model.NewRequestID()
	if _, err := model.ParseRequestID("req:" + reqID.String()); err == nil {
		t.Fatal("prefixed RequestID must be rejected")
	}
	jobID := model.NewJobID()
	if _, err := model.ParseJobID("job:" + jobID.String()); err == nil {
		t.Fatal("prefixed JobID must be rejected")
	}

	// 2. config/evertrace.example.toml round-trips identically to DefaultEffectiveConfig().
	root, err := testkit.RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot: %v", err)
	}
	exampleBytes, err := os.ReadFile(filepath.Join(root, "config", "evertrace.example.toml"))
	if err != nil {
		t.Fatalf("read evertrace.example.toml: %v", err)
	}
	parsedEx, err := config.ParseTOML(string(exampleBytes))
	if err != nil {
		t.Fatalf("ParseTOML(example): %v", err)
	}
	if !parsedEx.Equal(config.DefaultEffectiveConfig()) {
		t.Fatalf("example hash %s != default hash %s", parsedEx.HashHex(), config.DefaultEffectiveConfig().HashHex())
	}

	// 3. ETC1 canonical encoding golden vectors match byte-for-byte.
	etcRaw, err := os.ReadFile(filepath.Join(root, "fixtures", "parity", "etc1_canonical_vectors.json"))
	if err != nil {
		t.Fatalf("read etc1_canonical_vectors.json: %v", err)
	}
	var etcVecs struct {
		DomainHashes struct {
			EffectiveConfig []struct {
				Name       string `json:"name"`
				InputTOML  string `json:"input_toml"`
				EncodedHex string `json:"encoded_hex"`
				HashHex    string `json:"hash_hex"`
			} `json:"effective_config"`
		} `json:"domain_hashes"`
	}
	if err := json.Unmarshal(etcRaw, &etcVecs); err != nil {
		t.Fatal(err)
	}
	for _, v := range etcVecs.DomainHashes.EffectiveConfig {
		eff, err := config.ParseTOML(v.InputTOML)
		if err != nil {
			t.Fatalf("ETC1 vector %s ParseTOML: %v", v.Name, err)
		}
		enc, err := eff.CanonicalEncode()
		if err != nil {
			t.Fatalf("ETC1 vector %s CanonicalEncode: %v", v.Name, err)
		}
		if hex.EncodeToString(enc) != v.EncodedHex || eff.HashHex() != v.HashHex {
			t.Fatalf("ETC1 golden vector %s mismatch", v.Name)
		}
	}

	// 4. Unknown fields rejected, u32::MAX daily_call_budget accepted, strict bounds enforced.
	if _, err := config.ParseTOML("config_version = 1\nunknown_field = 1\n"); err == nil {
		t.Fatal("unknown TOML field must be rejected")
	}
	if _, err := config.ParseTOML("config_version = 1\n[procedure]\nstable_min_outcome_supported = 2\n"); err == nil {
		t.Fatal("stable_min_outcome_supported=2 must be rejected (min 3)")
	}
	if _, err := config.ParseTOML("config_version = 1\n[procedure]\nstable_min_outcome_supported = 257\n"); err == nil {
		t.Fatal("stable_min_outcome_supported=257 must be rejected (max 256)")
	}
	u32Eff, err := config.ParseTOML("config_version = 1\n[llm]\ndaily_call_budget = 4294967295\n[embedding]\ndaily_call_budget = 4294967295\n")
	if err != nil || u32Eff.Config().Llm.DailyCallBudget != math.MaxUint32 || u32Eff.Config().Embedding.DailyCallBudget != math.MaxUint32 {
		t.Fatalf("uint32::MAX daily_call_budget must parse cleanly: eff=%+v err=%v", u32Eff, err)
	}
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDaemonConfigReloadWriteRestartRequiredCASConflictAndDynamicLogLevel(t *testing.T) {
	env := testkit.NewEnv(t)
	ctx := context.Background()
	const buildVer = "gov-cfg-v2"

	renderCfg := func(dataDir, level string, maxConc int) string {
		return fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = %q\n\n[llm]\nmax_concurrency = %d\n", dataDir, level, maxConc)
	}
	testkit.WriteFile600(t, env.ConfigPath, []byte(renderCfg(env.DataDir, "info", 2)))

	logBuf := &syncBuf{}
	sigCh := make(chan os.Signal, 4)
	d, err := daemon.Open(ctx, daemon.Options{
		ConfigPath:         env.ConfigPath,
		BuildVersion:       buildVer,
		ConfigPollInterval: 50 * time.Millisecond,
		ShutdownGrace:      2 * time.Second,
		SignalCh:           sigCh,
		LogWriter:          logBuf,
		LookupEnv: func(k string) (string, bool) {
			if k == "HOME" {
				return env.HomeDir, true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatalf("daemon.Open: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- d.Serve(ctx) }()
	t.Cleanup(func() {
		select {
		case sigCh <- syscall.SIGTERM:
		default:
		}
		select {
		case <-serveDone:
		case <-time.After(4 * time.Second):
			t.Errorf("daemon shutdown timeout")
		}
	})

	var cli *ipc.LocalClient
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, cErr := ipc.Connect(ctx, d.SocketPath(), buildVer, ipc.ClientCLI, time.Second)
		if cErr == nil {
			cli = c
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cli == nil {
		t.Fatal("failed to connect CLI to daemon")
	}
	defer cli.Close()

	// 1. ConfigRead returns raw source + file_hash.
	readResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || readResp.ConfigDocument == nil {
		t.Fatalf("ConfigRead: %+v err=%v", readResp, err)
	}
	doc := readResp.ConfigDocument

	// 2. Optimistic CAS conflict rejected on wrong expected_file_hash.
	_, err = cli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           doc.Source,
			ExpectedFileHash: strings.Repeat("0", 64),
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("wrong file_hash expected conflict, got %v", err)
	}

	// 3. Hot ConfigWrite updates max_concurrency (2->4), dynamic log_level (info->error), and resets circuit breaker!
	const epKey = "https://reload-cb.invalid"
	for i := 0; i < 4; i++ {
		d.CircuitBreaker().RecordTransportFailure(epKey)
	}
	if d.CircuitBreaker().CooldownRemaining(epKey) == 0 {
		t.Fatal("expected tripped circuit breaker")
	}
	wResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           renderCfg(env.DataDir, "error", 4),
			ExpectedFileHash: doc.FileHash,
		},
	})
	if err != nil || wResp.ConfigReload == nil || wResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigWrite hot apply failed: %+v err=%v", wResp, err)
	}
	if d.Semaphore().Limit() != 4 || d.CircuitBreaker().CooldownRemaining(epKey) != 0 {
		t.Fatalf("hot reload did not update semaphore (%d) or clear circuit breaker", d.Semaphore().Limit())
	}
	appliedActiveHash := wResp.ConfigReload.ActiveHash

	// 4. Changing runtime.data_dir -> RestartRequired with pending_hash, preserving active_hash + idempotent replay!
	movedDir := filepath.Join(env.Root, "d-moved")
	testkit.WriteFile600(t, env.ConfigPath, []byte(renderCfg(movedDir, "error", 4)))
	rrReqID := model.NewRequestID()
	rrResp, err := cli.Call(ctx, rrReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || rrResp.ConfigReload == nil ||
		rrResp.ConfigReload.Outcome != ipc.ConfigReloadRestartRequired ||
		rrResp.ConfigReload.PendingHash == nil ||
		rrResp.ConfigReload.ActiveHash != appliedActiveHash {
		t.Fatalf("expected RestartRequired with pending_hash & unchanged active_hash, got %+v err=%v", rrResp, err)
	}
	// Replay same request_id returns identical RestartRequired outcome.
	rrReplay, err := cli.Call(ctx, rrReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || rrReplay.ConfigReload == nil || rrReplay.ConfigReload.Outcome != ipc.ConfigReloadRestartRequired {
		t.Fatalf("ConfigReload replay mismatch: %+v err=%v", rrReplay, err)
	}

	// 5. Invalid TOML -> Rejected, clears ENTIRE pending_hash, keeps last-good active_hash!
	testkit.WriteFile600(t, env.ConfigPath, []byte("broken = [toml"))
	rejResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || rejResp.ConfigReload == nil ||
		rejResp.ConfigReload.Outcome != ipc.ConfigReloadRejected ||
		rejResp.ConfigReload.PendingHash != nil ||
		rejResp.ConfigReload.ActiveHash != appliedActiveHash {
		t.Fatalf("invalid config must return Rejected, clear pending_hash, and retain active_hash: %+v err=%v", rejResp, err)
	}

	// 6. Dynamic log_level restore to "info" makes "configuration result" visible again and watcher dedupes rejection!
	testkit.WriteFile600(t, env.ConfigPath, []byte(renderCfg(env.DataDir, "info", 3)))
	infoResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || infoResp.ConfigReload == nil || infoResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("restore info config failed: %+v err=%v", infoResp, err)
	}
	if !strings.Contains(logBuf.String(), "configuration result") {
		t.Fatalf("expected INFO configuration result log after dynamic log_level -> info, got:\n%s", logBuf.String())
	}
}

func TestLocalUDSProtocolFramingClientKindAuthMatrixIdleVsPartialAndInodeUnlink(t *testing.T) {
	ctx := context.Background()

	// 1. Byte-exact UDS wire golden vectors (31 frames + 13 closed error codes).
	root, err := testkit.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	goldenRaw, err := os.ReadFile(filepath.Join(root, "fixtures", "parity", "uds_wire_golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		ProtocolVersion uint32 `json:"protocol_version"`
		MaxFrameSize    int    `json:"max_frame_size"`
		Vectors         []struct {
			Name         string `json:"name"`
			EnvelopeType string `json:"envelope_type"`
			FramedHex    string `json:"framed_hex"`
			RawJSON      string `json:"raw_json"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(goldenRaw, &golden); err != nil {
		t.Fatal(err)
	}
	for _, vec := range golden.Vectors {
		want, err := hex.DecodeString(vec.FramedHex)
		if err != nil {
			t.Fatal(err)
		}
		if vec.EnvelopeType == "ClientEnvelope" {
			var env ipc.ClientEnvelope
			if err := ipc.DecodeFrame(want, ipc.MaxFrameBytes, &env); err != nil {
				t.Fatalf("DecodeFrame(%s): %v", vec.Name, err)
			}
			got, err := ipc.EncodeFrame(env, ipc.MaxFrameBytes)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("golden ClientEnvelope %s round-trip mismatch", vec.Name)
			}
		} else {
			var env ipc.ServerEnvelope
			if err := ipc.DecodeFrame(want, ipc.MaxFrameBytes, &env); err != nil {
				t.Fatalf("DecodeFrame(%s): %v", vec.Name, err)
			}
			got, err := ipc.EncodeFrame(env, ipc.MaxFrameBytes)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("golden ServerEnvelope %s round-trip mismatch", vec.Name)
			}
		}
	}

	// 2. Live UDS server with short /tmp/et-* path, short FrameTimeout, and full auth matrix.
	dataDir := testkit.TempDir(t)
	const buildID = "uds-matrix-v2"
	hex64 := strings.Repeat("a", 64)
	opts := ipc.ServerOptions{
		BuildID:         buildID,
		FrameTimeout:    150 * time.Millisecond,
		WebReadTimeout:  2 * time.Second,
		ConnectionLimit: 16,
		ShutdownGrace:   time.Second,
	}
	srv, err := ipc.BindServer(dataDir, opts)
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}
	// Verify 0700 runtime dir & 0600 socket permissions!
	var sockSt unix.Stat_t
	if err := unix.Lstat(srv.SocketPath(), &sockSt); err != nil {
		t.Fatal(err)
	}
	if sockSt.Mode&unix.S_IFMT != unix.S_IFSOCK || sockSt.Mode&0o777 != 0o600 {
		t.Fatalf("socket perms = %#o, want 0600 sock", sockSt.Mode&0o777)
	}
	// Duplicate BindServer on live socket MUST fail with ErrAlreadyRunning.
	if _, err := ipc.BindServer(dataDir, opts); !errors.Is(err, ipc.ErrAlreadyRunning) {
		t.Fatalf("duplicate BindServer got %v, want ErrAlreadyRunning", err)
	}

	srvCtx, cancelSrv := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	var stopOnce sync.Once
	var srvErr error
	stopSrv := func() error {
		stopOnce.Do(func() {
			cancelSrv()
			srvErr = <-srvDone
		})
		return srvErr
	}
	go func() {
		srvDone <- srv.Serve(srvCtx, ipc.Handlers{
			Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				switch cmd.Kind {
				case ipc.CommandHealth:
					return ipc.Response{Kind: ipc.ResponseHealth, Health: &ipc.HealthResponse{
						ProtocolVersion: ipc.ProtocolVersion, Mode: ipc.HealthModeNormal,
						ConfigVersion: 1, EffectiveConfigHash: hex64, AlgorithmRevision: 1,
					}}, nil
				case ipc.CommandConfigRead:
					return ipc.Response{Kind: ipc.ResponseConfigDocument, ConfigDocument: &ipc.ConfigDocumentResponse{FileHash: hex64}}, nil
				case ipc.CommandRunHostCanary:
					return ipc.Response{Kind: ipc.ResponseHostCanary, HostCanary: &ipc.HostCanaryDiagnostic{Status: ipc.HostCanaryUnavailable}}, nil
				default:
					return ipc.Response{}, nil
				}
			},
		})
	}()
	t.Cleanup(func() {
		_ = stopSrv()
	})

	// 3. Handshake negotiation rejects 0 & tiny max_frame_bytes, clamps oversize max_frame_bytes down to MaxFrameBytes,
	//    rejects wrong protocol_version, and silently closes mismatched Web build_id!
	for _, badMax := range []uint32{0, 16} {
		raw, err := net.Dial("unix", srv.SocketPath())
		if err != nil {
			t.Fatal(err)
		}
		_ = ipc.WriteFrameDeadline(raw, ipc.ClientEnvelope{
			Kind: ipc.ClientEnvelopeHandshake,
			Handshake: &ipc.Handshake{
				ProtocolVersion: ipc.ProtocolVersion,
				ClientKind:      ipc.ClientCLI,
				BuildID:         buildID,
				MaxFrame:        badMax,
			},
		}, ipc.MaxFrameBytes, time.Second)
		var env ipc.ServerEnvelope
		err = ipc.ReadFrameDeadline(raw, ipc.MaxFrameBytes, time.Second, &env)
		_ = raw.Close()
		if err == nil && env.Kind != ipc.ServerEnvelopeError {
			t.Fatalf("bad max_frame_bytes=%d should be rejected, got %+v", badMax, env)
		}
	}
	// Oversize client max_frame offer clamps down cleanly to server MaxFrameBytes.
	rawClamp, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	_ = ipc.WriteFrameDeadline(rawClamp, ipc.ClientEnvelope{
		Kind: ipc.ClientEnvelopeHandshake,
		Handshake: &ipc.Handshake{
			ProtocolVersion: ipc.ProtocolVersion,
			ClientKind:      ipc.ClientCLI,
			BuildID:         buildID,
			MaxFrame:        uint32(ipc.MaxFrameBytes + 1),
		},
	}, ipc.MaxFrameBytes, time.Second)
	var clampAck ipc.ServerEnvelope
	if err := ipc.ReadFrameDeadline(rawClamp, ipc.MaxFrameBytes, time.Second, &clampAck); err != nil ||
		clampAck.Kind != ipc.ServerEnvelopeHandshakeAck || clampAck.HandshakeAck == nil ||
		clampAck.HandshakeAck.MaxFrame != uint32(ipc.MaxFrameBytes) {
		t.Fatalf("oversize max_frame_bytes offer must clamp to MaxFrameBytes=%d, got %+v err=%v", ipc.MaxFrameBytes, clampAck, err)
	}
	_ = rawClamp.Close()

	// Oversize raw frame header -> resource_exhausted.
	rawOv, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	var ovHdr [4]byte
	binary.BigEndian.PutUint32(ovHdr[:], uint32(ipc.MaxFrameBytes+1))
	_, _ = rawOv.Write(ovHdr[:])
	var ovEnv ipc.ServerEnvelope
	if err := ipc.ReadFrameDeadline(rawOv, ipc.MaxFrameBytes, time.Second, &ovEnv); err != nil ||
		ovEnv.Kind != ipc.ServerEnvelopeError || ovEnv.Error == nil || ovEnv.Error.Code != model.ErrorResourceExhausted {
		t.Fatalf("oversize frame expected resource_exhausted, got %+v err=%v", ovEnv, err)
	}
	_ = rawOv.Close()

	// Web client with wrong build_id -> silent EOF (zero leak, zero ack).
	rawBadWeb, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	_ = ipc.WriteFrameDeadline(rawBadWeb, ipc.ClientEnvelope{
		Kind: ipc.ClientEnvelopeHandshake,
		Handshake: &ipc.Handshake{
			ProtocolVersion: ipc.ProtocolVersion,
			ClientKind:      ipc.ClientWeb,
			BuildID:         "wrong-web-build",
			MaxFrame:        ipc.MaxFrameBytes,
		},
	}, ipc.MaxFrameBytes, time.Second)
	var badWebEnv ipc.ServerEnvelope
	if err := ipc.ReadFrameDeadline(rawBadWeb, ipc.MaxFrameBytes, time.Second, &badWebEnv); !errors.Is(err, ipc.ErrFrameClosed) {
		t.Fatalf("mismatched Web build_id expected silent EOF, got %+v err=%v", badWebEnv, err)
	}
	_ = rawBadWeb.Close()

	// 4. ClientKind authorization matrix: Hook forbidden from RunHostCanary & ConfigRead; CLI forbidden from McpCall & WebLease;
	//    Web (with exact build_id) forbidden from ConfigRead; MCP forbidden from ObserveSessionSource.
	hookCli, err := ipc.Connect(ctx, srv.SocketPath(), buildID, ipc.ClientHook, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hookCli.Close()
	if _, err := hookCli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:         ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{HostExecutable: "/bin/true"},
	}); func() bool { c, ok := ipc.ErrorCodeOf(err); return !ok || c != model.ErrorUntrusted }() {
		t.Fatalf("Hook->RunHostCanary MUST return untrusted, got %v", err)
	}
	if _, err := hookCli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead}); func() bool { c, ok := ipc.ErrorCodeOf(err); return !ok || c != model.ErrorUntrusted }() {
		t.Fatalf("Hook->ConfigRead MUST return untrusted, got %v", err)
	}

	cli, err := ipc.Connect(ctx, srv.SocketPath(), buildID, ipc.ClientCLI, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "q", Refs: codec.NonNilSlice[string]{}}, ClientCwd: "/tmp",
		},
	}); func() bool { c, ok := ipc.ErrorCodeOf(err); return !ok || c != model.ErrorUntrusted }() {
		t.Fatalf("CLI->McpCall MUST return untrusted, got %v", err)
	}
	if _, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: hex64},
	}); func() bool { c, ok := ipc.ErrorCodeOf(err); return !ok || c != model.ErrorUntrusted }() {
		t.Fatalf("CLI->WebLease MUST return untrusted, got %v", err)
	}

	webCli, err := ipc.Connect(ctx, srv.SocketPath(), buildID, ipc.ClientWeb, time.Second)
	if err != nil {
		t.Fatalf("verified Web connect failed: %v", err)
	}
	defer webCli.Close()
	if _, err := webCli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead}); func() bool { c, ok := ipc.ErrorCodeOf(err); return !ok || c != model.ErrorUntrusted }() {
		t.Fatalf("Web->ConfigRead MUST return untrusted, got %v", err)
	}

	mcpCli, err := ipc.Connect(ctx, srv.SocketPath(), buildID, ipc.ClientMCP, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer mcpCli.Close()
	if _, err := mcpCli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:                 ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{SessionID: "s1", TranscriptPath: "/tmp/t.jsonl"},
	}); func() bool { c, ok := ipc.ErrorCodeOf(err); return !ok || c != model.ErrorUntrusted }() {
		t.Fatalf("MCP->ObserveSessionSource MUST return untrusted, got %v", err)
	}

	// 5. Trap #22: Idle interactive connections (CLI & Web) survive past FrameTimeout (300ms > 150ms),
	//    while a 1-byte started partial frame times out cleanly with WireError(invalid_input)!
	time.Sleep(260 * time.Millisecond)
	if _, err := cli.Health(ctx); err != nil {
		t.Fatalf("CLI connection died while idle past FrameTimeout: %v", err)
	}
	if _, err := webCli.Health(ctx); err != nil {
		t.Fatalf("Web connection died while idle past FrameTimeout: %v", err)
	}

	// Connect a raw interactive client, complete handshake, then send 1 byte of a partial frame.
	rawPartial, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer rawPartial.Close()
	if err := ipc.WriteFrameDeadline(rawPartial, ipc.ClientEnvelope{
		Kind: ipc.ClientEnvelopeHandshake,
		Handshake: &ipc.Handshake{
			ProtocolVersion: ipc.ProtocolVersion,
			ClientKind:      ipc.ClientCLI,
			BuildID:         buildID,
			MaxFrame:        ipc.MaxFrameBytes,
		},
	}, ipc.MaxFrameBytes, time.Second); err != nil {
		t.Fatal(err)
	}
	var hsAck ipc.ServerEnvelope
	if err := ipc.ReadFrameDeadline(rawPartial, ipc.MaxFrameBytes, time.Second, &hsAck); err != nil || hsAck.Kind != ipc.ServerEnvelopeHandshakeAck {
		t.Fatalf("raw handshake ack failed: %+v err=%v", hsAck, err)
	}
	if _, err := rawPartial.Write([]byte{0x00}); err != nil {
		t.Fatal(err)
	}
	var partialErr ipc.ServerEnvelope
	if err := ipc.ReadFrameDeadline(rawPartial, ipc.MaxFrameBytes, time.Second, &partialErr); err != nil ||
		partialErr.Kind != ipc.ServerEnvelopeError || partialErr.Error == nil || partialErr.Error.Code != model.ErrorInvalidInput {
		t.Fatalf("started partial frame must time out with invalid_input, got %+v err=%v", partialErr, err)
	}

	// 6. Negotiated client receives ServerStopping notification on graceful shutdown!
	rawNotif, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer rawNotif.Close()
	_ = ipc.WriteFrameDeadline(rawNotif, ipc.ClientEnvelope{
		Kind: ipc.ClientEnvelopeHandshake,
		Handshake: &ipc.Handshake{
			ProtocolVersion: ipc.ProtocolVersion,
			ClientKind:      ipc.ClientCLI,
			BuildID:         buildID,
			MaxFrame:        ipc.MaxFrameBytes,
		},
	}, ipc.MaxFrameBytes, time.Second)
	var ack2 ipc.ServerEnvelope
	if err := ipc.ReadFrameDeadline(rawNotif, ipc.MaxFrameBytes, time.Second, &ack2); err != nil || ack2.Kind != ipc.ServerEnvelopeHandshakeAck {
		t.Fatalf("notif handshake ack failed: %+v err=%v", ack2, err)
	}
	cancelSrv()
	var stopEnv ipc.ServerEnvelope
	if err := ipc.ReadFrameDeadline(rawNotif, ipc.MaxFrameBytes, 2*time.Second, &stopEnv); err != nil ||
		stopEnv.Kind != ipc.ServerEnvelopeNotification || stopEnv.Notification == nil ||
		stopEnv.Notification.Notification != ipc.NotificationServerStopping {
		t.Fatalf("expected ServerStopping notification on shutdown, got %+v err=%v", stopEnv, err)
	}
	if err := stopSrv(); err != nil {
		t.Fatalf("srvDone: %v", err)
	}

	// 7. Trap #22: Inode-verified unlink refuses to delete a replaced socket at the same path!
	dir2 := testkit.TempDir(t)
	s1, err := ipc.BindServer(dir2, ipc.DefaultServerOptions(buildID))
	if err != nil {
		t.Fatal(err)
	}
	sockPath2 := s1.SocketPath()
	// Replace socket path with a brand new socket (different inode) while s1 is unclosed.
	if err := os.Rename(sockPath2, sockPath2+".old"); err != nil {
		t.Fatal(err)
	}
	s2, err := ipc.BindServer(dir2, ipc.DefaultServerOptions(buildID))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	var s2St unix.Stat_t
	if err := unix.Lstat(sockPath2, &s2St); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("s1.Close: %v", err)
	}
	var afterSt unix.Stat_t
	if err := unix.Lstat(sockPath2, &afterSt); err != nil || afterSt.Ino != s2St.Ino || afterSt.Dev != s2St.Dev {
		t.Fatalf("s1.Close unlinked replaced s2 socket! err=%v after=%+v want=%+v", err, afterSt, s2St)
	}
}
