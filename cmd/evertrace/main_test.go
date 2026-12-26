//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "et-cmdcli-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func writeValidConfig(t *testing.T, dir, dataDir string) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = dataDir
	cfg.Llm.Enabled = false
	cfg.Llm.DailyCallBudget = 4294967295
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := eff.ToTOML()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func seedV2StoreWithAtoms(t *testing.T, dataDir string) (globalAtomID, repoAtomID, disabledAtomID model.AtomID) {
	t.Helper()
	st, err := store.OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	repoOK := model.NewRepositoryID()
	repoDisabled := model.NewRepositoryID()
	globalAtomID = model.NewAtomID()
	repoAtomID = model.NewAtomID()
	disabledAtomID = model.NewAtomID()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoOK.String(),
			RepositoryRevision: 1,
			CurrentPath:        "/workspace/ok",
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       11,
			RecordedAtUS:       1000,
			PayloadJSON:        `{"ok":true}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoDisabled.String(),
			RepositoryRevision: 1,
			CurrentPath:        "/workspace/disabled",
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       12,
			UserDisabled:       true,
			RecordedAtUS:       1000,
			PayloadJSON:        `{"disabled":true}`,
		}); err != nil {
			return err
		}
		seedAtom := func(aid model.AtomID, scopeKind string, rid *model.RepositoryID, text string) error {
			revID := model.NewRevisionID()
			var rStr *string
			if rid != nil {
				s := rid.String()
				rStr = &s
			}
			return tx.UpsertAtom(store.Atom{
				AtomID:          aid.String(),
				RevisionID:      revID.String(),
				IsCurrent:       true,
				Kind:            "fact",
				EpistemicStatus: "verified",
				LifecycleStatus: "active",
				Authority:       "user_explicit",
				ScopeKind:       scopeKind,
				RepositoryID:    rStr,
				Subject:         "cli-export",
				Predicate:       "verifies",
				Text:            text,
				CreatedAtUS:     1000,
				OccurredAtUS:    1000,
				IngestedAtUS:    1000,
				PayloadJSON:     fmt.Sprintf(`{"text":%q}`, text),
			})
		}
		if err := seedAtom(globalAtomID, "global", nil, "Global exported atom body"); err != nil {
			return err
		}
		if err := seedAtom(repoAtomID, "repository", &repoOK, "Repo exported atom body"); err != nil {
			return err
		}
		return seedAtom(disabledAtomID, "repository", &repoDisabled, "Disabled repo atom body")
	}); err != nil {
		t.Fatalf("seed v2 store: %v", err)
	}
	return globalAtomID, repoAtomID, disabledAtomID
}

func TestCLIExportOfflineOpsServiceAndOnlineUDSRetainsPath(t *testing.T) {
	const testVer = "2.0.0-exp"
	root := shortTempDir(t)
	homeDir := filepath.Join(root, "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	cfgPath := writeValidConfig(t, root, dataDir)
	globalAtom, repoAtom, disabledAtom := seedV2StoreWithAtoms(t, dataDir)

	lookupEnv := func(k string) (string, bool) {
		if k == "HOME" {
			return homeDir, true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--config", cfgPath,
		"--export", globalAtom.String(), repoAtom.String(),
	}, newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, lookupEnv))
	if code != 0 {
		t.Fatalf("offline CLI --export exited %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	var res ipc.HumanExportResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		t.Fatalf("unmarshal export stdout %q: %v", stdout.String(), err)
	}
	if res.Status != ipc.HumanExportPublished {
		t.Fatalf("expected status=published, got %+v", res)
	}
	if res.Path == nil || *res.Path == "" {
		t.Fatalf("CLI export MUST retain local result.Path, got nil/empty in %+v", res)
	}
	if res.ObjectCount != 2 {
		t.Fatalf("expected object_count=2, got %d", res.ObjectCount)
	}
	mdPath := filepath.Join(*res.Path, "01-object.md")
	mdInfo, err := os.Lstat(mdPath)
	if err != nil || mdInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 %s, err=%v", mdPath, err)
	}

	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--config", cfgPath,
		"--export", disabledAtom.String(),
	}, newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, lookupEnv))
	if code != 2 {
		t.Fatalf("disabled repo export got code=%d want 2 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status":"denied"`) {
		t.Fatalf("expected denied JSON on stdout, got %q", stdout.String())
	}

	srv, err := ipc.BindServer(dataDir, ipc.DefaultServerOptions(testVer))
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	udsExportPath := filepath.Join(dataDir, "exports", "export-uds-live")
	udsCalled := false
	go func() {
		serveDone <- srv.Serve(srvCtx, ipc.Handlers{
			Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				if cc.ClientKind != ipc.ClientCLI || cmd.Kind != ipc.CommandHumanGovernance || cmd.HumanGovernance == nil || cmd.HumanGovernance.Operation != ipc.HumanGovernanceExport {
					return ipc.Response{}, errors.New("unexpected command")
				}
				udsCalled = true
				return ipc.Response{
					Kind: ipc.ResponseHumanGovernance,
					HumanGovernance: &ipc.HumanGovernanceResponse{
						Kind: ipc.HumanGovRespExport,
						Export: &ipc.HumanExportResult{
							Status:      ipc.HumanExportPublished,
							Path:        &udsExportPath,
							Frontier:    99,
							ObjectCount: uint16(len(cmd.HumanGovernance.Selections)),
							TotalBytes:  256,
						},
					},
				}, nil
			},
		})
	}()
	t.Cleanup(func() {
		cancelSrv()
		<-serveDone
		_ = srv.Close()
	})

	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--config", cfgPath,
		"--export", globalAtom.String(),
	}, newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, lookupEnv))
	if code != 0 || !udsCalled {
		t.Fatalf("online UDS --export: code=%d udsCalled=%t out=%q err=%q", code, udsCalled, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), udsExportPath) {
		t.Fatalf("expected daemon path %q in stdout: %q", udsExportPath, stdout.String())
	}
}

func TestCLIExitCodesZeroOneAndTwo(t *testing.T) {
	const testVer = "2.0.0-codes"
	root := shortTempDir(t)
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cliBin := filepath.Join(binDir, "evertrace")
	daemonBin := filepath.Join(binDir, "evertraced")
	if err := os.WriteFile(cliBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemonBin, []byte("#!/bin/sh\necho 'evertraced "+testVer+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	deps := newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, nil)
	deps.ExecutablePath = func() (string, error) { return cliBin, nil }
	deps.Exec = func(_ string, _, _ []string) (int, error) { return 1, nil }
	if code := run(context.Background(), []string{"--daemon"}, deps); code != 1 {
		t.Fatalf("--daemon child exit 1 returned %d, want 1 (stderr=%q)", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"search"}, newProductionDeps(strings.NewReader(""), &stdout, &stderr)); code != 2 {
		t.Fatalf("bare search returned %d, want 2", code)
	}
}

func TestCompiledStaticBinarySmoke(t *testing.T) {
	const testVer = "2.0.0-smoke"
	workDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Clean(filepath.Join(workDir, "..", ".."))

	depsCmd := exec.Command("go", "list", "-deps", "./cmd/evertrace")
	depsCmd.Dir = repoRoot
	depsOut, err := depsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/evertrace: %v\n%s", err, depsOut)
	}
	for _, forbidden := range []string{"evertrace/app/web", "evertrace/app/daemon"} {
		for _, line := range strings.Split(string(depsOut), "\n") {
			if strings.TrimSpace(line) == forbidden || strings.HasPrefix(strings.TrimSpace(line), forbidden+"/") {
				t.Fatalf("cmd/evertrace transitively imports forbidden package %s", line)
			}
		}
	}

	buildDir := shortTempDir(t)
	binPath := filepath.Join(buildDir, "evertrace")
	buildCmd := exec.Command(
		"go", "build", "-trimpath",
		"-ldflags", "-s -w -X evertrace/core/buildinfo.Version="+testVer,
		"-o", binPath, "./cmd/evertrace",
	)
	buildCmd.Dir = repoRoot
	buildCmd.Env = append(filterEnv(os.Environ(), "CGO_ENABLED"), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("static build ./cmd/evertrace failed: %v\n%s", err, out)
	}

	info, err := os.Lstat(binPath)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("built binary is not a regular non-symlink file: err=%v mode=%v", err, info.Mode())
	}
	hdr := make([]byte, 4)
	f, err := os.Open(binPath)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := f.Read(hdr)
	_ = f.Close()
	if readErr != nil || !bytes.Equal(hdr, []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatalf("built binary missing ELF magic: %x err=%v", hdr, readErr)
	}

	if lddPath, err := exec.LookPath("ldd"); err == nil {
		lddOut, _ := exec.Command(lddPath, binPath).CombinedOutput()
		lddText := strings.ToLower(string(lddOut))
		if !strings.Contains(lddText, "not a dynamic executable") && !strings.Contains(lddText, "statically linked") {
			t.Fatalf("expected static ELF from ldd, got: %s", string(lddOut))
		}
	}

	runBin := func(args ...string) (int, string, string) {
		cmd := exec.Command(binPath, args...)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %v failed: %v", args, err)
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	if code, out, errStr := runBin("--version"); code != 0 || out != "evertrace "+testVer+"\n" || errStr != "" {
		t.Fatalf("--version: code=%d out=%q err=%q", code, out, errStr)
	}

	for _, argv := range [][]string{{"--help"}, {}} {
		code, out, errStr := runBin(argv...)
		if code != 0 || errStr != "" || !strings.Contains(out, "--web") || strings.Contains(out, "--tui") || strings.Contains(out, "--migrate-v2") {
			t.Fatalf("help %v: code=%d out=%q err=%q", argv, code, out, errStr)
		}
	}

	cfgRoot := shortTempDir(t)
	dataDir := filepath.Join(cfgRoot, "data")
	cfgPath := writeValidConfig(t, cfgRoot, dataDir)
	if code, out, errStr := runBin("--config", cfgPath, "--config-check"); code != 0 || strings.TrimSpace(out) != "configuration is valid" || errStr != "" {
		t.Fatalf("--config-check valid: code=%d out=%q err=%q", code, out, errStr)
	}
	badCfg := filepath.Join(cfgRoot, "bad.toml")
	if err := os.WriteFile(badCfg, []byte("config_version = 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errStr := runBin("--config", badCfg, "--config-check"); code != 2 || !strings.HasPrefix(errStr, "evertrace: ") {
		t.Fatalf("--config-check invalid: code=%d err=%q", code, errStr)
	}

	globalAtom, _, _ := seedV2StoreWithAtoms(t, dataDir)
	code, out, errStr := runBin("--config", cfgPath, "--export", globalAtom.String())
	if code != 0 {
		t.Fatalf("binary --export failed: code=%d out=%q err=%q", code, out, errStr)
	}
	var expRes ipc.HumanExportResult
	if err := json.Unmarshal(bytes.TrimSpace([]byte(out)), &expRes); err != nil {
		t.Fatalf("unmarshal binary export output %q: %v", out, err)
	}
	if expRes.Status != ipc.HumanExportPublished || expRes.Path == nil || *expRes.Path == "" {
		t.Fatalf("expected published CLI export retaining local path, got %+v", expRes)
	}
	if _, err := os.Lstat(filepath.Join(*expRes.Path, "01-object.md")); err != nil {
		t.Fatalf("missing exported 01-object.md at %s: %v", *expRes.Path, err)
	}

	mcpCmd := exec.Command(binPath, "--config", cfgPath, "--mcp")
	mcpCmd.Stdin = strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"cli-smoke","version":"1"}}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n",
	)
	var mcpOut, mcpErr bytes.Buffer
	mcpCmd.Stdout = &mcpOut
	mcpCmd.Stderr = &mcpErr
	if err := mcpCmd.Run(); err != nil {
		t.Fatalf("binary --mcp stdio failed: %v (stdout=%q stderr=%q)", err, mcpOut.String(), mcpErr.String())
	}
	lines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC response lines from --mcp, got %d: %q", len(lines), mcpOut.String())
	}
	if !strings.Contains(lines[0], `"serverInfo":{"name":"evertrace","version":"`+testVer+`"}`) {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"name":"evertrace"`) || !strings.Contains(lines[1], `"default":"@active"`) {
		t.Fatalf("unexpected tools/list response: %s", lines[1])
	}
}

func filterEnv(env []string, dropKey string) []string {
	prefix := dropKey + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}
