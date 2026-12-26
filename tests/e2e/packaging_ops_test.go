//go:build linux

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"evertrace/app/cli"
	"evertrace/core/buildinfo"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter/agy"
	"evertrace/hosts/adapter/codex"
	"evertrace/hosts/adapter/pi"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

type pkgOpsFixture struct {
	env           *testkit.TestEnv
	bins          *testkit.Binaries
	codexHome     string
	piAgentDir    string
	geminiDir     string
	geminiCfgDir  string
	hostCodexExe  string
	hostPiExe     string
	hostAgyExe    string
	systemctlPath string
	unitPath      string
}

func newPkgOpsFixture(t testing.TB) *pkgOpsFixture {
	t.Helper()
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)

	codexHome := filepath.Join(env.HomeDir, ".codex")
	piAgentDir := filepath.Join(env.HomeDir, ".pi", "agent")
	geminiDir := filepath.Join(env.HomeDir, ".gemini")
	geminiCfgDir := filepath.Join(geminiDir, "config")
	fakeBinDir := filepath.Join(env.Root, "hostbins")
	for _, d := range []string{codexHome, piAgentDir, geminiDir, geminiCfgDir, fakeBinDir} {
		testkit.Mkdir700(t, d)
	}

	codexExe := testkit.WriteStubHookScript(t, fakeBinDir, "codex-probe",
		"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'codex-cli 0.154.0'; else echo 'codex_hooks true'; fi\n")
	piExe := testkit.WriteStubHookScript(t, fakeBinDir, "pi-probe", "#!/bin/sh\necho '1.8.0'\n")
	agyExe := testkit.WriteStubHookScript(t, fakeBinDir, "agy-probe",
		"#!/bin/sh\nif [ \"$1\" = --version ]; then echo '1.5.20'; else echo 'agy antigravity --conversation'; fi\n")

	return &pkgOpsFixture{
		env: env, bins: bins, codexHome: codexHome, piAgentDir: piAgentDir,
		geminiDir: geminiDir, geminiCfgDir: geminiCfgDir,
		hostCodexExe: codexExe, hostPiExe: piExe, hostAgyExe: agyExe,
		systemctlPath: filepath.Join(env.Root, "no-systemctl"),
		unitPath:      filepath.Join(env.HomeDir, ".config", "systemd", "user", cli.ManagedUnitName),
	}
}

func (f *pkgOpsFixture) installEnv() *cli.HostInstallEnv {
	return &cli.HostInstallEnv{
		DataRoot: f.env.DataDir,
		Homes:    cli.HostHomeRoots{CodexHome: f.codexHome, PiAgentDir: f.piAgentDir, GeminiConfigDir: f.geminiCfgDir},
		Unit:     f.unitPath, Config: f.env.ConfigPath,
		CLI: f.bins.Evertrace, MCP: f.bins.EvertraceMCP, Hook: f.bins.EvertraceHook, Daemon: f.bins.Evertraced,
		Systemctl: f.systemctlPath,
	}
}

func (f *pkgOpsFixture) writeFakeSystemctl(t testing.TB, body string) string {
	t.Helper()
	script := "#!/bin/sh\n" +
		"if [ \"$2\" = is-enabled ]; then echo disabled; exit 1; fi\n" +
		"if [ \"$2\" = is-active ]; then echo inactive; exit 3; fi\n" + body + "\n"
	f.systemctlPath = testkit.WriteStubHookScript(t, f.env.Root, "systemctl", script)
	return f.systemctlPath
}

func (f *pkgOpsFixture) runCLIWithFakeSystemctl(args []string) (int, string, string) {
	envMap := map[string]string{
		"HOME": f.env.HomeDir, "XDG_CONFIG_HOME": filepath.Join(f.env.HomeDir, ".config"),
		"CODEX_HOME": f.codexHome, "PI_CODING_AGENT_DIR": f.piAgentDir, "EVERTRACE_AGY_HOME": f.geminiDir,
	}
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), args, cli.Deps{
		Stdout: &stdout, Stderr: &stderr, BuildVersion: buildinfo.Version,
		LookupEnv:      func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		ExecutablePath: func() (string, error) { return f.bins.Evertrace, nil },
		SystemctlPath:  f.systemctlPath,
	})
	return code, stdout.String(), stderr.String()
}

func (f *pkgOpsFixture) runEvertrace(args, env []string) (int, string, string) {
	cmd := exec.Command(f.bins.Evertrace, args...)
	if env != nil {
		cmd.Env = env
	}
	cmd.Dir = f.env.Root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	return code, stdout.String(), stderr.String()
}

func pkgOpsQueryJobState(dbPath, jobID string) (state, termReason string, found bool) {
	conn, err := sqlite.OpenReadOnlyNoFollow(dbPath, 1000)
	if err != nil {
		return "", "", false
	}
	defer conn.Close()
	stmt, _, err := conn.Prepare(`SELECT state, COALESCE(terminal_json,'') FROM jobs WHERE job_id = ?`)
	if err != nil {
		return "", "", false
	}
	defer stmt.Close()
	stmt.BindText(1, jobID)
	if !stmt.Step() {
		return "", "", false
	}
	state, rawTerm := stmt.ColumnText(0), stmt.ColumnText(1)
	if rawTerm != "" {
		if audit, ok := store.DecodeTerminalAudit(&rawTerm); ok {
			termReason = audit.Reason
		}
	}
	return state, termReason, true
}

func TestPackagingDefaultConfigReloadWatchAndDoctorFlow(t *testing.T) {
	fx := newPkgOpsFixture(t)
	initial, source := e2eDefaultConfigTOML(t, fx.env.DataDir)
	cfgDir := filepath.Join(fx.env.HomeDir, ".evertrace")
	testkit.Mkdir700(t, cfgDir)
	testkit.WriteFile600(t, filepath.Join(cfgDir, "config.toml"), []byte(source))
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))
	xdgDir := filepath.Join(fx.env.Root, "xdg")
	testkit.WriteFile600(t, filepath.Join(xdgDir, "evertrace", "config.toml"), []byte("invalid = [\n"))

	baseEnv := []string{"HOME=" + fx.env.HomeDir, "XDG_CONFIG_HOME=" + xdgDir, "PATH=" + os.Getenv("PATH")}
	if code, _, stderr := fx.runEvertrace([]string{"--config-check"}, baseEnv); code != 0 {
		t.Fatalf("default HOME/.evertrace config-check failed: code=%d stderr=%q", code, stderr)
	}
	overrideEnv := append(append([]string(nil), baseEnv...), "EVERTRACE_CONFIG="+filepath.Join(fx.env.Root, "missing.toml"))
	if code, _, _ := fx.runEvertrace([]string{"--config-check"}, overrideEnv); code == 0 {
		t.Fatal("explicit EVERTRACE_CONFIG pointing to missing file must fail")
	}

	testkit.WriteFile600(t, filepath.Join(fx.env.SpoolDir, "main", "active.open"), []byte("EV\x00corrupt-tail"))
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"XDG_CONFIG_HOME=" + xdgDir}})
	startupSnap, err := wire.LoadRuntimeSnapshot(fx.env.SnapshotPath)
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot startup: %v", err)
	}

	if code, out, errOut := fx.runEvertrace([]string{"--config", fx.env.ConfigPath, "--doctor"}, baseEnv); code != 0 ||
		!strings.Contains(out, "fts_metadata=Checked") || !strings.Contains(out, "config=valid") {
		t.Fatalf("--doctor with unowned spool fault failed: code=%d out=%q err=%q", code, out, errOut)
	}

	hot := strings.Replace(source, "get_token_budget = 1200", "get_token_budget = 17", 1)
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(hot))
	applied, err := dp.TriggerConfigReload(context.Background())
	if err != nil || applied.Outcome != ipc.ConfigReloadApplied || applied.ActiveHash == initial.Hash() {
		t.Fatalf("hot reload failed: applied=%+v err=%v", applied, err)
	}
	if snap, err := wire.LoadRuntimeSnapshot(fx.env.SnapshotPath); err != nil ||
		snap.Generation != startupSnap.Generation || snap.EffectiveConfigHash != applied.ActiveHash {
		t.Fatalf("snapshot after hot reload mismatch: snap=%+v err=%v", snap, err)
	}

	mixed := strings.Replace(hot, fx.env.DataDir, filepath.Join(fx.env.DataDir, "other"), 1)
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(mixed))
	if pending, err := dp.TriggerConfigReload(context.Background()); err != nil ||
		pending.Outcome != ipc.ConfigReloadRestartRequired || pending.PendingHash == nil {
		t.Fatalf("restart-required reload failed: pending=%+v err=%v", pending, err)
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid[\nDOCTOR_SECRET_MARKER"))
	if code, out, _ := fx.runEvertrace([]string{"--config-reload", "--socket", fx.env.SocketPath}, []string{}); code == 0 ||
		!strings.Contains(out, "Rejected") {
		t.Fatalf("CLI --config-reload on invalid config: code=%d out=%q", code, out)
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))
	if restored, err := dp.TriggerConfigReload(context.Background()); err != nil ||
		restored.Outcome != ipc.ConfigReloadApplied || restored.ActiveHash != initial.Hash() {
		t.Fatalf("restore reload failed: restored=%+v err=%v", restored, err)
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid["))
	if !e2ePollUntil(5*time.Second, 50*time.Millisecond, func() bool {
		return strings.Contains(dp.Stderr(), "configuration watch rejected")
	}) {
		t.Fatalf("expected daemon config watch failure log in stderr:\n%s", dp.Stderr())
	}
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))
	_ = dp.Stop(3 * time.Second)

	if code, downOut, _ := fx.runEvertrace([]string{"--config", fx.env.ConfigPath, "--doctor"}, baseEnv); code == 0 ||
		!strings.Contains(downOut, "config=valid") || !strings.Contains(downOut, "daemon=unavailable") {
		t.Fatalf("down daemon --doctor unexpected: code=%d out=%q", code, downOut)
	}
	const badTOML = "not valid = [toml\nDOCTOR_SECRET_MARKER"
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(badTOML))
	code, badOut, badErr := fx.runEvertrace([]string{"--config", fx.env.ConfigPath, "--doctor"}, baseEnv)
	if code == 0 || !strings.Contains(badOut+badErr, "config=invalid_or_unreadable") || strings.Contains(badOut+badErr, "DOCTOR_SECRET_MARKER") {
		t.Fatalf("invalid TOML --doctor unexpected: code=%d out=%q", code, badOut+badErr)
	}
}

func TestPackagingCLIBackupAndProtectedExportFlow(t *testing.T) {
	fx := newPkgOpsFixture(t)
	absentRoot := filepath.Join(fx.env.Root, "offline-absent")
	offlineCfg := filepath.Join(fx.env.Root, "offline.toml")
	testkit.WriteFile600(t, offlineCfg, []byte(fmt.Sprintf("config_version = 1\n[runtime]\ndata_dir = %q\n", absentRoot)))
	missingBackupID := model.NewJobID().String()

	if code, stdout, _ := fx.runEvertrace([]string{"--config", offlineCfg, "--backup", "create"}, []string{}); code == 0 || stdout != "" {
		t.Fatalf("offline --backup create expected failure & empty stdout: code=%d stdout=%q", code, stdout)
	}
	if _, err := os.Lstat(absentRoot); !os.IsNotExist(err) {
		t.Fatalf("offline --backup must not create data dir, err=%v", err)
	}

	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[search]\nsearch_token_budget = 600\n")
	const canarySecret = "sk-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"
	scanner := testkit.NewCanaryScanner(canarySecret)

	repoDir := filepath.Join(fx.env.Root, "export-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "a.txt", []byte("a\n"), "init")
	e2eWriteCodexTrust(t, fx.codexHome, repoDir, "trusted")

	protectedBody := strings.Repeat("complete protected export ", 3000) + "token=[REDACTED] export-tail"
	repoID, atomID, atomRev := model.NewRepositoryID(), model.NewAtomID(), model.NewRevisionID()
	obsID, err := model.DeriveSourceObservationID("src:export", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	nowUS := time.Now().UTC().UnixMicro()
	e2eWithStore(t, fx.env.DataDir, func(tx *store.Tx) error {
		if err := e2eSeedRepo(tx, repoID.String(), repoDir, 1, 3001, nowUS, ""); err != nil {
			return err
		}
		return e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: atomID.String(), RevID: atomRev.String(), IsCurrent: true,
			Epistemic: model.EpistemicUnverified, RepoID: repoID.String(),
			Subject: "export", Predicate: "records", Text: protectedBody,
			ObsRef: obsID.String(), CreatedUS: nowUS,
		})
	})

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + fx.codexHome}})
	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")

	var backupID string
	for phase := 0; phase < 3; phase++ {
		args := []string{"--config", fx.env.ConfigPath, "--backup"}
		switch phase {
		case 0:
			args = append(args, "create")
		case 1:
			args = append(args, "verify", backupID)
		default:
			args = append(args, "verify", missingBackupID)
		}
		code, stdout, stderr := fx.runEvertrace(args, []string{"HOME=" + fx.env.HomeDir})
		if code != 0 || !strings.Contains(stderr, "completion has not been checked") {
			t.Fatalf("phase %d (%v) failed: code=%d stdout=%q stderr=%q", phase, args, code, stdout, stderr)
		}
		var queued struct {
			Status        string  `json:"status"`
			JobID         string  `json:"job_id"`
			AuditEventRef *string `json:"audit_event_ref"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &queued); err != nil ||
			queued.Status != "queued" || queued.AuditEventRef == nil {
			t.Fatalf("phase %d unexpected queued response %q: %v", phase, stdout, err)
		}
		if phase == 0 {
			backupID = queued.JobID
			manifestPath := filepath.Join(fx.env.DataDir, "backups", "backup-"+backupID, "manifest.json")
			e2ePollUntil(30*time.Second, 50*time.Millisecond, func() bool {
				st, err := os.Stat(manifestPath)
				if err != nil || st.IsDir() {
					return false
				}
				h, hErr := dp.Health(context.Background())
				return hErr == nil && h.Mode == ipc.HealthModeNormal
			})
		}
		var state, termReason string
		e2ePollUntil(30*time.Second, 100*time.Millisecond, func() bool {
			st, tr, ok := pkgOpsQueryJobState(dbPath, queued.JobID)
			if ok && (st == "succeeded" || st == "failed") {
				state, termReason = st, tr
				return true
			}
			return false
		})
		if phase == 2 {
			if state != "failed" || (termReason != "integrity_failure" && termReason != "source_unavailable") {
				t.Fatalf("phase 2 missing backup verify: state=%q reason=%q", state, termReason)
			}
		} else if state != "succeeded" || termReason != "completed" {
			t.Fatalf("phase %d: state=%q reason=%q", phase, state, termReason)
		}
	}

	code, stdout, stderr := fx.runEvertrace(
		[]string{"--config", fx.env.ConfigPath, "--export", atomID.String()},
		[]string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + fx.codexHome},
	)
	if code != 0 {
		t.Fatalf("CLI --export failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var cliResult ipc.HumanExportResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &cliResult); err != nil ||
		cliResult.Status != ipc.HumanExportPublished || cliResult.Path == nil {
		t.Fatalf("unexpected CLI export result %q: %v", stdout, err)
	}
	dir := *cliResult.Path
	if !strings.HasPrefix(dir, filepath.Join(fx.env.DataDir, "exports")+string(filepath.Separator)) {
		t.Fatalf("export path %q outside exports dir", dir)
	}
	doc, err := os.ReadFile(filepath.Join(dir, "01-object.md"))
	if err != nil || len(doc) <= 65_536 || !strings.Contains(string(doc), protectedBody) || uint64(len(doc)) != cliResult.TotalBytes {
		t.Fatalf("exported doc invalid: len=%d total=%d err=%v", len(doc), cliResult.TotalBytes, err)
	}
	scanner.AssertNoLeaksInBytes(t, "export_doc", doc)
}

func TestPackagingMcpOutputBudgetsAndTrustRevocationOnRunningDaemon(t *testing.T) {
	fx := newPkgOpsFixture(t)
	repoDir := filepath.Join(fx.env.Root, "budget-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "main.go", []byte("package main\n"), "init")
	e2eWriteCodexTrust(t, fx.codexHome, repoDir, "trusted")

	repoID, atomID, atomRev := model.NewRepositoryID(), model.NewAtomID(), model.NewRevisionID()
	obsID, err := model.DeriveSourceObservationID("src:budget", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	nowUS := time.Now().UTC().UnixMicro()
	e2eWithStore(t, fx.env.DataDir, func(tx *store.Tx) error {
		if err := e2eSeedRepo(tx, repoID.String(), repoDir, 1, 4001, nowUS, ""); err != nil {
			return err
		}
		return e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: atomID.String(), RevID: atomRev.String(), IsCurrent: true,
			Kind: model.AtomKindClaim, Epistemic: model.EpistemicUnverified,
			Authority: model.AuthorityAgentInferred, Provenance: model.ProvenanceAgentClaimed,
			RepoID: repoID.String(), Subject: "budgetneedle", Predicate: "records",
			Text: strings.Repeat("budgetneedle bounded evidence ", 120), ObsRef: obsID.String(), CreatedUS: nowUS,
			IndexDoc: true, ContentTrust: model.ContentTrustAgentClaim, SearchSeq: 1,
		})
	})

	writeBudgets := func(s, g int) {
		fx.env.WriteConfig(t, fmt.Sprintf("[llm]\nenabled = false\n[search]\nsearch_token_budget = %d\nget_token_budget = %d\n", s, g))
	}
	writeBudgets(0, 1)
	testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + fx.codexHome}})

	runMCP := func() (ipc.McpResultEnvelope, ipc.McpResultEnvelope) {
		t.Helper()
		drv := testkit.StartMcpStdioDriver(t, fx.env, testkit.McpDriverOptions{
			Binary: fx.bins.EvertraceMCP, ConfigPath: fx.env.ConfigPath, Cwd: repoDir,
		})
		if _, err := drv.Initialize("2025-11-25"); err != nil {
			t.Fatal(err)
		}
		call := func(id int, act model.McpAction, in string) ipc.McpResultEnvelope {
			resp, err := drv.CallTool(id, model.McpToolInput{
				Action: act, Workspace: repoID.String(), Input: in, Refs: codec.NonNilSlice[string]{},
			})
			if err != nil || resp.Error != nil {
				t.Fatalf("CallTool(%s) failed: resp=%+v err=%v", act, resp, err)
			}
			envRes, _ := e2eDecodeMCPEnvelope(t, resp)
			return envRes
		}
		sEnv, gEnv := call(1, model.McpActionSearch, "budgetneedle"), call(2, model.McpActionGet, atomID.String())
		_ = drv.Close()
		return sEnv, gEnv
	}

	sLow, gLow := runMCP()
	if len(sLow.Items.Evidence) != 0 || !sLow.Truncated || !slices.Contains(sLow.NextRefs, atomRev.String()) ||
		len(gLow.Items.Evidence) != 0 || !gLow.Truncated || !slices.Contains(gLow.NextRefs, atomID.String()) {
		t.Fatalf("tight budgets expected truncated next_refs: search=%+v get=%+v", sLow, gLow)
	}

	writeBudgets(600, 1200)
	if code, out, errOut := fx.runEvertrace([]string{"--config-reload", "--socket", fx.env.SocketPath}, []string{}); code != 0 ||
		!strings.Contains(out, "Applied") {
		t.Fatalf("hot reload failed: code=%d out=%q err=%q", code, out, errOut)
	}
	sHigh, gHigh := runMCP()
	sBytes, _ := codec.MarshalCanonical(sHigh)
	gBytes, _ := codec.MarshalCanonical(gHigh)
	if len(sBytes) > 4800 || len(gBytes) > 9600 || len(sHigh.Items.Evidence) == 0 || len(gHigh.Items.Evidence) == 0 {
		t.Fatalf("reloaded budgets failed: sLen=%d gLen=%d s=%+v g=%+v", len(sBytes), len(gBytes), sHigh, gHigh)
	}

	e2eWriteCodexTrust(t, fx.codexHome, repoDir, "untrusted")
	deniedS, deniedG := runMCP()
	if deniedS.Status != ipc.McpStatusUntrusted || len(deniedS.Items.Evidence) != 0 ||
		!slices.Contains(deniedS.Warnings, "repository_read_restricted") || len(deniedG.Items.Evidence) != 0 {
		t.Fatalf("untrusted revocation failed: s=%+v g=%+v", deniedS, deniedG)
	}
}

func TestPackagingDaemonRoutesRootChildAndImportsWithSIGTERMRecovery(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[search]\nsearch_token_budget = 600\n")

	const canary = "sk-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"
	scanner := testkit.NewCanaryScanner(canary)

	workspace := filepath.Join(fx.env.Root, "imp-ws")
	head := testkit.InitGitRepo(t, workspace).CommitFile(t, "app.go", []byte("package app\n"), "init")
	codexRoot := testkit.NewCodexFixtureRoot(t, fx.env.HomeDir)
	e2eWriteCodexTrust(t, codexRoot.CodexHome, workspace, "trusted")

	now := time.Now().UTC().Add(-2 * time.Minute)
	rootThread := "019d0000-0000-7000-8000-0000000000c1"
	childThread := "019d0000-0000-7000-8000-0000000000c2"
	rollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID: rootThread, Timestamp: now, Cwd: workspace, Git: &testkit.CodexGitMeta{CommitHash: head},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(now.Add(time.Second), "REPLAY_IDEMPOTENCY_TOKEN_1 api_key="+canary),
			testkit.CodexAgentMessage(now.Add(2*time.Second), "Reply acknowledging token 1"),
		},
	})
	childRolloutPath := filepath.Join(filepath.Dir(rollout.AbsPath), fmt.Sprintf("rollout-2026-10-17T00-00-00-%s.jsonl", childThread))
	childHeader, _ := json.Marshal(map[string]any{
		"timestamp": "2026-10-17T00:00:00Z", "type": "session_meta",
		"payload": map[string]any{"id": childThread, "session_id": rootThread, "cwd": workspace, "git": map[string]any{"commit_hash": head}},
	})
	testkit.WriteFile600(t, childRolloutPath, append(childHeader, '\n'))

	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	countToken := func(token string) int64 {
		c, _ := e2eQueryInt64(dbPath, `SELECT COUNT(*) FROM source_records WHERE surface_text LIKE ?`, "%"+token+"%")
		return c
	}

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + codexRoot.CodexHome}})

	hookOut := testkit.NewHookHarness(t, fx.env).InvokeJSON(context.Background(), map[string]any{
		"cwd": workspace, "hook_event_name": "UserPromptSubmit", "model": "test", "permission_mode": "default",
		"session_id": rollout.ThreadID, "turn_id": "turn-1", "transcript_path": rollout.AbsPath,
		"prompt": "submitted only api_key=" + canary,
	})
	if hookOut.Err != nil || hookOut.ExitCode != 0 || hookOut.Stdout != "" {
		t.Fatalf("UserPromptSubmit hook failed: %+v", hookOut)
	}
	hookBindAssertZeroSpoolAndCASFiles(t, fx.env)

	hc, err := dp.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := hc.ObserveSessionSource(context.Background(), ipc.ObserveSessionSourceCommand{
		SessionID: rootThread, TranscriptPath: childRolloutPath, AgentID: strPtr(childThread),
	}); err != nil || !res.Changed {
		_ = hc.Close()
		t.Fatalf("ObserveSessionSource(child) failed: res=%+v err=%v", res, err)
	}
	_ = hc.Close()

	_, _, _ = fx.runEvertrace(
		[]string{"--config", fx.env.ConfigPath, "--admin", "session", "queue", rollout.ThreadID},
		[]string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + codexRoot.CodexHome},
	)
	e2ePollUntil(15*time.Second, 100*time.Millisecond, func() bool { return countToken("REPLAY_IDEMPOTENCY_TOKEN_1") >= 1 })
	if c := countToken("REPLAY_IDEMPOTENCY_TOKEN_1"); c != 1 {
		t.Fatalf("boot 1 expected 1 imported record for token 1, got %d", c)
	}
	surfQ := `SELECT COALESCE(surface_text,'') FROM source_records WHERE surface_text LIKE '%REPLAY_IDEMPOTENCY_TOKEN_1%'`
	if surf, ok := e2eQueryString(dbPath, surfQ); !ok || !strings.Contains(surf, "[REDACTED]") {
		t.Fatalf("expected redacted surface_text, got ok=%v surf=%q", ok, surf)
	}
	for _, want := range []struct{ thread, file string }{
		{rootThread, filepath.Base(rollout.AbsPath)},
		{childThread, filepath.Base(childRolloutPath)},
	} {
		if gotSID, ok := e2eQueryString(dbPath, `SELECT session_id FROM sessions WHERE source_path LIKE ?`, "%"+want.file); !ok || gotSID != want.thread {
			t.Fatalf("for %s: ok=%v session_id=%q want %q", want.file, ok, gotSID, want.thread)
		}
	}

	var code int
	var stdout, stderr string
	for range 5 {
		code, stdout, stderr = fx.runEvertrace([]string{"--config", fx.env.ConfigPath, "--backup", "create"}, []string{"HOME=" + fx.env.HomeDir})
		if code == 0 || !strings.Contains(stdout, `"status":"conflict"`) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code != 0 {
		t.Fatalf("backup create failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var bk struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(stdout)), &bk)
	manifestPath := filepath.Join(fx.env.DataDir, "backups", "backup-"+bk.JobID, "manifest.json")
	if !e2ePollUntil(15*time.Second, 100*time.Millisecond, func() bool { _, err := os.Stat(manifestPath); return err == nil }) {
		t.Fatalf("backup manifest not created at %s", manifestPath)
	}

	if err := dp.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := dp.Wait(); err != nil {
		t.Fatalf("evertraced did not exit cleanly on SIGTERM: %v\nstderr=%s", err, dp.Stderr())
	}

	bkDir := filepath.Join(fx.env.DataDir, "backups", "backup-"+bk.JobID)
	if err := os.WriteFile(filepath.Join(bkDir, "store", "evertrace.sqlite"), []byte("corrupt-backup-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyBackup(bkDir, store.VerifyBackupOptions{}); err == nil {
		t.Fatal("VerifyBackup must reject tampered backup SQLite")
	}

	dp2 := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + codexRoot.CodexHome}})
	f, err := os.OpenFile(rollout.AbsPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(testkit.CodexUserMessage(now.Add(10*time.Second), "REPLAY_IDEMPOTENCY_TOKEN_2").Raw + "\n")
	_ = f.Close()
	hc2, err := dp2.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = hc2.ObserveSessionSource(context.Background(), ipc.ObserveSessionSourceCommand{
		SessionID: rollout.ThreadID, TranscriptPath: rollout.AbsPath,
	})
	_ = hc2.Close()

	e2ePollUntil(15*time.Second, 100*time.Millisecond, func() bool { return countToken("REPLAY_IDEMPOTENCY_TOKEN_2") >= 1 })
	if c1, c2 := countToken("REPLAY_IDEMPOTENCY_TOKEN_1"), countToken("REPLAY_IDEMPOTENCY_TOKEN_2"); c1 != 1 || c2 != 1 {
		t.Fatalf("expected (1, 1) records after replay, got (%d, %d)", c1, c2)
	}
	_ = dp2.Stop(3 * time.Second)
	scanner.AssertNoLeaksInDir(t, fx.env.DataDir)
	scanner.AssertNoLeaksInStrings(t, map[string]string{
		"daemon_logs": dp.Logs(), "hook_stdout": hookOut.Stdout, "hook_stderr": hookOut.Stderr,
	})
}

func TestPackagingSubmittedSourcesBootstrapWorkThroughManagedMCP(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	const planCanary = "sk-PlanSecretCanary0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	scanner := testkit.NewCanaryScanner(planCanary)

	repoDir := filepath.Join(fx.env.Root, "work-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "README.md", []byte("work bootstrap\n"), "init")
	e2eWriteCodexTrust(t, fx.codexHome, repoDir, "trusted")

	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	obsWork, _ := model.DeriveSourceObservationID("src:work-1", "rev:1", "work-session")
	nowUS := time.Now().UTC().UnixMicro()

	e2eWithStore(t, fx.env.DataDir, func(tx *store.Tx) error {
		repoStr := repoID.String()
		if err := e2eSeedRepo(tx, repoStr, repoDir, 1, 6001, nowUS, ""); err != nil {
			return err
		}
		if err := e2eSeedWorktree(tx, wtID.String(), repoStr, "main", repoDir, nowUS, ""); err != nil {
			return err
		}
		txt := "organize the submitted workneedle"
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsWork.String(), SourceReceiptID: "sr:" + model.NewRevisionID().String(),
			SourceInstanceID: "src:work-1", SourceRevision: "rev:1", SourceRecordIdentity: "rec:work-1",
			SourceSessionRef: "work-session", SourceKind: string(model.EvidenceSourceCodexHook),
			ObservationRole: string(model.ObservationRoleMessage), ArchiveMode: "exact", SourceSequence: 1,
			CasRef: "inline:seed", ProtectedLength: int64(len(txt)), OriginalLength: int64(len(txt)),
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoStr, SurfaceText: &txt,
			ReceiptJSON: `{}`, ObservationJSON: fmt.Sprintf(`{"text":%q}`, txt),
		})
	})

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + fx.codexHome}})
	hookHarness := testkit.NewHookHarness(t, fx.env)
	callBound := func(session, action string, body any, refs []string) ipc.McpResultEnvelope {
		t.Helper()
		raw, _ := codec.MarshalCanonical(body)
		in := e2eBindMCPInput(t, hookHarness, repoDir, session, "", model.NewRequestID().String(), "work-turn", action, string(raw), refs)
		return e2eCallMCPOnce(t, fx.env, fx.bins.EvertraceMCP, fx.env.Root, in)
	}

	ref := obsWork.String()
	taskID, wsID := model.NewTaskID(), model.NewWorkstreamID()
	phaseContract := map[string]any{
		"local_goal": "inspect source", "phase_kind": "inspect", "phase_label": "inspection",
		"primary_targets": []string{"source"}, "entry_conditions": []string{"source available"},
		"acceptance_boundary": "inspection recorded", "expected_state_transition": "uninspected to inspected",
	}
	decl := map[string]any{
		"kind": "work_annotation", "choice": "root", "task_id": taskID.String(), "goal": "inspect api_key=" + planCanary,
		"workstream": map[string]any{
			"workstream_id": wsID.String(), "goal": "inspect the source", "target_family": "source",
			"hypothesis_or_failure_family": "unknown defect", "acceptance_boundary": "source inspection recorded",
			"phase_contract": phaseContract,
		},
	}

	res := callBound("work-session", "add", decl, []string{ref})
	if res.Status != ipc.McpStatusPartial || len(res.Items.Evidence) != 2 || res.Items.Evidence[0].ObjectRevisionRef == nil {
		t.Fatalf("root work_annotation failed: %+v", res)
	}
	resJSON, _ := codec.MarshalCanonical(res)
	scanner.AssertNoLeaksInBytes(t, "root_work_annotation_resp", resJSON)
	rev1 := *res.Items.Evidence[0].ObjectRevisionRef

	if dup := callBound("work-session", "add", decl, []string{ref}); len(dup.Items.Evidence) == 0 ||
		dup.Items.Evidence[0].ObjectRevisionRef == nil || *dup.Items.Evidence[0].ObjectRevisionRef != rev1 {
		t.Fatalf("duplicate work_annotation expected rev %q, got %+v", rev1, dup)
	}
	if cross := callBound("other-session", "add", decl, []string{ref}); cross.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("cross-session work_annotation expected invalid_input, got %+v", cross)
	}

	childWS := model.NewWorkstreamID()
	forkDecl := map[string]any{
		"kind": "work_annotation", "choice": "fork", "task_id": taskID.String(),
		"expected_task_revision": rev1, "goal": "inspect api_key=" + planCanary,
		"workstream": map[string]any{
			"workstream_id": childWS.String(), "parent_workstream_id": wsID.String(), "goal": "inspect child source",
			"target_family": "source", "hypothesis_or_failure_family": "unknown defect",
			"acceptance_boundary": "child recorded", "phase_contract": phaseContract,
		},
	}
	if forked := callBound("work-session", "add", forkDecl, []string{ref}); len(forked.Items.Evidence) < 2 ||
		forked.Items.Evidence[1].ObjectRef == nil || *forked.Items.Evidence[1].ObjectRef != childWS.String() {
		t.Fatalf("forked child workstream failed: %+v", forked)
	}

	changed := map[string]any{"kind": "work_annotation", "choice": "root", "task_id": taskID.String(), "goal": "refined goal"}
	if conf := callBound("work-session", "add", changed, []string{ref}); conf.Status != ipc.McpStatusConflict {
		t.Fatalf("goal change without expected_task_revision expected conflict, got %+v", conf)
	}
	changed["expected_task_revision"] = rev1
	if revised := callBound("work-session", "add", changed, []string{ref}); revised.Status != ipc.McpStatusPartial ||
		revised.Items.Evidence[0].ObjectRevisionRef == nil || *revised.Items.Evidence[0].ObjectRevisionRef == rev1 {
		t.Fatalf("revised task expected new revision, got %+v", revised)
	}
	_ = dp.Stop(3 * time.Second)
	scanner.AssertNoLeaksInDir(t, fx.env.DataDir)
}

func TestPackagingMultiHostCodexPiAgyInstallDaemonWiringAndUninstallCoexistence(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	fx.writeFakeSystemctl(t, "exit 0")

	piTarget := testkit.WriteStubHookScript(t, filepath.Join(fx.piAgentDir, "bin"), "pi",
		"#!/bin/sh\nif [ \"$1\" = --version ]; then echo '0.42.0'; exit 0; fi\nexit 1\n")
	piSymlink := filepath.Join(fx.env.Root, "hostbins", "pi-link")
	if err := os.Symlink(piTarget, piSymlink); err != nil {
		t.Fatal(err)
	}
	for _, inst := range []struct{ host, exe, want string }{
		{"codex", fx.hostCodexExe, "systemd_available=true"},
		{"pi", piSymlink, "host=pi"},
		{"agy", fx.hostAgyExe, "host=agy"},
	} {
		if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{
			"--config", fx.env.ConfigPath, "--install", "--host", inst.host, inst.exe,
		}); code != 0 || !strings.Contains(out, inst.want) {
			t.Fatalf("%s install failed: code=%d out=%q err=%q", inst.host, code, out, errOut)
		}
	}

	piMCP := filepath.Join(fx.piAgentDir, "mcp.json")
	piExt, err := pi.ManagedExtensionPath(piMCP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(piExt); err != nil {
		t.Fatalf("missing Pi managed extension: %v", err)
	}
	if _, err := agy.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, agy.ManagedMCPConfigPath(fx.geminiCfgDir)); err != nil {
		t.Fatalf("AGY wiring verification failed: %v", err)
	}

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{
		"CODEX_HOME=" + fx.codexHome, "PI_CODING_AGENT_DIR=" + fx.piAgentDir, "EVERTRACE_AGY_HOME=" + fx.geminiDir,
	}})
	client, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	diagResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead, Read: &ipc.HumanReadRequest{Kind: ipc.HumanReadDiagnostics},
		},
	})
	_ = client.Close()
	_ = dp.Stop(3 * time.Second)
	if err != nil || diagResp.HumanGovernance == nil {
		t.Fatalf("diagnostics read failed: %+v err=%v", diagResp, err)
	}
	verified := map[string]bool{}
	for _, h := range diagResp.HumanGovernance.RegisteredHosts {
		verified[h.HostID] = h.WiringVerified
	}
	for _, id := range []string{"codex_installed", "pi_installed", "agy_installed"} {
		if !verified[id] {
			t.Fatalf("expected %s wiring_verified=true, got %+v", id, diagResp.HumanGovernance.RegisteredHosts)
		}
	}

	for _, un := range []struct{ host, want string }{
		{"agy", "service_preserved=true"},
		{"pi", "service_preserved=true"},
		{"codex", "service_preserved=false"},
	} {
		if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{
			"--config", fx.env.ConfigPath, "--uninstall", "--host", un.host,
		}); code != 0 || !strings.Contains(out, un.want) {
			t.Fatalf("uninstall %s failed: code=%d out=%q err=%q", un.host, code, out, errOut)
		}
	}
	if _, err := os.Lstat(piExt); !os.IsNotExist(err) {
		t.Fatal("Pi managed extension not deleted")
	}
	if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
		t.Fatal("shared unit must be removed when last installed host uninstalls")
	}
	if _, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, filepath.Join(fx.codexHome, "config.toml")); err == nil {
		t.Fatal("expected Codex wiring removed after uninstall")
	}
}

func TestPackagingPiFlatSessionDirAndFreshFirstTurnWorkOnFreshDaemonViaRealHook(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	fx.writeFakeSystemctl(t, "exit 0")

	workspace := filepath.Join(fx.env.Root, "pi-flat-ws")
	testkit.InitGitRepo(t, workspace).CommitFile(t, "README.md", []byte("pi flat e2e\n"), "pi flat hook e2e")
	if resolved, err := filepath.EvalSymlinks(workspace); err == nil {
		workspace = resolved
	}

	piRoot := testkit.NewPiFixtureRoot(t, fx.env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{workspace: testkit.BoolPtr(true)})
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostPi, fx.hostPiExe); err != nil {
		t.Fatalf("install pi: %v", err)
	}

	flatDir := filepath.Join(fx.env.Root, "custom-flat-sessions")
	testkit.Mkdir700(t, flatDir)
	sessionID := "019d0000-0000-7000-8000-00000000f201"
	flatTranscript := filepath.Join(flatDir, fmt.Sprintf("2026-10-18T12-34-56-789Z_%s.jsonl", sessionID))

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir}})
	harness := testkit.NewHookHarness(t, fx.env)
	hookEnv := []string{"HOME=" + fx.env.HomeDir, "PI_CODING_AGENT_DIR=" + piRoot.AgentDir}

	if out := harness.InvokeJSON(context.Background(), piHookPayload("SessionStart", workspace, sessionID, flatTranscript,
		map[string]any{"source": "startup"}), hookEnv...); out.Err != nil || out.ExitCode != 0 {
		t.Fatalf("SessionStart hook failed: %+v", out)
	}

	lines := []string{
		fmt.Sprintf(`{"type":"session","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":%q}`, sessionID, workspace),
		`{"type":"message","id":"u1","parentId":null,"timestamp":"2026-10-18T12:35:00.000Z",` +
			`"message":{"role":"user","content":[{"type":"text","text":"FLAT_TURN_1_PROMPT"}]}}`,
		`{"type":"message","id":"a1","parentId":"u1","timestamp":"2026-10-18T12:35:01.000Z",` +
			`"message":{"role":"assistant","content":[{"type":"text","text":"FLAT_TURN_1_REPLY"}]}}`,
	}
	testkit.WriteFile600(t, flatTranscript, []byte(strings.Join(lines, "\n")+"\n"))

	if out := harness.InvokeJSON(context.Background(), piHookPayload("Stop", workspace, sessionID, flatTranscript,
		map[string]any{"turn_id": "turn-0-abc12345", "reason": "agent_end"}), hookEnv...); out.Err != nil || out.ExitCode != 0 {
		t.Fatalf("Stop hook failed: %+v", out)
	}

	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	importedTurn1 := e2ePollUntil(15*time.Second, 100*time.Millisecond, func() bool {
		c, ok := e2eQueryInt64(dbPath, `SELECT COUNT(*) FROM source_records WHERE surface_text LIKE '%FLAT_TURN_1_PROMPT%'`)
		return ok && c > 0
	})
	_ = dp.Stop(3 * time.Second)
	if !importedTurn1 {
		t.Fatalf("expected fresh daemon to resolve Pi trust.json for flat --session-dir and import Turn 1\nstderr:\n%s", dp.Stderr())
	}
	hookBindAssertZeroSpoolAndCASFiles(t, fx.env)
}
