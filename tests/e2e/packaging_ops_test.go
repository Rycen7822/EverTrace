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
	"evertrace/app/scheduler"
	"evertrace/core/buildinfo"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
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
	code, out, errOut, _ := pkgOpsRunBin(f.bins.Evertrace, args, env, f.env.Root, "")
	return code, out, errOut
}

func pkgOpsRunBin(bin string, args, env []string, cwd, stdin string) (int, string, string, error) {
	cmd := exec.Command(bin, args...)
	if env != nil {
		cmd.Env = env
	}
	if cwd != "" {
		cmd.Dir = cwd
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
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
	return code, stdout.String(), stderr.String(), err
}

func pkgOpsQueryJobState(dbPath, jobID string) (state, termReason, resultRef string, found bool) {
	conn, err := sqlite.OpenReadOnlyNoFollow(dbPath, 1000)
	if err != nil {
		return "", "", "", false
	}
	defer conn.Close()
	stmt, _, err := conn.Prepare(`SELECT state, COALESCE(terminal_json,'') FROM jobs WHERE job_id = ?`)
	if err != nil {
		return "", "", "", false
	}
	defer stmt.Close()
	stmt.BindText(1, jobID)
	if !stmt.Step() {
		return "", "", "", false
	}
	state, rawTerm := stmt.ColumnText(0), stmt.ColumnText(1)
	if rawTerm != "" {
		if audit, ok := scheduler.DecodeTerminalAudit(&rawTerm); ok {
			termReason = audit.Reason
			if audit.ResultRef != nil {
				resultRef = *audit.ResultRef
			}
		}
	}
	return state, termReason, resultRef, true
}

func TestPackagingCLIHelpSucceedsWithoutConfigOrDaemonAndListsCommands(t *testing.T) {
	cliBin := testkit.BuildBinaries(t).Require(t, "evertrace")
	root := testkit.TempDir(t)
	absentData := filepath.Join(root, "never-created-data")

	for _, explicit := range []bool{false, true} {
		var args []string
		if explicit {
			args = append(args, "--config", filepath.Join(root, "missing.toml"))
		}
		args = append(args, "--help")
		code, stdout, stderr, _ := pkgOpsRunBin(cliBin, args, []string{}, root, "")
		if code != 0 || stderr != "" {
			t.Fatalf("explicit=%t --help failed: code=%d stderr=%q", explicit, code, stderr)
		}
		for _, entry := range []string{
			"--daemon [--maintenance]", "--web [--port PORT]", "--doctor [--refresh-host",
			"--config-check", "--config-show", "--config-reload [--socket",
			"--install HOST_EXECUTABLE", "--uninstall", "--upgrade",
			"--backup create", "--backup verify BACKUP_JOB_ID", "--export OBJECT_REF",
			"--restore BACKUP_PATH", "--mcp [--host-executable", "--host-config",
			"--admin session", "--admin repository",
		} {
			if !strings.Contains(stdout, entry) {
				t.Fatalf("explicit=%t --help missing %q in:\n%s", explicit, entry, stdout)
			}
		}
		if strings.Contains(stdout, "--tui") {
			t.Fatalf("retired --tui leaked into --help:\n%s", stdout)
		}
	}

	for _, retired := range [][]string{{"--tui"}, {"tui"}} {
		code, _, stderr, _ := pkgOpsRunBin(cliBin, retired, []string{}, root, "")
		if code == 0 || !strings.Contains(stderr, "--web") {
			t.Fatalf("retired %v expected failure with --web hint: code=%d stderr=%q", retired, code, stderr)
		}
	}
	if _, err := os.Lstat(absentData); !os.IsNotExist(err) {
		t.Fatalf("offline --help must not create data dir, err=%v", err)
	}
}

func TestPackagingDefaultConfigUsesHomeDotEvertraceAndPreservesOverrides(t *testing.T) {
	fx := newPkgOpsFixture(t)
	cfgDir := filepath.Join(fx.env.HomeDir, ".evertrace")
	testkit.Mkdir700(t, cfgDir)
	testkit.WriteFile600(t, filepath.Join(cfgDir, "config.toml"), []byte(fmt.Sprintf(
		"config_version = 1\n[runtime]\ndata_dir = %q\n[llm]\nenabled = false\n", fx.env.DataDir,
	)))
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
	if code, _, stderr := fx.runEvertrace([]string{"--config", fx.env.ConfigPath, "--config-check"}, overrideEnv); code != 0 {
		t.Fatalf("--config override failed: code=%d stderr=%q", code, stderr)
	}

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{ConfigPath: "", Env: []string{"XDG_CONFIG_HOME=" + xdgDir}})
	if h, err := dp.Health(context.Background()); err != nil || !h.Validate() {
		t.Fatalf("daemon health failed: h=%+v err=%v", h, err)
	}
}

func TestPackagingCLIBackupQueuesRealDaemonJobsAndReportsCompletionSeparately(t *testing.T) {
	fx := newPkgOpsFixture(t)
	absentRoot := filepath.Join(fx.env.Root, "offline-absent")
	offlineCfg := filepath.Join(fx.env.Root, "offline.toml")
	testkit.WriteFile600(t, offlineCfg, []byte(fmt.Sprintf("config_version = 1\n[runtime]\ndata_dir = %q\n", absentRoot)))
	missingBackupID := model.NewJobID().String()

	for _, args := range [][]string{
		{"--config", offlineCfg, "--backup", "create"},
		{"--config", offlineCfg, "--backup", "verify", missingBackupID},
	} {
		if code, stdout, _ := fx.runEvertrace(args, []string{}); code == 0 || stdout != "" {
			t.Fatalf("offline %v expected failure & empty stdout, got code=%d stdout=%q", args, code, stdout)
		}
	}
	if _, err := os.Lstat(absentRoot); !os.IsNotExist(err) {
		t.Fatalf("offline --backup must not create data dir, err=%v", err)
	}

	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})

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
		if _, err := model.ParseJobID(queued.JobID); err != nil {
			t.Fatalf("phase %d invalid job_id %q: %v", phase, queued.JobID, err)
		}
		if phase == 0 {
			backupID = queued.JobID
			// Avoid opening an external SQLite RO handle during QuiesceForBackup (which would
			// intentionally trigger non-fatal ErrBackupWALBusy): wait for manifest publication
			// and Normal health before inspecting the terminal job row in SQLite.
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
		var state, termReason, resRef string
		e2ePollUntil(30*time.Second, 100*time.Millisecond, func() bool {
			st, tr, rr, ok := pkgOpsQueryJobState(dbPath, queued.JobID)
			if ok && (st == "succeeded" || st == "failed") {
				state, termReason, resRef = st, tr, rr
				return true
			}
			return false
		})
		if phase == 2 {
			if state != "failed" || (termReason != "integrity_failure" && termReason != "source_unavailable") {
				t.Fatalf("phase 2 (missing backup verify): state=%q reason=%q ref=%q", state, termReason, resRef)
			}
			if _, err := os.Lstat(filepath.Join(fx.env.DataDir, "backups", "backup-"+missingBackupID)); !os.IsNotExist(err) {
				t.Fatalf("missing backup dir unexpectedly exists: %v", err)
			}
		} else {
			if state != "succeeded" || termReason != "completed" {
				t.Fatalf("phase %d: state=%q reason=%q ref=%q", phase, state, termReason, resRef)
			}
			manifestPath := filepath.Join(fx.env.DataDir, "backups", "backup-"+backupID, "manifest.json")
			if st, err := os.Stat(manifestPath); err != nil || st.IsDir() {
				t.Fatalf("phase %d missing manifest at %s: err=%v", phase, manifestPath, err)
			}
		}
	}
}

func TestPackagingProtectedExportCLIAndSystemPublishCompleteContent(t *testing.T) {
	fx := newPkgOpsFixture(t)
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

	verifyExport := func(res ipc.HumanExportResult) {
		t.Helper()
		dir := *res.Path
		if !strings.HasPrefix(dir, filepath.Join(fx.env.DataDir, "exports")+string(filepath.Separator)) {
			t.Fatalf("export path %q outside exports dir", dir)
		}
		if dirSt, err := os.Stat(dir); err != nil || dirSt.Mode().Perm() != 0o700 {
			t.Fatalf("export dir perm=%v err=%v", dirSt, err)
		}
		objFile := filepath.Join(dir, "01-object.md")
		if fileSt, err := os.Stat(objFile); err != nil || fileSt.Mode().Perm() != 0o600 {
			t.Fatalf("export file perm=%v err=%v", fileSt, err)
		}
		doc, err := os.ReadFile(objFile)
		if err != nil {
			t.Fatal(err)
		}
		if len(doc) <= 65_536 || !strings.Contains(string(doc), "export-tail") || !strings.Contains(string(doc), protectedBody) {
			t.Fatalf("exported document truncated or missing content (len=%d)", len(doc))
		}
		if uint64(len(doc)) != res.TotalBytes {
			t.Fatalf("doc len %d != result.TotalBytes %d", len(doc), res.TotalBytes)
		}
		scanner.AssertNoLeaksInBytes(t, "export_doc", doc)
	}
	verifyExport(cliResult)

	client, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	resp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation:  ipc.HumanGovernanceExport,
			Selections: codec.NonNilSlice[ipc.HumanExportSelection]{{ObjectRef: atomID.String(), ExpectedRevisionRef: strPtr(atomRev.String())}},
		},
	})
	if err != nil || resp.HumanGovernance == nil || resp.HumanGovernance.Export == nil {
		t.Fatalf("UDS export failed: resp=%+v err=%v", resp, err)
	}
	daemonRes := *resp.HumanGovernance.Export
	if daemonRes.Status != ipc.HumanExportPublished || daemonRes.Path == nil || *daemonRes.Path == *cliResult.Path {
		t.Fatalf("unexpected daemon export result: %+v", daemonRes)
	}
	verifyExport(daemonRes)

	missingResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation:  ipc.HumanGovernanceExport,
			Selections: codec.NonNilSlice[ipc.HumanExportSelection]{{ObjectRef: model.NewAtomID().String()}},
		},
	})
	if err != nil || missingResp.HumanGovernance == nil || missingResp.HumanGovernance.Export == nil ||
		missingResp.HumanGovernance.Export.Status == ipc.HumanExportPublished || missingResp.HumanGovernance.Export.Path != nil {
		t.Fatalf("missing ref export must fail with nil path: resp=%+v err=%v", missingResp, err)
	}
	if entries, err := os.ReadDir(filepath.Join(fx.env.DataDir, "exports")); err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 published export dirs, got %d (err=%v)", len(entries), err)
	}
}

func TestPackagingStrictReloadKeepsLastGoodAndWithdrawsPendingConfig(t *testing.T) {
	fx := newPkgOpsFixture(t)
	initial, source := e2eDefaultConfigTOML(t, fx.env.DataDir)
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})
	startupSnap, err := wire.LoadRuntimeSnapshot(fx.env.SnapshotPath)
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot startup: %v", err)
	}
	client, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	hot := strings.Replace(source, "get_token_budget = 1200", "get_token_budget = 17", 1)
	if hot == source {
		t.Fatal("expected get_token_budget = 1200 in rendered TOML")
	}
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(hot))
	applied, err := dp.TriggerConfigReload(context.Background())
	if err != nil || applied.Outcome != ipc.ConfigReloadApplied || applied.ActiveHash == initial.Hash() {
		t.Fatalf("hot reload failed: applied=%+v err=%v", applied, err)
	}
	afterHotSnap, err := wire.LoadRuntimeSnapshot(fx.env.SnapshotPath)
	if err != nil || afterHotSnap.Generation != startupSnap.Generation || afterHotSnap.EffectiveConfigHash != applied.ActiveHash {
		t.Fatalf("snapshot after hot reload mismatch: snap=%+v err=%v", afterHotSnap, err)
	}

	mixed := strings.Replace(hot, fx.env.DataDir, filepath.Join(fx.env.DataDir, "other"), 1)
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(mixed))
	if pending, err := dp.TriggerConfigReload(context.Background()); err != nil ||
		pending.Outcome != ipc.ConfigReloadRestartRequired || pending.ActiveHash != applied.ActiveHash || pending.PendingHash == nil {
		t.Fatalf("restart-required reload failed: pending=%+v err=%v", pending, err)
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid["))
	if rejected, err := dp.TriggerConfigReload(context.Background()); err != nil ||
		rejected.Outcome != ipc.ConfigReloadRejected || rejected.ActiveHash != applied.ActiveHash || rejected.PendingHash != nil {
		t.Fatalf("rejected reload failed: rejected=%+v err=%v", rejected, err)
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))
	if restored, err := dp.TriggerConfigReload(context.Background()); err != nil ||
		restored.Outcome != ipc.ConfigReloadApplied || restored.ActiveHash != initial.Hash() {
		t.Fatalf("restore reload failed: restored=%+v err=%v", restored, err)
	}

	readResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || readResp.ConfigDocument == nil {
		t.Fatalf("ConfigRead failed: %+v err=%v", readResp, err)
	}
	external := source + "\n# concurrent owner edit\n"
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(external))
	if _, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:        ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{Source: hot, ExpectedFileHash: readResp.ConfigDocument.FileHash},
	}); err == nil {
		t.Fatal("stale expected_file_hash ConfigWrite must fail")
	}
	if disk, _ := os.ReadFile(fx.env.ConfigPath); string(disk) != external {
		t.Fatalf("concurrent owner edit was clobbered: %q", string(disk))
	}

	freshRead, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || freshRead.ConfigDocument == nil {
		t.Fatalf("fresh ConfigRead failed: %v", err)
	}
	edited := hot + "\n# concurrent owner edit\n"
	writeResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:        ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{Source: edited, ExpectedFileHash: freshRead.ConfigDocument.FileHash},
	})
	if err != nil || writeResp.ConfigReload == nil || writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("fresh ConfigWrite failed: %+v err=%v", writeResp, err)
	}
	if disk, _ := os.ReadFile(fx.env.ConfigPath); string(disk) != edited {
		t.Fatalf("expected written config %q, got %q", edited, string(disk))
	}
}

func TestPackagingStrictReloadConfigTransportAndDynamicLogCallsite(t *testing.T) {
	fx := newPkgOpsFixture(t)
	_, source := e2eDefaultConfigTOML(t, fx.env.DataDir)
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})
	client, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	for _, level := range []string{"error", "info", "error"} {
		docResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
		if err != nil || docResp.ConfigDocument == nil {
			t.Fatalf("ConfigRead: %v", err)
		}
		updated := strings.Replace(source, `log_level = "info"`, fmt.Sprintf(`log_level = "%s"`, level), 1)
		wResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
			Kind:        ipc.CommandConfigWrite,
			ConfigWrite: &ipc.ConfigWriteCommand{Source: updated, ExpectedFileHash: docResp.ConfigDocument.FileHash},
		})
		if err != nil || wResp.ConfigReload == nil || wResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
			t.Fatalf("ConfigWrite(%s) failed: %+v err=%v", level, wResp, err)
		}
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid["))
	if code, stdout, _ := fx.runEvertrace([]string{"--config-reload", "--socket", fx.env.SocketPath}, []string{}); code == 0 ||
		!strings.Contains(stdout, "Rejected") {
		t.Fatalf("CLI --config-reload on invalid config: code=%d stdout=%q", code, stdout)
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))
	if res, err := dp.TriggerConfigReload(context.Background()); err != nil || res.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("restore ConfigReload failed: %+v err=%v", res, err)
	}

	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid["))
	if !e2ePollUntil(5*time.Second, 50*time.Millisecond, func() bool {
		return strings.Contains(dp.Stderr(), "configuration watch rejected")
	}) {
		t.Fatalf("expected daemon config watch failure log in stderr:\n%s", dp.Stderr())
	}
	time.Sleep(2200 * time.Millisecond)
	if count := strings.Count(dp.Stderr(), "configuration watch rejected"); count != 1 {
		t.Fatalf("config watch rejection log not deduplicated: count=%d\nstderr=%s", count, dp.Stderr())
	}
	if h, err := dp.Health(context.Background()); err != nil || !h.Validate() {
		t.Fatalf("daemon unhealthy after invalid config watch: %+v err=%v", h, err)
	}
}

func TestPackagingMcpOutputBudgetsConsumedByRunningDaemon(t *testing.T) {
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
	atomText := strings.Repeat("budgetneedle bounded evidence ", 120)

	e2eWithStore(t, fx.env.DataDir, func(tx *store.Tx) error {
		if err := e2eSeedRepo(tx, repoID.String(), repoDir, 1, 4001, nowUS, ""); err != nil {
			return err
		}
		return e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: atomID.String(), RevID: atomRev.String(), IsCurrent: true,
			Kind: model.AtomKindClaim, Epistemic: model.EpistemicUnverified,
			Authority: model.AuthorityAgentInferred, Provenance: model.ProvenanceAgentClaimed,
			RepoID: repoID.String(), Subject: "budgetneedle", Predicate: "records", Text: atomText,
			ObsRef: obsID.String(), CreatedUS: nowUS,
			IndexDoc: true, ContentTrust: model.ContentTrustAgentClaim, SearchSeq: 1,
		})
	})

	pairs := []struct{ search, get int }{{0, 1200}, {600, 1}, {600, 1200}, {1200, 2400}}
	lengths := make([][2]int, 0, len(pairs))
	writeBudgets := func(s, g int) {
		fx.env.WriteConfig(t, fmt.Sprintf("[llm]\nenabled = false\n[search]\nsearch_token_budget = %d\nget_token_budget = %d\n", s, g))
	}

	for _, bp := range pairs {
		bootSearch, bootGet := bp.search, bp.get
		hotReload := bp.search == 600 && bp.get == 1200
		if hotReload {
			bootSearch, bootGet = 0, 1
		}
		writeBudgets(bootSearch, bootGet)
		dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + fx.codexHome}})

		if hotReload {
			writeBudgets(bp.search, bp.get)
			if code, stdout, stderr := fx.runEvertrace([]string{"--config-reload", "--socket", fx.env.SocketPath}, []string{}); code != 0 ||
				!strings.Contains(stdout, "Applied") {
				_ = dp.Stop(2 * time.Second)
				t.Fatalf("hot reload failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		}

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
			sEnv := call(1, model.McpActionSearch, "budgetneedle")
			gEnv := call(2, model.McpActionGet, atomID.String())
			_ = drv.Close()
			return sEnv, gEnv
		}

		sEnv, gEnv := runMCP()
		sBytes, _ := codec.MarshalCanonical(sEnv)
		gBytes, _ := codec.MarshalCanonical(gEnv)
		if len(sBytes) > 4800 || len(gBytes) > 9600 {
			t.Fatalf("budget %+v exceeded hard caps: search=%d get=%d", bp, len(sBytes), len(gBytes))
		}
		if bp.search <= 1 {
			if len(sEnv.Items.Evidence) != 0 || !sEnv.Truncated || !slices.Contains(sEnv.NextRefs, atomRev.String()) {
				t.Fatalf("search budget=%d expected truncated with next_refs=%s, got %+v", bp.search, atomRev, sEnv)
			}
		} else if len(sEnv.Items.Evidence) == 0 {
			t.Fatalf("search budget=%d expected evidence items, got %+v", bp.search, sEnv)
		}
		if bp.get <= 1 {
			if len(gEnv.Items.Evidence) != 0 || !gEnv.Truncated || !slices.Contains(gEnv.NextRefs, atomID.String()) {
				t.Fatalf("get budget=%d expected truncated with next_refs=%s, got %+v", bp.get, atomID, gEnv)
			}
		} else if len(gEnv.Items.Evidence) == 0 {
			t.Fatalf("get budget=%d expected evidence items, got %+v", bp.get, gEnv)
		}
		lengths = append(lengths, [2]int{len(sBytes), len(gBytes)})

		if bp.search == 1200 && bp.get == 2400 {
			e2eWriteCodexTrust(t, fx.codexHome, repoDir, "untrusted")
			deniedS, deniedG := runMCP()
			if deniedS.Status != ipc.McpStatusUntrusted || len(deniedS.Items.Evidence) != 0 ||
				!slices.Contains(deniedS.Warnings, "repository_read_restricted") {
				t.Fatalf("untrusted search unexpected: %+v", deniedS)
			}
			if (deniedG.Status != ipc.McpStatusNotFound && deniedG.Status != ipc.McpStatusUntrusted) ||
				len(deniedG.Items.Evidence) != 0 || len(deniedG.NextRefs) != 0 {
				t.Fatalf("untrusted get unexpected: %+v", deniedG)
			}
		}
		_ = dp.Stop(3 * time.Second)
	}

	if !(lengths[0][0] < lengths[2][0] && lengths[1][1] < lengths[2][1] &&
		lengths[2][0] <= lengths[3][0] && lengths[2][1] <= lengths[3][1]) {
		t.Fatalf("budget output sizes did not scale as expected: %v", lengths)
	}
}

func TestPackagingDaemonRoutesRootAndChildSessionSourceLocators(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	workspace := filepath.Join(fx.env.Root, "workspace")
	head := testkit.InitGitRepo(t, workspace).CommitFile(t, "README.md", []byte("root/child routing\n"), "source locator")

	codexRoot := testkit.NewCodexFixtureRoot(t, fx.env.HomeDir)
	e2eWriteCodexTrust(t, codexRoot.CodexHome, workspace, "trusted")

	rootThread := "019d0000-0000-7000-8000-0000000000c1"
	childThread := "019d0000-0000-7000-8000-0000000000c2"
	rootRollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID: rootThread, Cwd: workspace, Git: &testkit.CodexGitMeta{CommitHash: head},
	})

	observe := func(cmd ipc.ObserveSessionSourceCommand) {
		t.Helper()
		dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + codexRoot.CodexHome}})
		hc, err := dp.Dial(context.Background(), ipc.ClientHook)
		if err != nil {
			t.Fatal(err)
		}
		res, err := hc.ObserveSessionSource(context.Background(), cmd)
		_ = hc.Close()
		_ = dp.Stop(3 * time.Second)
		if err != nil || !res.Changed {
			t.Fatalf("ObserveSessionSource(%s) failed: res=%+v err=%v", cmd.TranscriptPath, res, err)
		}
	}

	observe(ipc.ObserveSessionSourceCommand{SessionID: rootThread, TranscriptPath: rootRollout.AbsPath})

	childRolloutPath := filepath.Join(filepath.Dir(rootRollout.AbsPath), fmt.Sprintf("rollout-2026-10-17T00-00-00-%s.jsonl", childThread))
	childHeader, _ := json.Marshal(map[string]any{
		"timestamp": "2026-10-17T00:00:00Z", "type": "session_meta",
		"payload": map[string]any{"id": childThread, "session_id": rootThread, "cwd": workspace, "git": map[string]any{"commit_hash": head}},
	})
	testkit.WriteFile600(t, childRolloutPath, append(childHeader, '\n'))
	observe(ipc.ObserveSessionSourceCommand{SessionID: rootThread, TranscriptPath: childRolloutPath, AgentID: strPtr(childThread)})

	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	for _, want := range []struct{ thread, file string }{
		{rootThread, filepath.Base(rootRollout.AbsPath)},
		{childThread, filepath.Base(childRolloutPath)},
	} {
		gotSID, ok := e2eQueryString(dbPath, `SELECT session_id FROM sessions WHERE source_path LIKE ?`, "%"+want.file)
		if !ok || gotSID != want.thread {
			t.Fatalf("for %s: ok=%v session_id=%q want %q", want.file, ok, gotSID, want.thread)
		}
	}
}

func TestPackagingOrdinaryDaemonKeepsExplorerAndDoctorReadableWithUnownedSpoolFaults(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoID, atomID, atomRev := model.NewRepositoryID(), model.NewAtomID(), model.NewRevisionID()
	obsID, _ := model.DeriveSourceObservationID("src:fault", "rev:1", atomID.String())
	nowUS := time.Now().UTC().UnixMicro()
	e2eWithStore(t, fx.env.DataDir, func(tx *store.Tx) error {
		if err := e2eSeedRepo(tx, repoID.String(), fx.env.Root, 1, 5001, nowUS, ""); err != nil {
			return err
		}
		return e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: atomID.String(), RevID: atomRev.String(), IsCurrent: true,
			Epistemic: model.EpistemicUnverified, RepoID: repoID.String(),
			Subject: "fault", Predicate: "survives", Text: "echo preserved memory",
			ObsRef: obsID.String(), CreatedUS: nowUS,
		})
	})

	testkit.WriteFile600(t, filepath.Join(fx.env.SpoolDir, "main", "active.open"), []byte("EV\x00corrupt-tail"))
	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")

	for boot := 0; boot < 2; boot++ {
		dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})
		code, stdout, stderr := fx.runEvertrace([]string{"--config", fx.env.ConfigPath, "--doctor"}, []string{"HOME=" + fx.env.HomeDir})
		if code != 0 || !strings.Contains(stdout, "fts_metadata=Checked") || !strings.Contains(stdout, "config=valid") {
			t.Fatalf("boot %d --doctor unexpected: code=%d stdout=%q stderr=%q", boot, code, stdout, stderr)
		}
		if txt, ok := e2eQueryString(dbPath, `SELECT text FROM atoms WHERE atom_id = ? AND is_current = 1`, atomID.String()); !ok ||
			!strings.Contains(txt, "preserved memory") {
			t.Fatalf("boot %d preserved memory missing: ok=%v txt=%q", boot, ok, txt)
		}
		_ = dp.Stop(3 * time.Second)
	}
}

func TestPackagingOrdinaryDaemonImportsReloadsBackupsAndRecoversCleanlyAfterSIGTERM(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[search]\nsearch_token_budget = 600\n")

	workspace := filepath.Join(fx.env.Root, "imp-ws")
	head := testkit.InitGitRepo(t, workspace).CommitFile(t, "app.go", []byte("package app\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, fx.env.HomeDir)
	e2eWriteCodexTrust(t, codexRoot.CodexHome, workspace, "trusted")

	now := time.Now().UTC().Add(-2 * time.Minute)
	rollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		Timestamp: now, Cwd: workspace, Git: &testkit.CodexGitMeta{CommitHash: head},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(now.Add(time.Second), "REPLAY_IDEMPOTENCY_TOKEN_1"),
			testkit.CodexAgentMessage(now.Add(2*time.Second), "Reply acknowledging token 1"),
		},
	})

	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	countToken := func(token string) int64 {
		c, _ := e2eQueryInt64(dbPath, `SELECT COUNT(*) FROM source_records WHERE surface_text LIKE ?`, "%"+token+"%")
		return c
	}

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + codexRoot.CodexHome}})
	hc, err := dp.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hc.ObserveSessionSource(context.Background(), ipc.ObserveSessionSourceCommand{
		SessionID: rollout.ThreadID, TranscriptPath: rollout.AbsPath,
	}); err != nil {
		_ = hc.Close()
		t.Fatal(err)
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

	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[search]\nsearch_token_budget = 800\n")
	if res, err := dp.TriggerConfigReload(context.Background()); err != nil || res.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("boot 1 ConfigReload failed: %+v err=%v", res, err)
	}

	var code int
	var stdout, stderr string
	for attempt := 0; attempt < 5; attempt++ {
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
}

func TestPackagingSubmittedInputsAreWeakIndependentAndRedactedWithoutCanaryLeak(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	const canary = "sk-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"
	scanner := testkit.NewCanaryScanner(canary)

	baseSub := map[string]any{
		"cwd": fx.env.Root, "hook_event_name": "UserPromptSubmit", "model": "test",
		"permission_mode": "default", "session_id": "submission-session", "turn_id": "same-turn",
		"transcript_path": nil, "prompt": "submitted only api_key=" + canary,
	}
	for _, mutate := range []func(map[string]any){
		func(m map[string]any) { m["source_local_evidence"] = map[string]any{"namespace": "invented"} },
		func(m map[string]any) { m["prompt"] = 7 },
	} {
		cp := map[string]any{}
		for k, v := range baseSub {
			cp[k] = v
		}
		mutate(cp)
		raw, _ := json.Marshal(cp)
		if _, err := wire.ParseNativeInputSubmission(raw); err == nil {
			t.Fatalf("ParseNativeInputSubmission must reject invalid submission: %s", string(raw))
		}
	}

	workspace := filepath.Join(fx.env.Root, "sub-ws")
	head := testkit.InitGitRepo(t, workspace).CommitFile(t, "README.md", []byte("sub test\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, fx.env.HomeDir)
	e2eWriteCodexTrust(t, codexRoot.CodexHome, workspace, "trusted")

	now := time.Now().UTC().Add(-time.Minute)
	rollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		Timestamp: now, Cwd: workspace, Git: &testkit.CodexGitMeta{CommitHash: head},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(now.Add(time.Second), "submitted only api_key="+canary+" SUB_VISIBLE_MARKER"),
			testkit.CodexUserMessage(now.Add(2*time.Second), strings.Repeat("different submitted input in the same turn ", 100)),
		},
	})

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + codexRoot.CodexHome}})

	baseSub["cwd"], baseSub["session_id"], baseSub["transcript_path"] = workspace, rollout.ThreadID, rollout.AbsPath
	hookOut := testkit.NewHookHarness(t, fx.env).InvokeJSON(context.Background(), baseSub)
	if hookOut.Err != nil || hookOut.ExitCode != 0 || hookOut.Stdout != "" {
		t.Fatalf("UserPromptSubmit hook failed: %+v", hookOut)
	}
	hookBindAssertZeroSpoolAndCASFiles(t, fx.env)

	_, _, _ = fx.runEvertrace(
		[]string{"--config", fx.env.ConfigPath, "--admin", "session", "queue", rollout.ThreadID},
		[]string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + codexRoot.CodexHome},
	)

	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	var importedSurface string
	e2ePollUntil(15*time.Second, 100*time.Millisecond, func() bool {
		s, ok := e2eQueryString(dbPath, `SELECT COALESCE(surface_text,'') FROM source_records WHERE surface_text LIKE '%SUB_VISIBLE_MARKER%'`)
		if ok && s != "" {
			importedSurface = s
			return true
		}
		return false
	})
	if importedSurface == "" || !strings.Contains(importedSurface, "[REDACTED]") {
		t.Fatalf("expected redacted imported surface, got %q", importedSurface)
	}
	_ = dp.Stop(3 * time.Second)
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
	obsOther, _ := model.DeriveSourceObservationID("src:other-1", "rev:1", "other-session")
	nowUS := time.Now().UTC().UnixMicro()

	e2eWithStore(t, fx.env.DataDir, func(tx *store.Tx) error {
		repoStr := repoID.String()
		if err := e2eSeedRepo(tx, repoStr, repoDir, 1, 6001, nowUS, ""); err != nil {
			return err
		}
		if err := e2eSeedWorktree(tx, wtID.String(), repoStr, "main", repoDir, nowUS, ""); err != nil {
			return err
		}
		for _, item := range []struct {
			obsID                     model.SourceObservationID
			sess, text, instID, recID string
			seq                       int64
		}{
			{obsWork, "work-session", "organize the submitted workneedle", "src:work-1", "rec:work-1", 1},
			{obsOther, "other-session", "continue worknext", "src:other-1", "rec:other-1", 2},
		} {
			txt := item.text
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: item.obsID.String(), SourceReceiptID: "sr:" + model.NewRevisionID().String(),
				SourceInstanceID: item.instID, SourceRevision: "rev:1", SourceRecordIdentity: item.recID,
				SourceSessionRef: item.sess, SourceKind: string(model.EvidenceSourceCodexHook),
				ObservationRole: string(model.ObservationRoleMessage), ArchiveMode: "exact", SourceSequence: item.seq,
				CasRef: "inline:seed", ProtectedLength: int64(len(txt)), OriginalLength: int64(len(txt)),
				EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoStr, SurfaceText: &txt,
				ReceiptJSON: `{}`, ObservationJSON: fmt.Sprintf(`{"text":%q}`, txt),
			}); err != nil {
				return err
			}
		}
		return nil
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

	dup := callBound("work-session", "add", decl, []string{ref})
	if len(dup.Items.Evidence) == 0 || dup.Items.Evidence[0].ObjectRevisionRef == nil || *dup.Items.Evidence[0].ObjectRevisionRef != rev1 {
		t.Fatalf("duplicate work_annotation expected rev %q, got %+v", rev1, dup)
	}
	if cross := callBound("other-session", "add", decl, []string{ref}); cross.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("cross-session work_annotation expected invalid_input, got %+v", cross)
	}

	childWS := model.NewWorkstreamID()
	partial := map[string]any{
		"kind": "work_annotation", "choice": "fork", "task_id": taskID.String(), "goal": "inspect api_key=" + planCanary,
		"workstream": map[string]any{"workstream_id": childWS.String(), "parent_workstream_id": wsID.String(), "goal": "a partial child plan"},
	}
	pendJSON, _ := codec.MarshalCanonical(callBound("work-session", "add", partial, []string{ref}))
	if !strings.Contains(string(pendJSON), "annotation_only") || !strings.Contains(string(pendJSON), "missing_phase_contract") {
		t.Fatalf("partial fork expected annotation_only+missing_phase_contract, got %s", string(pendJSON))
	}

	partial["expected_task_revision"] = rev1
	partial["workstream"] = map[string]any{
		"workstream_id": childWS.String(), "parent_workstream_id": wsID.String(), "goal": "inspect child source",
		"target_family": "source", "hypothesis_or_failure_family": "unknown defect",
		"acceptance_boundary": "child recorded", "phase_contract": phaseContract,
	}
	forked := callBound("work-session", "add", partial, []string{ref})
	if len(forked.Items.Evidence) < 2 || forked.Items.Evidence[1].ObjectRef == nil || *forked.Items.Evidence[1].ObjectRef != childWS.String() {
		t.Fatalf("forked child workstream failed: %+v", forked)
	}

	changed := map[string]any{"kind": "work_annotation", "choice": "root", "task_id": taskID.String(), "goal": "refined protected goal"}
	if conf := callBound("work-session", "add", changed, []string{ref}); conf.Status != ipc.McpStatusConflict {
		t.Fatalf("goal change without expected_task_revision expected conflict, got %+v", conf)
	}
	changed["expected_task_revision"] = rev1
	revised := callBound("work-session", "add", changed, []string{ref})
	if revised.Status != ipc.McpStatusPartial || revised.Items.Evidence[0].ObjectRevisionRef == nil ||
		*revised.Items.Evidence[0].ObjectRevisionRef == rev1 {
		t.Fatalf("revised task expected new revision, got %+v", revised)
	}

	sep := map[string]any{"kind": "work_annotation", "choice": "root", "task_id": model.NewTaskID().String(), "goal": "separate"}
	if badRef := callBound("work-session", "add", sep, []string{"src:missing"}); badRef.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("missing source ref expected invalid_input, got %+v", badRef)
	}

	_ = dp.Stop(3 * time.Second)
	closedTaskID := model.NewTaskID()
	e2eWithStore(t, fx.env.DataDir, func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: closedTaskID.String(), IsCurrent: true,
			Lifecycle: "completed", CanonicalGoal: "closed task goal",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
	})

	dp2 := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + fx.codexHome}})
	contID := model.NewTaskID()
	if badCont := callBound("work-session", "add", map[string]any{
		"kind": "work_annotation", "choice": "continue", "task_id": contID.String(),
		"from_task_id": closedTaskID.String(), "goal": "different goal",
	}, []string{ref}); badCont.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("continue with mismatched goal expected invalid_input, got %+v", badCont)
	}
	contRes := callBound("work-session", "add", map[string]any{
		"kind": "work_annotation", "choice": "continue", "task_id": contID.String(),
		"from_task_id": closedTaskID.String(), "goal": "closed task goal",
	}, []string{ref})
	if len(contRes.Items.Evidence) == 0 || contRes.Items.Evidence[0].ObjectRef == nil || *contRes.Items.Evidence[0].ObjectRef != contID.String() {
		t.Fatalf("continuation task failed: %+v", contRes)
	}
	_ = dp2.Stop(3 * time.Second)
	scanner.AssertNoLeaksInDir(t, fx.env.DataDir)
}

func TestPackagingInstalledNativeCaptureZeroSpoolAndHostCanaryLifecycle(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	fx.env.PublishSnapshot(t, testkit.SnapshotOptions{Generation: 3, RecoveryGate: wire.RecoveryGateDisabled})

	res, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe)
	if err != nil || res.ServiceAvailable {
		t.Fatalf("InstallHostOffline(codex): res=%+v err=%v", res, err)
	}
	if snap, err := wire.LoadRuntimeSnapshot(fx.env.SnapshotPath); err != nil || snap.Generation != 3 ||
		snap.RecoveryGate != wire.RecoveryGateDisabled {
		t.Fatalf("snapshot mismatch after install: snap=%+v err=%v", snap, err)
	}

	harness := testkit.NewHookHarness(t, fx.env)
	baseHook := func(ev, tool string, extra map[string]any) []byte {
		m := map[string]any{
			"cwd": fx.env.DataDir, "hook_event_name": ev, "model": "test", "permission_mode": "default",
			"session_id": "installed-session", "tool_name": tool, "tool_use_id": "tool-1",
			"transcript_path": nil, "turn_id": "turn-1",
		}
		for k, v := range extra {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		return b
	}
	for i, payload := range [][]byte{
		baseHook("PreToolUse", "Bash", map[string]any{"tool_input": map[string]any{"command": "echo protected-native-input"}}),
		baseHook("PostToolUse", "apply_patch", map[string]any{
			"tool_input": map[string]any{"command": "echo ok"}, "tool_response": map[string]any{"output": "updated"},
		}),
		baseHook("PostToolUse", "apply_patch", map[string]any{
			"input_version": 5, "tool_input": map[string]any{}, "tool_response": map[string]any{},
		}),
		bytes.Repeat([]byte("x"), wire.MaxCaptureHookInput+1),
	} {
		if out := harness.Invoke(context.Background(), payload); out.Err != nil || out.ExitCode != 0 || out.Stdout != "" {
			t.Fatalf("hook payload %d failed: %+v", i, out)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, fx.env)

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + fx.codexHome}})
	cliConn, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	codexCfg := filepath.Join(fx.codexHome, "config.toml")
	canaryCmd := ipc.Command{
		Kind:          ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{HostExecutable: fx.hostCodexExe, HostConfig: codexCfg},
	}
	canaryResp, err := cliConn.Call(context.Background(), model.NewRequestID(), canaryCmd)
	if err != nil || canaryResp.HostCanary == nil || canaryResp.HostCanary.Status != ipc.HostCanaryObserved ||
		!canaryResp.HostCanary.NativeDeliveryObserved || !canaryResp.HostCanary.McpClaimConsumed {
		t.Fatalf("expected Observed host canary, got resp=%+v err=%v", canaryResp, err)
	}

	testkit.WriteStubHookScript(t, filepath.Dir(fx.hostCodexExe), filepath.Base(fx.hostCodexExe), "#!/bin/sh\necho unsupported\nexit 1\n")
	failResp, err := cliConn.Call(context.Background(), model.NewRequestID(), canaryCmd)
	if err != nil || failResp.HostCanary == nil || failResp.HostCanary.Status != ipc.HostCanaryUnavailable ||
		failResp.HostCanary.NativeDeliveryObserved {
		t.Fatalf("expected Unavailable host canary, got resp=%+v err=%v", failResp, err)
	}

	entries, err := os.ReadDir(fx.env.RuntimeDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "canary-") || strings.HasPrefix(e.Name(), "smoke-") {
			t.Fatalf("leaked canary workspace in runtime/: %s", e.Name())
		}
	}
}

func TestPackagingOwnedMergeIdempotenceUninstallAndUnknownOwner(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.writeFakeSystemctl(t, "exit 0")

	codexCfg := filepath.Join(fx.codexHome, "config.toml")
	original := "# user comment\nmodel = 'user-choice'\n[mcp_servers.other]\ncommand = 'other'\n" +
		"[hooks]\n[[hooks.SessionStart]]\nmatcher = '*'\nhooks = [{type = 'command', command = 'user-hook'}]\n"
	testkit.WriteFile600(t, codexCfg, []byte(original))

	first, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe)
	if err != nil || !first.ServiceAvailable {
		t.Fatalf("first install failed: res=%+v err=%v", first, err)
	}
	installed, err := os.ReadFile(codexCfg)
	if err != nil {
		t.Fatal(err)
	}
	installedText := string(installed)
	if !strings.HasPrefix(installedText, original) || strings.Count(installedText, "[[hooks.SessionStart]]") != 2 {
		t.Fatalf("install did not preserve original prefix or hooks:\n%s", installedText)
	}

	info, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg)
	if err != nil || info.CLI != fx.bins.EvertraceMCP {
		t.Fatalf("InstalledWiringTargets: info=%+v err=%v", info, err)
	}
	origHash := info.WiringHash

	for _, tampered := range []string{
		strings.Replace(installedText, fx.bins.EvertraceMCP, "/tmp/unknown-evertrace-mcp", 1),
		strings.Replace(installedText, fx.env.ConfigPath, "/tmp/other-evertrace.toml", 1),
	} {
		testkit.WriteFile600(t, codexCfg, []byte(tampered))
		if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
			t.Fatal("expected install to reject tampered wiring")
		}
		if got, _ := os.ReadFile(codexCfg); string(got) != tampered {
			t.Fatal("rejected install clobbered host_config")
		}
	}

	testkit.WriteFile600(t, codexCfg, append(append([]byte(nil), installed...), []byte("\n# unrelated user setting\n")...))
	if info2, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg); err != nil || info2.WiringHash != origHash {
		t.Fatalf("comment changed wiring hash: %+v err=%v", info2, err)
	}

	testkit.WriteFile600(t, codexCfg, installed)
	if res, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil ||
		len(res.Backups) != 0 {
		t.Fatalf("idempotent reinstall failed: res=%+v err=%v", res, err)
	}
	if got, _ := os.ReadFile(codexCfg); !bytes.Equal(got, installed) {
		t.Fatal("idempotent reinstall altered host_config bytes")
	}

	hostState := "\n[hooks.state.\"private:pre_tool_use:0:0\"]\ntrusted_hash = 'sha256:review-state' # keep exact\n" +
		"[projects.\"/private/work\"]\ntrust_level = 'trusted'\n[mcp_servers.evertrace.tools.evertrace]\napproval_mode = 'approve'\n"
	withState := strings.Replace(installedText, "# END EverTrace managed wiring v1", hostState+"# END EverTrace managed wiring v1", 1)
	testkit.WriteFile600(t, codexCfg, []byte(withState))
	if info3, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg); err != nil || info3.WiringHash != origHash {
		t.Fatalf("host-written state changed wiring hash: %+v err=%v", info3, err)
	}
	if res, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil ||
		len(res.Backups) != 0 {
		t.Fatalf("reinstall with host state failed: %+v err=%v", res, err)
	}
	if got, _ := os.ReadFile(codexCfg); string(got) != withState {
		t.Fatal("reinstall clobbered host-written state")
	}
	if _, err := cli.UninstallHostOffline(context.Background(), fx.installEnv(), cli.UninstallCodex); err != nil {
		t.Fatalf("uninstall with host state: %v", err)
	}
	if uninstalled, _ := os.ReadFile(codexCfg); !strings.Contains(string(uninstalled), hostState) ||
		strings.Contains(string(uninstalled), "--runtime-snapshot") {
		t.Fatalf("uninstall did not preserve host state cleanly:\n%s", string(uninstalled))
	}

	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil {
		t.Fatalf("reinstall after uninstall: %v", err)
	}
	if got, _ := os.ReadFile(codexCfg); !strings.Contains(string(got), hostState) {
		t.Fatalf("reinstall lost host state:\n%s", string(got))
	}
	if info4, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg); err != nil || info4.WiringHash != origHash {
		t.Fatalf("restored wiring hash mismatch: %+v err=%v", info4, err)
	}

	ambiguous := withState + "# BEGIN EverTrace managed wiring v1\n"
	testkit.WriteFile600(t, codexCfg, []byte(ambiguous))
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("duplicate BEGIN marker must fail")
	}
	if got, _ := os.ReadFile(codexCfg); string(got) != ambiguous {
		t.Fatal("ambiguous rejection clobbered host_config")
	}

	testkit.WriteFile600(t, codexCfg, installed)
	userData := filepath.Join(fx.env.DataDir, "user-data")
	testkit.WriteFile600(t, userData, []byte("keep"))
	if _, err := cli.UninstallHostOffline(context.Background(), fx.installEnv(), cli.UninstallCodex); err != nil {
		t.Fatalf("clean uninstall: %v", err)
	}
	removed, _ := os.ReadFile(codexCfg)
	if !strings.HasPrefix(string(removed), original) || strings.TrimSpace(string(removed)[len(original):]) != "" {
		t.Fatalf("uninstall left residue:\n%q", string(removed))
	}
	if got, _ := os.ReadFile(userData); string(got) != "keep" {
		t.Fatal("uninstall disturbed user-data")
	}
	if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
		t.Fatalf("unit should be deleted after uninstall, err=%v", err)
	}

	testkit.WriteFile600(t, codexCfg, []byte("[mcp_servers.evertrace]\ncommand='user-owned'\n"))
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("user-owned [mcp_servers.evertrace] must be rejected")
	}
	if got, _ := os.ReadFile(codexCfg); !strings.Contains(string(got), "user-owned") {
		t.Fatal("user-owned config clobbered")
	}
	testkit.WriteFile600(t, codexCfg, []byte(original))
	testkit.WriteFile600(t, fx.unitPath, []byte("# another installation\n"))
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("foreign systemd unit must be rejected")
	}
	if got, _ := os.ReadFile(fx.unitPath); string(got) != "# another installation\n" {
		t.Fatal("foreign systemd unit clobbered")
	}
}

func TestPackagingDoctorReadsCurrentStateAndOnlyCLIRefreshRunsSelectedHost(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil {
		t.Fatalf("install codex: %v", err)
	}

	marker := filepath.Join(fx.env.DataDir, "host-probe-called")
	testkit.WriteStubHookScript(t, filepath.Dir(fx.hostCodexExe), filepath.Base(fx.hostCodexExe),
		fmt.Sprintf("#!/bin/sh\ntouch %q\necho unsupported\n", marker))

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + fx.codexHome}})
	runDoctor := func(refresh bool) (int, string, string) {
		args := []string{"--config", fx.env.ConfigPath, "--doctor"}
		if refresh {
			args = append(args, "--refresh-host", fx.hostCodexExe)
		}
		return fx.runEvertrace(args, []string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + fx.codexHome, "PATH=" + os.Getenv("PATH")})
	}

	code, readText, errOut := runDoctor(false)
	if code != 0 {
		t.Fatalf("plain --doctor failed: code=%d stdout=%q stderr=%q", code, readText, errOut)
	}
	for _, needle := range []string{
		"host_canary=not_run", "llm_daily_calls=Disabled", "journal: schema=Some(true)",
		"fts_metadata=Checked", "journal_content=NotChecked", "acceptance_a_f=NotRun",
	} {
		if !strings.Contains(readText, needle) {
			t.Fatalf("plain --doctor missing %q in:\n%s", needle, readText)
		}
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("plain --doctor MUST NOT execute host executable")
	}

	hookClient, err := dp.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	_, hookCanaryErr := hookClient.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{
			HostExecutable: fx.hostCodexExe, HostConfig: filepath.Join(fx.codexHome, "config.toml"),
		},
	})
	_ = hookClient.Close()
	if hookCanaryErr == nil {
		t.Fatal("ClientKind::Hook must be denied RunHostCanary")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("rejected Hook RunHostCanary must not execute host executable")
	}

	if code, out, errOut := runDoctor(true); code != 0 || !strings.Contains(out, "Unavailable") {
		t.Fatalf("--doctor --refresh-host failed: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("expected --refresh-host to execute host executable: %v", err)
	}
	if code, out, _ := runDoctor(false); code != 0 || !strings.Contains(out, "Unavailable") {
		t.Fatalf("subsequent plain --doctor missing cached Unavailable: code=%d stdout=%q", code, out)
	}

	_ = dp.Stop(3 * time.Second)
	for _, name := range []string{"cas", "spool"} {
		dir := filepath.Join(fx.env.DataDir, name)
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runDoctor(false)
		wantMeta := fmt.Sprintf("%s_metadata: expected_type=true private=false", name)
		if code == 0 || !strings.Contains(out, wantMeta) {
			t.Fatalf("--doctor with %s=0770 unexpected: code=%d out=%q", name, code, out)
		}
		if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o770 {
			t.Fatalf("--doctor mutated %s permissions: %v %v", name, st, err)
		}
		_ = os.Chmod(dir, 0o700)
	}

	if code, downOut, _ := runDoctor(false); code == 0 || !strings.Contains(downOut, "config=valid") ||
		!strings.Contains(downOut, "daemon=unavailable") {
		t.Fatalf("down daemon --doctor unexpected: code=%d out=%q", code, downOut)
	}

	const badTOML = "not valid = [toml\nDOCTOR_SECRET_MARKER"
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(badTOML))
	code, badOut, badErr := runDoctor(false)
	combined := badOut + badErr
	if code == 0 || !strings.Contains(combined, "config=invalid_or_unreadable") || strings.Contains(combined, "DOCTOR_SECRET_MARKER") {
		t.Fatalf("invalid TOML --doctor unexpected: code=%d out=%q", code, combined)
	}
	if disk, _ := os.ReadFile(fx.env.ConfigPath); string(disk) != badTOML {
		t.Fatal("--doctor mutated invalid config.toml")
	}
}

func TestPackagingFailedOwnedServiceUninstallsWithoutRestartOnRollback(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.writeFakeSystemctl(t, "exit 0")
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	codexCfg := filepath.Join(fx.codexHome, "config.toml")
	installedCfg, _ := os.ReadFile(codexCfg)
	installedUnit, _ := os.ReadFile(fx.unitPath)

	unexpectedStart := filepath.Join(fx.env.DataDir, "unexpected-start")
	failedScript := "#!/bin/sh\n" +
		"if [ \"$2\" = is-enabled ]; then echo disabled; exit 1; fi\n" +
		"if [ \"$2\" = is-active ]; then echo failed; exit 3; fi\n" +
		fmt.Sprintf("if [ \"$2\" = start ]; then touch %q; fi\n", unexpectedStart) +
		"if [ \"$2\" = daemon-reload ]; then exit 1; fi\nexit 0\n"
	testkit.WriteStubHookScript(t, fx.env.Root, "systemctl", failedScript)

	if code, _, _ := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--uninstall", "--host", "codex"}); code == 0 {
		t.Fatal("expected uninstall failure when daemon-reload exits 1")
	}
	if got, _ := os.ReadFile(codexCfg); !bytes.Equal(got, installedCfg) {
		t.Fatal("codex config was not rolled back")
	}
	if got, _ := os.ReadFile(fx.unitPath); !bytes.Equal(got, installedUnit) {
		t.Fatal("systemd unit was not rolled back")
	}
	if _, err := os.Lstat(unexpectedStart); !os.IsNotExist(err) {
		t.Fatal("rollback MUST NEVER restart a previously failed systemd unit")
	}

	testkit.WriteStubHookScript(t, fx.env.Root, "systemctl", strings.ReplaceAll(failedScript, "then exit 1; fi", "then exit 0; fi"))
	if code, _, stderr := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--uninstall", "--host", "codex"}); code != 0 {
		t.Fatalf("clean uninstall failed: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
		t.Fatal("unit should be removed after clean uninstall")
	}
	if _, err := os.Lstat(unexpectedStart); !os.IsNotExist(err) {
		t.Fatal("clean uninstall must never start failed unit")
	}
	if got, _ := os.ReadFile(codexCfg); strings.Contains(string(got), "BEGIN EverTrace") {
		t.Fatalf("managed block still present after uninstall:\n%s", string(got))
	}
}

func TestPackagingServiceFailureRollsBackNeverOverwritesConcurrentUserEdit(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		fx := newPkgOpsFixture(t)
		codexCfg := filepath.Join(fx.codexHome, "config.toml")
		testkit.WriteFile600(t, codexCfg, []byte("# original\n"))

		editCmd := ":"
		if concurrent {
			editCmd = fmt.Sprintf("printf '# concurrent user edit\\n' >> %q", codexCfg)
		}
		fx.writeFakeSystemctl(t, fmt.Sprintf("if [ \"$2\" = enable ]; then %s; exit 1; fi\nexit 0", editCmd))

		_, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe)
		var mErr *cli.ManagedInstallError
		if !errors.As(err, &mErr) {
			t.Fatalf("concurrent=%t: expected *cli.ManagedInstallError, got %T: %v", concurrent, err, err)
		}
		gotCfg, _ := os.ReadFile(codexCfg)
		if concurrent {
			if !strings.Contains(string(gotCfg), "# concurrent user edit") || !slices.Contains(mErr.Preserved, codexCfg) {
				t.Fatalf("concurrent edit not preserved: cfg=%q preserved=%v", string(gotCfg), mErr.Preserved)
			}
		} else if string(gotCfg) != "# original\n" {
			t.Fatalf("non-concurrent rollback got %q want # original", string(gotCfg))
		}
		if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
			t.Fatal("unit should be rolled back on enable failure")
		}
	}

	fx := newPkgOpsFixture(t)
	codexCfg := filepath.Join(fx.codexHome, "config.toml")
	testkit.WriteFile600(t, codexCfg, []byte("# before\n"))
	fx.writeFakeSystemctl(t, fmt.Sprintf("if [ \"$2\" = show ]; then printf '# concurrent before write\\n' >> %q; fi\nexit 0", codexCfg))
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("concurrent edit during systemctl show must abort install")
	}
	if got, _ := os.ReadFile(codexCfg); string(got) != "# before\n# concurrent before write\n" {
		t.Fatalf("pre-write concurrent edit clobbered: %q", string(got))
	}
	if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
		t.Fatal("unit must not be created after pre-write TOCTOU abort")
	}
}

func TestPackagingUnsupportedHostAndBoundedServiceProbeNeverPublishWiring(t *testing.T) {
	fx := newPkgOpsFixture(t)
	testkit.WriteStubHookScript(t, filepath.Dir(fx.hostCodexExe), filepath.Base(fx.hostCodexExe), "#!/bin/sh\necho unsupported\n")
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("unsupported host must fail install")
	}
	if _, err := os.Lstat(filepath.Join(fx.codexHome, "config.toml")); !os.IsNotExist(err) {
		t.Fatal("unsupported host must not publish host_config")
	}

	fx2 := newPkgOpsFixture(t)
	fx2.writeFakeSystemctl(t, "sleep 10")
	started := time.Now()
	_, err := cli.InstallHostOffline(context.Background(), fx2.installEnv(), cli.HostCodex, fx2.hostCodexExe)
	if !errors.Is(err, adapter.ErrInstallResourceExhausted) || time.Since(started) >= 6*time.Second {
		t.Fatalf("hanging systemctl: err=%v elapsed=%v", err, time.Since(started))
	}
	for _, p := range []string{filepath.Join(fx2.codexHome, "config.toml"), fx2.unitPath} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("hanging systemctl published %s", p)
		}
	}
}

func TestPackagingMultiHostCodexPiAgyInstallUninstallCoexistenceAndCanaries(t *testing.T) {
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
	var mcpDoc map[string]any
	if raw, err := os.ReadFile(piMCP); err != nil || json.Unmarshal(raw, &mcpDoc) != nil {
		t.Fatalf("read/parse pi mcp.json: %v", err)
	}
	entry := mcpDoc["mcpServers"].(map[string]any)["evertrace"].(map[string]any)
	if entry["exposure"] != "deferred" || len([]rune(entry["description"].(string))) >= 250 {
		t.Fatalf("unexpected pi mcp entry: %+v", entry)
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
	if err != nil || diagResp.HumanGovernance == nil {
		t.Fatalf("diagnostics read failed: %+v err=%v", diagResp, err)
	}
	verified := map[string]bool{}
	for _, h := range diagResp.HumanGovernance.RegisteredHosts {
		verified[h.HostID] = h.WiringVerified
	}
	if _, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:                    ipc.CommandRunRegisteredHostCanary,
		RunRegisteredHostCanary: &ipc.RunRegisteredHostCanaryCommand{HostID: "unknown_host"},
	}); err == nil {
		t.Fatal("unknown_host registered canary must fail")
	}
	for _, id := range []string{"codex_installed", "pi_installed", "agy_installed"} {
		if !verified[id] {
			t.Fatalf("expected %s wiring_verified=true, got %+v", id, diagResp.HumanGovernance.RegisteredHosts)
		}
		cResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
			Kind:                    ipc.CommandRunRegisteredHostCanary,
			RunRegisteredHostCanary: &ipc.RunRegisteredHostCanaryCommand{HostID: id},
		})
		if err != nil || cResp.HostCanary == nil || cResp.HostCanary.Status != ipc.HostCanaryObserved {
			t.Fatalf("registered canary %s failed: resp=%+v err=%v", id, cResp, err)
		}
	}
	_ = client.Close()
	_ = dp.Stop(3 * time.Second)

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
		switch un.host {
		case "agy":
			if _, err := os.Lstat(fx.unitPath); err != nil {
				t.Fatal("shared unit removed prematurely after AGY uninstall")
			}
		case "pi":
			if _, err := os.Lstat(piExt); !os.IsNotExist(err) {
				t.Fatal("Pi managed extension not deleted")
			}
			if _, err := os.Lstat(fx.unitPath); err != nil {
				t.Fatal("shared unit removed prematurely while Codex remains wired")
			}
			if _, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, filepath.Join(fx.codexHome, "config.toml")); err != nil {
				t.Fatalf("Codex wiring broken after Pi uninstall: %v", err)
			}
		case "codex":
			if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
				t.Fatal("shared unit must be removed when last installed host uninstalls")
			}
		}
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

	rawMeta, ok := e2eQueryString(dbPath, `SELECT metadata_json FROM sessions WHERE session_id = ?`, sessionID)
	if !ok {
		t.Fatalf("flat Pi session %s missing from sessions table", sessionID)
	}
	var sessPayload map[string]any
	if err := json.Unmarshal([]byte(rawMeta), &sessPayload); err != nil {
		t.Fatalf("decode session payload: %v", err)
	}
	origin := sessPayload["prospective_origin"]
	if origin == nil {
		if meta, ok := sessPayload["metadata"].(map[string]any); ok {
			origin = meta["prospective_origin"]
		}
	}
	if origMap, ok := origin.(map[string]any); ok {
		if obsEnd, ok := origMap["observed_end"].(float64); ok && obsEnd != 0 {
			t.Fatalf("expected prospective_origin.observed_end=0 for fresh Turn-1 Pi session, got %v", obsEnd)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, fx.env)
}
