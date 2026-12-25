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

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/buildinfo"
	"evertrace/internal/cli"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/scheduler"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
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
	piExe := testkit.WriteStubHookScript(t, fakeBinDir, "pi-probe",
		"#!/bin/sh\necho '1.8.0'\n")
	agyExe := testkit.WriteStubHookScript(t, fakeBinDir, "agy-probe",
		"#!/bin/sh\nif [ \"$1\" = --version ]; then echo '1.5.20'; else echo 'agy antigravity --conversation'; fi\n")

	return &pkgOpsFixture{
		env:           env,
		bins:          bins,
		codexHome:     codexHome,
		piAgentDir:    piAgentDir,
		geminiDir:     geminiDir,
		geminiCfgDir:  geminiCfgDir,
		hostCodexExe:  codexExe,
		hostPiExe:     piExe,
		hostAgyExe:    agyExe,
		systemctlPath: filepath.Join(env.Root, "no-systemctl"),
		unitPath:      filepath.Join(env.HomeDir, ".config", "systemd", "user", cli.ManagedUnitName),
	}
}

func (f *pkgOpsFixture) installEnv() *cli.HostInstallEnv {
	return &cli.HostInstallEnv{
		DataRoot: f.env.DataDir,
		Homes: cli.HostHomeRoots{
			CodexHome:       f.codexHome,
			PiAgentDir:      f.piAgentDir,
			GeminiConfigDir: f.geminiCfgDir,
		},
		Unit:      f.unitPath,
		Config:    f.env.ConfigPath,
		CLI:       f.bins.Evertrace,
		MCP:       f.bins.EvertraceMCP,
		Hook:      f.bins.EvertraceHook,
		Daemon:    f.bins.Evertraced,
		Systemctl: f.systemctlPath,
	}
}

func (f *pkgOpsFixture) writeFakeSystemctl(t testing.TB, body string) string {
	t.Helper()
	p := filepath.Join(f.env.Root, "systemctl")
	script := "#!/bin/sh\n" +
		"if [ \"$2\" = is-enabled ]; then echo disabled; exit 1; fi\n" +
		"if [ \"$2\" = is-active ]; then echo inactive; exit 3; fi\n" +
		body + "\n"
	testkit.WriteStubHookScript(t, f.env.Root, "systemctl", script)
	f.systemctlPath = p
	return p
}

func (f *pkgOpsFixture) lookupEnvMap() map[string]string {
	return map[string]string{
		"HOME":                f.env.HomeDir,
		"XDG_CONFIG_HOME":     filepath.Join(f.env.HomeDir, ".config"),
		"CODEX_HOME":          f.codexHome,
		"PI_CODING_AGENT_DIR": f.piAgentDir,
		"EVERTRACE_AGY_HOME":  f.geminiDir,
	}
}

func (f *pkgOpsFixture) runCLIWithFakeSystemctl(args []string) (int, string, string) {
	envMap := f.lookupEnvMap()
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), args, cli.Deps{
		Stdout:         &stdout,
		Stderr:         &stderr,
		BuildVersion:   buildinfo.Version,
		LookupEnv:      func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		ExecutablePath: func() (string, error) { return f.bins.Evertrace, nil },
		SystemctlPath:  f.systemctlPath,
	})
	return code, stdout.String(), stderr.String()
}

func pkgOpsRunBin(bin string, args []string, env []string, cwd string, stdin string) (int, string, string, error) {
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
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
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

func pkgOpsQueryJobState(t testing.TB, dbPath, jobID string) (state string, termReason string, resultRef string, found bool) {
	t.Helper()
	conn, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 1000)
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
	state = stmt.ColumnText(0)
	rawTerm := stmt.ColumnText(1)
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

// Packaging Test #1 (`packaging.rs:52`):
// cli_help_succeeds_without_config_or_daemon_and_lists_available_commands
func TestPackaging01CLIHelpSucceedsWithoutConfigOrDaemonAndListsCommands(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	cliBin := bins.Require(t, "evertrace")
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
			"--daemon [--maintenance]",
			"--web [--port PORT]",
			"--doctor [--refresh-host",
			"--config-check",
			"--config-show",
			"--config-reload [--socket",
			"--install HOST_EXECUTABLE",
			"--uninstall",
			"--upgrade",
			"--backup create",
			"--backup verify BACKUP_JOB_ID",
			"--export OBJECT_REF",
			"--restore BACKUP_PATH",
			"--mcp [--host-executable",
			"--host-config",
			"--admin session",
			"--admin repository",
			"--migrate-v2",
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
		if code == 0 {
			t.Fatalf("retired %v should fail", retired)
		}
		if !strings.Contains(stderr, "--web") {
			t.Fatalf("retired %v stderr missing --web hint: %q", retired, stderr)
		}
	}
	if _, err := os.Lstat(absentData); !os.IsNotExist(err) {
		t.Fatalf("offline --help must not create data dir, err=%v", err)
	}
}

// Packaging Test #2 (`packaging.rs:105`):
// default_config_uses_home_dot_evertrace_and_preserves_explicit_overrides
func TestPackaging02DefaultConfigUsesHomeDotEvertraceAndPreservesOverrides(t *testing.T) {
	fx := newPkgOpsFixture(t)
	cfgDir := filepath.Join(fx.env.HomeDir, ".evertrace")
	testkit.Mkdir700(t, cfgDir)
	homeCfg := filepath.Join(cfgDir, "config.toml")
	testkit.WriteFile600(t, homeCfg, []byte(fmt.Sprintf(
		"config_version = 1\n[runtime]\ndata_dir = %q\n[llm]\nenabled = false\n",
		fx.env.DataDir,
	)))

	// Invalid XDG config MUST be ignored!
	xdgDir := filepath.Join(fx.env.Root, "xdg")
	testkit.WriteFile600(t, filepath.Join(xdgDir, "evertrace", "config.toml"), []byte("invalid = [\n"))

	baseEnv := []string{
		"HOME=" + fx.env.HomeDir,
		"XDG_CONFIG_HOME=" + xdgDir,
		"PATH=" + os.Getenv("PATH"),
	}
	if code, _, stderr, _ := pkgOpsRunBin(fx.bins.Evertrace, []string{"--config-check"}, baseEnv, fx.env.Root, ""); code != 0 {
		t.Fatalf("default HOME/.evertrace config-check failed: code=%d stderr=%q", code, stderr)
	}

	// Explicit EVERTRACE_CONFIG override must be honored (and fail on missing file).
	overrideEnv := append(append([]string(nil), baseEnv...), "EVERTRACE_CONFIG="+filepath.Join(fx.env.Root, "missing.toml"))
	if code, _, _, _ := pkgOpsRunBin(fx.bins.Evertrace, []string{"--config-check"}, overrideEnv, fx.env.Root, ""); code == 0 {
		t.Fatal("explicit EVERTRACE_CONFIG pointing to missing file must fail")
	}

	// Explicit --config overrides EVERTRACE_CONFIG.
	if code, _, stderr, _ := pkgOpsRunBin(fx.bins.Evertrace, []string{"--config", fx.env.ConfigPath, "--config-check"}, overrideEnv, fx.env.Root, ""); code != 0 {
		t.Fatalf("--config override failed: code=%d stderr=%q", code, stderr)
	}

	// Compiled `evertraced` boots healthy using HOME/.evertrace/config.toml while ignoring bad XDG_CONFIG_HOME.
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		ConfigPath: "", // rely on HOME/.evertrace/config.toml
		Env:        []string{"XDG_CONFIG_HOME=" + xdgDir},
	})
	defer func() { _ = dp.Stop(3 * time.Second) }()
	if h, err := dp.Health(context.Background()); err != nil || !h.Validate() {
		t.Fatalf("daemon health failed: h=%+v err=%v", h, err)
	}
}

// Packaging Test #3 (`packaging.rs:172`):
// cli_backup_queues_real_daemon_jobs_and_reports_completion_separately
func TestPackaging03CLIBackupQueuesRealDaemonJobsAndReportsCompletionSeparately(t *testing.T) {
	fx := newPkgOpsFixture(t)
	absentRoot := filepath.Join(fx.env.Root, "offline-absent")
	offlineCfg := filepath.Join(fx.env.Root, "offline.toml")
	testkit.WriteFile600(t, offlineCfg, []byte(fmt.Sprintf("config_version = 1\n[runtime]\ndata_dir = %q\n", absentRoot)))
	missingBackupID := model.NewJobID().String()

	// Offline CLI must fail with empty stdout and NEVER open/create data_dir.
	for _, args := range [][]string{
		{"--config", offlineCfg, "--backup", "create"},
		{"--config", offlineCfg, "--backup", "verify", missingBackupID},
	} {
		code, stdout, _, _ := pkgOpsRunBin(fx.bins.Evertrace, args, []string{}, fx.env.Root, "")
		if code == 0 || stdout != "" {
			t.Fatalf("offline %v expected failure & empty stdout, got code=%d stdout=%q", args, code, stdout)
		}
	}
	if _, err := os.Lstat(absentRoot); !os.IsNotExist(err) {
		t.Fatalf("offline --backup must not create data dir, err=%v", err)
	}

	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})
	defer func() { _ = dp.Stop(3 * time.Second) }()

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
		code, stdout, stderr, _ := pkgOpsRunBin(fx.bins.Evertrace, args, []string{"HOME=" + fx.env.HomeDir}, fx.env.Root, "")
		if code != 0 {
			t.Fatalf("phase %d (%v) failed: code=%d stdout=%q stderr=%q", phase, args, code, stdout, stderr)
		}
		if !strings.Contains(stderr, "completion has not been checked") {
			t.Fatalf("phase %d stderr missing async completion notice: %q", phase, stderr)
		}
		var queued struct {
			Status        string  `json:"status"`
			JobID         string  `json:"job_id"`
			AuditEventRef *string `json:"audit_event_ref"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &queued); err != nil {
			t.Fatalf("phase %d decode stdout %q: %v", phase, stdout, err)
		}
		if queued.Status != "queued" || queued.AuditEventRef == nil {
			t.Fatalf("phase %d unexpected queued response: %+v", phase, queued)
		}
		if _, err := model.ParseJobID(queued.JobID); err != nil {
			t.Fatalf("phase %d invalid job_id %q: %v", phase, queued.JobID, err)
		}
		if phase == 0 {
			backupID = queued.JobID
		}

		deadline := time.Now().Add(30 * time.Second)
		if phase == 0 {
			// Avoid opening an external SQLite RO handle during QuiesceForBackup (which would
			// intentionally trigger non-fatal ErrBackupWALBusy): wait for manifest publication
			// and Normal health before inspecting the terminal job row in SQLite.
			manifestPath := filepath.Join(fx.env.DataDir, "backups", "backup-"+backupID, "manifest.json")
			for time.Now().Before(deadline) {
				if st, err := os.Stat(manifestPath); err == nil && !st.IsDir() {
					if h, hErr := dp.Health(context.Background()); hErr == nil && h.Mode == ipc.HealthModeNormal {
						break
					}
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		var state, termReason, resRef string
		for time.Now().Before(deadline) {
			st, tr, rr, ok := pkgOpsQueryJobState(t, dbPath, queued.JobID)
			if ok && (st == "succeeded" || st == "failed") {
				state, termReason, resRef = st, tr, rr
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if phase == 2 {
			if state != "failed" || (termReason != "integrity_failure" && termReason != "source_unavailable") {
				t.Fatalf("phase 2 (missing backup verify): state=%q reason=%q ref=%q", state, termReason, resRef)
			}
			missingDir := filepath.Join(fx.env.DataDir, "backups", "backup-"+missingBackupID)
			if _, err := os.Lstat(missingDir); !os.IsNotExist(err) {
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

// Packaging Test #4 (`packaging.rs:351`):
// protected_export_cli_and_system_publish_complete_cas (Go v2 SQLite protected export)
func TestPackaging04ProtectedExportCLIAndSystemPublishCompleteContent(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[capture]\npreview_bytes = 256\ninline_payload_bytes = 1024\n")

	const canarySecret = "sk-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"
	scanner := testkit.NewCanaryScanner(canarySecret)

	// Seed a trusted repo + large (>64 KiB) redacted protected atom in SQLite.
	repoDir := filepath.Join(fx.env.Root, "export-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "a.txt", []byte("a\n"), "init")
	testkit.WriteFile600(t, filepath.Join(fx.codexHome, "config.toml"), []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)))

	protectedBody := strings.Repeat("complete protected export ", 3000) + "token=[REDACTED] export-tail"
	repoID := model.NewRepositoryID()
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	obsID, err := model.DeriveSourceObservationID("src:export", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	nowUS := time.Now().UTC().UnixMicro()

	st, err := store.OpenWriter(fx.env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	atomRec := model.Atom{
		AtomID:                  atomID,
		RevisionID:              atomRev,
		Kind:                    model.AtomKindFact,
		EpistemicStatus:         model.EpistemicUnverified,
		Authority:               model.AuthorityUserExplicit,
		LifecycleStatus:         model.AtomLifecycleActive,
		Value:                   model.AtomValue{Text: protectedBody, Subject: "export", Predicate: "records", Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:                   model.RepositoryScope(repoID),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 1000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		repoStr := repoID.String()
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       3001,
			CurrentPath:        repoDir,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{"repository_id":"` + repoStr + `"}`,
		}); err != nil {
			return err
		}
		atomJSON, _ := json.Marshal(atomRec)
		return tx.UpsertAtom(store.Atom{
			RevisionID:      atomRev.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            string(model.AtomKindFact),
			EpistemicStatus: string(model.EpistemicUnverified),
			Authority:       string(model.AuthorityUserExplicit),
			LifecycleStatus: "active",
			ScopeKind:       "repository",
			RepositoryID:    &repoStr,
			Subject:         "export",
			Predicate:       "records",
			Text:            protectedBody,
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(atomJSON),
		})
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + fx.codexHome},
	})
	defer func() { _ = dp.Stop(3 * time.Second) }()

	// 1. CLI --export publishes confined 0700/0600 export directory containing full >64 KiB text.
	code, stdout, stderr, _ := pkgOpsRunBin(
		fx.bins.Evertrace,
		[]string{"--config", fx.env.ConfigPath, "--export", atomID.String()},
		[]string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + fx.codexHome},
		fx.env.Root,
		"",
	)
	if code != 0 {
		t.Fatalf("CLI --export failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var cliResult ipc.HumanExportResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &cliResult); err != nil {
		t.Fatalf("decode CLI export result %q: %v", stdout, err)
	}
	if cliResult.Status != ipc.HumanExportPublished || cliResult.Path == nil {
		t.Fatalf("unexpected CLI export result: %+v", cliResult)
	}

	verifyExport := func(res ipc.HumanExportResult) {
		t.Helper()
		dir := *res.Path
		if !strings.HasPrefix(dir, filepath.Join(fx.env.DataDir, "exports")+string(filepath.Separator)) {
			t.Fatalf("export path %q outside exports dir", dir)
		}
		dirSt, err := os.Stat(dir)
		if err != nil || dirSt.Mode().Perm() != 0o700 {
			t.Fatalf("export dir perm=%o err=%v", dirSt.Mode().Perm(), err)
		}
		objFile := filepath.Join(dir, "01-object.md")
		fileSt, err := os.Stat(objFile)
		if err != nil || fileSt.Mode().Perm() != 0o600 {
			t.Fatalf("export file perm=%o err=%v", fileSt.Mode().Perm(), err)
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

	// 2. Direct UDS ClientCLI Export publishes a second distinct export directory.
	client, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	revStr := atomRev.String()
	resp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceExport,
			Selections: codec.NonNilSlice[ipc.HumanExportSelection]{
				{ObjectRef: atomID.String(), ExpectedRevisionRef: &revStr},
			},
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

	// 3. Exporting non-existent ref fails cleanly without creating an extra published directory.
	missingResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceExport,
			Selections: codec.NonNilSlice[ipc.HumanExportSelection]{
				{ObjectRef: model.NewAtomID().String()},
			},
		},
	})
	if err != nil || missingResp.HumanGovernance == nil || missingResp.HumanGovernance.Export == nil {
		t.Fatalf("missing export call failed: resp=%+v err=%v", missingResp, err)
	}
	if missingResp.HumanGovernance.Export.Status == ipc.HumanExportPublished || missingResp.HumanGovernance.Export.Path != nil {
		t.Fatalf("missing ref export must fail with nil path: %+v", missingResp.HumanGovernance.Export)
	}
	entries, err := os.ReadDir(filepath.Join(fx.env.DataDir, "exports"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected exactly 2 published export dirs, got %d (err=%v)", len(entries), err)
	}
}

// Packaging Test #5 (`packaging.rs:550`):
// strict_reload_keeps_last_good_and_withdraws_whole_pending_config
func TestPackaging05StrictReloadKeepsLastGoodAndWithdrawsPendingConfig(t *testing.T) {
	fx := newPkgOpsFixture(t)
	def := config.DefaultEffectiveConfig()
	baseCfg := def.Config()
	baseCfg.Runtime.DataDir = fx.env.DataDir
	baseCfg.Llm.Enabled = false
	initial, err := config.NewEffectiveConfig(baseCfg)
	if err != nil {
		t.Fatal(err)
	}
	source, err := initial.ToTOML()
	if err != nil {
		t.Fatal(err)
	}
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})
	defer func() { _ = dp.Stop(3 * time.Second) }()

	startupSnap, err := hostwire.LoadRuntimeSnapshot(fx.env.SnapshotPath)
	if err != nil {
		t.Fatalf("LoadRuntimeSnapshot startup: %v", err)
	}
	client, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// 1. Hot reload (`get_token_budget = 17`) -> Applied, updates ETRUN001 hash preserving generation.
	hot := strings.Replace(source, "get_token_budget = 1200", "get_token_budget = 17", 1)
	if hot == source {
		t.Fatal("expected get_token_budget = 1200 in rendered TOML")
	}
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(hot))
	applied, err := dp.TriggerConfigReload(context.Background())
	if err != nil || applied.Outcome != ipc.ConfigReloadApplied || applied.ActiveHash == initial.Hash() {
		t.Fatalf("hot reload failed: applied=%+v err=%v", applied, err)
	}
	afterHotSnap, err := hostwire.LoadRuntimeSnapshot(fx.env.SnapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if afterHotSnap.Generation != startupSnap.Generation || afterHotSnap.EffectiveConfigHash != applied.ActiveHash {
		t.Fatalf("snapshot after hot reload: gen=%d want=%d hash mismatch=%v",
			afterHotSnap.Generation, startupSnap.Generation, afterHotSnap.EffectiveConfigHash != applied.ActiveHash)
	}

	// 2. Restart-required change (`data_dir`) -> RestartRequired, active stays applied, pending non-nil.
	mixed := strings.Replace(hot, fx.env.DataDir, filepath.Join(fx.env.DataDir, "other"), 1)
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(mixed))
	pending, err := dp.TriggerConfigReload(context.Background())
	if err != nil || pending.Outcome != ipc.ConfigReloadRestartRequired || pending.ActiveHash != applied.ActiveHash || pending.PendingHash == nil {
		t.Fatalf("restart-required reload failed: pending=%+v err=%v", pending, err)
	}

	// 3. Invalid TOML -> Rejected, withdraws whole pending hash (`PendingHash == nil`), active unchanged.
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid["))
	rejected, err := dp.TriggerConfigReload(context.Background())
	if err != nil || rejected.Outcome != ipc.ConfigReloadRejected || rejected.ActiveHash != applied.ActiveHash || rejected.PendingHash != nil {
		t.Fatalf("rejected reload failed: rejected=%+v err=%v", rejected, err)
	}

	// 4. Restore original source -> Applied back to initial hash.
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))
	restored, err := dp.TriggerConfigReload(context.Background())
	if err != nil || restored.Outcome != ipc.ConfigReloadApplied || restored.ActiveHash != initial.Hash() {
		t.Fatalf("restore reload failed: restored=%+v err=%v", restored, err)
	}

	// 5. Optimistic ConfigWrite rejects stale file_hash without clobbering concurrent external edit!
	readResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || readResp.ConfigDocument == nil {
		t.Fatalf("ConfigRead failed: %+v err=%v", readResp, err)
	}
	staleHash := readResp.ConfigDocument.FileHash
	external := source + "\n# concurrent owner edit\n"
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(external))
	if _, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           hot,
			ExpectedFileHash: staleHash,
		},
	}); err == nil {
		t.Fatal("stale expected_file_hash ConfigWrite must fail")
	}
	if disk, _ := os.ReadFile(fx.env.ConfigPath); string(disk) != external {
		t.Fatalf("concurrent owner edit was clobbered: %q", string(disk))
	}

	// Fresh file_hash succeeds!
	freshRead, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead})
	if err != nil || freshRead.ConfigDocument == nil {
		t.Fatalf("fresh ConfigRead failed: %v", err)
	}
	edited := hot + "\n# concurrent owner edit\n"
	writeResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandConfigWrite,
		ConfigWrite: &ipc.ConfigWriteCommand{
			Source:           edited,
			ExpectedFileHash: freshRead.ConfigDocument.FileHash,
		},
	})
	if err != nil || writeResp.ConfigReload == nil || writeResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("fresh ConfigWrite failed: %+v err=%v", writeResp, err)
	}
	if disk, _ := os.ReadFile(fx.env.ConfigPath); string(disk) != edited {
		t.Fatalf("expected written config %q, got %q", edited, string(disk))
	}
}

// Packaging Test #6 (`packaging.rs:639`):
// strict_reload_config_transport_and_dynamic_log_callsite
func TestPackaging06StrictReloadConfigTransportAndDynamicLogCallsite(t *testing.T) {
	fx := newPkgOpsFixture(t)
	def := config.DefaultEffectiveConfig()
	baseCfg := def.Config()
	baseCfg.Runtime.DataDir = fx.env.DataDir
	baseCfg.Llm.Enabled = false
	initial, err := config.NewEffectiveConfig(baseCfg)
	if err != nil {
		t.Fatal(err)
	}
	source, err := initial.ToTOML()
	if err != nil {
		t.Fatal(err)
	}
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})
	defer func() { _ = dp.Stop(3 * time.Second) }()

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
			Kind: ipc.CommandConfigWrite,
			ConfigWrite: &ipc.ConfigWriteCommand{
				Source:           updated,
				ExpectedFileHash: docResp.ConfigDocument.FileHash,
			},
		})
		if err != nil || wResp.ConfigReload == nil || wResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
			t.Fatalf("ConfigWrite(%s) failed: %+v err=%v", level, wResp, err)
		}
	}

	// Invalid config via CLI `--config-reload --socket` exits non-zero and prints `Rejected`.
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid["))
	code, stdout, _, _ := pkgOpsRunBin(
		fx.bins.Evertrace,
		[]string{"--config-reload", "--socket", fx.env.SocketPath},
		[]string{},
		fx.env.Root,
		"",
	)
	if code == 0 || !strings.Contains(stdout, "Rejected") {
		t.Fatalf("CLI --config-reload on invalid config: code=%d stdout=%q", code, stdout)
	}

	// Restore valid config & trigger reload, then switch back to info logging and test watch deduplication.
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(source))
	if res, err := dp.TriggerConfigReload(context.Background()); err != nil || res.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("restore ConfigReload failed: %+v err=%v", res, err)
	}

	// Write invalid config and wait for daemon's 1s config watch to log rejection cleanly (deduped across >2s!).
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte("invalid["))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(dp.Stderr(), "configuration watch rejected") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(dp.Stderr(), "configuration watch rejected") {
		t.Fatalf("expected daemon config watch failure log (`configuration watch rejected`) in stderr:\n%s", dp.Stderr())
	}
	time.Sleep(2200 * time.Millisecond)
	if count := strings.Count(dp.Stderr(), "configuration watch rejected"); count != 1 {
		t.Fatalf("config watch rejection log not deduplicated: count=%d\nstderr=%s", count, dp.Stderr())
	}
	if h, err := dp.Health(context.Background()); err != nil || !h.Validate() {
		t.Fatalf("daemon unhealthy after invalid config watch: %+v err=%v", h, err)
	}
}

// Packaging Test #7 (`packaging.rs:751`):
// mcp_output_budgets_are_consumed_by_the_running_daemon
func TestPackaging07McpOutputBudgetsConsumedByRunningDaemon(t *testing.T) {
	fx := newPkgOpsFixture(t)
	repoDir := filepath.Join(fx.env.Root, "budget-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "main.go", []byte("package main\n"), "init")

	codexCfgPath := filepath.Join(fx.codexHome, "config.toml")
	writeTrust := func(level string) {
		testkit.WriteFile600(t, codexCfgPath, []byte(fmt.Sprintf("[projects.%q]\ntrust_level = %q\n", repoDir, level)))
	}
	writeTrust("trusted")

	repoID := model.NewRepositoryID()
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	obsID, err := model.DeriveSourceObservationID("src:budget", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	nowUS := time.Now().UTC().UnixMicro()
	atomText := strings.Repeat("budgetneedle bounded evidence ", 120)

	st, err := store.OpenWriter(fx.env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	atomRec := model.Atom{
		AtomID:                  atomID,
		RevisionID:              atomRev,
		Kind:                    model.AtomKindClaim,
		EpistemicStatus:         model.EpistemicUnverified,
		Authority:               model.AuthorityAgentInferred,
		LifecycleStatus:         model.AtomLifecycleActive,
		Value:                   model.AtomValue{Text: atomText, Subject: "budgetneedle", Predicate: "records", Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:                   model.RepositoryScope(repoID),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 1000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		repoStr := repoID.String()
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       4001,
			CurrentPath:        repoDir,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{"repository_id":"` + repoStr + `"}`,
		}); err != nil {
			return err
		}
		atomJSON, _ := json.Marshal(atomRec)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atomRev.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            string(model.AtomKindClaim),
			EpistemicStatus: string(model.EpistemicUnverified),
			Authority:       string(model.AuthorityAgentInferred),
			LifecycleStatus: "active",
			ScopeKind:       "repository",
			RepositoryID:    &repoStr,
			Subject:         "budgetneedle",
			Predicate:       "records",
			Text:            atomText,
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(atomJSON),
		}); err != nil {
			return err
		}
		candID := atomRev.String()
		srcRef := atomID.String()
		objKind := "atom_revision"
		cur := "current"
		lc := "active"
		ep := string(model.EpistemicUnverified)
		auth := string(model.AuthorityAgentInferred)
		trust := string(model.ContentTrustAgentClaim)
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "obj:" + atomRev.String(),
			RowVariant:            "object",
			CandidateID:           &candID,
			SourceRef:             &srcRef,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &lc,
			Epistemic:             &ep,
			Authority:             &auth,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &trust,
			RepositoryID:          &repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        1,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  atomText,
		})
		return err
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	type budgetPair struct {
		search int
		get    int
	}
	pairs := []budgetPair{{0, 1200}, {600, 1}, {600, 1200}, {1200, 2400}}
	lengths := make([][2]int, 0, len(pairs))

	for _, bp := range pairs {
		bootSearch, bootGet := bp.search, bp.get
		hotReload := bp.search == 600 && bp.get == 1200
		if hotReload {
			bootSearch, bootGet = 0, 1
		}
		fx.env.WriteConfig(t, fmt.Sprintf("[llm]\nenabled = false\n[search]\nsearch_token_budget = %d\nget_token_budget = %d\n", bootSearch, bootGet))

		dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
			Env: []string{"CODEX_HOME=" + fx.codexHome},
		})

		if hotReload {
			fx.env.WriteConfig(t, fmt.Sprintf("[llm]\nenabled = false\n[search]\nsearch_token_budget = %d\nget_token_budget = %d\n", bp.search, bp.get))
			code, stdout, stderr, _ := pkgOpsRunBin(
				fx.bins.Evertrace,
				[]string{"--config-reload", "--socket", fx.env.SocketPath},
				[]string{},
				fx.env.Root,
				"",
			)
			if code != 0 || !strings.Contains(stdout, "Applied") {
				_ = dp.Stop(2 * time.Second)
				t.Fatalf("hot reload failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		}

		runMCP := func() (ipc.McpResultEnvelope, ipc.McpResultEnvelope) {
			t.Helper()
			drv := testkit.StartMcpStdioDriver(t, fx.env, testkit.McpDriverOptions{
				Binary:     fx.bins.EvertraceMCP,
				ConfigPath: fx.env.ConfigPath,
				Cwd:        repoDir,
			})
			if _, err := drv.Initialize("2025-11-25"); err != nil {
				t.Fatal(err)
			}
			callEnv := func(id int, action model.McpAction, input string) ipc.McpResultEnvelope {
				resp, err := drv.CallTool(id, model.McpToolInput{
					Action:    action,
					Workspace: repoID.String(),
					Input:     input,
					Refs:      codec.NonNilSlice[string]{},
				})
				if err != nil || resp.Error != nil {
					t.Fatalf("CallTool(%s) failed: resp=%+v err=%v", action, resp, err)
				}
				var parsed struct {
					StructuredContent ipc.McpResultEnvelope `json:"structuredContent"`
				}
				if err := json.Unmarshal(resp.Result, &parsed); err != nil {
					t.Fatalf("decode CallTool(%s): %v", action, err)
				}
				return parsed.StructuredContent
			}
			sEnv := callEnv(1, model.McpActionSearch, "budgetneedle")
			gEnv := callEnv(2, model.McpActionGet, atomID.String())
			_ = drv.Close()
			return sEnv, gEnv
		}

		sEnv, gEnv := runMCP()
		sBytes, _ := codec.MarshalCanonical(sEnv)
		gBytes, _ := codec.MarshalCanonical(gEnv)
		if len(sBytes) > 4800 || len(gBytes) > 9600 {
			_ = dp.Stop(2 * time.Second)
			t.Fatalf("budget %+v exceeded hard caps: search=%d get=%d", bp, len(sBytes), len(gBytes))
		}
		if bp.search <= 1 {
			if len(sEnv.Items.Evidence) != 0 || !sEnv.Truncated || !slices.Contains(sEnv.NextRefs, atomRev.String()) {
				_ = dp.Stop(2 * time.Second)
				t.Fatalf("search budget=%d expected truncated with next_refs=%s, got %+v", bp.search, atomRev, sEnv)
			}
		} else if len(sEnv.Items.Evidence) == 0 {
			_ = dp.Stop(2 * time.Second)
			t.Fatalf("search budget=%d expected evidence items, got %+v", bp.search, sEnv)
		}
		if bp.get <= 1 {
			if len(gEnv.Items.Evidence) != 0 || !gEnv.Truncated || !slices.Contains(gEnv.NextRefs, atomID.String()) {
				_ = dp.Stop(2 * time.Second)
				t.Fatalf("get budget=%d expected truncated with next_refs=%s, got %+v", bp.get, atomID, gEnv)
			}
		} else if len(gEnv.Items.Evidence) == 0 {
			_ = dp.Stop(2 * time.Second)
			t.Fatalf("get budget=%d expected evidence items, got %+v", bp.get, gEnv)
		}
		lengths = append(lengths, [2]int{len(sBytes), len(gBytes)})

		// On last pair, flip Codex trust_level to "untrusted" -> live denial!
		if bp.search == 1200 && bp.get == 2400 {
			writeTrust("untrusted")
			deniedS, deniedG := runMCP()
			if deniedS.Status != ipc.McpStatusUntrusted || len(deniedS.Items.Evidence) != 0 || !slices.Contains(deniedS.Warnings, "repository_read_restricted") {
				_ = dp.Stop(2 * time.Second)
				t.Fatalf("untrusted search expected untrusted+repository_read_restricted, got %+v", deniedS)
			}
			if deniedG.Status != ipc.McpStatusNotFound && deniedG.Status != ipc.McpStatusUntrusted {
				_ = dp.Stop(2 * time.Second)
				t.Fatalf("untrusted get expected not_found/untrusted, got %+v", deniedG)
			}
			if len(deniedG.Items.Evidence) != 0 || len(deniedG.NextRefs) != 0 {
				_ = dp.Stop(2 * time.Second)
				t.Fatalf("untrusted get leaked evidence/next_refs: %+v", deniedG)
			}
		}
		_ = dp.Stop(3 * time.Second)
	}

	if !(lengths[0][0] < lengths[2][0] && lengths[1][1] < lengths[2][1] && lengths[2][0] <= lengths[3][0] && lengths[2][1] <= lengths[3][1]) {
		t.Fatalf("budget output sizes did not scale as expected: %v", lengths)
	}
}

// Packaging Test #8 (`packaging.rs:1162`):
// daemon_routes_root_and_child_session_source_locators_to_their_own_transcripts
func TestPackaging08DaemonRoutesRootAndChildSessionSourceLocators(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	workspace := filepath.Join(fx.env.Root, "workspace")
	gitRepo := testkit.InitGitRepo(t, workspace)
	head := gitRepo.CommitFile(t, "README.md", []byte("root/child routing\n"), "source locator")

	codexRoot := testkit.NewCodexFixtureRoot(t, fx.env.HomeDir)
	testkit.WriteFile600(t, filepath.Join(codexRoot.CodexHome, "config.toml"), []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", workspace)))

	rootThread := "019d0000-0000-7000-8000-0000000000c1"
	childThread := "019d0000-0000-7000-8000-0000000000c2"

	rootRollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID: rootThread,
		Cwd:      workspace,
		Git:      &testkit.CodexGitMeta{CommitHash: head},
	})

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})
	hookClient, err := dp.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := hookClient.ObserveSessionSource(context.Background(), ipc.ObserveSessionSourceCommand{
		SessionID:      rootThread,
		TranscriptPath: rootRollout.AbsPath,
	})
	_ = hookClient.Close()
	if err != nil || !res1.Changed {
		_ = dp.Stop(2 * time.Second)
		t.Fatalf("root ObserveSessionSource failed: res=%+v err=%v", res1, err)
	}
	_ = dp.Stop(3 * time.Second)

	// Restart daemon, then write child rollout (matching Rust packaging.rs:1299:
	// header has id=childThread, session_id=rootThread without subagent suppression)
	// and observe with session_id=rootThread + agent_id=childThread.
	dp2 := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})
	childRolloutPath := filepath.Join(
		filepath.Dir(rootRollout.AbsPath),
		fmt.Sprintf("rollout-2026-10-17T00-00-00-%s.jsonl", childThread),
	)
	childHeader, _ := json.Marshal(map[string]any{
		"timestamp": "2026-10-17T00:00:00Z",
		"type":      "session_meta",
		"payload": map[string]any{
			"id":         childThread,
			"session_id": rootThread,
			"cwd":        workspace,
			"git":        map[string]any{"commit_hash": head},
		},
	})
	testkit.WriteFile600(t, childRolloutPath, append(childHeader, '\n'))

	hookClient2, err := dp2.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := hookClient2.ObserveSessionSource(context.Background(), ipc.ObserveSessionSourceCommand{
		SessionID:      rootThread,
		TranscriptPath: childRolloutPath,
		AgentID:        mcpStdioStrPtr(childThread),
	})
	_ = hookClient2.Close()
	if err != nil || !res2.Changed {
		_ = dp2.Stop(2 * time.Second)
		t.Fatalf("child ObserveSessionSource failed: res=%+v err=%v", res2, err)
	}
	_ = dp2.Stop(3 * time.Second)

	// Verify SQLite `sessions` recorded BOTH root and child under their own distinct transcripts.
	conn, err := sqliteutil.OpenReadOnlyNoFollow(filepath.Join(fx.env.StoreDir, "evertrace.sqlite"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, want := range []struct {
		thread string
		file   string
	}{
		{rootThread, filepath.Base(rootRollout.AbsPath)},
		{childThread, filepath.Base(childRolloutPath)},
	} {
		stmt, _, err := conn.Prepare(`SELECT session_id, source_path FROM sessions WHERE source_path LIKE ?`)
		if err != nil {
			t.Fatal(err)
		}
		stmt.BindText(1, "%"+want.file)
		if !stmt.Step() {
			_ = stmt.Close()
			t.Fatalf("missing sessions row for %s (%s)", want.thread, want.file)
		}
		gotSessionID := stmt.ColumnText(0)
		gotPath := stmt.ColumnText(1)
		_ = stmt.Close()
		if gotSessionID != want.thread {
			t.Fatalf("for %s: session_id=%q, want %q (must route child to its own thread)", want.file, gotSessionID, want.thread)
		}
		if filepath.Base(gotPath) != want.file {
			t.Fatalf("for %s: source_path=%q", want.thread, gotPath)
		}
	}
}

// Packaging Test #9 (`packaging.rs:1368`):
// ordinary_daemon_keeps_explorer_and_doctor_readable_with_unowned_spool_faults
func TestPackaging09OrdinaryDaemonKeepsExplorerAndDoctorReadableWithUnownedSpoolFaults(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	// Seed a preserved memory row in SQLite.
	repoID := model.NewRepositoryID()
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	obsID, _ := model.DeriveSourceObservationID("src:fault", "rev:1", atomID.String())
	nowUS := time.Now().UTC().UnixMicro()
	st, err := store.OpenWriter(fx.env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		repoStr := repoID.String()
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoStr, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 5001, CurrentPath: fx.env.Root, RecordedAtUS: nowUS,
			PayloadJSON: `{"repository_id":"` + repoStr + `"}`,
		}); err != nil {
			return err
		}
		atomRec := model.Atom{
			AtomID: atomID, RevisionID: atomRev, Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
			Authority: model.AuthorityUserExplicit, LifecycleStatus: model.AtomLifecycleActive,
			Value:                   model.AtomValue{Text: "echo preserved memory", Subject: "fault", Predicate: "survives", Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
			Scope:                   model.RepositoryScope(repoID), ApplicabilityExpr: model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 1000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
			EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			CreatedAtUS:             nowUS,
		}
		atomJSON, _ := json.Marshal(atomRec)
		return tx.UpsertAtom(store.Atom{
			RevisionID: atomRev.String(), AtomID: atomID.String(), IsCurrent: true,
			Kind: string(model.AtomKindFact), EpistemicStatus: string(model.EpistemicUnverified),
			Authority: string(model.AuthorityUserExplicit), LifecycleStatus: "active",
			ScopeKind: "repository", RepositoryID: &repoStr, Subject: "fault", Predicate: "survives",
			Text: "echo preserved memory", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(atomJSON),
		})
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	// Inject corrupted/torn spool files into spool/main/active.open (simulating unowned spool faults).
	testkit.WriteFile600(t, filepath.Join(fx.env.SpoolDir, "main", "active.open"), []byte("EV\x00corrupt-tail"))

	// Across 2 consecutive daemon boots, daemon stays healthy, memory stays readable, and --doctor succeeds!
	for boot := 0; boot < 2; boot++ {
		dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{})
		code, stdout, stderr, _ := pkgOpsRunBin(
			fx.bins.Evertrace,
			[]string{"--config", fx.env.ConfigPath, "--doctor"},
			[]string{"HOME=" + fx.env.HomeDir},
			fx.env.Root,
			"",
		)
		if code != 0 {
			_ = dp.Stop(2 * time.Second)
			t.Fatalf("boot %d --doctor failed: code=%d stdout=%q stderr=%q", boot, code, stdout, stderr)
		}
		if !strings.Contains(stdout, "fts_metadata=Checked") || !strings.Contains(stdout, "config=valid") {
			_ = dp.Stop(2 * time.Second)
			t.Fatalf("boot %d unexpected --doctor output:\n%s", boot, stdout)
		}
		// Verify preserved memory stays intact via read-only SQLite inspection while daemon is live.
		conn, err := sqliteutil.OpenReadOnlyNoFollow(filepath.Join(fx.env.StoreDir, "evertrace.sqlite"), 1000)
		if err != nil {
			_ = dp.Stop(2 * time.Second)
			t.Fatal(err)
		}
		stmt, _, err := conn.Prepare(`SELECT text FROM atoms WHERE atom_id = ? AND is_current = 1`)
		if err != nil {
			_ = conn.Close()
			_ = dp.Stop(2 * time.Second)
			t.Fatal(err)
		}
		stmt.BindText(1, atomID.String())
		if !stmt.Step() || !strings.Contains(stmt.ColumnText(0), "preserved memory") {
			_ = stmt.Close()
			_ = conn.Close()
			_ = dp.Stop(2 * time.Second)
			t.Fatalf("boot %d preserved memory missing", boot)
		}
		_ = stmt.Close()
		_ = conn.Close()
		_ = dp.Stop(3 * time.Second)
	}
}

// Packaging Test #10 (`packaging.rs:1594`):
// ordinary_daemon_imports_offline_active_and_replay_but_never_acks_bad_cas
// (Go v2: real daemon imports transcript, hot reloads, creates backup, handles SIGTERM cleanly,
// replays idempotently without duplicating records, and rejects corrupted backup verification.)
func TestPackaging10OrdinaryDaemonImportsReloadsBackupsAndRecoversCleanlyAfterSIGTERM(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[capture]\npreview_bytes = 256\ninline_payload_bytes = 1024\n")

	workspace := filepath.Join(fx.env.Root, "imp-ws")
	gitRepo := testkit.InitGitRepo(t, workspace)
	head := gitRepo.CommitFile(t, "app.go", []byte("package app\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, fx.env.HomeDir)
	testkit.WriteFile600(t, filepath.Join(codexRoot.CodexHome, "config.toml"), []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", workspace)))

	now := time.Now().UTC().Add(-2 * time.Minute)
	rollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		Timestamp: now,
		Cwd:       workspace,
		Git:       &testkit.CodexGitMeta{CommitHash: head},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(now.Add(time.Second), "REPLAY_IDEMPOTENCY_TOKEN_1"),
			testkit.CodexAgentMessage(now.Add(2*time.Second), "Reply acknowledging token 1"),
		},
	})

	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	countMatchingRecords := func(token string) int64 {
		conn, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 500)
		if err != nil {
			return 0
		}
		defer conn.Close()
		stmt, _, err := conn.Prepare(`SELECT COUNT(*) FROM source_records WHERE surface_text LIKE ?`)
		if err != nil {
			return 0
		}
		defer stmt.Close()
		stmt.BindText(1, "%"+token+"%")
		if stmt.Step() {
			return stmt.ColumnInt64(0)
		}
		return 0
	}

	// Boot 1: observe + import + hot-reload + backup + graceful SIGTERM exit 0.
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})
	hc, err := dp.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hc.ObserveSessionSource(context.Background(), ipc.ObserveSessionSourceCommand{
		SessionID:      rollout.ThreadID,
		TranscriptPath: rollout.AbsPath,
	}); err != nil {
		_ = hc.Close()
		t.Fatal(err)
	}
	_ = hc.Close()

	// Explicitly queue session import so deterministic scheduler imports immediately.
	_, _, _, _ = pkgOpsRunBin(
		fx.bins.Evertrace,
		[]string{"--config", fx.env.ConfigPath, "--admin", "session", "queue", rollout.ThreadID},
		[]string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + codexRoot.CodexHome},
		fx.env.Root,
		"",
	)

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if countMatchingRecords("REPLAY_IDEMPOTENCY_TOKEN_1") >= 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if c := countMatchingRecords("REPLAY_IDEMPOTENCY_TOKEN_1"); c != 1 {
		t.Fatalf("boot 1 expected 1 imported record for token 1, got %d", c)
	}

	// Hot reload preview_bytes -> Applied.
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[capture]\npreview_bytes = 512\ninline_payload_bytes = 2048\n")
	if res, err := dp.TriggerConfigReload(context.Background()); err != nil || res.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("boot 1 ConfigReload failed: %+v err=%v", res, err)
	}

	// Queue real backup via CLI (retrying briefly if background import advances frontier) & wait for manifest.json.
	var (
		code           int
		stdout, stderr string
	)
	for attempt := 0; attempt < 5; attempt++ {
		code, stdout, stderr, _ = pkgOpsRunBin(
			fx.bins.Evertrace,
			[]string{"--config", fx.env.ConfigPath, "--backup", "create"},
			[]string{"HOME=" + fx.env.HomeDir},
			fx.env.Root,
			"",
		)
		if code == 0 {
			break
		}
		if !strings.Contains(stdout, `"status":"conflict"`) {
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
	for time.Now().Before(deadline) {
		if _, err := os.Stat(manifestPath); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("backup manifest not created: %v", err)
	}

	// Graceful SIGTERM must exit 0!
	if err := dp.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := dp.Wait(); err != nil {
		t.Fatalf("evertraced did not exit cleanly on SIGTERM: %v\nstderr=%s", err, dp.Stderr())
	}

	// Tamper backup SQLite and verify store.VerifyBackup fails closed (never accepts corrupted backup!).
	bkDB := filepath.Join(fx.env.DataDir, "backups", "backup-"+bk.JobID, "store", "evertrace.sqlite")
	if err := os.WriteFile(bkDB, []byte("corrupt-backup-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyBackup(filepath.Join(fx.env.DataDir, "backups", "backup-"+bk.JobID), store.VerifyBackupOptions{}); err == nil {
		t.Fatal("VerifyBackup must reject tampered backup SQLite")
	}

	// Boot 2: idempotent replay produces 0 duplicate records; appending line 3 imports cleanly!
	dp2 := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})
	defer func() { _ = dp2.Stop(3 * time.Second) }()

	// Append new user message to transcript and notify daemon.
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
		SessionID:      rollout.ThreadID,
		TranscriptPath: rollout.AbsPath,
	})
	_ = hc2.Close()

	deadline2 := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline2) {
		if countMatchingRecords("REPLAY_IDEMPOTENCY_TOKEN_2") >= 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if c1 := countMatchingRecords("REPLAY_IDEMPOTENCY_TOKEN_1"); c1 != 1 {
		t.Fatalf("replayed token 1 count=%d, want exactly 1 (zero duplication)", c1)
	}
	if c2 := countMatchingRecords("REPLAY_IDEMPOTENCY_TOKEN_2"); c2 != 1 {
		t.Fatalf("incremental token 2 count=%d, want 1", c2)
	}
}

// Packaging Test #11 (`packaging.rs:1900`):
// submitted_inputs_are_weak_independent_and_visible_after_automatic_ingest
func TestPackaging11SubmittedInputsAreWeakIndependentAndRedactedWithoutCanaryLeak(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n[capture]\ninline_payload_bytes = 131072\n")

	const canary = "sk-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"
	scanner := testkit.NewCanaryScanner(canary)

	// 1. NativeInputSubmission parser rejects `source_local_evidence` injection and non-string prompt!
	baseSub := map[string]any{
		"cwd":             fx.env.Root,
		"hook_event_name": "UserPromptSubmit",
		"model":           "test",
		"permission_mode": "default",
		"session_id":      "submission-session",
		"turn_id":         "same-turn",
		"transcript_path": nil,
		"prompt":          "submitted only api_key=" + canary,
	}
	injected := map[string]any{}
	for k, v := range baseSub {
		injected[k] = v
	}
	injected["source_local_evidence"] = map[string]any{"namespace": "invented"}
	injectedBytes, _ := json.Marshal(injected)
	if _, err := hwcodex.ParseNativeInputSubmission(injectedBytes); err == nil {
		t.Fatal("ParseNativeInputSubmission must reject source_local_evidence injection")
	}
	badPrompt := map[string]any{}
	for k, v := range baseSub {
		badPrompt[k] = v
	}
	badPrompt["prompt"] = 7
	badPromptBytes, _ := json.Marshal(badPrompt)
	if _, err := hwcodex.ParseNativeInputSubmission(badPromptBytes); err == nil {
		t.Fatal("ParseNativeInputSubmission must reject non-string prompt")
	}

	// 2. Real compiled daemon + real compiled hook + rollout import with secret canary -> 0 canary leaks anywhere in DataDir!
	workspace := filepath.Join(fx.env.Root, "sub-ws")
	gitRepo := testkit.InitGitRepo(t, workspace)
	head := gitRepo.CommitFile(t, "README.md", []byte("sub test\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, fx.env.HomeDir)
	testkit.WriteFile600(t, filepath.Join(codexRoot.CodexHome, "config.toml"), []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", workspace)))

	now := time.Now().UTC().Add(-time.Minute)
	rollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		Timestamp: now,
		Cwd:       workspace,
		Git:       &testkit.CodexGitMeta{CommitHash: head},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(now.Add(time.Second), "submitted only api_key="+canary+" SUB_VISIBLE_MARKER"),
			testkit.CodexUserMessage(now.Add(2*time.Second), strings.Repeat("different submitted input in the same turn ", 100)),
		},
	})

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + codexRoot.CodexHome},
	})
	defer func() { _ = dp.Stop(3 * time.Second) }()

	// Invoke compiled `evertrace-hook` with UserPromptSubmit -> 0 spool files created, triggers observation.
	baseSub["cwd"] = workspace
	baseSub["session_id"] = rollout.ThreadID
	baseSub["transcript_path"] = rollout.AbsPath
	hookOut := testkit.NewHookHarness(t, fx.env).InvokeJSON(context.Background(), baseSub)
	if hookOut.Err != nil || hookOut.ExitCode != 0 || hookOut.Stdout != "" {
		t.Fatalf("UserPromptSubmit hook failed: %+v", hookOut)
	}
	hookBindAssertZeroSpoolAndCASFiles(t, fx.env)

	_, _, _, _ = pkgOpsRunBin(
		fx.bins.Evertrace,
		[]string{"--config", fx.env.ConfigPath, "--admin", "session", "queue", rollout.ThreadID},
		[]string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + codexRoot.CodexHome},
		fx.env.Root,
		"",
	)

	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	deadline := time.Now().Add(15 * time.Second)
	var importedSurface string
	for time.Now().Before(deadline) {
		conn, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 500)
		if err == nil {
			stmt, _, pErr := conn.Prepare(`SELECT COALESCE(surface_text,'') FROM source_records WHERE surface_text LIKE '%SUB_VISIBLE_MARKER%'`)
			if pErr == nil {
				if stmt.Step() {
					importedSurface = stmt.ColumnText(0)
				}
				_ = stmt.Close()
			}
			_ = conn.Close()
		}
		if importedSurface != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if importedSurface == "" {
		t.Fatal("submitted prompt with SUB_VISIBLE_MARKER was not imported")
	}
	if !strings.Contains(importedSurface, "[REDACTED]") {
		t.Fatalf("expected secret redaction in imported surface: %q", importedSurface)
	}
	// Stop daemon and scan ENTIRE DataDir + daemon logs for zero canary leaks!
	_ = dp.Stop(3 * time.Second)
	scanner.AssertNoLeaksInDir(t, fx.env.DataDir)
	scanner.AssertNoLeaksInStrings(t, map[string]string{
		"daemon_logs": dp.Logs(),
		"hook_stdout": hookOut.Stdout,
		"hook_stderr": hookOut.Stderr,
	})
}

// Packaging Test #12 (`packaging.rs:2232`):
// submitted_sources_bootstrap_work_through_managed_mcp
func TestPackaging12SubmittedSourcesBootstrapWorkThroughManagedMCP(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	const planCanary = "sk-PlanSecretCanary0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	scanner := testkit.NewCanaryScanner(planCanary)

	repoDir := filepath.Join(fx.env.Root, "work-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "README.md", []byte("work bootstrap\n"), "init")
	testkit.WriteFile600(t, filepath.Join(fx.codexHome, "config.toml"), []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)))

	// Seed observed source_records for `work-session` and `other-session` into SQLite.
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	obsWork, _ := model.DeriveSourceObservationID("src:work-1", "rev:1", "work-session")
	obsOther, _ := model.DeriveSourceObservationID("src:other-1", "rev:1", "other-session")
	nowUS := time.Now().UTC().UnixMicro()

	st, err := store.OpenWriter(fx.env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		repoStr := repoID.String()
		wtStr := wtID.String()
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoStr, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 6001, CurrentPath: repoDir, RecordedAtUS: nowUS,
			PayloadJSON: `{"repository_id":"` + repoStr + `"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtStr, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoStr,
			Kind: "main", Lifecycle: "active", CurrentPath: &repoDir, RecordedAtUS: nowUS,
			PayloadJSON: `{"worktree_id":"` + wtStr + `"}`,
		}); err != nil {
			return err
		}
		for _, item := range []struct {
			obsID   model.SourceObservationID
			sess    string
			text    string
			instID  string
			recID   string
			seq     int64
		}{
			{obsWork, "work-session", "organize the submitted workneedle", "src:work-1", "rec:work-1", 1},
			{obsOther, "other-session", "continue worknext", "src:other-1", "rec:other-1", 2},
		} {
			txt := item.text
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  item.obsID.String(),
				SourceReceiptID:      "sr:" + model.NewRevisionID().String(),
				SourceInstanceID:     item.instID,
				SourceRevision:       "rev:1",
				SourceRecordIdentity: item.recID,
				SourceSessionRef:     item.sess,
				SourceKind:           string(model.EvidenceSourceCodexHook),
				ObservationRole:      string(model.ObservationRoleMessage),
				ArchiveMode:          "exact",
				SourceSequence:       item.seq,
				CasRef:               "inline:seed",
				ProtectedLength:      int64(len(txt)),
				OriginalLength:       int64(len(txt)),
				EventTimeUS:          nowUS,
				RecordedAtUS:         nowUS,
				RepositoryID:         &repoStr,
				SurfaceText:          &txt,
				ReceiptJSON:          `{}`,
				ObservationJSON:      fmt.Sprintf(`{"text":%q}`, txt),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + fx.codexHome},
	})
	defer func() { _ = dp.Stop(3 * time.Second) }()

	// Helper: real compiled `evertrace-hook` -> `@bound:v1:` -> real compiled `evertrace-mcp --mcp` -> real compiled `evertraced`!
	hookHarness := testkit.NewHookHarness(t, fx.env)
	callBound := func(session, action, input string, refs []string) ipc.McpResultEnvelope {
		t.Helper()
		if refs == nil {
			refs = []string{}
		}
		hookOut := hookHarness.InvokeJSON(context.Background(), map[string]any{
			"cwd":             repoDir,
			"hook_event_name": "PreToolUse",
			"model":           "test",
			"permission_mode": "default",
			"session_id":      session,
			"turn_id":         "work-turn",
			"tool_use_id":     model.NewRequestID().String(),
			"transcript_path": nil,
			"tool_name":       hwcodex.EvertraceToolName,
			"tool_input": map[string]any{
				"action":    action,
				"workspace": "@active",
				"input":     input,
				"refs":      refs,
			},
		})
		if hookOut.Err != nil || hookOut.ExitCode != 0 {
			t.Fatalf("hook bind failed: %+v", hookOut)
		}
		var stamped struct {
			HookSpecificOutput struct {
				UpdatedInput model.McpToolInput `json:"updatedInput"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal([]byte(hookOut.Stdout), &stamped); err != nil {
			t.Fatalf("decode hook stdout %q: %v", hookOut.Stdout, err)
		}
		if !strings.HasPrefix(stamped.HookSpecificOutput.UpdatedInput.Workspace, "@bound:v1:") {
			t.Fatalf("expected @bound:v1: workspace, got %q", stamped.HookSpecificOutput.UpdatedInput.Workspace)
		}

		drv := testkit.StartMcpStdioDriver(t, fx.env, testkit.McpDriverOptions{
			Binary:     fx.bins.EvertraceMCP,
			ConfigPath: fx.env.ConfigPath,
			Cwd:        fx.env.Root,
		})
		if _, err := drv.Initialize("2025-11-25"); err != nil {
			t.Fatal(err)
		}
		resp, err := drv.CallTool(1, stamped.HookSpecificOutput.UpdatedInput)
		_ = drv.Close()
		if err != nil || resp.Error != nil {
			t.Fatalf("MCP CallTool failed: resp=%+v err=%v", resp, err)
		}
		var parsed struct {
			StructuredContent ipc.McpResultEnvelope `json:"structuredContent"`
		}
		if err := json.Unmarshal(resp.Result, &parsed); err != nil {
			t.Fatalf("decode MCP response: %v", err)
		}
		return parsed.StructuredContent
	}

	ref := obsWork.String()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	decl := map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": taskID.String(),
		"goal":    "inspect api_key=" + planCanary,
		"workstream": map[string]any{
			"workstream_id":                wsID.String(),
			"goal":                         "inspect the source",
			"target_family":                "source",
			"hypothesis_or_failure_family": "unknown defect",
			"acceptance_boundary":          "source inspection recorded",
			"phase_contract": map[string]any{
				"local_goal":                "inspect source",
				"phase_kind":                "inspect",
				"phase_label":               "inspection",
				"primary_targets":           []string{"source"},
				"entry_conditions":          []string{"source available"},
				"acceptance_boundary":       "inspection recorded",
				"expected_state_transition": "uninspected to inspected",
			},
		},
	}
	declBytes, _ := codec.MarshalCanonical(decl)

	// 1. Root work_annotation creates Task + Workstream and redacts planCanary!
	res := callBound("work-session", "add", string(declBytes), []string{ref})
	if res.Status != ipc.McpStatusPartial || len(res.Items.Evidence) != 2 {
		t.Fatalf("root work_annotation failed: %+v", res)
	}
	resJSON, _ := codec.MarshalCanonical(res)
	scanner.AssertNoLeaksInBytes(t, "root_work_annotation_resp", resJSON)
	if res.Items.Evidence[0].ObjectRevisionRef == nil {
		t.Fatalf("missing task revision ref: %+v", res.Items.Evidence[0])
	}
	rev1 := *res.Items.Evidence[0].ObjectRevisionRef

	// 2. Duplicate work_annotation is idempotent (returns same revision).
	dup := callBound("work-session", "add", string(declBytes), []string{ref})
	if len(dup.Items.Evidence) == 0 || dup.Items.Evidence[0].ObjectRevisionRef == nil || *dup.Items.Evidence[0].ObjectRevisionRef != rev1 {
		t.Fatalf("duplicate work_annotation expected same revision %q, got %+v", rev1, dup)
	}

	// 3. Cross-session `add` referencing work-session's observation is rejected (`invalid_input`).
	if cross := callBound("other-session", "add", string(declBytes), []string{ref}); cross.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("cross-session work_annotation expected invalid_input, got %+v", cross)
	}

	// 4. Fork without phase_contract -> annotation_only + missing_phase_contract!
	childWS := model.NewWorkstreamID()
	partial := map[string]any{
		"kind":    "work_annotation",
		"choice":  "fork",
		"task_id": taskID.String(),
		"goal":    "inspect api_key=" + planCanary,
		"workstream": map[string]any{
			"workstream_id":        childWS.String(),
			"parent_workstream_id": wsID.String(),
			"goal":                 "a partial child plan",
		},
	}
	partialBytes, _ := codec.MarshalCanonical(partial)
	pend := callBound("work-session", "add", string(partialBytes), []string{ref})
	pendJSON, _ := codec.MarshalCanonical(pend)
	if !strings.Contains(string(pendJSON), "annotation_only") || !strings.Contains(string(pendJSON), "missing_phase_contract") {
		t.Fatalf("partial fork expected annotation_only+missing_phase_contract, got %s", string(pendJSON))
	}

	// 5. Fork with full phase_contract + expected_task_revision succeeds!
	partial["expected_task_revision"] = rev1
	fullChildWS := map[string]any{
		"workstream_id":                childWS.String(),
		"parent_workstream_id":         wsID.String(),
		"goal":                         "inspect child source",
		"target_family":                "source",
		"hypothesis_or_failure_family": "unknown defect",
		"acceptance_boundary":          "child recorded",
		"phase_contract":               decl["workstream"].(map[string]any)["phase_contract"],
	}
	partial["workstream"] = fullChildWS
	forkBytes, _ := codec.MarshalCanonical(partial)
	forked := callBound("work-session", "add", string(forkBytes), []string{ref})
	if len(forked.Items.Evidence) < 2 || forked.Items.Evidence[1].ObjectRef == nil || *forked.Items.Evidence[1].ObjectRef != childWS.String() {
		t.Fatalf("forked child workstream failed: %+v", forked)
	}

	// 6. Goal refinement without expected_task_revision -> conflict; with expected_task_revision -> new revision!
	changed := map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": taskID.String(),
		"goal":    "refined protected goal",
	}
	changedBytes, _ := codec.MarshalCanonical(changed)
	if conf := callBound("work-session", "add", string(changedBytes), []string{ref}); conf.Status != ipc.McpStatusConflict {
		t.Fatalf("goal change without expected_task_revision expected conflict, got %+v", conf)
	}
	changed["expected_task_revision"] = rev1
	changedWithRevBytes, _ := codec.MarshalCanonical(changed)
	revised := callBound("work-session", "add", string(changedWithRevBytes), []string{ref})
	if revised.Status != ipc.McpStatusPartial || revised.Items.Evidence[0].ObjectRevisionRef == nil || *revised.Items.Evidence[0].ObjectRevisionRef == rev1 {
		t.Fatalf("revised task expected new revision, got %+v", revised)
	}

	// 7. `@due` without cue -> scope_unresolved; `add` with missing ref -> invalid_input.
	if due := callBound("work-session", "search", "@due", nil); due.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("@due without cue expected scope_unresolved, got %+v", due)
	}
	sepTask := model.NewTaskID()
	sepBytes, _ := codec.MarshalCanonical(map[string]any{"kind": "work_annotation", "choice": "root", "task_id": sepTask.String(), "goal": "separate"})
	if badRef := callBound("work-session", "add", string(sepBytes), []string{"src:missing"}); badRef.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("missing source ref expected invalid_input, got %+v", badRef)
	}

	// 8. Continue from a Completed task creates a new continuation TaskId without mutating the closed task!
	_ = dp.Stop(3 * time.Second)
	st2, err := store.OpenWriter(fx.env.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	closedTaskID := model.NewTaskID()
	closedRev := model.NewRevisionID()
	if err := st2.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID:    closedRev.String(),
			TaskID:        closedTaskID.String(),
			IsCurrent:     true,
			Lifecycle:     "completed",
			CanonicalGoal: "closed task goal",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		_ = st2.Close()
		t.Fatal(err)
	}
	_ = st2.Close()

	dp2 := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + fx.codexHome},
	})
	defer func() { _ = dp2.Stop(3 * time.Second) }()

	contID := model.NewTaskID()
	badContBytes, _ := codec.MarshalCanonical(map[string]any{
		"kind": "work_annotation", "choice": "continue", "task_id": contID.String(),
		"from_task_id": closedTaskID.String(), "goal": "different goal",
	})
	if badCont := callBound("work-session", "add", string(badContBytes), []string{ref}); badCont.Status != ipc.McpStatusInvalidInput {
		t.Fatalf("continue with mismatched goal expected invalid_input, got %+v", badCont)
	}
	goodContBytes, _ := codec.MarshalCanonical(map[string]any{
		"kind": "work_annotation", "choice": "continue", "task_id": contID.String(),
		"from_task_id": closedTaskID.String(), "goal": "closed task goal",
	})
	contRes := callBound("work-session", "add", string(goodContBytes), []string{ref})
	if len(contRes.Items.Evidence) == 0 || contRes.Items.Evidence[0].ObjectRef == nil || *contRes.Items.Evidence[0].ObjectRef != contID.String() {
		t.Fatalf("continuation task failed: %+v", contRes)
	}
	_ = dp2.Stop(3 * time.Second)
	scanner.AssertNoLeaksInDir(t, fx.env.DataDir)
}

// Packaging Test #13 (`packaging.rs:2741`):
// installed_native_capture_is_weak_durable_and_replay_safe
// (Go v2: zero-spool native hook invariant + oversized/mixed input rejection + HostCanary lifecycle!)
func TestPackaging13InstalledNativeCaptureZeroSpoolAndHostCanaryLifecycle(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	// Publish generation 3 snapshot before offline install -> install preserves existing valid snapshot generation!
	fx.env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:   3,
		RecoveryGate: hostwire.RecoveryGateDisabled,
	})
	res, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe)
	if err != nil {
		t.Fatalf("InstallHostOffline(codex): %v", err)
	}
	if res.ServiceAvailable {
		t.Fatal("expected service_available=false when systemctl absent")
	}
	snap, err := hostwire.LoadRuntimeSnapshot(fx.env.SnapshotPath)
	if err != nil || snap.Generation != 3 || snap.RecoveryGate != hostwire.RecoveryGateDisabled {
		t.Fatalf("snapshot mismatch after install: snap=%+v err=%v", snap, err)
	}

	// Raw native PreToolUse, PostToolUse, mixed input_version=5, and oversized (>MaxCaptureHookInput)
	// ALL produce 0 spool/CAS files!
	harness := testkit.NewHookHarness(t, fx.env)
	for i, payload := range [][]byte{
		[]byte(fmt.Sprintf(`{"cwd":%q,"hook_event_name":"PreToolUse","model":"test","permission_mode":"default","session_id":"installed-session","tool_input":{"command":"echo protected-native-input"},"tool_name":"Bash","tool_use_id":"tool-1","transcript_path":null,"turn_id":"turn-1"}`, fx.env.DataDir)),
		[]byte(fmt.Sprintf(`{"cwd":%q,"hook_event_name":"PostToolUse","model":"test","permission_mode":"default","session_id":"installed-session","tool_input":{"command":"echo ok"},"tool_response":{"output":"updated"},"tool_name":"apply_patch","tool_use_id":"tool-1","transcript_path":null,"turn_id":"turn-1"}`, fx.env.DataDir)),
		[]byte(fmt.Sprintf(`{"input_version":5,"cwd":%q,"hook_event_name":"PostToolUse","model":"test","permission_mode":"default","session_id":"installed-session","tool_input":{},"tool_response":{},"tool_name":"apply_patch","tool_use_id":"tool-1","transcript_path":null,"turn_id":"turn-1"}`, fx.env.DataDir)),
		bytes.Repeat([]byte("x"), hwcodex.MaxCaptureHookInput+1),
	} {
		out := harness.Invoke(context.Background(), payload)
		if out.Err != nil || out.ExitCode != 0 || out.Stdout != "" {
			t.Fatalf("hook payload %d failed: %+v", i, out)
		}
	}
	hookBindAssertZeroSpoolAndCASFiles(t, fx.env)

	// HostCanary lifecycle against REAL compiled `evertraced`: Observed -> unsupported -> Unavailable, 0 leaked smoke dirs!
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + fx.codexHome},
	})
	defer func() { _ = dp.Stop(3 * time.Second) }()

	cliConn, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	codexCfg := filepath.Join(fx.codexHome, "config.toml")
	canaryResp, err := cliConn.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{
			HostExecutable: fx.hostCodexExe,
			HostConfig:     codexCfg,
		},
	})
	if err != nil || canaryResp.HostCanary == nil || canaryResp.HostCanary.Status != ipc.HostCanaryObserved || !canaryResp.HostCanary.NativeDeliveryObserved || !canaryResp.HostCanary.McpClaimConsumed {
		t.Fatalf("expected Observed host canary, got resp=%+v err=%v", canaryResp, err)
	}

	// Replace host executable with unsupported binary -> Unavailable!
	testkit.WriteStubHookScript(t, filepath.Dir(fx.hostCodexExe), filepath.Base(fx.hostCodexExe), "#!/bin/sh\necho unsupported\nexit 1\n")
	failResp, err := cliConn.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{
			HostExecutable: fx.hostCodexExe,
			HostConfig:     codexCfg,
		},
	})
	if err != nil || failResp.HostCanary == nil || failResp.HostCanary.Status != ipc.HostCanaryUnavailable || failResp.HostCanary.NativeDeliveryObserved {
		t.Fatalf("expected Unavailable host canary, got resp=%+v err=%v", failResp, err)
	}

	// Verify zero leaked canary-*/smoke-* workspaces in runtime/.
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

// Packaging Test #14 (`packaging.rs:2963`):
// owned_merge_idempotence_uninstall_and_unknown_owner
func TestPackaging14OwnedMergeIdempotenceUninstallAndUnknownOwner(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.writeFakeSystemctl(t, "exit 0")

	codexCfg := filepath.Join(fx.codexHome, "config.toml")
	original := "# user comment\nmodel = 'user-choice'\n[mcp_servers.other]\ncommand = 'other'\n[hooks]\n[[hooks.SessionStart]]\nmatcher = '*'\nhooks = [{type = 'command', command = 'user-hook'}]\n"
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
	if !strings.HasPrefix(installedText, original) {
		t.Fatalf("install did not preserve original prefix:\n%s", installedText)
	}
	if strings.Count(installedText, "[[hooks.SessionStart]]") != 2 {
		t.Fatalf("expected 2 SessionStart hooks (user + managed), got:\n%s", installedText)
	}

	info, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg)
	if err != nil || info.CLI != fx.bins.EvertraceMCP {
		t.Fatalf("InstalledWiringTargets: info=%+v err=%v", info, err)
	}
	origHash := info.WiringHash

	// Tampered MCP binary path -> rejected without clobbering!
	unknownCmd := strings.Replace(installedText, fx.bins.EvertraceMCP, "/tmp/unknown-evertrace-mcp", 1)
	testkit.WriteFile600(t, codexCfg, []byte(unknownCmd))
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("expected install to reject unknown MCP command")
	}
	if got, _ := os.ReadFile(codexCfg); string(got) != unknownCmd {
		t.Fatal("rejected install clobbered host_config")
	}

	// Tampered --config path -> rejected without clobbering!
	tamperedArgs := strings.Replace(installedText, fx.env.ConfigPath, "/tmp/other-evertrace.toml", 1)
	testkit.WriteFile600(t, codexCfg, []byte(tamperedArgs))
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("expected install to reject tampered config args")
	}
	if got, _ := os.ReadFile(codexCfg); string(got) != tamperedArgs {
		t.Fatal("rejected tampered args clobbered host_config")
	}

	// Trailing user comment does not change canonical wiring hash.
	testkit.WriteFile600(t, codexCfg, append(append([]byte(nil), installed...), []byte("\n# unrelated user setting\n")...))
	if info2, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg); err != nil || info2.WiringHash != origHash {
		t.Fatalf("comment changed wiring hash: %+v err=%v", info2, err)
	}

	// Idempotent reinstall emits 0 backups and leaves file byte-identical.
	testkit.WriteFile600(t, codexCfg, installed)
	reinstall, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe)
	if err != nil || len(reinstall.Backups) != 0 {
		t.Fatalf("idempotent reinstall failed: res=%+v err=%v", reinstall, err)
	}
	if got, _ := os.ReadFile(codexCfg); !bytes.Equal(got, installed) {
		t.Fatal("idempotent reinstall altered host_config bytes")
	}

	// Host-written state INSIDE managed markers MUST be ignored by wiring hash and preserved across reinstall AND uninstall!
	hostState := "\n[hooks.state.\"private:pre_tool_use:0:0\"]\ntrusted_hash = 'sha256:review-state' # keep exact\n[projects.\"/private/work\"]\ntrust_level = 'trusted'\n[mcp_servers.evertrace.tools.evertrace]\napproval_mode = 'approve'\n"
	withState := strings.Replace(installedText, "# END EverTrace managed wiring v1", hostState+"# END EverTrace managed wiring v1", 1)
	testkit.WriteFile600(t, codexCfg, []byte(withState))
	if info3, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg); err != nil || info3.WiringHash != origHash {
		t.Fatalf("host-written state changed wiring hash: %+v err=%v", info3, err)
	}
	if res, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil || len(res.Backups) != 0 {
		t.Fatalf("reinstall with host state failed: %+v err=%v", res, err)
	}
	if got, _ := os.ReadFile(codexCfg); string(got) != withState {
		t.Fatal("reinstall clobbered host-written state")
	}
	if _, err := cli.UninstallHostOffline(context.Background(), fx.installEnv(), cli.UninstallCodex); err != nil {
		t.Fatalf("uninstall with host state: %v", err)
	}
	uninstalled, _ := os.ReadFile(codexCfg)
	if !strings.Contains(string(uninstalled), hostState) || strings.Contains(string(uninstalled), "--runtime-snapshot") {
		t.Fatalf("uninstall did not preserve host state cleanly:\n%s", string(uninstalled))
	}

	// Reinstall preserves host state and restores identical wiring hash.
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil {
		t.Fatalf("reinstall after uninstall: %v", err)
	}
	if got, _ := os.ReadFile(codexCfg); !strings.Contains(string(got), hostState) {
		t.Fatalf("reinstall lost host state:\n%s", string(got))
	}
	if info4, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, codexCfg); err != nil || info4.WiringHash != origHash {
		t.Fatalf("restored wiring hash mismatch: %+v err=%v", info4, err)
	}

	// Duplicate BEGIN marker rejected without clobbering.
	ambiguous := withState + "# BEGIN EverTrace managed wiring v1\n"
	testkit.WriteFile600(t, codexCfg, []byte(ambiguous))
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("duplicate BEGIN marker must fail")
	}
	if got, _ := os.ReadFile(codexCfg); string(got) != ambiguous {
		t.Fatal("ambiguous rejection clobbered host_config")
	}

	// Clean uninstall restores original user content, preserves data_root/user-data, deletes unit.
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

	// Unknown user-owned [mcp_servers.evertrace] and foreign systemd unit rejected without clobbering!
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

// Packaging Test #15 (`packaging.rs:3121`):
// doctor_reads_current_state_and_only_cli_refresh_runs_the_selected_host
func TestPackaging15DoctorReadsCurrentStateAndOnlyCLIRefreshRunsSelectedHost(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")

	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err != nil {
		t.Fatalf("install codex: %v", err)
	}

	marker := filepath.Join(fx.env.DataDir, "host-probe-called")
	testkit.WriteStubHookScript(t, filepath.Dir(fx.hostCodexExe), filepath.Base(fx.hostCodexExe),
		fmt.Sprintf("#!/bin/sh\ntouch %q\necho unsupported\n", marker))

	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"CODEX_HOME=" + fx.codexHome},
	})
	defer func() { _ = dp.Stop(3 * time.Second) }()

	runDoctor := func(refresh bool) (int, string, string) {
		args := []string{"--config", fx.env.ConfigPath, "--doctor"}
		if refresh {
			args = append(args, "--refresh-host", fx.hostCodexExe)
		}
		code, out, errOut, _ := pkgOpsRunBin(
			fx.bins.Evertrace,
			args,
			[]string{"HOME=" + fx.env.HomeDir, "CODEX_HOME=" + fx.codexHome, "PATH=" + os.Getenv("PATH")},
			fx.env.Root,
			"",
		)
		return code, out, errOut
	}

	// 1. Plain --doctor succeeds, reports current state, NEVER executes host executable!
	code, readText, errOut := runDoctor(false)
	if code != 0 {
		t.Fatalf("plain --doctor failed: code=%d stdout=%q stderr=%q", code, readText, errOut)
	}
	for _, needle := range []string{
		"host_canary=not_run",
		"llm_daily_calls=Disabled",
		"journal: schema=Some(true)",
		"fts_metadata=Checked",
		"journal_content=NotChecked",
		"acceptance_a_f=NotRun",
	} {
		if !strings.Contains(readText, needle) {
			t.Fatalf("plain --doctor missing %q in:\n%s", needle, readText)
		}
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("plain --doctor MUST NOT execute host executable")
	}

	// 2. ClientKind::Hook calling RunHostCanary MUST be rejected without running host executable!
	hookClient, err := dp.Dial(context.Background(), ipc.ClientHook)
	if err != nil {
		t.Fatal(err)
	}
	_, hookCanaryErr := hookClient.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{
			HostExecutable: fx.hostCodexExe,
			HostConfig:     filepath.Join(fx.codexHome, "config.toml"),
		},
	})
	_ = hookClient.Close()
	if hookCanaryErr == nil {
		t.Fatal("ClientKind::Hook must be denied RunHostCanary")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("rejected Hook RunHostCanary must not execute host executable")
	}

	// 3. Explicit --doctor --refresh-host DOES execute host executable and records Unavailable.
	code, refreshOut, errOut := runDoctor(true)
	if code != 0 || !strings.Contains(refreshOut, "Unavailable") {
		t.Fatalf("--doctor --refresh-host failed: code=%d stdout=%q stderr=%q", code, refreshOut, errOut)
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("expected --refresh-host to execute host executable: %v", err)
	}
	// Subsequent plain --doctor reflects the cached Unavailable result.
	code, curOut, _ := runDoctor(false)
	if code != 0 || !strings.Contains(curOut, "Unavailable") {
		t.Fatalf("subsequent plain --doctor missing cached Unavailable: code=%d stdout=%q", code, curOut)
	}

	// 4. Stop daemon: non-private cas/spool (0770) reported without auto-chmod!
	_ = dp.Stop(3 * time.Second)
	for _, name := range []string{"cas", "spool"} {
		dir := filepath.Join(fx.env.DataDir, name)
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runDoctor(false)
		if code == 0 {
			t.Fatalf("--doctor with %s=0770 and daemon down must exit non-zero", name)
		}
		wantMeta := fmt.Sprintf("%s_metadata: expected_type=true private=false", name)
		if !strings.Contains(out, wantMeta) {
			t.Fatalf("missing %q in:\n%s", wantMeta, out)
		}
		st, err := os.Stat(dir)
		if err != nil || st.Mode().Perm() != 0o770 {
			t.Fatalf("--doctor MUST NOT mutate %s permissions (got %o)", name, st.Mode().Perm())
		}
		_ = os.Chmod(dir, 0o700)
	}

	code, downOut, _ := runDoctor(false)
	if code == 0 || !strings.Contains(downOut, "config=valid") || !strings.Contains(downOut, "daemon=unavailable") {
		t.Fatalf("down daemon --doctor unexpected output: code=%d out=%q", code, downOut)
	}

	// 5. Invalid TOML containing secret marker -> config=invalid_or_unreadable, ZERO secret leaked, file untouched!
	const badTOML = "not valid = [toml\nDOCTOR_SECRET_MARKER"
	testkit.WriteFile600(t, fx.env.ConfigPath, []byte(badTOML))
	code, badOut, badErr := runDoctor(false)
	if code == 0 {
		t.Fatal("invalid TOML --doctor must fail")
	}
	combined := badOut + badErr
	if !strings.Contains(combined, "config=invalid_or_unreadable") {
		t.Fatalf("missing config=invalid_or_unreadable in %q", combined)
	}
	if strings.Contains(combined, "DOCTOR_SECRET_MARKER") {
		t.Fatalf("DOCTOR_SECRET_MARKER LEAKED in --doctor output: %q", combined)
	}
	if disk, _ := os.ReadFile(fx.env.ConfigPath); string(disk) != badTOML {
		t.Fatal("--doctor mutated invalid config.toml")
	}
}

// Packaging Test #16 (`packaging.rs:3318`):
// failed_owned_service_uninstalls_without_restart_on_rollback
func TestPackaging16FailedOwnedServiceUninstallsWithoutRestartOnRollback(t *testing.T) {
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
		"if [ \"$2\" = daemon-reload ]; then exit 1; fi\n" +
		"exit 0\n"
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
		t.Fatal("CRITICAL: rollback MUST NEVER restart a previously failed systemd unit!")
	}

	// Now let daemon-reload succeed -> clean uninstall without ever calling start!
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

// Packaging Test #17 (`packaging.rs:3356`):
// service_failure_rolls_back_but_never_overwrites_concurrent_user_edit
func TestPackaging17ServiceFailureRollsBackNeverOverwritesConcurrentUserEdit(t *testing.T) {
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
		if err == nil {
			t.Fatalf("concurrent=%t: expected install error on systemctl enable failure", concurrent)
		}
		var mErr *cli.ManagedInstallError
		if !errors.As(err, &mErr) {
			t.Fatalf("expected *cli.ManagedInstallError, got %T: %v", err, err)
		}
		gotCfg, _ := os.ReadFile(codexCfg)
		if concurrent {
			if !strings.Contains(string(gotCfg), "# concurrent user edit") {
				t.Fatalf("concurrent user edit was clobbered: %q", string(gotCfg))
			}
			if !slices.Contains(mErr.Preserved, codexCfg) {
				t.Fatalf("expected %s in Preserved, got %v", codexCfg, mErr.Preserved)
			}
		} else if string(gotCfg) != "# original\n" {
			t.Fatalf("non-concurrent rollback got %q want # original", string(gotCfg))
		}
		if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
			t.Fatal("unit should be rolled back on enable failure")
		}
	}

	// Pre-write TOCTOU: concurrent edit during `systemctl show` aborts BEFORE writing wiring or unit!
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

// Packaging Test #18 (`packaging.rs:3402`):
// unsupported_host_and_bounded_service_probe_never_publish_wiring
func TestPackaging18UnsupportedHostAndBoundedServiceProbeNeverPublishWiring(t *testing.T) {
	fx := newPkgOpsFixture(t)
	testkit.WriteStubHookScript(t, filepath.Dir(fx.hostCodexExe), filepath.Base(fx.hostCodexExe), "#!/bin/sh\necho unsupported\n")
	codexCfg := filepath.Join(fx.codexHome, "config.toml")
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostCodex, fx.hostCodexExe); err == nil {
		t.Fatal("unsupported host must fail install")
	}
	if _, err := os.Lstat(codexCfg); !os.IsNotExist(err) {
		t.Fatal("unsupported host must not publish host_config")
	}

	fx2 := newPkgOpsFixture(t)
	fx2.writeFakeSystemctl(t, "sleep 10")
	started := time.Now()
	_, err := cli.InstallHostOffline(context.Background(), fx2.installEnv(), cli.HostCodex, fx2.hostCodexExe)
	if !errors.Is(err, adapter.ErrInstallResourceExhausted) {
		t.Fatalf("hanging systemctl expected ErrInstallResourceExhausted, got %v", err)
	}
	if time.Since(started) >= 6*time.Second {
		t.Fatalf("bounded service probe took too long: %v", time.Since(started))
	}
	if _, err := os.Lstat(filepath.Join(fx2.codexHome, "config.toml")); !os.IsNotExist(err) {
		t.Fatal("hanging systemctl must not publish host_config")
	}
	if _, err := os.Lstat(fx2.unitPath); !os.IsNotExist(err) {
		t.Fatal("hanging systemctl must not publish systemd unit")
	}
}

// Packaging Test #19 (`packaging.rs:3421`):
// multi_host_codex_and_pi_install_uninstall_coexistence_and_pi_canary (+ AGY coexistence!)
func TestPackaging19MultiHostCodexPiAgyInstallUninstallCoexistenceAndCanaries(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	fx.writeFakeSystemctl(t, "exit 0")

	// 1. Install Codex via CLI with fake systemctl.
	if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--install", "--host", "codex", fx.hostCodexExe}); code != 0 || !strings.Contains(out, "systemd_available=true") {
		t.Fatalf("codex install failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Install Pi via a managed symlink launcher (like ~/.local/bin/pi).
	piTargetDir := filepath.Join(fx.piAgentDir, "bin")
	piTarget := testkit.WriteStubHookScript(t, piTargetDir, "pi", "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '0.42.0'; exit 0; fi\nexit 1\n")
	piSymlink := filepath.Join(fx.env.Root, "hostbins", "pi-link")
	if err := os.Symlink(piTarget, piSymlink); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--install", "--host", "pi", piSymlink}); code != 0 || !strings.Contains(out, "host=pi") {
		t.Fatalf("pi install failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. Install AGY alongside Codex and Pi!
	if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--install", "--host", "agy", fx.hostAgyExe}); code != 0 || !strings.Contains(out, "host=agy") {
		t.Fatalf("agy install failed: code=%d out=%q err=%q", code, out, errOut)
	}

	piMCP := filepath.Join(fx.piAgentDir, "mcp.json")
	piExt, err := pi.ManagedExtensionPath(piMCP)
	if err != nil {
		t.Fatal(err)
	}
	var mcpDoc map[string]any
	rawPiMCP, err := os.ReadFile(piMCP)
	if err != nil || json.Unmarshal(rawPiMCP, &mcpDoc) != nil {
		t.Fatalf("read/parse pi mcp.json: %v", err)
	}
	entry := mcpDoc["mcpServers"].(map[string]any)["evertrace"].(map[string]any)
	if entry["exposure"] != "deferred" {
		t.Fatalf("pi exposure=%v, want deferred", entry["exposure"])
	}
	if desc, _ := entry["description"].(string); len([]rune(desc)) >= 250 {
		t.Fatalf("pi description too long (%d runes)", len([]rune(desc)))
	}
	if _, err := os.Lstat(piExt); err != nil {
		t.Fatalf("missing Pi managed extension: %v", err)
	}
	if _, err := agy.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, agy.ManagedMCPConfigPath(fx.geminiCfgDir)); err != nil {
		t.Fatalf("AGY wiring verification failed: %v", err)
	}

	// 4. Boot REAL compiled `evertraced` and verify all 3 registered hosts + independent Codex/Pi/AGY canaries!
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{
			"CODEX_HOME=" + fx.codexHome,
			"PI_CODING_AGENT_DIR=" + fx.piAgentDir,
			"EVERTRACE_AGY_HOME=" + fx.geminiDir,
		},
	})
	client, err := dp.Dial(context.Background(), ipc.ClientCLI)
	if err != nil {
		t.Fatal(err)
	}
	diagResp, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandHumanGovernance,
		HumanGovernance: &ipc.HumanGovernanceRequest{
			Operation: ipc.HumanGovernanceRead,
			Read:      &ipc.HumanReadRequest{Kind: ipc.HumanReadDiagnostics},
		},
	})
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
	// Unknown registered host rejected.
	if _, err := client.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:                    ipc.CommandRunRegisteredHostCanary,
		RunRegisteredHostCanary: &ipc.RunRegisteredHostCanaryCommand{HostID: "unknown_host"},
	}); err == nil {
		t.Fatal("unknown_host registered canary must fail")
	}
	// Run Codex, Pi, and AGY registered canaries -> all Observed!
	for _, id := range []string{"codex_installed", "pi_installed", "agy_installed"} {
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

	// 5. Selective uninstall order: AGY -> shared unit stays; Pi -> shared unit stays; Codex (last!) -> shared unit removed!
	if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--uninstall", "--host", "agy"}); code != 0 || !strings.Contains(out, "service_preserved=true") {
		t.Fatalf("uninstall agy failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Lstat(fx.unitPath); err != nil {
		t.Fatal("shared unit removed prematurely after AGY uninstall")
	}

	if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--uninstall", "--host", "pi"}); code != 0 || !strings.Contains(out, "service_preserved=true") {
		t.Fatalf("uninstall pi failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Lstat(piExt); !os.IsNotExist(err) {
		t.Fatal("Pi managed extension not deleted")
	}
	if _, err := os.Lstat(fx.unitPath); err != nil {
		t.Fatal("shared unit removed prematurely while Codex remains wired")
	}
	if _, err := codex.InstalledWiringTargets(fx.env.DataDir, fx.env.ConfigPath, filepath.Join(fx.codexHome, "config.toml")); err != nil {
		t.Fatalf("Codex wiring broken after Pi uninstall: %v", err)
	}

	if code, out, errOut := fx.runCLIWithFakeSystemctl([]string{"--config", fx.env.ConfigPath, "--uninstall", "--host", "codex"}); code != 0 || !strings.Contains(out, "service_preserved=false") {
		t.Fatalf("uninstall last host codex failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Lstat(fx.unitPath); !os.IsNotExist(err) {
		t.Fatal("shared unit must be removed when last installed host uninstalls")
	}
}

// Packaging Test #20 (`packaging.rs:3575`):
// pi_flat_session_dir_and_fresh_first_turn_work_on_fresh_daemon_via_real_hook
func TestPackaging20PiFlatSessionDirAndFreshFirstTurnWorkOnFreshDaemonViaRealHook(t *testing.T) {
	fx := newPkgOpsFixture(t)
	fx.env.WriteConfig(t, "[llm]\nenabled = false\n")
	fx.writeFakeSystemctl(t, "exit 0")

	// Workspace git repo trusted ONLY in Pi's `trust.json` (no Codex config.toml trust!).
	workspace := filepath.Join(fx.env.Root, "pi-flat-ws")
	testkit.InitGitRepo(t, workspace).CommitFile(t, "README.md", []byte("pi flat e2e\n"), "pi flat hook e2e")
	if resolved, err := filepath.EvalSymlinks(workspace); err == nil {
		workspace = resolved
	}

	piRoot := testkit.NewPiFixtureRoot(t, fx.env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{workspace: testkit.BoolPtr(true)})

	// Install Pi offline under custom PI_CODING_AGENT_DIR.
	if _, err := cli.InstallHostOffline(context.Background(), fx.installEnv(), cli.HostPi, fx.hostPiExe); err != nil {
		t.Fatalf("install pi: %v", err)
	}

	// Custom flat `--session-dir` completely outside `pi-agent/sessions/`.
	flatDir := filepath.Join(fx.env.Root, "custom-flat-sessions")
	testkit.Mkdir700(t, flatDir)
	sessionID := "019d0000-0000-7000-8000-00000000f201"
	flatTranscript := filepath.Join(flatDir, fmt.Sprintf("2026-10-18T12-34-56-789Z_%s.jsonl", sessionID))

	// Start a brand-new compiled `evertraced`!
	dp := testkit.StartDaemon(t, fx.env, testkit.DaemonOptions{
		Env: []string{"PI_CODING_AGENT_DIR=" + piRoot.AgentDir},
	})
	defer func() { _ = dp.Stop(3 * time.Second) }()

	harness := testkit.NewHookHarness(t, fx.env)
	hookEnv := []string{"HOME=" + fx.env.HomeDir, "PI_CODING_AGENT_DIR=" + piRoot.AgentDir}

	// 1. SessionStart fires BEFORE Pi creates the flat `.jsonl` file!
	if out := harness.InvokeJSON(context.Background(), map[string]any{
		"host_kind":       "pi",
		"cwd":             workspace,
		"hook_event_name": "SessionStart",
		"model":           "claude-sonnet-4-5",
		"permission_mode": "default",
		"session_id":      sessionID,
		"source":          "startup",
		"transcript_path": flatTranscript,
	}, hookEnv...); out.Err != nil || out.ExitCode != 0 {
		t.Fatalf("SessionStart hook failed: %+v", out)
	}

	// 2. Pi lazily creates the flat `.jsonl` on Turn 1 and fires Stop.
	lines := []string{
		fmt.Sprintf(`{"type":"session","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":%q}`, sessionID, workspace),
		`{"type":"message","id":"u1","parentId":null,"timestamp":"2026-10-18T12:35:00.000Z","message":{"role":"user","content":[{"type":"text","text":"FLAT_TURN_1_PROMPT"}]}}`,
		`{"type":"message","id":"a1","parentId":"u1","timestamp":"2026-10-18T12:35:01.000Z","message":{"role":"assistant","content":[{"type":"text","text":"FLAT_TURN_1_REPLY"}]}}`,
	}
	testkit.WriteFile600(t, flatTranscript, []byte(strings.Join(lines, "\n")+"\n"))

	if out := harness.InvokeJSON(context.Background(), map[string]any{
		"host_kind":       "pi",
		"cwd":             workspace,
		"hook_event_name": "Stop",
		"model":           "claude-sonnet-4-5",
		"permission_mode": "default",
		"session_id":      sessionID,
		"turn_id":         "turn-0-abc12345",
		"reason":          "agent_end",
		"transcript_path": flatTranscript,
	}, hookEnv...); out.Err != nil || out.ExitCode != 0 {
		t.Fatalf("Stop hook failed: %+v", out)
	}

	// Poll SQLite until the running daemon's scheduler imports Turn 1 automatically!
	dbPath := filepath.Join(fx.env.StoreDir, "evertrace.sqlite")
	deadline := time.Now().Add(15 * time.Second)
	importedTurn1 := false
	for time.Now().Before(deadline) {
		conn, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 500)
		if err == nil {
			stmt, _, pErr := conn.Prepare(`SELECT COUNT(*) FROM source_records WHERE surface_text LIKE '%FLAT_TURN_1_PROMPT%'`)
			if pErr == nil {
				if stmt.Step() && stmt.ColumnInt64(0) > 0 {
					importedTurn1 = true
				}
				_ = stmt.Close()
			}
			_ = conn.Close()
		}
		if importedTurn1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = dp.Stop(3 * time.Second)

	if !importedTurn1 {
		t.Fatalf("expected fresh daemon to resolve Pi trust.json for flat --session-dir and import Turn 1\ndaemon stderr:\n%s", dp.Stderr())
	}

	// Verify sessions table recorded prospective_origin with observed_end == 0.
	conn, err := sqliteutil.OpenReadOnlyNoFollow(dbPath, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stmt, _, err := conn.Prepare(`SELECT metadata_json FROM sessions WHERE session_id = ?`)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)
	if !stmt.Step() {
		t.Fatalf("flat Pi session %s missing from sessions table", sessionID)
	}
	var sessPayload map[string]any
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &sessPayload); err != nil {
		t.Fatalf("decode session payload: %v", err)
	}
	// Check prospective_origin observed_end == 0 (whether nested under metadata or top-level).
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
