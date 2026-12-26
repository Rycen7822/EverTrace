//go:build linux

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
)

func TestParseArgsAllModesAndStrictRejections(t *testing.T) {
	jobID, repoID, wtID, invID := model.NewJobID(), model.NewRepositoryID(), model.NewWorktreeID(), model.NewJobID()
	hostPtr := func(h HostTarget) *HostTarget { return &h }

	validCases := []struct {
		name string
		argv []string
		want Args
	}{
		{"no_args_help", nil, Args{Mode: ModeHelp}},
		{"help_with_config", []string{"--config", "/missing/config.toml", "--help"}, Args{ConfigPath: "/missing/config.toml", Mode: ModeHelp}},
		{"version", []string{"--version"}, Args{Mode: ModeVersion}},
		{"daemon_default", []string{"--daemon"}, Args{Mode: ModeDaemon}},
		{
			"daemon_maint",
			[]string{"--config", "/etc/et.toml", "--daemon", "--maintenance"},
			Args{ConfigPath: "/etc/et.toml", Mode: ModeDaemon, Maintenance: true},
		},
		{"config_check", []string{"--config-check"}, Args{Mode: ModeConfigCheck}},
		{"config_show", []string{"--config-show"}, Args{Mode: ModeConfigShowEffective}},
		{"config_show_eff", []string{"--config-show-effective"}, Args{Mode: ModeConfigShowEffective}},
		{"config_reload", []string{"--config-reload"}, Args{Mode: ModeConfigReload}},
		{"config_reload_sock", []string{"--config-reload", "--socket", "/tmp/et.sock"}, Args{Mode: ModeConfigReload, SocketPath: "/tmp/et.sock"}},
		{"doctor", []string{"--doctor"}, Args{Mode: ModeDoctor}},
		{"compact", []string{"--compact"}, Args{Mode: ModeCompact}},
		{"install_auto", []string{"--install", "/bin/codex"}, Args{Mode: ModeInstall, InstallExecutable: "/bin/codex"}},
		{
			"install_host_first",
			[]string{"--install", "--host", "pi", "/bin/pi"},
			Args{Mode: ModeInstall, InstallHost: hostPtr(HostPi), InstallExecutable: "/bin/pi"},
		},
		{
			"install_exe_first",
			[]string{"--install", "/bin/agy", "--host", "agy"},
			Args{Mode: ModeInstall, InstallHost: hostPtr(HostAgy), InstallExecutable: "/bin/agy"},
		},
		{"uninstall_default", []string{"--uninstall"}, Args{Mode: ModeUninstall, UninstallHost: UninstallCodex}},
		{"uninstall_all", []string{"--uninstall", "--host", "all"}, Args{Mode: ModeUninstall, UninstallHost: UninstallAll}},
		{"export_multi", []string{"--export", "atom:1", "proc:2"}, Args{Mode: ModeExport, ExportRefs: []string{"atom:1", "proc:2"}}},
		{"backup_create", []string{"--backup", "create"}, Args{Mode: ModeBackupCreate}},
		{"backup_verify", []string{"--backup", "verify", string(jobID)}, Args{Mode: ModeBackupVerify, BackupJobID: jobID}},
		{"restore", []string{"--restore", "/tmp/backup-1"}, Args{Mode: ModeRestore, RestoreBackupPath: "/tmp/backup-1"}},
		{"mcp_plain", []string{"--mcp"}, Args{Mode: ModeMCP}},
		{"mcp_locator", []string{"--mcp", "--host-executable", "/usr/bin/codex", "--host-config", "/home/u/.codex/config.toml"}, Args{Mode: ModeMCP}},
		{"web_default", []string{"--web"}, Args{Mode: ModeWeb, WebPort: 18473}},
		{"web_zero", []string{"--web", "--port", "0"}, Args{Mode: ModeWeb, WebPort: 0}},
		{"web_custom", []string{"--web", "--port", "4173"}, Args{Mode: ModeWeb, WebPort: 4173}},
		{
			"admin_sess_queue",
			[]string{"--admin", "session", "queue", "sess_01-AB"},
			Args{Mode: ModeAdminSession, AdminSessionAction: AdminSessionQueue, AdminSessionID: "sess_01-AB"},
		},
		{
			"admin_sess_revoke",
			[]string{"--admin", "session", "revoke", "sess_02"},
			Args{Mode: ModeAdminSession, AdminSessionAction: AdminSessionRevoke, AdminSessionID: "sess_02"},
		},
		{
			"admin_repo_disable",
			[]string{"--admin", "repository", "disable", string(repoID), "4"},
			Args{Mode: ModeAdminRepository, AdminRepoAction: ipc.RepositoryAccessDisable, AdminRepoID: repoID, AdminRepoExpected: 4},
		},
		{
			"admin_repo_enable",
			[]string{"--admin", "repository", "enable", string(repoID), "2", string(wtID)},
			Args{
				Mode: ModeAdminRepository, AdminRepoAction: ipc.RepositoryAccessEnable,
				AdminRepoID: repoID, AdminRepoExpected: 2, AdminRepoWorktreeID: &wtID,
			},
		},
		{
			"admin_repo_rescan",
			[]string{"--admin", "repository", "rescan", string(repoID), "7", string(wtID), string(invID)},
			Args{
				Mode: ModeAdminRepository, AdminRepoAction: ipc.RepositoryAccessRescan,
				AdminRepoID: repoID, AdminRepoExpected: 7, AdminRepoWorktreeID: &wtID, AdminRepoInventory: &invID,
			},
		},
		{"deep_dream_all", []string{"--deep-dream"}, Args{Mode: ModeDeepDream}},
		{"deep_dream_repo", []string{"--deep-dream", "--repo", string(repoID)}, Args{Mode: ModeDeepDream, DeepDreamRepoID: &repoID}},
	}
	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			got, err := ParseArgs(tc.argv)
			if err != nil || !reflect.DeepEqual(*got, tc.want) {
				t.Fatalf("ParseArgs(%q) = %+v, err=%v; want %+v", tc.argv, got, err, tc.want)
			}
		})
	}

	tooManyRefs := append([]string{"--export"}, make([]string, 65)...)
	for i := 1; i < len(tooManyRefs); i++ {
		tooManyRefs[i] = "ref"
	}
	invalidCases := []struct {
		name string
		argv []string
	}{
		{"bare_search", []string{"search", "foo"}},
		{"bare_get", []string{"get", "atom:1"}},
		{"retired_tui_flag", []string{"--tui"}},
		{"retired_tui_bare", []string{"tui"}},
		{"retired_upgrade", []string{"--upgrade"}},
		{"retired_upgrade_check", []string{"--upgrade", "--check", "/pkg"}},
		{"retired_upgrade_live", []string{"--upgrade", "--live-host", "/host"}},
		{"config_only", []string{"--config", "/a.toml"}},
		{"config_missing", []string{"--config"}},
		{"config_flag_path", []string{"--config", "--help"}},
		{"config_after_mode", []string{"--config-check", "--config", "/a.toml"}},
		{"two_modes", []string{"--help", "--version"}},
		{"help_extra", []string{"--help", "extra"}},
		{"version_extra", []string{"--version", "extra"}},
		{"daemon_unknown", []string{"--daemon", "--browse-only"}},
		{"daemon_extra", []string{"--daemon", "--maintenance", "extra"}},
		{"show_bare", []string{"show", "--effective"}},
		{"config_show_extra", []string{"--config-show", "extra"}},
		{"config_show_eff_extra", []string{"--config-show-effective", "extra"}},
		{"reload_rel_sock", []string{"--config-reload", "--socket", "rel/sock"}},
		{"reload_missing_sock", []string{"--config-reload", "--socket"}},
		{"reload_unknown", []string{"--config-reload", "--bad"}},
		{"doctor_refresh_retired", []string{"--doctor", "--refresh-host", "--host", "agy"}},
		{"doctor_host_extra", []string{"--doctor", "--host", "pi"}},
		{"compact_extra", []string{"--compact", "extra"}},
		{"install_no_exe", []string{"--install"}},
		{"install_host_no_exe", []string{"--install", "--host", "pi"}},
		{"install_host_all", []string{"--install", "--host", "all", "/bin/pi"}},
		{"install_unknown_flag", []string{"--install", "/bin/pi", "--unknown"}},
		{"install_dup_host", []string{"--install", "--host", "pi", "--host", "codex", "/bin/pi"}},
		{"install_retired_canary", []string{"--install", "/bin/pi", "--live-canary"}},
		{"install_two_exes", []string{"--install", "/bin/pi", "/bin/other"}},
		{"uninstall_bad_host", []string{"--uninstall", "--host", "other"}},
		{"uninstall_extra", []string{"--uninstall", "--host", "pi", "extra"}},
		{"backup_empty", []string{"--backup"}},
		{"backup_create_extra", []string{"--backup", "create", "extra"}},
		{"backup_verify_missing", []string{"--backup", "verify"}},
		{"backup_verify_bad_id", []string{"--backup", "verify", "not-a-uuid"}},
		{"backup_verify_extra", []string{"--backup", "verify", string(jobID), "extra"}},
		{"restore_missing", []string{"--restore"}},
		{"restore_flag_path", []string{"--restore", "--force"}},
		{"restore_extra", []string{"--restore", "/a", "/b"}},
		{"export_empty", []string{"--export"}},
		{"export_flag_ref", []string{"--export", "--flag"}},
		{"export_too_many", tooManyRefs},
		{"export_bad_utf8", []string{"--export", string([]byte{0xff})}},
		{"mcp_partial", []string{"--mcp", "--host-executable", "/bin/codex"}},
		{"mcp_rel_exe", []string{"--mcp", "--host-executable", "rel/codex", "--host-config", "/a/cfg"}},
		{"mcp_rel_cfg", []string{"--mcp", "--host-executable", "/bin/codex", "--host-config", "rel/cfg"}},
		{"mcp_wrong_order", []string{"--mcp", "--host-config", "/a/cfg", "--host-executable", "/bin/codex"}},
		{"web_bad_str", []string{"--web", "--port", "invalid"}},
		{"web_neg", []string{"--web", "--port", "-1"}},
		{"web_plus", []string{"--web", "--port", "+80"}},
		{"web_overflow", []string{"--web", "--port", "65536"}},
		{"web_missing_port", []string{"--web", "--port"}},
		{"web_unknown", []string{"--web", "--host", "127.0.0.1"}},
		{"admin_empty", []string{"--admin"}},
		{"admin_bad_subject", []string{"--admin", "other"}},
		{"admin_sess_bad_action", []string{"--admin", "session", "delete", "s1"}},
		{"admin_sess_flag_id", []string{"--admin", "session", "queue", "--s1"}},
		{"admin_sess_bad_chars", []string{"--admin", "session", "queue", "bad/id"}},
		{"admin_sess_too_long", []string{"--admin", "session", "queue", strings.Repeat("a", 257)}},
		{"admin_repo_zero_rev", []string{"--admin", "repository", "disable", string(repoID), "0"}},
		{"admin_repo_disable_wt", []string{"--admin", "repository", "disable", string(repoID), "1", string(wtID)}},
		{"admin_repo_enable_no_wt", []string{"--admin", "repository", "enable", string(repoID), "1"}},
		{"admin_repo_bad_id", []string{"--admin", "repository", "disable", string(wtID), "1"}},
		{"deep_dream_no_repo", []string{"--deep-dream", "--repo"}},
		{"deep_dream_bad_repo", []string{"--deep-dream", "--repo", string(wtID)}},
		{"deep_dream_pos", []string{"--deep-dream", string(repoID)}},
		{"removed_migrate_v2", []string{"--migrate-v2", "--source", "/a"}},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			code, out, errStr := runCLICmd(tc.argv, Deps{})
			if code != 2 || out != "" || !strings.HasPrefix(errStr, "evertrace: ") {
				t.Fatalf("Run(%q) code=%d out=%q err=%q", tc.argv, code, out, errStr)
			}
		})
	}
}

func TestUsageContainsAllModesAndExcludesTUI(t *testing.T) {
	u := Usage()
	for _, needle := range []string{
		"--help", "--version", "--daemon [--maintenance]", "--web [--port PORT]", "127.0.0.1:18473",
		"--doctor", "--config-check", "--config-show", "--config-show-effective", "--config-reload [--socket",
		"--install HOST_EXECUTABLE", "--uninstall", "--compact", "--backup create", "--backup verify BACKUP_JOB_ID",
		"--export OBJECT_REF", "--restore BACKUP_PATH", "--mcp [--host-executable", "--host-config",
		"--admin session", "--admin repository", "--deep-dream [--repo REPOSITORY_ID]",
	} {
		if !strings.Contains(u, needle) {
			t.Errorf("Usage() missing %q", needle)
		}
	}
	if strings.Contains(u, "--tui") {
		t.Error("Usage() must not mention retired --tui")
	}
	for _, retired := range [][]string{{"--tui"}, {"tui"}} {
		if code, _, errStr := runCLICmd(retired, Deps{}); code != 2 || !strings.Contains(errStr, "--web") {
			t.Fatalf("retired %v: code=%d stderr=%q", retired, code, errStr)
		}
	}
}

func TestConfigPrecedenceIgnoresXDGAndSupportsLiveU32Max(t *testing.T) {
	root := t.TempDir()
	homeDir, xdgDir := filepath.Join(root, "home"), filepath.Join(root, "xdg")
	for _, d := range []string{filepath.Join(homeDir, ".evertrace"), filepath.Join(xdgDir, "evertrace")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(xdgDir, "evertrace", "config.toml"), []byte("invalid = ["), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = false
	cfg.Llm.DailyCallBudget = 4294967295
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	validTOML, err := eff.ToTOML()
	if err != nil {
		t.Fatal(err)
	}
	defaultCfg := filepath.Join(homeDir, ".evertrace", "config.toml")
	explicitCfg := filepath.Join(root, "explicit.toml")
	for _, p := range []string{defaultCfg, explicitCfg} {
		if err := os.WriteFile(p, []byte(validTOML), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if code, out, errStr := runCLICmd([]string{"--config-check"}, Deps{
		LookupEnv: mapLookupEnv(map[string]string{"HOME": homeDir, "XDG_CONFIG_HOME": xdgDir}),
	}); code != 0 || strings.TrimSpace(out) != "configuration is valid" {
		t.Fatalf("default config-check: code=%d out=%q err=%q", code, out, errStr)
	}

	overrideLookup := mapLookupEnv(map[string]string{"HOME": homeDir, "EVERTRACE_CONFIG": filepath.Join(root, "missing.toml")})
	if code, _, _ := runCLICmd([]string{"--config-check"}, Deps{LookupEnv: overrideLookup}); code != 2 {
		t.Fatalf("EVERTRACE_CONFIG missing got code=%d, want 2", code)
	}
	for _, flag := range []string{"--config-show", "--config-show-effective"} {
		code, out, errStr := runCLICmd([]string{"--config", explicitCfg, flag}, Deps{LookupEnv: overrideLookup})
		if code != 0 || !strings.Contains(out, "daily_call_budget = 4294967295") {
			t.Fatalf("%s: code=%d err=%q out=%s", flag, code, errStr, out)
		}
	}
}

func TestExportDepsInjection(t *testing.T) {
	root := t.TempDir()
	cfgPath := writeTestConfig(t, root, filepath.Join(root, "data"))
	var got ExportRequest
	code, _, errStr := runCLICmd([]string{"--config", cfgPath, "--export", "atom:1", "proc:2"}, Deps{
		ExportRunner: func(_ context.Context, req ExportRequest, stdout, _ io.Writer) error {
			got = req
			_, _ = io.WriteString(stdout, `{"status":"published"}`+"\n")
			return nil
		},
	})
	if code != 0 || len(got.Refs) != 2 || got.Refs[0] != "atom:1" || got.DataDir != filepath.Join(root, "data") {
		t.Fatalf("export injection: code=%d err=%q req=%+v", code, errStr, got)
	}
}

func TestLoadEffectiveConfigRejectsSymlinkOversizedAndFIFO(t *testing.T) {
	root := t.TempDir()
	validPath := writeTestConfig(t, root, filepath.Join(root, "data"))

	symPath := filepath.Join(root, "sym.toml")
	if err := os.Symlink(validPath, symPath); err != nil {
		t.Fatal(err)
	}
	oversized := append([]byte("config_version = 1\n# "), make([]byte, config.MaxConfinedConfigBytes-20)...)
	for i := 21; i < len(oversized); i++ {
		oversized[i] = 'x'
	}
	oversizedPath := filepath.Join(root, "oversized.toml")
	badUTF8Path := filepath.Join(root, "bad-utf8.toml")
	fifoPath := filepath.Join(root, "config.fifo")
	if err := os.WriteFile(oversizedPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badUTF8Path, []byte("config_version = 1\n# \xff\xfe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		path string
		want error
	}{
		{symPath, syscall.ELOOP},
		{oversizedPath, config.ErrInvalidToml},
		{badUTF8Path, config.ErrInvalidToml},
	} {
		if _, _, err := LoadEffectiveConfig(tc.path, nil); !errors.Is(err, tc.want) {
			t.Fatalf("LoadEffectiveConfig(%s) = %v, want %v", tc.path, err, tc.want)
		}
	}

	for _, tc := range []struct {
		name string
		argv []string
		fast bool
	}{
		{"symlink_check", []string{"--config", symPath, "--config-check"}, false},
		{"symlink_show", []string{"--config", symPath, "--config-show-effective"}, false},
		{"oversized_check", []string{"--config", oversizedPath, "--config-check"}, false},
		{"oversized_show", []string{"--config", oversizedPath, "--config-show-effective"}, false},
		{"bad_utf8_check", []string{"--config", badUTF8Path, "--config-check"}, false},
		{"fifo_check", []string{"--config", fifoPath, "--config-check"}, true},
		{"fifo_show", []string{"--config", fifoPath, "--config-show-effective"}, true},
		{"fifo_doctor", []string{"--config", fifoPath, "--doctor"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct {
				code    int
				elapsed time.Duration
			}, 1)
			go func() {
				start := time.Now()
				code, _, _ := runCLICmd(tc.argv, Deps{})
				done <- struct {
					code    int
					elapsed time.Duration
				}{code, time.Since(start)}
			}()
			select {
			case res := <-done:
				if res.code != 2 || (tc.fast && res.elapsed >= 50*time.Millisecond) {
					t.Fatalf("Run(%v) code=%d elapsed=%v", tc.argv, res.code, res.elapsed)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("Run(%v) hung", tc.argv)
			}
		})
	}
}

func TestResolveConfigPathEmptyEnvFailsClosedAcrossCLIAndDoctor(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	defaultDir := filepath.Join(homeDir, ".evertrace")
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defaultCfg := writeTestConfig(t, defaultDir, filepath.Join(root, "data"))
	lookup := mapLookupEnv(map[string]string{"HOME": homeDir, "EVERTRACE_CONFIG": ""})

	if _, err := ResolveConfigPath("", lookup); !errors.Is(err, config.ErrConfigEnvEmpty) {
		t.Fatalf("ResolveConfigPath got %v, want ErrConfigEnvEmpty", err)
	}
	if _, _, err := LoadEffectiveConfig("", lookup); !errors.Is(err, config.ErrConfigEnvEmpty) {
		t.Fatalf("LoadEffectiveConfig got %v, want ErrConfigEnvEmpty", err)
	}
	for _, argv := range [][]string{{"--config-check"}, {"--config-show-effective"}, {"--doctor"}} {
		code, _, errStr := runCLICmd(argv, Deps{LookupEnv: lookup})
		if code != 2 || !strings.Contains(errStr, config.ErrConfigEnvEmpty.Error()) {
			t.Fatalf("Run(%v) code=%d err=%q", argv, code, errStr)
		}
	}
	code, out, errStr := runCLICmd([]string{"--config", defaultCfg, "--config-check"}, Deps{LookupEnv: lookup})
	if code != 0 || strings.TrimSpace(out) != "configuration is valid" {
		t.Fatalf("explicit --config override: code=%d out=%q err=%q", code, out, errStr)
	}
}
