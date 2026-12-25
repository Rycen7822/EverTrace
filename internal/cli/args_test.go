//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

func TestParseArgsAllModesAndStrictRejections(t *testing.T) {
	jobID := model.NewJobID()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	invID := model.NewJobID()

	// 1. Valid forms across all 18 modes + --version + --config-show / --config-show-effective.
	validCases := []struct {
		name  string
		argv  []string
		check func(t *testing.T, got *Args)
	}{
		{
			name: "no_args_help",
			argv: nil,
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeHelp || got.ConfigPath != "" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "help_with_missing_config",
			argv: []string{"--config", "/missing/config.toml", "--help"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeHelp || got.ConfigPath != "/missing/config.toml" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "version",
			argv: []string{"--version"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeVersion {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "daemon_default",
			argv: []string{"--daemon"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDaemon || got.Maintenance {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "daemon_maintenance",
			argv: []string{"--config", "/etc/et.toml", "--daemon", "--maintenance"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDaemon || !got.Maintenance || got.ConfigPath != "/etc/et.toml" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "config_check",
			argv: []string{"--config-check"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeConfigCheck {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "config_show",
			argv: []string{"--config-show"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeConfigShowEffective {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "config_show_effective",
			argv: []string{"--config-show-effective"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeConfigShowEffective {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "config_reload_default",
			argv: []string{"--config-reload"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeConfigReload || got.SocketPath != "" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "config_reload_socket",
			argv: []string{"--config-reload", "--socket", "/tmp/et.sock"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeConfigReload || got.SocketPath != "/tmp/et.sock" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "doctor_plain",
			argv: []string{"--doctor"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDoctor || got.RefreshHost != nil {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "doctor_refresh_registered",
			argv: []string{"--doctor", "--refresh-host", "--host", "agy"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDoctor || got.RefreshHost == nil || got.RefreshHost.Registered == nil || *got.RefreshHost.Registered != HostAgy {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "doctor_refresh_exe_with_host",
			argv: []string{"--doctor", "--refresh-host", "--host", "pi", "/bin/pi"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDoctor || got.RefreshHost == nil || got.RefreshHost.Host == nil || *got.RefreshHost.Host != HostPi || got.RefreshHost.Executable != "/bin/pi" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "doctor_refresh_exe_auto",
			argv: []string{"--doctor", "--refresh-host", "/bin/codex"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDoctor || got.RefreshHost == nil || got.RefreshHost.Host != nil || got.RefreshHost.Executable != "/bin/codex" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "upgrade",
			argv: []string{"--upgrade"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeUpgrade {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "compact",
			argv: []string{"--compact"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeCompact {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "install_auto",
			argv: []string{"--install", "/bin/codex"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeInstall || got.InstallHost != nil || got.InstallExecutable != "/bin/codex" || got.LiveCanary {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "install_host_first_live_canary",
			argv: []string{"--install", "--host", "pi", "/bin/pi", "--live-canary"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeInstall || got.InstallHost == nil || *got.InstallHost != HostPi || got.InstallExecutable != "/bin/pi" || !got.LiveCanary {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "install_exe_first_host_agy",
			argv: []string{"--install", "/bin/agy", "--host", "agy"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeInstall || got.InstallHost == nil || *got.InstallHost != HostAgy || got.InstallExecutable != "/bin/agy" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "uninstall_default_codex",
			argv: []string{"--uninstall"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeUninstall || got.UninstallHost != UninstallCodex {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "uninstall_all",
			argv: []string{"--uninstall", "--host", "all"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeUninstall || got.UninstallHost != UninstallAll {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "export_multiple",
			argv: []string{"--export", "atom:1", "proc:2"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeExport || len(got.ExportRefs) != 2 || got.ExportRefs[0] != "atom:1" || got.ExportRefs[1] != "proc:2" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "backup_create",
			argv: []string{"--backup", "create"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeBackupCreate {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "backup_verify",
			argv: []string{"--backup", "verify", string(jobID)},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeBackupVerify || got.BackupJobID != jobID {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "restore",
			argv: []string{"--restore", "/tmp/backup-1"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeRestore || got.RestoreBackupPath != "/tmp/backup-1" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "mcp_plain",
			argv: []string{"--mcp"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeMCP || got.MCPHostLocator != nil {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "mcp_locator",
			argv: []string{"--mcp", "--host-executable", "/usr/bin/codex", "--host-config", "/home/u/.codex/config.toml"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeMCP || got.MCPHostLocator == nil || got.MCPHostLocator.Executable != "/usr/bin/codex" || got.MCPHostLocator.Config != "/home/u/.codex/config.toml" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "web_default_port",
			argv: []string{"--web"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeWeb || got.WebPort != 18473 {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "web_ephemeral_port_zero",
			argv: []string{"--web", "--port", "0"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeWeb || got.WebPort != 0 {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "web_custom_port",
			argv: []string{"--web", "--port", "4173"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeWeb || got.WebPort != 4173 {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "admin_session_queue",
			argv: []string{"--admin", "session", "queue", "sess_01-AB"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeAdminSession || got.AdminSessionAction != AdminSessionQueue || got.AdminSessionID != "sess_01-AB" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "admin_session_revoke",
			argv: []string{"--admin", "session", "revoke", "sess_02"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeAdminSession || got.AdminSessionAction != AdminSessionRevoke || got.AdminSessionID != "sess_02" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "admin_repo_disable",
			argv: []string{"--admin", "repository", "disable", string(repoID), "4"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeAdminRepository || got.AdminRepoAction != ipc.RepositoryAccessDisable || got.AdminRepoID != repoID || got.AdminRepoExpected != 4 || got.AdminRepoWorktreeID != nil || got.AdminRepoInventory != nil {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "admin_repo_enable",
			argv: []string{"--admin", "repository", "enable", string(repoID), "2", string(wtID)},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeAdminRepository || got.AdminRepoAction != ipc.RepositoryAccessEnable || got.AdminRepoWorktreeID == nil || *got.AdminRepoWorktreeID != wtID || got.AdminRepoInventory != nil {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "admin_repo_rescan_with_inventory",
			argv: []string{"--admin", "repository", "rescan", string(repoID), "7", string(wtID), string(invID)},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeAdminRepository || got.AdminRepoAction != ipc.RepositoryAccessRescan || got.AdminRepoInventory == nil || *got.AdminRepoInventory != invID {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "deep_dream_all",
			argv: []string{"--deep-dream"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDeepDream || got.DeepDreamRepoID != nil {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "deep_dream_repo",
			argv: []string{"--deep-dream", "--repo", string(repoID)},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeDeepDream || got.DeepDreamRepoID == nil || *got.DeepDreamRepoID != repoID {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "migrate_v2_minimal",
			argv: []string{"--migrate-v2", "--source", "/old/data"},
			check: func(t *testing.T, got *Args) {
				if got.Mode != ModeMigrateV2 || got.Migrate.SourceDir != "/old/data" || got.Migrate.DryRun || got.Migrate.TargetDir != "" {
					t.Fatalf("got %+v", got)
				}
			},
		},
		{
			name: "migrate_v2_all_flags_any_order",
			argv: []string{
				"--config", "/et/config.toml",
				"--migrate-v2",
				"--dry-run",
				"--report-json", "/tmp/report.json",
				"--force-vitality",
				"--target", "/new/data",
				"--include-raw-evidence",
				"--source", "/old/data",
			},
			check: func(t *testing.T, got *Args) {
				m := got.Migrate
				if got.Mode != ModeMigrateV2 ||
					m.ConfigPath != "/et/config.toml" ||
					m.SourceDir != "/old/data" ||
					m.TargetDir != "/new/data" ||
					!m.DryRun ||
					!m.IncludeRawEvidence ||
					!m.ForceVitality ||
					m.ReportJSONPath != "/tmp/report.json" {
					t.Fatalf("got %+v", got)
				}
			},
		},
	}

	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			got, err := ParseArgs(tc.argv)
			if err != nil {
				t.Fatalf("ParseArgs(%q) failed: %v", tc.argv, err)
			}
			tc.check(t, got)
		})
	}

	// 2. Exhaustive invalid arguments -> MUST reject with exit code 2!
	tooManyRefs := append([]string{"--export"}, make([]string, 65)...)
	for i := 1; i < len(tooManyRefs); i++ {
		tooManyRefs[i] = "ref"
	}

	invalidCases := []struct {
		name string
		argv []string
	}{
		{"bare_migrate_v2", []string{"migrate-v2", "--source", "/old"}},
		{"bare_migrate_v2_alone", []string{"migrate-v2"}},
		{"bare_search", []string{"search", "foo"}},
		{"bare_get", []string{"get", "atom:1"}},
		{"retired_tui_flag", []string{"--tui"}},
		{"retired_tui_bare", []string{"tui"}},
		{"retired_upgrade_check", []string{"--upgrade", "--check", "/pkg"}},
		{"retired_upgrade_live_host", []string{"--upgrade", "--live-host", "/host"}},
		{"config_without_mode", []string{"--config", "/a.toml"}},
		{"config_missing_path", []string{"--config"}},
		{"config_flag_as_path", []string{"--config", "--help"}},
		{"config_after_mode", []string{"--config-check", "--config", "/a.toml"}},
		{"mutually_exclusive_modes", []string{"--help", "--version"}},
		{"help_extra", []string{"--help", "extra"}},
		{"version_extra", []string{"--version", "extra"}},
		{"daemon_unknown_flag", []string{"--daemon", "--browse-only"}},
		{"daemon_extra", []string{"--daemon", "--maintenance", "extra"}},
		{"config_show_bare_effective", []string{"show", "--effective"}},
		{"config_show_extra", []string{"--config-show", "extra"}},
		{"config_show_effective_extra", []string{"--config-show-effective", "extra"}},
		{"config_reload_rel_socket", []string{"--config-reload", "--socket", "rel/sock"}},
		{"config_reload_missing_socket", []string{"--config-reload", "--socket"}},
		{"config_reload_unknown", []string{"--config-reload", "--bad"}},
		{"doctor_refresh_empty", []string{"--doctor", "--refresh-host"}},
		{"doctor_host_without_refresh", []string{"--doctor", "--host", "pi"}},
		{"doctor_refresh_unknown", []string{"--doctor", "--refresh-host", "/bin/pi", "--unknown"}},
		{"doctor_refresh_bad_host", []string{"--doctor", "--refresh-host", "--host", "all"}},
		{"compact_extra", []string{"--compact", "extra"}},
		{"install_no_exe", []string{"--install"}},
		{"install_host_no_exe", []string{"--install", "--host", "pi"}},
		{"install_host_all", []string{"--install", "--host", "all", "/bin/pi"}},
		{"install_unknown_flag", []string{"--install", "/bin/pi", "--unknown"}},
		{"install_dup_host", []string{"--install", "--host", "pi", "--host", "codex", "/bin/pi"}},
		{"install_dup_canary", []string{"--install", "/bin/pi", "--live-canary", "--live-canary"}},
		{"install_two_exes", []string{"--install", "/bin/pi", "/bin/other"}},
		{"uninstall_bad_host", []string{"--uninstall", "--host", "other"}},
		{"uninstall_extra", []string{"--uninstall", "--host", "pi", "extra"}},
		{"backup_empty", []string{"--backup"}},
		{"backup_create_extra", []string{"--backup", "create", "extra"}},
		{"backup_verify_missing_id", []string{"--backup", "verify"}},
		{"backup_verify_bad_id", []string{"--backup", "verify", "not-a-uuid"}},
		{"backup_verify_extra", []string{"--backup", "verify", string(jobID), "extra"}},
		{"restore_missing", []string{"--restore"}},
		{"restore_flag_as_path", []string{"--restore", "--force"}},
		{"restore_extra", []string{"--restore", "/a", "/b"}},
		{"export_empty", []string{"--export"}},
		{"export_flag_ref", []string{"--export", "--flag"}},
		{"export_too_many", tooManyRefs},
		{"export_invalid_utf8", []string{"--export", string([]byte{0xff})}},
		{"mcp_partial_locator", []string{"--mcp", "--host-executable", "/bin/codex"}},
		{"mcp_rel_exe", []string{"--mcp", "--host-executable", "rel/codex", "--host-config", "/a/cfg"}},
		{"mcp_rel_cfg", []string{"--mcp", "--host-executable", "/bin/codex", "--host-config", "rel/cfg"}},
		{"mcp_wrong_order", []string{"--mcp", "--host-config", "/a/cfg", "--host-executable", "/bin/codex"}},
		{"web_bad_port_str", []string{"--web", "--port", "invalid"}},
		{"web_bad_port_neg", []string{"--web", "--port", "-1"}},
		{"web_bad_port_plus", []string{"--web", "--port", "+80"}},
		{"web_bad_port_overflow", []string{"--web", "--port", "65536"}},
		{"web_missing_port", []string{"--web", "--port"}},
		{"web_unknown_flag", []string{"--web", "--host", "127.0.0.1"}},
		{"admin_empty", []string{"--admin"}},
		{"admin_bad_subject", []string{"--admin", "other"}},
		{"admin_session_bad_action", []string{"--admin", "session", "delete", "s1"}},
		{"admin_session_flag_id", []string{"--admin", "session", "queue", "--s1"}},
		{"admin_session_bad_chars", []string{"--admin", "session", "queue", "bad/id"}},
		{"admin_session_too_long", []string{"--admin", "session", "queue", strings.Repeat("a", 257)}},
		{"admin_repo_zero_rev", []string{"--admin", "repository", "disable", string(repoID), "0"}},
		{"admin_repo_disable_extra_wt", []string{"--admin", "repository", "disable", string(repoID), "1", string(wtID)}},
		{"admin_repo_enable_missing_wt", []string{"--admin", "repository", "enable", string(repoID), "1"}},
		{"admin_repo_bad_id", []string{"--admin", "repository", "disable", string(wtID), "1"}},
		{"deep_dream_missing_repo", []string{"--deep-dream", "--repo"}},
		{"deep_dream_bad_repo", []string{"--deep-dream", "--repo", string(wtID)}},
		{"deep_dream_positional", []string{"--deep-dream", string(repoID)}},
		{"migrate_v2_missing_source", []string{"--migrate-v2"}},
		{"migrate_v2_source_flag", []string{"--migrate-v2", "--source", "--dry-run"}},
		{"migrate_v2_dup_source", []string{"--migrate-v2", "--source", "/a", "--source", "/b"}},
		{"migrate_v2_dup_dry_run", []string{"--migrate-v2", "--source", "/a", "--dry-run", "--dry-run"}},
		{"migrate_v2_unknown_flag", []string{"--migrate-v2", "--source", "/a", "--unknown"}},
		{"migrate_v2_positional", []string{"--migrate-v2", "--source", "/a", "/extra"}},
		{"migrate_v2_missing_report", []string{"--migrate-v2", "--source", "/a", "--report-json"}},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), tc.argv, Deps{Stdout: &stdout, Stderr: &stderr})
			if code != 2 {
				t.Fatalf("Run(%q) exit code = %d, want 2 (stdout=%q stderr=%q)", tc.argv, code, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("Run(%q) wrote unexpected stdout: %q", tc.argv, stdout.String())
			}
			if !strings.HasPrefix(stderr.String(), "evertrace: ") {
				t.Fatalf("Run(%q) stderr missing 'evertrace: ' prefix: %q", tc.argv, stderr.String())
			}
		})
	}
}

func TestUsageContainsAllModesAndExcludesTUI(t *testing.T) {
	u := Usage()
	for _, needle := range []string{
		"--help",
		"--version",
		"--daemon [--maintenance]",
		"--web [--port PORT]",
		"127.0.0.1:18473",
		"--doctor [--refresh-host",
		"--config-check",
		"--config-show",
		"--config-show-effective",
		"--config-reload [--socket",
		"--install HOST_EXECUTABLE",
		"--uninstall",
		"--upgrade",
		"--compact",
		"--backup create",
		"--backup verify BACKUP_JOB_ID",
		"--export OBJECT_REF",
		"--restore BACKUP_PATH",
		"--mcp [--host-executable",
		"--host-config",
		"--admin session",
		"--admin repository",
		"--deep-dream [--repo REPOSITORY_ID]",
		"--migrate-v2 --source",
	} {
		if !strings.Contains(u, needle) {
			t.Errorf("Usage() missing %q", needle)
		}
	}
	if strings.Contains(u, "--tui") {
		t.Errorf("Usage() must not mention retired --tui")
	}

	// Retired --tui and tui must print usage containing --web to stderr and exit 2.
	for _, retired := range [][]string{{"--tui"}, {"tui"}} {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), retired, Deps{Stdout: &stdout, Stderr: &stderr})
		if code != 2 || !strings.Contains(stderr.String(), "--web") {
			t.Fatalf("retired %v: code=%d stderr=%q", retired, code, stderr.String())
		}
	}
}

func TestConfigPrecedenceIgnoresXDGAndSupportsLiveU32Max(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(homeDir, ".evertrace"), 0o700); err != nil {
		t.Fatal(err)
	}
	xdgDir := filepath.Join(root, "xdg")
	if err := os.MkdirAll(filepath.Join(xdgDir, "evertrace"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Poison XDG config with invalid TOML — EverTrace MUST ignore XDG_CONFIG_HOME for config.toml.
	if err := os.WriteFile(filepath.Join(xdgDir, "evertrace", "config.toml"), []byte("invalid = ["), 0o600); err != nil {
		t.Fatal(err)
	}

	// Live production ~/.evertrace/config.toml has daily_call_budget = 4294967295 (u32::MAX).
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
	defaultCfgPath := filepath.Join(homeDir, ".evertrace", "config.toml")
	if err := os.WriteFile(defaultCfgPath, []byte(validTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	explicitCfgPath := filepath.Join(root, "explicit.toml")
	if err := os.WriteFile(explicitCfgPath, []byte(validTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	makeLookup := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	// 1. Default $HOME/.evertrace/config.toml wins over poisoned XDG_CONFIG_HOME.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--config-check"}, Deps{
		Stdout:    &out,
		Stderr:    &errBuf,
		LookupEnv: makeLookup(map[string]string{"HOME": homeDir, "XDG_CONFIG_HOME": xdgDir}),
	})
	if code != 0 || strings.TrimSpace(out.String()) != "configuration is valid" {
		t.Fatalf("default config-check failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. EVERTRACE_CONFIG overrides $HOME/.evertrace/config.toml (even if missing -> exit 2).
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config-check"}, Deps{
		Stdout: &out,
		Stderr: &errBuf,
		LookupEnv: makeLookup(map[string]string{
			"HOME":             homeDir,
			"EVERTRACE_CONFIG": filepath.Join(root, "missing.toml"),
		}),
	})
	if code != 2 {
		t.Fatalf("EVERTRACE_CONFIG override to missing file got code=%d, want 2", code)
	}

	// 3. Explicit --config overrides missing EVERTRACE_CONFIG and renders effective config.
	for _, flag := range []string{"--config-show", "--config-show-effective"} {
		out.Reset()
		errBuf.Reset()
		code = Run(context.Background(), []string{"--config", explicitCfgPath, flag}, Deps{
			Stdout: &out,
			Stderr: &errBuf,
			LookupEnv: makeLookup(map[string]string{
				"HOME":             homeDir,
				"EVERTRACE_CONFIG": filepath.Join(root, "missing.toml"),
			}),
		})
		if code != 0 {
			t.Fatalf("%s failed: code=%d err=%q", flag, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "daily_call_budget = 4294967295") {
			t.Fatalf("%s missing u32::MAX daily_call_budget: %s", flag, out.String())
		}
	}
}

func TestMigrateV2AndExportDepsInjection(t *testing.T) {
	// 1. Unwired MigrateRunner fails cleanly with exit 2.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--migrate-v2", "--source", "/old"}, Deps{
		Stdout: &out,
		Stderr: &errBuf,
	})
	if code != 2 || !strings.Contains(errBuf.String(), "not wired") {
		t.Fatalf("unwired migrate-v2: code=%d stderr=%q", code, errBuf.String())
	}

	// 2. Wired MigrateRunner receives exact MigrateOptions and propagates exit 0 / exit 2.
	var captured MigrateOptions
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{
		"--migrate-v2",
		"--source", "/old/data",
		"--target", "/new/data",
		"--dry-run",
		"--include-raw-evidence",
		"--force-vitality",
		"--report-json", "/tmp/rep.json",
	}, Deps{
		Stdout: &out,
		Stderr: &errBuf,
		MigrateRunner: func(_ context.Context, opts MigrateOptions, stdout, _ io.Writer) error {
			captured = opts
			_, _ = io.WriteString(stdout, "migrated ok\n")
			return nil
		},
	})
	if code != 0 || strings.TrimSpace(out.String()) != "migrated ok" {
		t.Fatalf("wired migrate-v2 failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if captured.SourceDir != "/old/data" || captured.TargetDir != "/new/data" ||
		!captured.DryRun || !captured.IncludeRawEvidence || !captured.ForceVitality ||
		captured.ReportJSONPath != "/tmp/rep.json" {
		t.Fatalf("unexpected captured opts: %+v", captured)
	}

	// Error from MigrateRunner exits 2.
	errBuf.Reset()
	code = Run(context.Background(), []string{"--migrate-v2", "--source", "/old/data"}, Deps{
		Stdout: &out,
		Stderr: &errBuf,
		MigrateRunner: func(_ context.Context, _ MigrateOptions, _, _ io.Writer) error {
			return errors.New("parity mismatch")
		},
	})
	if code != 2 || !strings.Contains(errBuf.String(), "parity mismatch") {
		t.Fatalf("failing migrate-v2: code=%d stderr=%q", code, errBuf.String())
	}

	// 3. Wired ExportRunner receives resolved paths and refs.
	root := t.TempDir()
	cfgPath := writeTestConfig(t, root, filepath.Join(root, "data"))
	var exportReq ExportRequest
	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), []string{"--config", cfgPath, "--export", "atom:1", "proc:2"}, Deps{
		Stdout: &out,
		Stderr: &errBuf,
		ExportRunner: func(_ context.Context, req ExportRequest, stdout, _ io.Writer) error {
			exportReq = req
			_, _ = io.WriteString(stdout, `{"status":"published"}`+"\n")
			return nil
		},
	})
	if code != 0 {
		t.Fatalf("wired export failed: code=%d err=%q", code, errBuf.String())
	}
	if len(exportReq.Refs) != 2 || exportReq.Refs[0] != "atom:1" || exportReq.DataDir != filepath.Join(root, "data") {
		t.Fatalf("unexpected exportReq: %+v", exportReq)
	}
}

func TestLoadEffectiveConfigRejectsSymlinkOversizedAndFIFO(t *testing.T) {
	root := t.TempDir()
	validPath := writeTestConfig(t, root, filepath.Join(root, "data"))

	// 1. Symlink config.toml must be rejected across LoadEffectiveConfig and CLI modes.
	symPath := filepath.Join(root, "sym.toml")
	if err := os.Symlink(validPath, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, _, err := LoadEffectiveConfig(symPath, nil); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("LoadEffectiveConfig(symlink) got %v, want ELOOP", err)
	}

	// 2. Oversized (>1 MiB) config.toml must be rejected cleanly.
	oversizedPath := filepath.Join(root, "oversized.toml")
	prefix := []byte("config_version = 1\n# ")
	oversized := make([]byte, config.MaxConfinedConfigBytes+1)
	copy(oversized, prefix)
	for i := len(prefix); i < len(oversized); i++ {
		oversized[i] = 'x'
	}
	if err := os.WriteFile(oversizedPath, oversized, 0o600); err != nil {
		t.Fatalf("WriteFile oversized: %v", err)
	}
	if _, _, err := LoadEffectiveConfig(oversizedPath, nil); !errors.Is(err, config.ErrInvalidToml) {
		t.Fatalf("LoadEffectiveConfig(oversized) got %v, want ErrInvalidToml", err)
	}

	// 3. Invalid UTF-8 config.toml must be rejected cleanly.
	badUTF8Path := filepath.Join(root, "bad-utf8.toml")
	if err := os.WriteFile(badUTF8Path, []byte("config_version = 1\n# \xff\xfe\n"), 0o600); err != nil {
		t.Fatalf("WriteFile bad UTF-8: %v", err)
	}
	if _, _, err := LoadEffectiveConfig(badUTF8Path, nil); !errors.Is(err, config.ErrInvalidToml) {
		t.Fatalf("LoadEffectiveConfig(bad-utf8) got %v, want ErrInvalidToml", err)
	}

	// 4. FIFO config.toml must fail in <50ms without hanging across CLI modes.
	fifoPath := filepath.Join(root, "config.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	for _, tc := range []struct {
		name string
		argv []string
	}{
		{"symlink_config_check", []string{"--config", symPath, "--config-check"}},
		{"symlink_config_show", []string{"--config", symPath, "--config-show-effective"}},
		{"oversized_config_check", []string{"--config", oversizedPath, "--config-check"}},
		{"oversized_config_show", []string{"--config", oversizedPath, "--config-show-effective"}},
		{"bad_utf8_config_check", []string{"--config", badUTF8Path, "--config-check"}},
		{"fifo_config_check", []string{"--config", fifoPath, "--config-check"}},
		{"fifo_config_show", []string{"--config", fifoPath, "--config-show-effective"}},
		{"fifo_doctor", []string{"--config", fifoPath, "--doctor"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type runResult struct {
				code    int
				stdout  string
				stderr  string
				elapsed time.Duration
			}
			done := make(chan runResult, 1)
			go func() {
				var out, errBuf bytes.Buffer
				start := time.Now()
				code := Run(context.Background(), tc.argv, Deps{Stdout: &out, Stderr: &errBuf})
				done <- runResult{
					code:    code,
					stdout:  out.String(),
					stderr:  errBuf.String(),
					elapsed: time.Since(start),
				}
			}()
			select {
			case res := <-done:
				if res.code != 2 {
					t.Fatalf("Run(%v) code=%d want 2 (stdout=%q stderr=%q)", tc.argv, res.code, res.stdout, res.stderr)
				}
				if strings.HasPrefix(tc.name, "fifo_") && res.elapsed >= 50*time.Millisecond {
					t.Fatalf("Run(%v) took %v on FIFO, want <50ms", tc.argv, res.elapsed)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("Run(%v) hung on adversarial config path", tc.argv)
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

	lookup := func(k string) (string, bool) {
		switch k {
		case "HOME":
			return homeDir, true
		case "EVERTRACE_CONFIG":
			return "", true
		default:
			return "", false
		}
	}

	if _, err := ResolveConfigPath("", lookup); !errors.Is(err, config.ErrConfigEnvEmpty) {
		t.Fatalf("ResolveConfigPath(empty EVERTRACE_CONFIG) got %v, want ErrConfigEnvEmpty", err)
	}
	if _, _, err := LoadEffectiveConfig("", lookup); !errors.Is(err, config.ErrConfigEnvEmpty) {
		t.Fatalf("LoadEffectiveConfig(empty EVERTRACE_CONFIG) got %v, want ErrConfigEnvEmpty", err)
	}

	for _, argv := range [][]string{
		{"--config-check"},
		{"--config-show-effective"},
		{"--doctor"},
	} {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), argv, Deps{
			Stdout:    &out,
			Stderr:    &errBuf,
			LookupEnv: lookup,
		})
		if code != 2 {
			t.Fatalf("Run(%v) with EVERTRACE_CONFIG=\"\" code=%d want 2 (out=%q err=%q)", argv, code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), config.ErrConfigEnvEmpty.Error()) {
			t.Fatalf("Run(%v) stderr=%q, want %q", argv, errBuf.String(), config.ErrConfigEnvEmpty.Error())
		}
	}

	// Explicit --config still overrides empty EVERTRACE_CONFIG.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--config", defaultCfg, "--config-check"}, Deps{
		Stdout:    &out,
		Stderr:    &errBuf,
		LookupEnv: lookup,
	})
	if code != 0 || strings.TrimSpace(out.String()) != "configuration is valid" {
		t.Fatalf("explicit --config override failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
