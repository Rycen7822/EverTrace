//go:build linux

// Package cli implements EverTrace's strict --flag-only CLI parser, config path
// resolution, companion binary version probing, on-demand WebLease client,
// side-effect-free diagnostics, and multi-host/systemd installation workflows.
package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/config"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

// DefaultWebPort is the fixed loopback port used by `evertrace --web` so
// browser extensions and bookmarks remain origin-stable across sessions.
const DefaultWebPort uint16 = 18473

// Mode identifies the single top-level mutually-exclusive CLI mode.
type Mode uint8

const (
	ModeHelp Mode = iota + 1
	ModeVersion
	ModeDaemon
	ModeConfigCheck
	ModeConfigShowEffective
	ModeConfigReload
	ModeDoctor
	ModeUpgrade
	ModeCompact
	ModeInstall
	ModeUninstall
	ModeExport
	ModeBackupCreate
	ModeBackupVerify
	ModeRestore
	ModeMCP
	ModeWeb
	ModeAdminSession
	ModeAdminRepository
	ModeDeepDream
	ModeMigrateV2
)

// HostTarget identifies a concrete installable host integration.
type HostTarget string

const (
	HostCodex HostTarget = "codex"
	HostPi    HostTarget = "pi"
	HostAgy   HostTarget = "agy"
)

// AllHostTargets lists all supported hosts in canonical inspection order.
var AllHostTargets = [3]HostTarget{HostAgy, HostPi, HostCodex}

// String returns the canonical CLI host name.
func (h HostTarget) String() string { return string(h) }

// RegisteredHostID returns the closed daemon host registry identifier.
func (h HostTarget) RegisteredHostID() string {
	switch h {
	case HostCodex:
		return "codex_installed"
	case HostPi:
		return "pi_installed"
	case HostAgy:
		return "agy_installed"
	default:
		return ""
	}
}

// UninstallHostTarget identifies a host target for `--uninstall --host`.
type UninstallHostTarget string

const (
	UninstallCodex UninstallHostTarget = "codex"
	UninstallPi    UninstallHostTarget = "pi"
	UninstallAgy   UninstallHostTarget = "agy"
	UninstallAll   UninstallHostTarget = "all"
)

// String returns the canonical CLI uninstall host name.
func (h UninstallHostTarget) String() string { return string(h) }

// SingleHost returns the targeted single HostTarget, or false for UninstallAll.
func (h UninstallHostTarget) SingleHost() (HostTarget, bool) {
	switch h {
	case UninstallCodex:
		return HostCodex, true
	case UninstallPi:
		return HostPi, true
	case UninstallAgy:
		return HostAgy, true
	default:
		return "", false
	}
}

// RefreshHostSpec describes an explicit `--doctor --refresh-host` target.
type RefreshHostSpec struct {
	// Registered is non-nil when refreshing an already-registered host by name
	// without providing an explicit executable path.
	Registered *HostTarget
	// Executable is non-empty when refreshing a specific host executable path.
	Executable string
	// Host optionally disambiguates Executable.
	Host *HostTarget
}

// AdminSessionAction identifies `--admin session <queue|revoke>`.
type AdminSessionAction string

const (
	AdminSessionQueue  AdminSessionAction = "queue"
	AdminSessionRevoke AdminSessionAction = "revoke"
)

// HostLocator holds validated absolute `--mcp` host observation paths.
type HostLocator struct {
	Executable string
	Config     string
}

// MigrateOptions captures validated `--migrate-v2` CLI options.
type MigrateOptions struct {
	ConfigPath         string
	SourceDir          string
	TargetDir          string
	DryRun             bool
	IncludeRawEvidence bool
	ForceVitality      bool
	ReportJSONPath     string
}

// Args represents a strictly validated `evertrace` CLI invocation.
type Args struct {
	ConfigPath string
	Mode       Mode

	// --daemon
	Maintenance bool

	// --config-reload
	SocketPath string

	// --doctor
	RefreshHost *RefreshHostSpec

	// --install
	InstallHost       *HostTarget
	InstallExecutable string
	LiveCanary        bool

	// --uninstall
	UninstallHost UninstallHostTarget

	// --export
	ExportRefs []string

	// --backup verify
	BackupJobID model.JobID

	// --restore
	RestoreBackupPath string

	// --mcp
	MCPHostLocator *HostLocator

	// --web
	WebPort uint16

	// --admin session
	AdminSessionAction AdminSessionAction
	AdminSessionID     string

	// --admin repository
	AdminRepoAction     ipc.RepositoryAccessAction
	AdminRepoID         model.RepositoryID
	AdminRepoExpected   uint32
	AdminRepoWorktreeID *model.WorktreeID
	AdminRepoInventory  *model.JobID

	// --deep-dream
	DeepDreamRepoID *model.RepositoryID

	// --migrate-v2
	Migrate MigrateOptions
}

// ParseError represents a CLI argument rejection (always exit code 2).
type ParseError struct {
	IsUsage bool
	Message string
}

func (e *ParseError) Error() string {
	if e.IsUsage {
		return Usage()
	}
	return e.Message
}

const (
	msgPathRequired        = "expected a path argument; top-level modes are mutually exclusive and never take a mode name"
	msgRefsRequired        = "--export takes 1 to 64 object refs and accepts no options"
	msgSocketRequired      = "--config-reload --socket requires an absolute socket path"
	msgRestoreRequired     = "--restore requires a backup directory path"
	msgAdminRequired       = "--admin requires a valid session or repository action"
	msgBackupRequired      = "--backup requires create or verify BACKUP_JOB_ID"
	msgHostRequired        = "--install requires an absolute Host executable path; run --uninstall to remove wiring"
	msgHostTargetRequired  = "--host requires codex, pi, or agy"
	msgUninstallHostReq    = "--uninstall --host requires codex, pi, agy, or all"
	msgWebPortRequired     = "--web --port requires a decimal port from 0 to 65535"
	msgMCPLocatorRequired  = "--mcp host observation requires --host-executable ABSOLUTE_HOST_EXECUTABLE --host-config ABSOLUTE_CONFIG_PATH"
	msgDeepDreamRepoReq    = "--deep-dream --repo requires a valid repository ID (repo:<uuid7>)"
	msgMigrateSourceReq    = "--migrate-v2 requires --source OLD_DATA_DIR"
	msgMigrateArgInvalid   = "--migrate-v2 accepts only --source PATH [--target PATH] [--dry-run] [--include-raw-evidence] [--force-vitality] [--report-json PATH]"
)

func usageErr() error {
	return &ParseError{IsUsage: true}
}

func rejectedErr(msg string) error {
	return &ParseError{Message: msg}
}

type argCursor struct {
	args []string
	idx  int
}

func (c *argCursor) next() (string, bool) {
	if c.idx >= len(c.args) {
		return "", false
	}
	v := c.args[c.idx]
	c.idx++
	return v, true
}

func (c *argCursor) hasMore() bool {
	return c.idx < len(c.args)
}

// ParseArgs strictly parses `evertrace` argv (without argv[0]). All top-level
// modes are mutually exclusive `--flag` modes; bare subcommands (e.g.
// `migrate-v2`, `search`, `get`, `tui`) and retired flags (`--tui`,
// `--upgrade --check`, `--upgrade --live-host`) are rejected with *ParseError.
func ParseArgs(raw []string) (*Args, error) {
	if len(raw) == 0 {
		return &Args{Mode: ModeHelp}, nil
	}
	cur := &argCursor{args: raw}
	first, _ := cur.next()

	out := &Args{}
	modeFlag := first
	if first == "--config" {
		cfg, err := parsePathArg(cur)
		if err != nil {
			return nil, err
		}
		out.ConfigPath = cfg
		nextFlag, ok := cur.next()
		if !ok {
			return nil, usageErr()
		}
		modeFlag = nextFlag
	}

	switch modeFlag {
	case "--help":
		out.Mode = ModeHelp
	case "--version":
		out.Mode = ModeVersion
	case "--daemon":
		out.Mode = ModeDaemon
		if v, ok := cur.next(); ok {
			if v != "--maintenance" {
				return nil, usageErr()
			}
			out.Maintenance = true
		}
	case "--web":
		out.Mode = ModeWeb
		out.WebPort = DefaultWebPort
		if flag, ok := cur.next(); ok {
			if flag != "--port" {
				return nil, usageErr()
			}
			rawPort, ok := cur.next()
			if !ok {
				return nil, rejectedErr(msgWebPortRequired)
			}
			port, ok := parseStrictUint16(rawPort)
			if !ok {
				return nil, rejectedErr(msgWebPortRequired)
			}
			out.WebPort = port
		}
	case "--config-check":
		out.Mode = ModeConfigCheck
	case "--config-show", "--config-show-effective":
		out.Mode = ModeConfigShowEffective
	case "--config-reload":
		out.Mode = ModeConfigReload
		if flag, ok := cur.next(); ok {
			if flag != "--socket" {
				return nil, usageErr()
			}
			sock, err := parsePathArg(cur)
			if err != nil || !filepath.IsAbs(sock) {
				return nil, rejectedErr(msgSocketRequired)
			}
			out.SocketPath = sock
		}
	case "--doctor":
		out.Mode = ModeDoctor
		refresh, err := parseDoctorRefresh(cur)
		if err != nil {
			return nil, err
		}
		out.RefreshHost = refresh
	case "--install":
		if err := parseInstallArgs(cur, out); err != nil {
			return nil, err
		}
	case "--uninstall":
		out.Mode = ModeUninstall
		target, err := parseUninstallHost(cur)
		if err != nil {
			return nil, err
		}
		out.UninstallHost = target
	case "--upgrade":
		out.Mode = ModeUpgrade
	case "--compact":
		out.Mode = ModeCompact
	case "--backup":
		action, ok := cur.next()
		if !ok {
			return nil, rejectedErr(msgBackupRequired)
		}
		switch action {
		case "create":
			out.Mode = ModeBackupCreate
		case "verify":
			rawJobID, ok := cur.next()
			if !ok {
				return nil, rejectedErr(msgBackupRequired)
			}
			jobID, err := model.ParseJobID(rawJobID)
			if err != nil {
				return nil, rejectedErr(msgBackupRequired)
			}
			out.Mode = ModeBackupVerify
			out.BackupJobID = jobID
		default:
			return nil, rejectedErr(msgBackupRequired)
		}
	case "--restore":
		out.Mode = ModeRestore
		backupPath, err := parsePathArg(cur)
		if err != nil {
			var pe *ParseError
			if errors.As(err, &pe) && pe.IsUsage {
				return nil, rejectedErr(msgRestoreRequired)
			}
			return nil, err
		}
		out.RestoreBackupPath = backupPath
	case "--export":
		out.Mode = ModeExport
		var refs []string
		for {
			val, ok := cur.next()
			if !ok {
				break
			}
			if !utf8.ValidString(val) {
				return nil, rejectedErr("--export requires UTF-8 object refs")
			}
			if val == "" || strings.HasPrefix(val, "--") || hasControlChars(val) || len(val) > 512 {
				return nil, rejectedErr(msgRefsRequired)
			}
			refs = append(refs, val)
		}
		if len(refs) == 0 || len(refs) > 64 {
			return nil, rejectedErr(msgRefsRequired)
		}
		out.ExportRefs = refs
	case "--mcp":
		out.Mode = ModeMCP
		loc, err := parseMCPLocator(cur)
		if err != nil {
			return nil, err
		}
		out.MCPHostLocator = loc
	case "--admin":
		if err := parseAdminArgs(cur, out); err != nil {
			return nil, err
		}
	case "--deep-dream":
		out.Mode = ModeDeepDream
		repoID, err := parseDeepDreamRepo(cur)
		if err != nil {
			return nil, err
		}
		out.DeepDreamRepoID = repoID
	case "--migrate-v2":
		if err := parseMigrateV2Args(cur, out); err != nil {
			return nil, err
		}
	default:
		return nil, usageErr()
	}

	if cur.hasMore() {
		return nil, usageErr()
	}
	return out, nil
}

func parsePathArg(cur *argCursor) (string, error) {
	val, ok := cur.next()
	if !ok {
		return "", usageErr()
	}
	if val == "" || strings.HasPrefix(val, "--") {
		return "", rejectedErr(msgPathRequired)
	}
	return val, nil
}

func parseHostTarget(cur *argCursor) (HostTarget, error) {
	val, ok := cur.next()
	if !ok {
		return "", rejectedErr(msgHostTargetRequired)
	}
	switch val {
	case "codex":
		return HostCodex, nil
	case "pi":
		return HostPi, nil
	case "agy":
		return HostAgy, nil
	default:
		return "", rejectedErr(msgHostTargetRequired)
	}
}

func parseInstallArgs(cur *argCursor, out *Args) error {
	out.Mode = ModeInstall
	var (
		host       *HostTarget
		executable string
		liveCanary bool
	)
	for {
		arg, ok := cur.next()
		if !ok {
			break
		}
		switch {
		case arg == "--host":
			if host != nil {
				return usageErr()
			}
			h, err := parseHostTarget(cur)
			if err != nil {
				return err
			}
			host = &h
		case arg == "--live-canary":
			if liveCanary {
				return usageErr()
			}
			liveCanary = true
		case strings.HasPrefix(arg, "--"):
			if executable != "" {
				return usageErr()
			}
			return rejectedErr(msgPathRequired)
		case executable == "":
			if arg == "" {
				return rejectedErr(msgHostRequired)
			}
			executable = arg
		default:
			return usageErr()
		}
	}
	if executable == "" {
		return rejectedErr(msgHostRequired)
	}
	out.InstallHost = host
	out.InstallExecutable = executable
	out.LiveCanary = liveCanary
	return nil
}

func parseUninstallHost(cur *argCursor) (UninstallHostTarget, error) {
	flag, ok := cur.next()
	if !ok {
		return UninstallCodex, nil
	}
	if flag != "--host" {
		return "", usageErr()
	}
	val, ok := cur.next()
	if !ok {
		return "", rejectedErr(msgUninstallHostReq)
	}
	switch val {
	case "codex":
		return UninstallCodex, nil
	case "pi":
		return UninstallPi, nil
	case "agy":
		return UninstallAgy, nil
	case "all":
		return UninstallAll, nil
	default:
		return "", rejectedErr(msgUninstallHostReq)
	}
}

func parseDoctorRefresh(cur *argCursor) (*RefreshHostSpec, error) {
	flag, ok := cur.next()
	if !ok {
		return nil, nil
	}
	if flag != "--refresh-host" {
		return nil, usageErr()
	}
	var (
		host       *HostTarget
		executable string
	)
	for {
		arg, ok := cur.next()
		if !ok {
			break
		}
		switch {
		case arg == "--host":
			if host != nil {
				return nil, usageErr()
			}
			h, err := parseHostTarget(cur)
			if err != nil {
				return nil, err
			}
			host = &h
		case strings.HasPrefix(arg, "--"):
			if executable != "" {
				return nil, usageErr()
			}
			return nil, rejectedErr(msgPathRequired)
		case executable == "":
			if arg == "" {
				return nil, usageErr()
			}
			executable = arg
		default:
			return nil, usageErr()
		}
	}
	switch {
	case executable != "":
		return &RefreshHostSpec{Host: host, Executable: executable}, nil
	case host != nil:
		return &RefreshHostSpec{Registered: host}, nil
	default:
		return nil, usageErr()
	}
}

func parseMCPLocator(cur *argCursor) (*HostLocator, error) {
	flag, ok := cur.next()
	if !ok {
		return nil, nil
	}
	if flag != "--host-executable" {
		return nil, rejectedErr(msgMCPLocatorRequired)
	}
	exe, err := parsePathArg(cur)
	if err != nil {
		return nil, rejectedErr(msgMCPLocatorRequired)
	}
	cfgFlag, ok := cur.next()
	if !ok || cfgFlag != "--host-config" {
		return nil, rejectedErr(msgMCPLocatorRequired)
	}
	cfg, err := parsePathArg(cur)
	if err != nil || !filepath.IsAbs(exe) || !filepath.IsAbs(cfg) {
		return nil, rejectedErr(msgMCPLocatorRequired)
	}
	return &HostLocator{Executable: exe, Config: cfg}, nil
}

func parseAdminArgs(cur *argCursor, out *Args) error {
	subject, ok := cur.next()
	if !ok {
		return rejectedErr(msgAdminRequired)
	}
	switch subject {
	case "repository":
		out.Mode = ModeAdminRepository
		rawAction, ok := cur.next()
		if !ok {
			return rejectedErr(msgAdminRequired)
		}
		var action ipc.RepositoryAccessAction
		switch rawAction {
		case "disable":
			action = ipc.RepositoryAccessDisable
		case "enable":
			action = ipc.RepositoryAccessEnable
		case "rescan":
			action = ipc.RepositoryAccessRescan
		default:
			return rejectedErr(msgAdminRequired)
		}
		rawRepo, ok := cur.next()
		if !ok {
			return rejectedErr(msgAdminRequired)
		}
		repoID, err := model.ParseRepositoryID(rawRepo)
		if err != nil {
			return rejectedErr(msgAdminRequired)
		}
		rawRev, ok := cur.next()
		if !ok {
			return rejectedErr(msgAdminRequired)
		}
		rev, ok := parseStrictPositiveUint32(rawRev)
		if !ok {
			return rejectedErr(msgAdminRequired)
		}
		out.AdminRepoAction = action
		out.AdminRepoID = repoID
		out.AdminRepoExpected = rev
		if action == ipc.RepositoryAccessDisable {
			return nil
		}
		rawWT, ok := cur.next()
		if !ok {
			return rejectedErr(msgAdminRequired)
		}
		wtID, err := model.ParseWorktreeID(rawWT)
		if err != nil {
			return rejectedErr(msgAdminRequired)
		}
		out.AdminRepoWorktreeID = &wtID
		if rawInv, ok := cur.next(); ok {
			invID, err := model.ParseJobID(rawInv)
			if err != nil {
				return rejectedErr(msgAdminRequired)
			}
			out.AdminRepoInventory = &invID
		}
		return nil

	case "session":
		out.Mode = ModeAdminSession
		rawAction, ok := cur.next()
		if !ok {
			return rejectedErr(msgAdminRequired)
		}
		switch rawAction {
		case "queue":
			out.AdminSessionAction = AdminSessionQueue
		case "revoke":
			out.AdminSessionAction = AdminSessionRevoke
		default:
			return rejectedErr(msgAdminRequired)
		}
		sessionID, ok := cur.next()
		if !ok || !validAdminSessionID(sessionID) {
			return rejectedErr(msgAdminRequired)
		}
		out.AdminSessionID = sessionID
		return nil

	default:
		return rejectedErr(msgAdminRequired)
	}
}

func parseDeepDreamRepo(cur *argCursor) (*model.RepositoryID, error) {
	flag, ok := cur.next()
	if !ok {
		return nil, nil
	}
	if flag != "--repo" {
		return nil, usageErr()
	}
	rawRepo, ok := cur.next()
	if !ok {
		return nil, rejectedErr(msgDeepDreamRepoReq)
	}
	repoID, err := model.ParseRepositoryID(rawRepo)
	if err != nil {
		return nil, rejectedErr(msgDeepDreamRepoReq)
	}
	return &repoID, nil
}

func parseMigrateV2Args(cur *argCursor, out *Args) error {
	out.Mode = ModeMigrateV2
	opts := MigrateOptions{ConfigPath: out.ConfigPath}
	var (
		seenSource  bool
		seenTarget  bool
		seenDryRun  bool
		seenRawEvid bool
		seenForce   bool
		seenReport  bool
	)
	for {
		arg, ok := cur.next()
		if !ok {
			break
		}
		switch arg {
		case "--source":
			if seenSource {
				return rejectedErr(msgMigrateArgInvalid)
			}
			p, err := parsePathArg(cur)
			if err != nil {
				return rejectedErr(msgMigrateSourceReq)
			}
			opts.SourceDir = p
			seenSource = true
		case "--target":
			if seenTarget {
				return rejectedErr(msgMigrateArgInvalid)
			}
			p, err := parsePathArg(cur)
			if err != nil {
				return rejectedErr(msgMigrateArgInvalid)
			}
			opts.TargetDir = p
			seenTarget = true
		case "--dry-run":
			if seenDryRun {
				return rejectedErr(msgMigrateArgInvalid)
			}
			opts.DryRun = true
			seenDryRun = true
		case "--include-raw-evidence":
			if seenRawEvid {
				return rejectedErr(msgMigrateArgInvalid)
			}
			opts.IncludeRawEvidence = true
			seenRawEvid = true
		case "--force-vitality":
			if seenForce {
				return rejectedErr(msgMigrateArgInvalid)
			}
			opts.ForceVitality = true
			seenForce = true
		case "--report-json":
			if seenReport {
				return rejectedErr(msgMigrateArgInvalid)
			}
			p, err := parsePathArg(cur)
			if err != nil {
				return rejectedErr(msgMigrateArgInvalid)
			}
			opts.ReportJSONPath = p
			seenReport = true
		default:
			return rejectedErr(msgMigrateArgInvalid)
		}
	}
	if !seenSource || opts.SourceDir == "" {
		return rejectedErr(msgMigrateSourceReq)
	}
	out.Migrate = opts
	return nil
}

func validAdminSessionID(value string) bool {
	if len(value) == 0 || len(value) > 256 || strings.HasPrefix(value, "--") {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
		if !ok {
			return false
		}
	}
	return true
}

func parseStrictUint16(s string) (uint16, bool) {
	if len(s) == 0 || len(s) > 5 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

func parseStrictPositiveUint32(s string) (uint32, bool) {
	if len(s) == 0 || len(s) > 10 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint32(v), true
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ResolveConfigPath resolves the EverTrace configuration file with strict
// precedence: `--config` > `EVERTRACE_CONFIG` > `$HOME/.evertrace/config.toml`
// (explicitly ignoring `XDG_CONFIG_HOME`).
func ResolveConfigPath(explicit string, lookupEnv func(string) (string, bool)) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if val, ok := lookupEnv("EVERTRACE_CONFIG"); ok {
		return val, nil
	}
	home, ok := lookupEnv("HOME")
	if !ok || home == "" {
		return "", errors.New("HOME unavailable for default EverTrace configuration")
	}
	return filepath.Join(home, ".evertrace", "config.toml"), nil
}

// LoadEffectiveConfig resolves, reads, and strictly validates config.toml.
func LoadEffectiveConfig(explicit string, lookupEnv func(string) (string, bool)) (*config.EffectiveConfig, string, error) {
	cfgPath, err := ResolveConfigPath(explicit, lookupEnv)
	if err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, cfgPath, err
	}
	eff, err := config.ParseTOML(string(raw))
	if err != nil {
		return nil, cfgPath, err
	}
	return eff, cfgPath, nil
}

// ResolveDataDir resolves runtime.data_dir using the supplied environment lookup.
func ResolveDataDir(raw string, lookupEnv func(string) (string, bool)) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	home, _ := lookupEnv("HOME")
	return ipc.ResolveDataDir(raw, home, lookupEnv)
}

// Usage returns the authoritative CLI usage guide.
func Usage() string {
	return `usage: evertrace [--config PATH] MODE [MODE ARGUMENTS]

Top-level modes are mutually exclusive. --config PATH is accepted only before
the mode. Running without arguments prints this help; it never installs or
starts a service.

Modes:
  --help
  --version
  --daemon [--maintenance]
      Run the evertraced of this installation package in the foreground. This
      process is replaced by that program and keeps its signals and exit status.
  --web [--port PORT]
      Request an on-demand local WebUI lease from the running daemon in the foreground.
      Default: 127.0.0.1:18473 (pass --port 0 for an ephemeral port).
  --doctor [--refresh-host [--host codex|pi|agy] [HOST_EXECUTABLE]]
  --config-check
  --config-show | --config-show-effective
  --config-reload [--socket ABSOLUTE_SOCKET_PATH]
  --install HOST_EXECUTABLE [--host codex|pi|agy] [--live-canary]
  --uninstall [--host codex|pi|agy|all]
  --upgrade
      Verify the existing native store offline.
  --compact
      Compact the SQLite store and reclaim space offline.
  --backup create
  --backup verify BACKUP_JOB_ID
  --restore BACKUP_PATH
  --export OBJECT_REF [OBJECT_REF ...] (1 to 64 selected current objects)
  --mcp [--host-executable ABSOLUTE_HOST_EXECUTABLE --host-config ABSOLUTE_CONFIG_PATH]
  --admin session queue|revoke SESSION_ID
  --admin repository disable REPOSITORY_ID REVISION
  --admin repository enable|rescan REPOSITORY_ID REVISION WORKTREE_ID [INVENTORY_JOB_ID]
  --deep-dream [--repo REPOSITORY_ID]
      Queue a manual Deep Dream memory governance run via the running daemon.
  --migrate-v2 --source OLD_DATA_DIR [--target NEW_DATA_DIR] [--dry-run] [--include-raw-evidence] [--force-vitality] [--report-json PATH]
      Migrate an existing Rust v1 data directory into a Go v2 native store offline.

Backup commands submit durable jobs. Exit 0 means queued, not completed.
Use evertrace --web and inspect the job in System for its final result.`
}

func absPath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func formatReloadOutcome(o ipc.ConfigReloadOutcome) string {
	switch o {
	case ipc.ConfigReloadPrepared:
		return "Prepared"
	case ipc.ConfigReloadApplied:
		return "Applied"
	case ipc.ConfigReloadRejected:
		return "Rejected"
	case ipc.ConfigReloadRestartRequired:
		return "RestartRequired"
	default:
		return string(o)
	}
}

func formatHealthMode(m ipc.HealthMode) string {
	switch m {
	case ipc.HealthModeNormal:
		return "Normal"
	case ipc.HealthModeMaintenance:
		return "Maintenance"
	default:
		return string(m)
	}
}

func formatCanaryStatus(s ipc.HostCanaryStatus) string {
	switch s {
	case ipc.HostCanaryNotRun:
		return "NotRun"
	case ipc.HostCanaryRunning:
		return "Running"
	case ipc.HostCanaryUnavailable:
		return "Unavailable"
	case ipc.HostCanaryBudgetExceeded:
		return "BudgetExceeded"
	case ipc.HostCanaryEvidenceMissing:
		return "EvidenceMissing"
	case ipc.HostCanaryTimedOut:
		return "TimedOut"
	case ipc.HostCanaryIdentityChanged:
		return "IdentityChanged"
	case ipc.HostCanaryInterrupted:
		return "Interrupted"
	case ipc.HostCanaryObserved:
		return "Observed"
	default:
		return string(s)
	}
}

func formatDiagState(s ipc.HumanDiagnosticState) string {
	switch s {
	case ipc.HumanDiagChecked:
		return "Checked"
	case ipc.HumanDiagUnavailable:
		return "Unavailable"
	case ipc.HumanDiagInconsistent:
		return "Inconsistent"
	case ipc.HumanDiagNotChecked:
		return "NotChecked"
	case ipc.HumanDiagNotRun:
		return "NotRun"
	case ipc.HumanDiagDisabled:
		return "Disabled"
	case ipc.HumanDiagExhausted:
		return "Exhausted"
	case ipc.HumanDiagHistorical:
		return "Historical"
	default:
		return string(s)
	}
}

func formatOptBool(v *bool) string {
	if v == nil {
		return "None"
	}
	return fmt.Sprintf("Some(%t)", *v)
}

func formatOptUint64(v *uint64) string {
	if v == nil {
		return "None"
	}
	return fmt.Sprintf("Some(%d)", *v)
}
