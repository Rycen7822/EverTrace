//go:build linux

// Package daemon orchestrates the EverTrace Go v2 single-writer background
// daemon (`evertraced`): 16-step boot sequence, dual-layer single-instance
// locking, 1s config hot-reload, MaintenanceBarrier dispatch gating, complete
// 16+1 UDS RPC routing, on-demand WebLease management, and 2s graceful teardown.
package daemon

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"evertrace/internal/config"
)

const (
	// UsageLine is the canonical usage text printed on invalid evertraced arguments.
	UsageLine = "usage: evertraced [--config PATH] [--maintenance] [--browse-only] [--verify-journal]"

	// DefaultConfigPollInterval is the 1-second background config watch tick.
	DefaultConfigPollInterval = 1 * time.Second

	// DefaultShutdownGrace is the 2-second graceful teardown deadline.
	DefaultShutdownGrace = 2 * time.Second

	// AlgorithmRevision is the daemon's reported health & diagnostics algorithm revision.
	AlgorithmRevision uint32 = 1
)

// StartupArgs holds parsed CLI startup flags for evertraced.
type StartupArgs struct {
	Version       bool
	ConfigPath    string
	Maintenance   bool
	BrowseOnly    bool
	VerifyJournal bool
}

// ParseStartupArgs parses evertraced command-line flags strictly:
//   - `--version` is accepted ONLY as the sole argument.
//   - `--config PATH`, `--maintenance`, `--browse-only`, `--verify-journal`
//     are order-independent and each may appear at most once.
func ParseStartupArgs(args []string) (StartupArgs, error) {
	if len(args) == 1 && args[0] == "--version" {
		return StartupArgs{Version: true}, nil
	}

	var parsed StartupArgs
	hasConfig := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--config" && !hasConfig:
			if i+1 >= len(args) || args[i+1] == "" {
				return StartupArgs{}, errors.New("--config requires a path")
			}
			i++
			parsed.ConfigPath = args[i]
			hasConfig = true
		case arg == "--maintenance" && !parsed.Maintenance:
			parsed.Maintenance = true
		case arg == "--browse-only" && !parsed.BrowseOnly:
			parsed.BrowseOnly = true
		case arg == "--verify-journal" && !parsed.VerifyJournal:
			parsed.VerifyJournal = true
		default:
			return StartupArgs{}, errors.New(UsageLine)
		}
	}
	return parsed, nil
}

// ResolveConfigPath resolves the active config path with exact EverTrace precedence:
//  1. explicit `--config PATH`
//  2. `EVERTRACE_CONFIG` environment variable
//  3. `$HOME/.evertrace/config.toml` (explicitly NOT XDG_CONFIG_HOME)
func ResolveConfigPath(explicit string, lookupEnv func(string) (string, bool)) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	if envPath, ok := lookupEnv("EVERTRACE_CONFIG"); ok && envPath != "" {
		return filepath.Abs(envPath)
	}
	home, ok := lookupEnv("HOME")
	if !ok || home == "" {
		return "", errors.New("HOME unavailable for default EverTrace configuration")
	}
	return filepath.Abs(filepath.Join(home, ".evertrace", "config.toml"))
}

// Options configures daemon.Open and daemon.Run.
type Options struct {
	ConfigPath    string
	Maintenance   bool
	BrowseOnly    bool
	VerifyJournal bool

	// BuildVersion overrides buildinfo.Version in IPC handshakes (defaults to buildinfo.Version).
	BuildVersion string
	// LookupEnv overrides os.LookupEnv (useful in hermetic tests).
	LookupEnv func(string) (string, bool)
	// Clock overrides time.Now across subsystems (defaults to time.Now).
	Clock func() time.Time
	// SignalCh injects a pre-registered OS signal channel (defaults to SIGTERM+SIGINT).
	SignalCh <-chan os.Signal
	// ConfigPollInterval overrides the 1s config watch interval (defaults to 1s).
	ConfigPollInterval time.Duration
	// ShutdownGrace overrides the 2s graceful teardown timeout (defaults to 2s).
	ShutdownGrace time.Duration
	// Logger overrides the daemon stderr logger (defaults to dynamic-level stderr slog).
	Logger *slog.Logger
	// LogWriter overrides the default stderr destination for the dynamic-level slog
	// handler when Logger is nil (defaults to os.Stderr).
	LogWriter io.Writer
	// WebLeaseStarter injects a static WebLeaseStarter (commonly used in unit tests).
	WebLeaseStarter WebLeaseStarter
	// WebLeaseFactory constructs a WebLeaseStarter once the Daemon subsystems are wired
	// (used by cmd/evertraced/main.go to plug in internal/web.Server with zero rework).
	WebLeaseFactory func(*Daemon) WebLeaseStarter
	// RecoveryAdapterManifestID optionally activates the ETRUN001 v4 recovery gate
	// with the given adapter manifest ID.
	RecoveryAdapterManifestID string
	// RecallCueAdapterManifestID optionally activates the ETRUN001 v4 recall cue gate
	// with the given adapter manifest ID.
	RecallCueAdapterManifestID string
}

// Config is an alias matching Plan 04 §6.1 (`daemon.Config`).
type Config = Options

func mapConfigLogLevel(level config.LogLevel) slog.Level {
	switch level {
	case config.LogLevelTrace, config.LogLevelDebug:
		return slog.LevelDebug
	case config.LogLevelWarn:
		return slog.LevelWarn
	case config.LogLevelError:
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func formatStartupErr(step string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", step, err)
}
