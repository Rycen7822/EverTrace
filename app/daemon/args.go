//go:build linux

package daemon

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"evertrace/core/config"
)

const (
	UsageLine = "usage: evertraced [--config PATH] [--maintenance] [--browse-only] [--verify-journal]"

	DefaultConfigPollInterval = 1 * time.Second

	DefaultShutdownGrace = 2 * time.Second

	AlgorithmRevision uint32 = 1
)

type StartupArgs struct {
	Version       bool
	ConfigPath    string
	Maintenance   bool
	BrowseOnly    bool
	VerifyJournal bool
}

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

func ResolveConfigPath(explicit string, lookupEnv func(string) (string, bool)) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	cfgPath, err := config.DiscoverPathWithEnv(explicit, lookupEnv)
	if err != nil {
		return "", err
	}
	return filepath.Abs(cfgPath)
}

type Options struct {
	ConfigPath    string
	Maintenance   bool
	BrowseOnly    bool
	VerifyJournal bool

	BuildVersion               string
	LookupEnv                  func(string) (string, bool)
	Clock                      func() time.Time
	SignalCh                   <-chan os.Signal
	ConfigPollInterval         time.Duration
	ShutdownGrace              time.Duration
	Logger                     *slog.Logger
	LogWriter                  io.Writer
	WebLeaseStarter            WebLeaseStarter
	WebLeaseFactory            func(*Daemon) WebLeaseStarter
	RecoveryAdapterManifestID  string
	RecallCueAdapterManifestID string
}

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
