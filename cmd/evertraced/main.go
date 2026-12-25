//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"

	"evertrace/internal/buildinfo"
	"evertrace/internal/config"
	"evertrace/internal/daemon"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/web"
)

func main() {
	// Keep stdout clean for `--version`; all operational logs go to stderr.
	log.SetOutput(os.Stderr)
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	parsed, err := daemon.ParseStartupArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "evertraced: %v\n", err)
		return 1
	}
	if parsed.Version {
		fmt.Fprintf(stdout, "evertraced %s\n", buildinfo.Version)
		return 0
	}

	opts := daemon.Options{
		ConfigPath:      parsed.ConfigPath,
		Maintenance:     parsed.Maintenance,
		BrowseOnly:      parsed.BrowseOnly,
		VerifyJournal:   parsed.VerifyJournal,
		BuildVersion:    buildinfo.Version,
		WebLeaseFactory: newWebLeaseStarter,
	}
	if err := daemon.Run(ctx, opts); err != nil {
		fmt.Fprintf(stderr, "evertraced: %v\n", err)
		return 1
	}
	return 0
}

// newWebLeaseStarter plugs the real embedded internal/web.Server into
// internal/daemon's WebLeaseStarter seam without coupling internal/daemon
// to net/http or internal/web.
func newWebLeaseStarter(d *daemon.Daemon) daemon.WebLeaseStarter {
	return daemon.WebLeaseStarterFunc(func(_ context.Context, port uint16) (string, func(context.Context) error, error) {
		srv, err := web.NewServer(web.Options{
			Store:         d.Store(),
			ConfigManager: d.ConfigManager(),
			Review:        d.ReviewService(),
			Ops:           d.OpsService(),
			Forgetting:    d.ForgettingEngine(),
			Port:          port,
			HealthStatus:  d.HealthStatus,
			TriggerDeepDream: func(ctx context.Context, repoID *model.RepositoryID) (*ipc.DeepDreamTriggerResponse, error) {
				return d.TriggerDeepDream(ctx, model.NewRequestID(), repoID)
			},
			QueueSessionImport:  d.QueueSessionImport,
			RevokeSessionAccess: d.RevokeSessionAccess,
			RunRegisteredHostCanary: func(ctx context.Context, hostID string) (*ipc.HostCanaryDiagnostic, error) {
				return d.RunRegisteredHostCanary(ctx, hostID, nil)
			},
			ConfigRead: d.ConfigRead,
			ConfigWriteOptimistic: func(ctx context.Context, requestID, source, expectedFileHash string) (*ipc.ConfigReloadResponse, error) {
				return d.ConfigWriteOptimistic(ctx, requestID, source, expectedFileHash, config.ReloadSourceWeb)
			},
			ConfigReload: func(ctx context.Context, requestID string) (*ipc.ConfigReloadResponse, error) {
				return d.ConfigReload(ctx, requestID, config.ReloadSourceWeb)
			},
		})
		if err != nil {
			return "", nil, err
		}
		if _, err := srv.Start(port); err != nil {
			return "", nil, err
		}
		return srv.Addr(), srv.Shutdown, nil
	})
}
