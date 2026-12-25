//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

func runWeb(ctx context.Context, cfgPath string, port uint16, d *resolvedDeps) error {
	eff, _, err := LoadEffectiveConfig(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	dataDir, err := ResolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return err
	}
	socketPath := filepath.Join(dataDir, ipc.SocketRelPath)
	configHash := eff.HashHex()

	connectCtx, cancelConnect := context.WithTimeout(ctx, d.webConnectTimeout)
	client, err := ipc.Connect(connectCtx, socketPath, d.buildVersion, ipc.ClientWeb, d.webConnectTimeout)
	cancelConnect()
	if err != nil {
		if errors.Is(err, ipc.ErrTimeout) {
			return errors.New("daemon preflight exceeded 5 seconds; start the matching evertrace --daemon first")
		}
		return fmt.Errorf("cannot connect to the matching private daemon; start evertrace --daemon first (%w)", err)
	}

	leaseCtx, cancelLease := context.WithCancel(ctx)
	defer cancelLease()

	ready, done, err := client.HoldWebLease(leaseCtx, port, configHash)
	if err != nil {
		_ = client.Close()
		if code, ok := ipc.ErrorCodeOf(err); ok {
			switch code {
			case model.ErrorMaintenanceMode:
				return errors.New("daemon is currently in maintenance mode; retry once maintenance completes")
			case model.ErrorConflict:
				return fmt.Errorf("web lease conflict on port %d (port in use, another --web session active, or config mismatch; try --web --port 0): %w", port, err)
			}
		}
		return fmt.Errorf("failed to acquire WebUI lease from daemon: %w", err)
	}

	if _, err := fmt.Fprintln(d.stdout, ready.URL); err != nil {
		cancelLease()
		_ = client.Close()
		<-done
		return err
	}

	sigCh := d.signals
	var ownSigCh chan os.Signal
	if sigCh == nil {
		ownSigCh = make(chan os.Signal, 2)
		signal.Notify(ownSigCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(ownSigCh)
		sigCh = ownSigCh
	}

	select {
	case <-sigCh:
		cancelLease()
		_ = client.Close()
		<-done
		return nil
	case <-ctx.Done():
		cancelLease()
		_ = client.Close()
		<-done
		return nil
	case leaseErr := <-done:
		cancelLease()
		_ = client.Close()
		return leaseErr
	}
}
