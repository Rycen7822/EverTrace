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
	sigCh := d.signals
	if sigCh == nil {
		ownSigCh := make(chan os.Signal, 2)
		signal.Notify(ownSigCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(ownSigCh)
		sigCh = ownSigCh
	}

	leaseCtx, cancelLease := context.WithCancel(ctx)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-sigCh:
			cancelLease()
		case <-leaseCtx.Done():
		}
	}()
	defer func() {
		cancelLease()
		<-watchDone
	}()

	checkStopped := func() bool {
		if leaseCtx.Err() != nil {
			return true
		}
		select {
		case <-sigCh:
			cancelLease()
			return true
		default:
			return false
		}
	}

	eff, _, err := LoadEffectiveConfig(cfgPath, d.lookupEnv)
	if err != nil {
		return err
	}
	dataDir, err := resolveDataDir(eff.Config().Runtime.DataDir, d.lookupEnv)
	if err != nil {
		return err
	}
	if checkStopped() {
		return nil
	}
	socketPath := filepath.Join(dataDir, ipc.SocketRelPath)
	configHash := eff.HashHex()

	connectCtx, cancelConnect := context.WithTimeout(leaseCtx, d.webConnectTimeout)
	client, err := ipc.Connect(connectCtx, socketPath, d.buildVersion, ipc.ClientWeb, d.webConnectTimeout)
	cancelConnect()
	if err != nil {
		if checkStopped() {
			return nil
		}
		if errors.Is(err, ipc.ErrTimeout) {
			return errors.New("daemon preflight exceeded 5 seconds; start the matching evertrace --daemon first")
		}
		return fmt.Errorf("cannot connect to the matching private daemon; start evertrace --daemon first (%w)", err)
	}

	closeFinished := make(chan struct{})
	stopClose := context.AfterFunc(leaseCtx, func() {
		defer close(closeFinished)
		_ = client.Close()
	})
	defer func() {
		if !stopClose() {
			<-closeFinished
		}
		_ = client.Close()
	}()
	if checkStopped() {
		return nil
	}

	ready, done, err := client.HoldWebLease(leaseCtx, port, configHash)
	if err != nil {
		if checkStopped() {
			return nil
		}
		if code, ok := ipc.ErrorCodeOf(err); ok {
			switch code {
			case model.ErrorMaintenanceMode:
				return errors.New("daemon is currently in maintenance mode; retry once maintenance completes")
			case model.ErrorConflict:
				return fmt.Errorf(
					"web lease conflict on port %d (port in use, another --web session active, "+
						"or config mismatch; try --web --port 0): %w",
					port, err,
				)
			}
		}
		return fmt.Errorf("failed to acquire WebUI lease from daemon: %w", err)
	}
	if checkStopped() {
		_ = client.Close()
		<-done
		return nil
	}

	if _, err := fmt.Fprintln(d.stdout, ready.URL); err != nil {
		stopped := checkStopped()
		cancelLease()
		_ = client.Close()
		<-done
		if stopped {
			return nil
		}
		return err
	}

	select {
	case <-leaseCtx.Done():
		_ = client.Close()
		<-done
		return nil
	case leaseErr := <-done:
		stopped := checkStopped()
		cancelLease()
		_ = client.Close()
		if stopped {
			return nil
		}
		return leaseErr
	}
}
