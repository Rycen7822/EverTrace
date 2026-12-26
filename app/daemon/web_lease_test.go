//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/core/model"
)

func waitSignal(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

func waitErr(t *testing.T, ch <-chan error, msg string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
		return nil
	}
}

func assertNotReady[T any](t *testing.T, ch <-chan T, msg string) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("%s: got %v", msg, v)
	default:
	}
}

func TestWebLeaseControllerCloseWhileStartLeaseErrors(t *testing.T) {
	t.Run("eaddrinuse", func(t *testing.T) {
		entered, canceled, unblock := make(chan struct{}), make(chan struct{}), make(chan struct{})
		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(entered)
			go func() { <-ctx.Done(); close(canceled) }()
			<-unblock
			return "", nil, syscall.EADDRINUSE
		}))
		rel := make(chan struct{})
		defer close(rel)

		acqErrCh := make(chan error, 1)
		go func() { _, err := ctrl.Acquire(context.Background(), 19401, rel); acqErrCh <- err }()
		<-entered

		closeErrCh := make(chan error, 1)
		go func() { closeErrCh <- ctrl.Close(2 * time.Second) }()
		waitSignal(t, canceled, "Close did not cancel StartLease context")
		assertNotReady(t, closeErrCh, "Close returned early while StartLease in flight")

		close(unblock)
		assertIPCErrorCode(t, waitErr(t, acqErrCh, "Acquire hung"), model.ErrorConflict)
		if err := waitErr(t, closeErrCh, "Close hung"); err != nil {
			t.Fatalf("Close err = %v, want nil", err)
		}
		if ctrl.Active() {
			t.Fatal("expected Active() == false after Close")
		}
	})

	t.Run("context_canceled_by_close", func(t *testing.T) {
		entered := make(chan struct{})
		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(entered)
			<-ctx.Done()
			return "", nil, ctx.Err()
		}))
		rel := make(chan struct{})
		defer close(rel)

		acqErrCh := make(chan error, 1)
		go func() { _, err := ctrl.Acquire(context.Background(), 19402, rel); acqErrCh <- err }()
		<-entered

		if err := ctrl.Close(2 * time.Second); err != nil {
			t.Fatalf("Close err = %v, want nil", err)
		}
		assertIPCErrorCode(t, waitErr(t, acqErrCh, "Acquire hung"), model.ErrorMaintenanceMode)
		if ctrl.Active() {
			t.Fatal("expected Active() == false after Close")
		}
	})

	t.Run("invalid_bound_addr_during_close", func(t *testing.T) {
		entered, canceled, unblock := make(chan struct{}), make(chan struct{}), make(chan struct{})
		shutEntered, shutUnblock := make(chan struct{}), make(chan struct{})
		var shutdownCalls atomic.Int32
		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(entered)
			go func() { <-ctx.Done(); close(canceled) }()
			<-unblock
			return "0.0.0.0:19403", func(shutCtx context.Context) error {
				shutdownCalls.Add(1)
				close(shutEntered)
				<-shutUnblock
				return shutCtx.Err()
			}, nil
		}))
		rel := make(chan struct{})
		defer close(rel)

		acqErrCh := make(chan error, 1)
		go func() { _, err := ctrl.Acquire(context.Background(), 19403, rel); acqErrCh <- err }()
		<-entered

		closeErrCh := make(chan error, 1)
		go func() { closeErrCh <- ctrl.Close(2 * time.Second) }()
		waitSignal(t, canceled, "Close did not cancel StartLease")
		close(unblock)
		waitSignal(t, shutEntered, "shutdownFn not invoked for invalid addr during Close")
		assertNotReady(t, closeErrCh, "Close returned before shutdownFn completed")

		close(shutUnblock)
		if err := waitErr(t, closeErrCh, "Close hung"); err != nil {
			t.Fatalf("Close err = %v, want nil", err)
		}
		if err := waitErr(t, acqErrCh, "Acquire hung"); err == nil {
			t.Fatal("expected Acquire error, got nil")
		}
		if shutdownCalls.Load() != 1 || ctrl.Active() {
			t.Fatalf("shutdownCalls=%d active=%v, want 1/false", shutdownCalls.Load(), ctrl.Active())
		}
	})
}

func TestWebLeaseControllerCloseWhileStartLeaseSucceeds(t *testing.T) {
	t.Run("waits_for_shutdown_and_prevents_leak", func(t *testing.T) {
		entered, canceled, unblock := make(chan struct{}), make(chan struct{}), make(chan struct{})
		shutEntered, shutUnblock := make(chan struct{}), make(chan struct{})
		var shutdownCalls atomic.Int32
		shutSentinel := errors.New("shutdown flush warning")

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(entered)
			go func() { <-ctx.Done(); close(canceled) }()
			<-unblock
			return "127.0.0.1:19411", func(shutCtx context.Context) error {
				shutdownCalls.Add(1)
				if dl, ok := shutCtx.Deadline(); !ok || time.Until(dl) <= 0 {
					return fmt.Errorf("expected positive shutdown deadline, ok=%v", ok)
				}
				close(shutEntered)
				<-shutUnblock
				return shutSentinel
			}, nil
		}))
		rel := make(chan struct{})
		defer close(rel)

		acqErrCh := make(chan error, 1)
		go func() { _, err := ctrl.Acquire(context.Background(), 19411, rel); acqErrCh <- err }()
		<-entered

		closeErrCh := make(chan error, 1)
		go func() { closeErrCh <- ctrl.Close(2 * time.Second) }()
		waitSignal(t, canceled, "Close did not cancel StartLease")
		assertNotReady(t, closeErrCh, "Close returned before StartLease finished")

		close(unblock)
		waitSignal(t, shutEntered, "shutdownFn never called after StartLease succeeded during Close")
		assertNotReady(t, closeErrCh, "Close returned before shutdownFn finished")

		close(shutUnblock)
		if err := waitErr(t, closeErrCh, "Close hung"); !errors.Is(err, shutSentinel) {
			t.Fatalf("Close err = %v, want %v", err, shutSentinel)
		}
		assertIPCErrorCode(t, waitErr(t, acqErrCh, "Acquire hung"), model.ErrorMaintenanceMode)
		if shutdownCalls.Load() != 1 || ctrl.Active() {
			t.Fatalf("shutdownCalls=%d active=%v, want 1/false", shutdownCalls.Load(), ctrl.Active())
		}
	})

	t.Run("close_timeout_bounded_and_late_start_still_shuts_down", func(t *testing.T) {
		entered, unblock := make(chan struct{}), make(chan struct{})
		shutdownDone := make(chan error, 1)
		var shutdownCalls atomic.Int32

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(_ context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(entered)
			<-unblock
			return "127.0.0.1:19412", func(shutCtx context.Context) error {
				shutdownCalls.Add(1)
				shutdownDone <- shutCtx.Err()
				return shutCtx.Err()
			}, nil
		}))
		rel := make(chan struct{})
		defer close(rel)

		acqErrCh := make(chan error, 1)
		go func() { _, err := ctrl.Acquire(context.Background(), 19412, rel); acqErrCh <- err }()
		<-entered

		start := time.Now()
		if err := ctrl.Close(50 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Close err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Close took %v, expected bounded by ~50ms", elapsed)
		}

		close(unblock)
		if err := waitErr(t, shutdownDone, "late shutdownFn never called"); err != nil {
			t.Fatalf("late shutdownFn received expired context: %v", err)
		}
		assertIPCErrorCode(t, waitErr(t, acqErrCh, "Acquire hung"), model.ErrorMaintenanceMode)
		if shutdownCalls.Load() != 1 || ctrl.Active() {
			t.Fatalf("shutdownCalls=%d active=%v, want 1/false", shutdownCalls.Load(), ctrl.Active())
		}
	})
}

func TestWebLeaseControllerReleaseWhileStartLeaseSucceeds(t *testing.T) {
	entered, canceled, unblock := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var startCalls, shutdownCalls atomic.Int32
	ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
		n := startCalls.Add(1)
		if n == 1 {
			close(entered)
			go func() { <-ctx.Done(); close(canceled) }()
			<-unblock
		}
		return fmt.Sprintf("127.0.0.1:%d", 19420+int(n)), func(_ context.Context) error {
			shutdownCalls.Add(1)
			return nil
		}, nil
	}))

	release1 := make(chan struct{})
	acqErrCh := make(chan error, 1)
	go func() { _, err := ctrl.Acquire(context.Background(), 0, release1); acqErrCh <- err }()

	<-entered
	close(release1)
	waitSignal(t, canceled, "closing release did not cancel StartLease")
	close(unblock)

	if err := waitErr(t, acqErrCh, "Acquire hung"); err == nil {
		t.Fatal("expected Acquire error when release closed during StartLease")
	}
	if shutdownCalls.Load() != 1 || ctrl.Active() {
		t.Fatalf("shutdownCalls=%d active=%v, want 1/false", shutdownCalls.Load(), ctrl.Active())
	}

	ready, err := ctrl.Acquire(context.Background(), 0, make(chan struct{}))
	if err != nil || ready.Port != 19422 {
		t.Fatalf("second Acquire = (%+v, %v), want port 19422", ready, err)
	}
	if err := ctrl.Close(2 * time.Second); err != nil || shutdownCalls.Load() != 2 {
		t.Fatalf("Close err=%v shutdownCalls=%d, want nil/2", err, shutdownCalls.Load())
	}
}

func TestWebLeaseControllerConcurrentAcquireAndCloseStress(t *testing.T) {
	for iter := range 150 {
		var startedWithShutdown, shutdownCount atomic.Int64
		mode, port := iter%4, 19500+(iter%100)

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			switch mode {
			case 0:
				runtime.Gosched()
			case 1:
				select {
				case <-ctx.Done():
					if iter%2 == 0 {
						return "", nil, ctx.Err()
					}
				case <-time.After(100 * time.Microsecond):
				}
			case 2:
				runtime.Gosched()
				return "", nil, syscall.EADDRINUSE
			case 3:
				runtime.Gosched()
				startedWithShutdown.Add(1)
				return "0.0.0.0:19599", func(_ context.Context) error {
					runtime.Gosched()
					shutdownCount.Add(1)
					return nil
				}, nil
			}
			startedWithShutdown.Add(1)
			return fmt.Sprintf("127.0.0.1:%d", port), func(_ context.Context) error {
				runtime.Gosched()
				shutdownCount.Add(1)
				return nil
			}, nil
		}))

		startGate := make(chan struct{})
		var wg sync.WaitGroup
		for g := range 5 {
			rel := make(chan struct{})
			if (g+iter)%2 == 0 {
				wg.Add(1)
				go func(ch chan struct{}) { defer wg.Done(); <-startGate; runtime.Gosched(); close(ch) }(rel)
			}
			wg.Add(1)
			go func(ch chan struct{}) {
				defer wg.Done()
				<-startGate
				_, _ = ctrl.Acquire(context.Background(), uint16(port), ch)
			}(rel)
		}
		for c := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-startGate
				if idx == 1 {
					runtime.Gosched()
				}
				if err := ctrl.Close(2 * time.Second); err != nil {
					t.Errorf("iter %d close %d unexpected err: %v", iter, idx, err)
				}
			}(c)
		}
		close(startGate)
		wg.Wait()

		if got, want := shutdownCount.Load(), startedWithShutdown.Load(); got != want || ctrl.Active() {
			t.Fatalf("iter %d (mode=%d): shutdown=%d started=%d active=%v", iter, mode, got, want, ctrl.Active())
		}
		before := startedWithShutdown.Load()
		_, err := ctrl.Acquire(context.Background(), uint16(port), make(chan struct{}))
		assertIPCErrorCode(t, err, model.ErrorMaintenanceMode)
		if startedWithShutdown.Load() != before {
			t.Fatalf("iter %d: post-Close Acquire invoked StartLease", iter)
		}
	}
}
