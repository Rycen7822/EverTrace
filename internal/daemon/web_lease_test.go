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

	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

func TestWebLeaseControllerCloseWhileStartLeaseErrors(t *testing.T) {
	t.Run("eaddrinuse", func(t *testing.T) {
		enteredStart := make(chan struct{})
		startCtxCanceled := make(chan struct{})
		unblockStart := make(chan struct{})

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(enteredStart)
			go func() {
				<-ctx.Done()
				close(startCtxCanceled)
			}()
			<-unblockStart
			return "", nil, syscall.EADDRINUSE
		}))

		release := make(chan struct{})
		defer close(release)

		acqErrCh := make(chan error, 1)
		go func() {
			_, err := ctrl.Acquire(context.Background(), 19401, release)
			acqErrCh <- err
		}()

		<-enteredStart

		closeErrCh := make(chan error, 1)
		go func() {
			closeErrCh <- ctrl.Close(2 * time.Second)
		}()

		select {
		case <-startCtxCanceled:
		case <-time.After(2 * time.Second):
			t.Errorf("Close did not cancel in-flight StartLease context")
		}

		// Close must wait for the in-flight StartLease to unwind before returning.
		select {
		case err := <-closeErrCh:
			t.Errorf("Close returned early while StartLease was still in flight: err=%v", err)
		default:
		}

		close(unblockStart)

		select {
		case err := <-acqErrCh:
			if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
				t.Fatalf("Acquire err = %v, want ErrorConflict", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Acquire did not return after unblocking StartLease")
		}

		select {
		case err := <-closeErrCh:
			if err != nil {
				t.Fatalf("Close err = %v, want nil", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Close did not return after StartLease errored")
		}

		if ctrl.Active() {
			t.Fatalf("expected Active() == false after Close")
		}
	})

	t.Run("context_canceled_by_close", func(t *testing.T) {
		enteredStart := make(chan struct{})

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(enteredStart)
			<-ctx.Done()
			return "", nil, ctx.Err()
		}))

		release := make(chan struct{})
		defer close(release)

		acqErrCh := make(chan error, 1)
		go func() {
			_, err := ctrl.Acquire(context.Background(), 19402, release)
			acqErrCh <- err
		}()

		<-enteredStart

		if err := ctrl.Close(2 * time.Second); err != nil {
			t.Fatalf("Close err = %v, want nil", err)
		}

		select {
		case err := <-acqErrCh:
			if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorMaintenanceMode {
				t.Fatalf("Acquire err = %v, want ErrorMaintenanceMode", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Acquire did not return after Close canceled StartLease")
		}

		if ctrl.Active() {
			t.Fatalf("expected Active() == false after Close")
		}
	})

	t.Run("invalid_bound_addr_during_close", func(t *testing.T) {
		enteredStart := make(chan struct{})
		startCtxCanceled := make(chan struct{})
		unblockStart := make(chan struct{})
		enteredShutdown := make(chan struct{})
		unblockShutdown := make(chan struct{})
		var shutdownCalls atomic.Int32

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(enteredStart)
			go func() {
				<-ctx.Done()
				close(startCtxCanceled)
			}()
			<-unblockStart
			return "0.0.0.0:19403", func(shutCtx context.Context) error {
				shutdownCalls.Add(1)
				close(enteredShutdown)
				<-unblockShutdown
				return shutCtx.Err()
			}, nil
		}))

		release := make(chan struct{})
		defer close(release)

		acqErrCh := make(chan error, 1)
		go func() {
			_, err := ctrl.Acquire(context.Background(), 19403, release)
			acqErrCh <- err
		}()

		<-enteredStart

		closeErrCh := make(chan error, 1)
		go func() {
			closeErrCh <- ctrl.Close(2 * time.Second)
		}()

		select {
		case <-startCtxCanceled:
		case <-time.After(2 * time.Second):
			t.Errorf("Close did not cancel in-flight StartLease context")
		}

		close(unblockStart)

		select {
		case <-enteredShutdown:
		case <-time.After(2 * time.Second):
			t.Fatalf("shutdownFn was not invoked for invalid addr during Close")
		}

		select {
		case err := <-closeErrCh:
			t.Fatalf("Close returned before shutdownFn completed: err=%v", err)
		default:
		}

		close(unblockShutdown)

		if err := <-closeErrCh; err != nil {
			t.Fatalf("Close err = %v, want nil", err)
		}
		if err := <-acqErrCh; err == nil {
			t.Fatalf("expected Acquire error, got nil")
		}
		if got := shutdownCalls.Load(); got != 1 {
			t.Fatalf("shutdownCalls = %d, want 1", got)
		}
		if ctrl.Active() {
			t.Fatalf("expected Active() == false after Close")
		}
	})
}

func TestWebLeaseControllerCloseWhileStartLeaseSucceeds(t *testing.T) {
	t.Run("waits_for_shutdown_and_prevents_leak", func(t *testing.T) {
		enteredStart := make(chan struct{})
		startCtxCanceled := make(chan struct{})
		unblockStart := make(chan struct{})
		enteredShutdown := make(chan struct{})
		unblockShutdown := make(chan struct{})

		var shutdownCalls atomic.Int32
		shutSentinel := errors.New("shutdown flush warning")

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(enteredStart)
			go func() {
				<-ctx.Done()
				close(startCtxCanceled)
			}()
			// Ignore ctx cancellation (like real web.NewServer + Start) and succeed anyway.
			<-unblockStart
			return "127.0.0.1:19411", func(shutCtx context.Context) error {
				shutdownCalls.Add(1)
				if dl, ok := shutCtx.Deadline(); !ok || time.Until(dl) <= 0 {
					return fmt.Errorf("expected positive shutdown deadline, ok=%v", ok)
				}
				close(enteredShutdown)
				<-unblockShutdown
				return shutSentinel
			}, nil
		}))

		release := make(chan struct{})
		defer close(release)

		acqErrCh := make(chan error, 1)
		go func() {
			_, err := ctrl.Acquire(context.Background(), 19411, release)
			acqErrCh <- err
		}()

		<-enteredStart

		closeErrCh := make(chan error, 1)
		go func() {
			closeErrCh <- ctrl.Close(2 * time.Second)
		}()

		select {
		case <-startCtxCanceled:
		case <-time.After(2 * time.Second):
			t.Errorf("Close did not cancel in-flight StartLease context")
		}

		// Close must still be waiting while StartLease is in flight.
		select {
		case err := <-closeErrCh:
			t.Fatalf("Close returned before StartLease completed: err=%v", err)
		default:
		}

		close(unblockStart)

		// shutdownFn MUST be called once StartLease returns.
		select {
		case <-enteredShutdown:
		case <-time.After(2 * time.Second):
			t.Fatalf("shutdownFn was NEVER called after StartLease succeeded during Close (HTTP server leak!)")
		}

		// Close must NOT return until shutdownFn finishes.
		select {
		case err := <-closeErrCh:
			t.Fatalf("Close returned before shutdownFn finished: err=%v", err)
		default:
		}

		close(unblockShutdown)

		select {
		case err := <-closeErrCh:
			if !errors.Is(err, shutSentinel) {
				t.Fatalf("Close err = %v, want %v", err, shutSentinel)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Close did not return after shutdownFn finished")
		}

		select {
		case err := <-acqErrCh:
			if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorMaintenanceMode {
				t.Fatalf("Acquire err = %v, want ErrorMaintenanceMode", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Acquire did not return after teardown")
		}

		if got := shutdownCalls.Load(); got != 1 {
			t.Fatalf("shutdownCalls = %d, want 1", got)
		}
		if ctrl.Active() {
			t.Fatalf("expected Active() == false after Close")
		}
	})

	t.Run("close_timeout_bounded_and_late_start_still_shuts_down", func(t *testing.T) {
		enteredStart := make(chan struct{})
		unblockStart := make(chan struct{})
		shutdownDone := make(chan error, 1)
		var shutdownCalls atomic.Int32

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(_ context.Context, _ uint16) (string, func(context.Context) error, error) {
			close(enteredStart)
			<-unblockStart
			return "127.0.0.1:19412", func(shutCtx context.Context) error {
				shutdownCalls.Add(1)
				err := shutCtx.Err()
				shutdownDone <- err
				return err
			}, nil
		}))

		release := make(chan struct{})
		defer close(release)

		acqErrCh := make(chan error, 1)
		go func() {
			_, err := ctrl.Acquire(context.Background(), 19412, release)
			acqErrCh <- err
		}()

		<-enteredStart

		start := time.Now()
		closeErr := ctrl.Close(50 * time.Millisecond)
		elapsed := time.Since(start)
		if !errors.Is(closeErr, context.DeadlineExceeded) {
			t.Fatalf("Close err = %v, want context.DeadlineExceeded", closeErr)
		}
		if elapsed > 1*time.Second {
			t.Fatalf("Close took %v, expected bounded by ~50ms timeout", elapsed)
		}

		// Now let the slow StartLease finish late: shutdownFn MUST STILL run with a fresh non-expired context!
		close(unblockStart)

		select {
		case err := <-shutdownDone:
			if err != nil {
				t.Fatalf("late shutdownFn received expired context: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("late shutdownFn was NEVER called after Close timed out")
		}

		select {
		case err := <-acqErrCh:
			if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorMaintenanceMode {
				t.Fatalf("Acquire err = %v, want ErrorMaintenanceMode", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Acquire did not finish")
		}

		if got := shutdownCalls.Load(); got != 1 {
			t.Fatalf("shutdownCalls = %d, want 1", got)
		}
		if ctrl.Active() {
			t.Fatalf("expected Active() == false after late teardown")
		}
	})
}

func TestWebLeaseControllerReleaseWhileStartLeaseSucceeds(t *testing.T) {
	enteredStart := make(chan struct{})
	startCtxCanceled := make(chan struct{})
	unblockStart := make(chan struct{})

	var (
		startCalls    atomic.Int32
		shutdownCalls atomic.Int32
	)

	ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
		n := startCalls.Add(1)
		if n == 1 {
			close(enteredStart)
			go func() {
				<-ctx.Done()
				close(startCtxCanceled)
			}()
			<-unblockStart
		}
		return fmt.Sprintf("127.0.0.1:%d", 19420+int(n)), func(_ context.Context) error {
			shutdownCalls.Add(1)
			return nil
		}, nil
	}))

	release1 := make(chan struct{})
	acqErrCh := make(chan error, 1)
	go func() {
		_, err := ctrl.Acquire(context.Background(), 0, release1)
		acqErrCh <- err
	}()

	<-enteredStart
	close(release1)

	select {
	case <-startCtxCanceled:
	case <-time.After(2 * time.Second):
		t.Fatalf("closing release did not cancel in-flight StartLease context")
	}

	close(unblockStart)

	select {
	case err := <-acqErrCh:
		if err == nil {
			t.Fatalf("expected Acquire error when release closed during StartLease")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Acquire did not return")
	}

	if got := shutdownCalls.Load(); got != 1 {
		t.Fatalf("shutdownCalls = %d, want 1", got)
	}
	if ctrl.Active() {
		t.Fatalf("expected Active() == false after release teardown")
	}

	// Subsequent Acquire on the still-open controller must succeed cleanly.
	release2 := make(chan struct{})
	ready, err := ctrl.Acquire(context.Background(), 0, release2)
	if err != nil {
		t.Fatalf("second Acquire failed: %v", err)
	}
	if ready.Port != 19422 {
		t.Fatalf("second Acquire port = %d, want 19422", ready.Port)
	}
	if err := ctrl.Close(2 * time.Second); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if got := shutdownCalls.Load(); got != 2 {
		t.Fatalf("shutdownCalls after second Close = %d, want 2", got)
	}
}

func TestWebLeaseControllerConcurrentAcquireAndCloseStress(t *testing.T) {
	const iterations = 150

	for iter := 0; iter < iterations; iter++ {
		var (
			startedWithShutdown atomic.Int64
			shutdownCount       atomic.Int64
		)
		mode := iter % 4
		port := 19500 + (iter % 100)

		ctrl := NewWebLeaseController(WebLeaseStarterFunc(func(ctx context.Context, _ uint16) (string, func(context.Context) error, error) {
			switch mode {
			case 0:
				runtime.Gosched()
			case 1:
				select {
				case <-ctx.Done():
					// Half the time return ctx.Err(), half the time ignore and succeed.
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

		// 5 concurrent Acquire callers racing with each other, release, and Close.
		for g := 0; g < 5; g++ {
			rel := make(chan struct{})
			closeRelEarly := (g+iter)%2 == 0
			if closeRelEarly {
				wg.Add(1)
				go func(releaseCh chan struct{}) {
					defer wg.Done()
					<-startGate
					runtime.Gosched()
					close(releaseCh)
				}(rel)
			}
			wg.Add(1)
			go func(releaseCh chan struct{}) {
				defer wg.Done()
				<-startGate
				_, _ = ctrl.Acquire(context.Background(), uint16(port), releaseCh)
			}(rel)
		}

		// 2 concurrent Close callers racing with Acquire.
		for c := 0; c < 2; c++ {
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

		if got, want := shutdownCount.Load(), startedWithShutdown.Load(); got != want {
			t.Fatalf("iter %d (mode=%d): shutdownCount=%d != startedWithShutdown=%d (leak or double-shutdown!)", iter, mode, got, want)
		}
		if ctrl.Active() {
			t.Fatalf("iter %d: expected Active() == false after Close", iter)
		}

		// Post-Close Acquire must fail closed without invoking starter.
		before := startedWithShutdown.Load()
		if _, err := ctrl.Acquire(context.Background(), uint16(port), make(chan struct{})); err == nil {
			t.Fatalf("iter %d: expected post-Close Acquire to fail", iter)
		} else if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorMaintenanceMode {
			t.Fatalf("iter %d: post-Close Acquire err = %v, want ErrorMaintenanceMode", iter, err)
		}
		if startedWithShutdown.Load() != before {
			t.Fatalf("iter %d: post-Close Acquire invoked StartLease", iter)
		}
	}
}
