package follow

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

func newTestForwarder(t *testing.T, fake *fakeHostClient) (*forwarder, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	fwd := newForwarder(fake, fspath.MustParse("/tmp/1p.sock"), silentLogger())
	t.Cleanup(func() {
		cancel()
		fwd.wait()
	})
	return fwd, ctx
}

// settleForwarder lets in-flight asynchronous start/recheck goroutines block or
// finish and delivers any resulting signals to fwd on the caller's goroutine.
func settleForwarder(ctx context.Context, t *testing.T, fwd *forwarder) {
	t.Helper()
	synctest.Wait()
	drainSignals(ctx, fwd)
	synctest.Wait()
}

// runOwnerLoop plays the forwarder owner's event loop for d, on the caller's goroutine.
func runOwnerLoop(ctx context.Context, fwd *forwarder, d time.Duration) {
	elapsed := time.After(d)
	for {
		select {
		case signal := <-fwd.signals:
			fwd.handle(ctx, signal)
		case <-elapsed:
			synctest.Wait()
			drainSignals(ctx, fwd)
			return
		}
	}
}

// failedOnce returns a forwarder in coolingDown whose first start failed; later starts succeed.
func failedOnce(t *testing.T) (*forwarder, *fakeHostClient, context.Context) {
	t.Helper()
	fake := newFakeHostClient()
	fake.setStartErr(errors.New("host busy"))
	fwd, ctx := newTestForwarder(t, fake)
	fwd.ensure(ctx, "s1")
	settleForwarder(ctx, t, fwd)
	fake.setStartErr(nil)
	return fwd, fake, ctx
}

func assertStarts(t *testing.T, fake *fakeHostClient, want int) {
	t.Helper()
	attempts := fake.snapshotAttempts()
	if got := len(attempts); got != want {
		t.Fatalf("starts = %d, want %d", got, want)
	}
	for i, a := range attempts {
		if a.socket != fspath.MustParse("/tmp/1p.sock") {
			t.Fatalf("attempt[%d].socket = %q, want %q", i, a.socket, "/tmp/1p.sock")
		}
	}
}

func drainSignals(ctx context.Context, fwd *forwarder) {
	for {
		select {
		case signal := <-fwd.signals:
			fwd.handle(ctx, signal)
		default:
			return
		}
	}
}

func expectRetryAfter(ctx context.Context, t *testing.T, fwd *forwarder, fake *fakeHostClient, delay time.Duration, wantStarts int) {
	t.Helper()
	settleForwarder(ctx, t, fwd)

	time.Sleep(delay - time.Nanosecond)
	settleForwarder(ctx, t, fwd)
	assertStarts(t, fake, wantStarts-1)

	time.Sleep(time.Nanosecond)
	settleForwarder(ctx, t, fwd)
	assertStarts(t, fake, wantStarts)
}

// startGaps returns the time between each start and the one before it.
func startGaps(fake *fakeHostClient) []time.Duration {
	attempts := fake.snapshotAttempts()
	var gaps []time.Duration
	for i := 1; i < len(attempts); i++ {
		gaps = append(gaps, attempts[i].at.Sub(attempts[i-1].at))
	}
	return gaps
}

func TestForwarderCooldownAndBackoff(t *testing.T) {
	t.Parallel()

	t.Run("ensure cuts cooldown short", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fwd, fake, ctx := failedOnce(t)
			fwd.ensure(ctx, "s1")
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 2)
			runOwnerLoop(ctx, fwd, 16*time.Second)
			assertStarts(t, fake, 2)
			if !fake.isForwarding("s1") {
				t.Fatal("restarted forward is not running")
			}
		})
	})

	t.Run("release cancels cooldown", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fwd, fake, ctx := failedOnce(t)
			fwd.release("s1", "test")
			runOwnerLoop(ctx, fwd, 16*time.Second)
			assertStarts(t, fake, 1)
		})
	})

	t.Run("cooldown that elapsed before release is ignored", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fwd, fake, ctx := failedOnce(t)
			time.Sleep(time.Second)
			synctest.Wait()
			signal := <-fwd.signals
			fwd.release("s1", "test")
			fwd.handle(ctx, signal)
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 1)
		})
	})

	t.Run("repeated start failures back off", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.setStartErr(errors.New("host busy"))
			fwd, ctx := newTestForwarder(t, fake)
			fwd.ensure(ctx, "s1")
			// Stop halfway between the fourth start and its retry, then cut that cooldown short.
			runOwnerLoop(ctx, fwd, 7500*time.Millisecond)
			fwd.ensure(ctx, "s1")
			runOwnerLoop(ctx, fwd, 15500*time.Millisecond)

			want := []time.Duration{
				time.Second,
				2 * time.Second,
				4 * time.Second,
				500 * time.Millisecond, // ensure retries at once
				15 * time.Second,       // the 8s cooldown it cut, doubled and capped
			}
			if gaps := startGaps(fake); !slices.Equal(gaps, want) {
				t.Fatalf("gaps between starts = %v, want %v", gaps, want)
			}
		})
	})
}

func TestForwarderCleanExitAndYield(t *testing.T) {
	t.Parallel()

	t.Run("clean exit restarts after recheck delay when no active forward remains", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fwd, ctx := newTestForwarder(t, fake)
			fwd.ensure(ctx, "s1")
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 1)

			// An away forward on the session must not block follow-agent from restarting.
			fake.mu.Lock()
			fake.sshForwards = []rex.SSHAgentForward{
				{SessionID: "s1", BlockID: "b-dead", State: rex.ForwardStateAway},
			}
			fake.mu.Unlock()

			fake.snapshotAttempts()[0].proc.exit <- nil
			settleForwarder(ctx, t, fwd)

			// Before exitRecheckDelay (500ms), ensure calls from trailing BlockClosed are ignored.
			time.Sleep(exitRecheckDelay - time.Nanosecond)
			settleForwarder(ctx, t, fwd)
			fwd.ensure(ctx, "s1")
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 1)

			time.Sleep(time.Nanosecond)
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 2)
			if !fake.isForwarding("s1") {
				t.Fatal("restarted forward is not running after clean exit with no active forward")
			}
		})
	})

	t.Run("clean exit yields to active manual forward until its block closes", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fwd, ctx := newTestForwarder(t, fake)
			fwd.ensure(ctx, "s1")
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 1)

			fake.mu.Lock()
			fake.sshForwards = []rex.SSHAgentForward{
				{SessionID: "s1", BlockID: "b-manual", State: rex.ForwardStateActive},
			}
			fake.mu.Unlock()

			fake.snapshotAttempts()[0].proc.exit <- nil
			runOwnerLoop(ctx, fwd, 16*time.Second)
			assertStarts(t, fake, 1)

			// Unrelated block closures and routine ensure calls must not disturb the manual forward.
			fwd.onBlockClosed("s1", "b-other-pane")
			fwd.ensure(ctx, "s1")
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 1)

			// Once the manual forward's own block closes, ensure starts follow-agent again.
			fwd.onBlockClosed("s1", "b-manual")
			fwd.ensure(ctx, "s1")
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 2)
			if !fake.isForwarding("s1") {
				t.Fatal("expected forward to resume after manual forward block closed")
			}
		})
	})
}

func TestForwarderAsyncStartCancellationAndReap(t *testing.T) {
	t.Parallel()

	t.Run("release during slow start cancels context and drops stale signals", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.setStartDelay("s1", 10*time.Second)
			fwd, ctx := newTestForwarder(t, fake)

			fwd.ensure(ctx, "s1")
			synctest.Wait()

			time.Sleep(50 * time.Millisecond)
			fwd.release("s1", "other_device")
			settleForwarder(ctx, t, fwd)

			if fake.isForwarding("s1") {
				t.Fatal("slow start became active despite release")
			}
			assertStarts(t, fake, 0)

			// Re-ensuring immediately with normal speed starts cleanly without interference from the cancelled start.
			fake.setStartDelay("s1", 0)
			fwd.ensure(ctx, "s1")
			settleForwarder(ctx, t, fwd)
			assertStarts(t, fake, 1)
			if !fake.isForwarding("s1") {
				t.Fatal("fresh start after cancelled slow start is not running")
			}
		})
	})

	t.Run("release racing with start completion reaps process and cleans killed tunnel", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.nextStopErr = rex.ErrForwardKilled
			fwd, ctx := newTestForwarder(t, fake)

			// StartForward finishes in background goroutine BEFORE owner drains forwardStarted,
			// and owner immediately calls release("s1").
			fwd.ensure(ctx, "s1")
			synctest.Wait()
			fwd.release("s1", "other_device")
			settleForwarder(ctx, t, fwd)

			if fake.isForwarding("s1") {
				t.Fatal("expected concurrently started forward to be stopped and reaped")
			}
			wantClosed := []closedForward{{session: "s1", block: "b-fwd-1"}}
			if closed := fake.snapshotClosedForwards(); !slices.Equal(closed, wantClosed) {
				t.Fatalf("closedForwards = %v, want %v", closed, wantClosed)
			}
		})
	})
}

func TestForwarderProcessBackoffAndHealthyReset(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fwd, ctx := newTestForwarder(t, fake)
		fwd.ensure(ctx, "s1")
		settleForwarder(ctx, t, fwd)
		assertStarts(t, fake, 1)

		wantDelays := []time.Duration{
			time.Second,
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			15 * time.Second,
		}
		for i, delay := range wantDelays {
			attempts := fake.snapshotAttempts()
			attempts[len(attempts)-1].proc.exit <- errors.New("tunnel contention")
			expectRetryAfter(ctx, t, fwd, fake, delay, i+2)
		}

		// Failing 1ns short of 30s keeps the capped 15s backoff.
		runOwnerLoop(ctx, fwd, 30*time.Second-time.Nanosecond)
		attempts := fake.snapshotAttempts()
		attempts[len(attempts)-1].proc.exit <- errors.New("short run")
		expectRetryAfter(ctx, t, fwd, fake, 15*time.Second, len(wantDelays)+2)

		// Running for a full 30s resets backoff to 1s.
		runOwnerLoop(ctx, fwd, 30*time.Second)
		attempts = fake.snapshotAttempts()
		attempts[len(attempts)-1].proc.exit <- errors.New("network blip after healthy run")
		expectRetryAfter(ctx, t, fwd, fake, time.Second, len(wantDelays)+3)
	})
}
