package follow

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// runOwnerLoop plays the forwarder owner's event loop for d, on the caller's goroutine.
func runOwnerLoop(t *testing.T, fwd *forwarder, d time.Duration) {
	t.Helper()
	elapsed := time.After(d)
	for {
		select {
		case signal := <-fwd.signals:
			fwd.handle(t.Context(), signal)
		case <-elapsed:
			return
		}
	}
}

// failedOnce returns a forwarder whose first start failed; later starts succeed.
func failedOnce(t *testing.T) (*forwarder, *fakeHostClient) {
	t.Helper()
	fake := newFakeHostClient()
	fake.startErr = errors.New("host busy")
	fwd := newForwarder(fake, "/tmp/1p.sock", silentLogger())
	fwd.ensure(t.Context(), "s1")
	fake.startErr = nil
	return fwd, fake
}

func assertStarts(t *testing.T, fake *fakeHostClient, want int) {
	t.Helper()
	attempts := fake.snapshotAttempts()
	if got := len(attempts); got != want {
		t.Fatalf("starts = %d, want %d", got, want)
	}
	for i, a := range attempts {
		if a.socket != "/tmp/1p.sock" {
			t.Fatalf("attempt[%d].socket = %q, want %q", i, a.socket, "/tmp/1p.sock")
		}
	}
}

func drainSignals(t *testing.T, fwd *forwarder) {
	t.Helper()
	for {
		select {
		case signal := <-fwd.signals:
			fwd.handle(t.Context(), signal)
		default:
			return
		}
	}
}

func expectRetryAfter(t *testing.T, fwd *forwarder, fake *fakeHostClient, delay time.Duration, wantStarts int) {
	t.Helper()
	fwd.handle(t.Context(), <-fwd.signals)

	time.Sleep(delay - time.Nanosecond)
	synctest.Wait()
	drainSignals(t, fwd)
	assertStarts(t, fake, wantStarts-1)

	time.Sleep(time.Nanosecond)
	synctest.Wait()
	drainSignals(t, fwd)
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

func TestForwarder(t *testing.T) {
	t.Parallel()

	t.Run("ensure cuts cooldown short", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fwd, fake := failedOnce(t)
			fwd.ensure(t.Context(), "s1")
			assertStarts(t, fake, 2)
			runOwnerLoop(t, fwd, 16*time.Second)
			assertStarts(t, fake, 2)
			if !fake.isForwarding("s1") {
				t.Fatal("restarted forward is not running")
			}
		})
	})

	t.Run("release cancels cooldown", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fwd, fake := failedOnce(t)
			fwd.release("s1", "test")
			runOwnerLoop(t, fwd, 16*time.Second)
			assertStarts(t, fake, 1)
		})
	})

	t.Run("cooldown that elapsed before release is ignored", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fwd, fake := failedOnce(t)
			signal := <-fwd.signals
			fwd.release("s1", "test")
			fwd.handle(t.Context(), signal)
			assertStarts(t, fake, 1)
		})
	})

	t.Run("ensure while running starts nothing", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fwd := newForwarder(fake, "/tmp/1p.sock", silentLogger())
			fwd.ensure(t.Context(), "s1")
			fwd.ensure(t.Context(), "s1")
			assertStarts(t, fake, 1)
			fwd.release("s1", "test")
			if fake.isForwarding("s1") {
				t.Fatal("released forward is still running")
			}
		})
	})

	t.Run("ensure after a clean exit starts again", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fwd := newForwarder(fake, "/tmp/1p.sock", silentLogger())
			fwd.ensure(t.Context(), "s1")
			fake.snapshotAttempts()[0].proc.exit <- nil
			runOwnerLoop(t, fwd, 16*time.Second)
			assertStarts(t, fake, 1)
			fwd.ensure(t.Context(), "s1")
			assertStarts(t, fake, 2)
			if !fake.isForwarding("s1") {
				t.Fatal("second forward is not running")
			}
		})
	})

	t.Run("repeated start failures back off", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.startErr = errors.New("host busy")
			fwd := newForwarder(fake, "/tmp/1p.sock", silentLogger())
			fwd.ensure(t.Context(), "s1")
			// Stop halfway between the fourth start and its retry, then cut that cooldown short.
			runOwnerLoop(t, fwd, 7500*time.Millisecond)
			fwd.ensure(t.Context(), "s1")
			runOwnerLoop(t, fwd, 15500*time.Millisecond)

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

func TestForwarderProcessBackoffAndHealthyReset(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fwd := newForwarder(fake, "/tmp/1p.sock", silentLogger())
		fwd.ensure(t.Context(), "s1")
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
			expectRetryAfter(t, fwd, fake, delay, i+2)
		}

		// Failing 1ns short of 30s keeps the capped 15s backoff.
		runOwnerLoop(t, fwd, 30*time.Second-time.Nanosecond)
		attempts := fake.snapshotAttempts()
		attempts[len(attempts)-1].proc.exit <- errors.New("short run")
		expectRetryAfter(t, fwd, fake, 15*time.Second, len(wantDelays)+2)

		// Running for a full 30s resets backoff to 1s.
		runOwnerLoop(t, fwd, 30*time.Second)
		attempts = fake.snapshotAttempts()
		attempts[len(attempts)-1].proc.exit <- errors.New("network blip after healthy run")
		expectRetryAfter(t, fwd, fake, time.Second, len(wantDelays)+3)
	})
}

func TestForwarderOrphanCleanupOnCancel(t *testing.T) {
	t.Parallel()

	t.Run("force-killed forward cleans up orphan after parent ctx cancels", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.nextStopErr = rex.ErrForwardKilled
			fwd := newForwarder(fake, "/tmp/1p.sock", silentLogger())

			ctx, cancel := context.WithCancel(t.Context())
			fwd.ensure(ctx, "s1")
			cancel()
			fwd.wait()

			if cleanups := fake.snapshotOrphanCleanups(); !slices.Equal(cleanups, []rex.SessionID{"s1"}) {
				t.Fatalf("orphanCleanups = %v, want [s1]", cleanups)
			}
		})
	})

	t.Run("clean cancel does not trigger orphan cleanup", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fwd := newForwarder(fake, "/tmp/1p.sock", silentLogger())

			ctx, cancel := context.WithCancel(t.Context())
			fwd.ensure(ctx, "s1")
			cancel()
			fwd.wait()

			if cleanups := fake.snapshotOrphanCleanups(); len(cleanups) != 0 {
				t.Fatalf("orphanCleanups = %v, want empty", cleanups)
			}
		})
	})
}
