package follow

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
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
	if got := len(fake.snapshotAttempts()); got != want {
		t.Fatalf("starts = %d, want %d", got, want)
	}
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
			runOwnerLoop(t, fwd, maxBackoff+time.Second)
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
			runOwnerLoop(t, fwd, maxBackoff+time.Second)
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
			runOwnerLoop(t, fwd, maxBackoff+time.Second)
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
