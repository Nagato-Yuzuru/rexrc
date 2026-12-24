package follow

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

type openFeedResult struct {
	feed *eventFeed
	err  error
}

func startOpenLiveFeed(ctx context.Context, source eventSource) <-chan openFeedResult {
	resCh := make(chan openFeedResult, 1)
	go func() {
		feed, err := openLiveFeed(ctx, source, silentLogger())
		resCh <- openFeedResult{feed: feed, err: err}
	}()
	return resCh
}

func expectFeedPending(t *testing.T, resCh <-chan openFeedResult) {
	t.Helper()
	select {
	case res := <-resCh:
		if res.feed != nil {
			res.feed.close()
		}
		t.Fatalf("openLiveFeed returned early: err=%v", res.err)
	default:
	}
}

func TestOpenLiveFeedFiltersAndPreservesEvents(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		postEv := rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-laptop"}
		var probes atomic.Int32

		fake := newFakeHostClient()
		fake.onProbe = func(label string, st *fakeStream) error {
			if probes.Add(1) == 1 {
				st.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b0", Owner: "c-stale"}
				st.events <- rex.ClientUpserted{
					Client: rex.ClientInfo{
						ClientID: "c-other",
						Info:     rex.ClientMeta{Kind: "cli", Label: "follow-agent-probe-wrong"},
					},
				}
				return errors.New("temporary probe failure")
			}
			st.events <- rex.ClientUpserted{
				Client: rex.ClientInfo{
					ClientID: "c-probe",
					Info:     rex.ClientMeta{Kind: "cli", Label: rex.Device(label)},
				},
			}
			st.events <- postEv
			return nil
		}

		resCh := startOpenLiveFeed(t.Context(), fake)
		stream := <-fake.streams
		synctest.Wait()
		expectFeedPending(t, resCh)

		time.Sleep(200*time.Millisecond - time.Nanosecond)
		synctest.Wait()
		expectFeedPending(t, resCh)

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		res := <-resCh
		if res.err != nil {
			t.Fatalf("openLiveFeed unexpected error: %v", res.err)
		}

		item := <-res.feed.items
		if item.err != nil || item.ev != postEv {
			t.Fatalf("first item after probe = (%#v, %v), want (%#v, nil)", item.ev, item.err, postEv)
		}

		res.feed.close()
		if !stream.closed.Load() {
			t.Fatal("feed.close did not close underlying stream")
		}
	})
}

func assertFeedFailure(t *testing.T, res openFeedResult, stream *fakeStream, wantErr error) {
	t.Helper()
	if !errors.Is(res.err, wantErr) {
		t.Fatalf("openLiveFeed error = %v, want %v", res.err, wantErr)
	}
	if !stream.closed.Load() {
		t.Fatal("expected underlying stream to be closed on failure")
	}
}

func TestOpenLiveFeedFailures(t *testing.T) {
	t.Parallel()

	t.Run("open error propagates", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			wantErr := errors.New("cannot spawn rex events")
			fake := newFakeHostClient()
			fake.openErr = wantErr

			_, err := openLiveFeed(t.Context(), fake, silentLogger())
			if !errors.Is(err, wantErr) {
				t.Fatalf("openLiveFeed error = %v, want %v", err, wantErr)
			}
		})
	})

	t.Run("stream failure during handshake closes stream and returns error", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.dropProbes = 99

			resCh := startOpenLiveFeed(t.Context(), fake)
			stream := <-fake.streams
			synctest.Wait()

			stream.errCh <- rex.ErrStreamEnded
			assertFeedFailure(t, <-resCh, stream, rex.ErrStreamEnded)
		})
	})

	t.Run("probe timeout after 10s closes stream and returns errSubscribeTimeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.dropProbes = 999

			resCh := startOpenLiveFeed(t.Context(), fake)
			stream := <-fake.streams
			synctest.Wait()

			time.Sleep(10*time.Second - time.Nanosecond)
			synctest.Wait()
			expectFeedPending(t, resCh)

			time.Sleep(time.Nanosecond)
			synctest.Wait()
			assertFeedFailure(t, <-resCh, stream, errSubscribeTimeout)
		})
	})

	t.Run("caller cancel during handshake closes stream and returns context.Canceled", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.dropProbes = 99

			ctx, cancel := context.WithCancel(t.Context())
			resCh := startOpenLiveFeed(ctx, fake)
			stream := <-fake.streams
			synctest.Wait()

			cancel()
			assertFeedFailure(t, <-resCh, stream, context.Canceled)
		})
	})
}
