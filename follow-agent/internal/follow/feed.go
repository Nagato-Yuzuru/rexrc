package follow

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

const (
	subscribeTimeout   = 10 * time.Second
	probeRetryInterval = 200 * time.Millisecond
	probeLabelPrefix   = "follow-agent-probe-"
)

var errSubscribeTimeout = errors.New("timed out waiting for rex events subscription barrier")

// EventSource opens an event stream and sends the client-label probe used to
// prove the server is delivering events on that stream.
type EventSource interface {
	OpenEvents(ctx context.Context) (EventReader, error)
	SendSubscriptionProbe(ctx context.Context, label string) error
}

type eventSource = EventSource

// EventReader yields decoded Rex events until closed or broken.
type EventReader interface {
	Next() (rex.Event, error)
	Close() error
}

type feedItem struct {
	ev  rex.Event
	err error // terminal: no item follows it
}

// eventFeed is an event stream the server is known to be delivering to.
type eventFeed struct {
	items  chan feedItem
	done   <-chan struct{}
	stream EventReader
	stop   context.CancelFunc
	wg     sync.WaitGroup
}

// OpenLiveFeed opens an event stream and returns once its subscription is proven
// live, so a state snapshot taken afterwards cannot miss an intermediate change.
func OpenLiveFeed(ctx context.Context, source EventSource, logger *slog.Logger) (EventReader, error) {
	return openLiveFeed(ctx, source, logger)
}

// openLiveFeed returns once the subscription is proven live, so a snapshot taken
// afterwards cannot miss a change: any later change is already queued in items.
func openLiveFeed(ctx context.Context, source eventSource, logger *slog.Logger) (*eventFeed, error) {
	feedCtx, stop := context.WithCancel(ctx)
	stream, err := source.OpenEvents(feedCtx)
	if err != nil {
		stop()
		return nil, err
	}
	feed := &eventFeed{
		items:  make(chan feedItem, 64),
		done:   feedCtx.Done(),
		stream: stream,
		stop:   stop,
	}
	feed.wg.Go(func() { feed.pump(feedCtx) })

	if err := feed.awaitSubscription(feedCtx, source, logger); err != nil {
		feed.close()
		return nil, err
	}
	return feed, nil
}

func (f *eventFeed) Next() (rex.Event, error) {
	select {
	case item := <-f.items:
		return item.ev, item.err
	case <-f.done:
		return nil, context.Canceled
	}
}

func (f *eventFeed) Close() error {
	f.close()
	return nil
}

func (f *eventFeed) pump(ctx context.Context) {
	for ctx.Err() == nil {
		ev, err := f.stream.Next()
		send(ctx, f.items, feedItem{ev: ev, err: err})
		if err != nil {
			return
		}
	}
}

// awaitSubscription sets a unique client label until the feed echoes it back.
// It discards earlier events, which the caller's snapshot supersedes.
func (f *eventFeed) awaitSubscription(ctx context.Context, source eventSource, logger *slog.Logger) error {
	label := probeLabelPrefix + rand.Text()
	waitCtx, cancel := context.WithTimeoutCause(ctx, subscribeTimeout, errSubscribeTimeout)
	defer cancel()

	probe := func() {
		if err := source.SendSubscriptionProbe(waitCtx, label); err != nil && waitCtx.Err() == nil {
			logger.Debug("subscription probe call failed", "err", err)
		}
	}
	f.wg.Go(probe)
	ticker := time.NewTicker(probeRetryInterval)
	defer ticker.Stop()

	for {
		select {
		case <-waitCtx.Done():
			return context.Cause(waitCtx)
		case <-ticker.C:
			f.wg.Go(probe)
		case item := <-f.items:
			if item.err != nil {
				return item.err
			}
			if up, ok := item.ev.(rex.ClientUpserted); ok && string(up.Client.Info.Label) == label {
				return nil
			}
		}
	}
}

func (f *eventFeed) close() {
	f.stop()
	f.wg.Wait()
	_ = f.stream.Close() //nolint:errcheck // a failure that ended the stream already arrived through items
}
