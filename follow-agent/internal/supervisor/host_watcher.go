package supervisor

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// hostWatcher follows local and remote-home Rex event streams and wakes the
// supervisor whenever a stream connects or reports hosts_changed.
type hostWatcher struct {
	local     follow.EventSource
	newClient func(rex.Host) (HostClient, error)
	logger    *slog.Logger

	homeTarget rex.Host
	homeCancel context.CancelFunc
	localReset atomic.Bool
	wakeCh     chan struct{} // capacity 1: one pending wake covers any number of changes
	wg         sync.WaitGroup
}

func newHostWatcher(
	local follow.EventSource,
	newClient func(rex.Host) (HostClient, error),
	logger *slog.Logger,
) *hostWatcher {
	return &hostWatcher{
		local:     local,
		newClient: newClient,
		logger:    logger,
		wakeCh:    make(chan struct{}, 1),
	}
}

func (w *hostWatcher) start(ctx context.Context) {
	w.wg.Go(func() {
		w.watchStream(ctx, w.local, true)
	})
}

func (w *hostWatcher) events() <-chan struct{} {
	return w.wakeCh
}

func (w *hostWatcher) consumeWake() bool {
	return w.localReset.Swap(false)
}

func (w *hostWatcher) syncHome(ctx context.Context, home rex.HomeStatus) {
	var want rex.Host
	if !home.ThisMachine {
		if trimmed := strings.TrimSpace(home.Endpoint); trimmed != "" {
			want = rex.Host(trimmed)
		}
	}
	if want == w.homeTarget {
		return
	}
	if w.homeCancel != nil {
		w.homeCancel()
		w.homeCancel = nil
		w.homeTarget = ""
	}
	if want == "" {
		return
	}
	client, err := w.newClient(want)
	if err != nil {
		w.logger.Warn("failed to configure remote home event client", "home", string(want), "err", err)
		return
	}
	homeCtx, cancel := context.WithCancel(ctx)
	w.homeTarget = want
	w.homeCancel = cancel
	w.wg.Go(func() {
		w.watchStream(homeCtx, client, false)
	})
}

func (w *hostWatcher) close() {
	if w.homeCancel != nil {
		w.homeCancel()
		w.homeCancel = nil
	}
	w.wg.Wait()
}

func (w *hostWatcher) watchStream(ctx context.Context, source follow.EventSource, isLocal bool) {
	bo := follow.NewBackoff()
	var lastFailure error
	onConnected := func() {
		if isLocal && lastFailure != nil {
			w.logger.Info("local host list event stream connected")
			lastFailure = nil
		}
	}
	for {
		started := time.Now()
		err := w.consumeStream(ctx, source, isLocal, onConnected)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= follow.HealthyResetAfter {
			bo.Reset()
		}
		delay := bo.NextBackOff()
		if isLocal && (lastFailure == nil || lastFailure.Error() != err.Error()) {
			w.logger.Warn("local host list event stream unavailable; retrying", "err", err)
			lastFailure = err
		}
		w.logger.Debug("host list event stream ended; retrying",
			"backoff_ms", delay.Milliseconds(),
			"err", err,
		)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (w *hostWatcher) consumeStream(ctx context.Context, source follow.EventSource, isLocal bool, onConnected func()) error {
	stream, err := follow.OpenLiveFeed(ctx, source, w.logger)
	if err != nil {
		return err
	}
	defer func() {
		_ = stream.Close() //nolint:errcheck // closing broken or cancelled stream during teardown
	}()

	onConnected()
	w.wake(isLocal)
	for {
		ev, err := stream.Next()
		if err != nil {
			return err
		}
		if _, ok := ev.(rex.HostsChanged); ok {
			w.wake(false)
		}
	}
}

func (w *hostWatcher) wake(localConnected bool) {
	if localConnected {
		w.localReset.Store(true)
	}
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}
