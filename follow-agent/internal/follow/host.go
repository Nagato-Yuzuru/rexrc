// Package follow keeps this device's SSH agent forwarded to the Rex sessions the
// device is using, one host at a time.
package follow

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
	"github.com/cenkalti/backoff/v5"
)

// Client is everything needed to follow one Rex host.
type Client interface {
	eventSource
	clientLister
	sessionReader
	forwardStarter
}

type clientLister interface {
	ListClients(ctx context.Context) ([]rex.ClientInfo, error)
}

type sessionReader interface {
	ListSessions(ctx context.Context) ([]rex.Session, error)
	ViewSession(ctx context.Context, id rex.SessionID) (rex.SessionView, error)
}

// Config says which host to follow, and whose agent to forward there.
type Config struct {
	Host        rex.Host
	Device      rex.Device
	AgentSocket fspath.Path
	Logger      *slog.Logger
}

// Host maintains SSH-agent forwards on one Rex host until ctx is cancelled,
// reconnecting with exponential backoff whenever the host's event stream drops.
func Host(ctx context.Context, client Client, cfg Config) {
	logger := cfg.Logger.With("host", string(cfg.Host), "device", string(cfg.Device))
	logger.Info("following host")
	defer logger.Info("stopped following host")

	bo := NewBackoff()
	for {
		started := time.Now()
		err := followConnection(ctx, client, cfg, logger)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= HealthyResetAfter {
			bo.Reset()
		}
		delay := bo.NextBackOff()
		logger.Warn("host stream ended; scheduling reconnect",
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

// followConnection follows the host over one event stream, until the stream breaks
// or ctx ends. Every forward it started has exited by the time it returns.
func followConnection(ctx context.Context, client Client, cfg Config, logger *slog.Logger) error {
	connCtx, disconnect := context.WithCancel(ctx)
	defer disconnect()

	feed, err := openLiveFeed(connCtx, client, logger)
	if err != nil {
		return err
	}
	defer feed.close()

	forwards := newForwarder(client, cfg.AgentSocket, logger)
	defer forwards.wait()

	var conn *hostConn
	defer func() {
		if conn != nil {
			conn.wait()
		}
	}()
	defer disconnect() // runs first, so the waits above can finish

	// The feed is live, so events since this snapshot are waiting in feed.items.
	current, err := snapshotUsage(connCtx, client, logger)
	if err != nil {
		return err
	}
	cleanStartupForwards(connCtx, client, current, cfg.Device, logger)
	if connCtx.Err() != nil {
		return connCtx.Err()
	}
	conn = newHostConn(client, cfg.Device, current, forwards, logger)
	return conn.run(connCtx, feed.items)
}

func cleanStartupForwards(ctx context.Context, client Client, current *usage, self rex.Device, logger *slog.Logger) {
	forwards, err := client.ListSSHAgentForwards(ctx, "")
	if err != nil {
		if ctx.Err() == nil {
			logger.Warn("failed to list ssh-agent forwards at startup", "err", err)
		}
		return
	}
	otherAppConnected := current.hasOtherApp(self)
	for _, fwd := range forwards {
		if !shouldCloseStartupForward(fwd, current, self, otherAppConnected) {
			continue
		}
		if err := client.CloseForward(ctx, fwd.SessionID, fwd.BlockID); err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Warn("failed to close dead ssh-agent forward at startup",
				"session_id", string(fwd.SessionID),
				"block_id", string(fwd.BlockID),
				"state", string(fwd.State),
				"err", err,
			)
		}
	}
}

func shouldCloseStartupForward(fwd rex.SSHAgentForward, current *usage, self rex.Device, otherAppConnected bool) bool {
	switch fwd.State {
	case rex.ForwardStateActive:
		return false
	case rex.ForwardStateOrphaned:
		return true
	case rex.ForwardStateAway:
		if !otherAppConnected {
			return true
		}
		if !current.isInspected(fwd.SessionID) {
			return false
		}
		user, inUse := current.userOf(fwd.SessionID)
		return !inUse || user == self
	default:
		return false
	}
}

func snapshotUsage(ctx context.Context, client Client, logger *slog.Logger) (*usage, error) {
	clients, err := client.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	sessions, err := client.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	current := newUsage(clients)
	for _, session := range sessions {
		current.register(session.SessionID)
		view, err := client.ViewSession(ctx, session.SessionID)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			logger.Warn("failed to inspect session", "session_id", string(session.SessionID), "err", err)
			continue
		}
		current.load(session.SessionID, view)
	}
	return current, nil
}

// viewSignal reports progress of asynchronous startup ViewSession retries.
//
//sumtype:decl
type viewSignal interface{ isViewSignal() }

type viewRetryDue struct {
	session rex.SessionID
	from    *viewRetry
}

type viewFetched struct {
	session rex.SessionID
	from    *viewRetry
	gen     uint64
	view    rex.SessionView
	err     error
}

func (viewRetryDue) isViewSignal() {}
func (viewFetched) isViewSignal()  {}

type viewRetry struct {
	bo     *backoff.ExponentialBackOff
	timer  *time.Timer
	cancel context.CancelFunc
}

func (r *viewRetry) stop() {
	if r.timer != nil {
		r.timer.Stop()
	}
	if r.cancel != nil {
		r.cancel()
	}
}

// hostConn matches forwards to session use over one connection.
// Only the goroutine in run touches its non-synchronized fields.
type hostConn struct {
	client      Client
	device      rex.Device
	usage       *usage
	forwards    *forwarder
	logger      *slog.Logger
	viewRetries map[rex.SessionID]*viewRetry
	viewSignals chan viewSignal
	wg          sync.WaitGroup
}

func newHostConn(client Client, device rex.Device, current *usage, forwards *forwarder, logger *slog.Logger) *hostConn {
	return &hostConn{
		client:      client,
		device:      device,
		usage:       current,
		forwards:    forwards,
		logger:      logger,
		viewRetries: make(map[rex.SessionID]*viewRetry),
		viewSignals: make(chan viewSignal, 32),
	}
}

func (c *hostConn) wait() {
	c.wg.Wait()
}

func (c *hostConn) run(ctx context.Context, items <-chan feedItem) error {
	defer c.stopAllViewRetries()

	for session := range c.usage.sessions {
		c.reconcile(ctx, session)
		if !c.usage.isInspected(session) {
			c.scheduleViewRetry(ctx, session, NewBackoff(), nil)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case item := <-items:
			if item.err != nil {
				return item.err
			}
			c.onEvent(ctx, item.ev)
		case signal := <-c.forwards.signals:
			c.forwards.handle(ctx, signal)
		case vs := <-c.viewSignals:
			c.handleViewSignal(ctx, vs)
		}
	}
}

func (c *hostConn) onEvent(ctx context.Context, ev rex.Event) {
	switch e := ev.(type) {
	case rex.BlockClosed:
		c.forwards.onBlockClosed(e.SessionID, e.BlockID)
	case rex.SessionDestroyed:
		c.cancelViewRetry(e.SessionID)
	case rex.BlockOwnerChanged, rex.ClientUpserted, rex.ClientLeft, rex.HostsChanged, rex.IgnoredEvent:
	}

	affected := c.usage.apply(ev)

	if e, ok := ev.(rex.BlockOwnerChanged); ok {
		if dev, isApp := c.usage.deviceOf(e.Owner); isApp && dev == c.device {
			c.forwards.onDeviceClaimed(ctx, e.SessionID)
		}
	}

	for _, session := range affected {
		c.reconcile(ctx, session)
	}
}

func (c *hostConn) handleViewSignal(ctx context.Context, signal viewSignal) {
	switch s := signal.(type) {
	case viewRetryDue:
		if c.viewRetries[s.session] != s.from || ctx.Err() != nil {
			return
		}
		gen, needInspect := c.usage.eventGenOf(s.session)
		if !needInspect {
			delete(c.viewRetries, s.session)
			return
		}
		c.launchViewQuery(ctx, s.session, s.from.bo, gen)
	case viewFetched:
		if c.viewRetries[s.session] != s.from || ctx.Err() != nil {
			return
		}
		c.onViewFetched(ctx, s)
	}
}

func (c *hostConn) onViewFetched(ctx context.Context, res viewFetched) {
	currentGen, needInspect := c.usage.eventGenOf(res.session)
	if !needInspect {
		delete(c.viewRetries, res.session)
		return
	}
	if res.err != nil {
		c.scheduleViewRetry(ctx, res.session, res.from.bo, res.err)
		return
	}
	if currentGen != res.gen {
		c.launchViewQuery(ctx, res.session, res.from.bo, currentGen)
		return
	}

	delete(c.viewRetries, res.session)
	c.usage.load(res.session, res.view)
	c.reconcile(ctx, res.session)

	user, inUse := c.usage.userOf(res.session)
	if !inUse || user == c.device {
		c.cleanDeferredForwards(ctx, res.session)
	}
}

func (c *hostConn) scheduleViewRetry(ctx context.Context, session rex.SessionID, bo *backoff.ExponentialBackOff, cause error) {
	delay := bo.NextBackOff()
	if cause != nil {
		c.logger.Warn("failed to inspect session; scheduling retry",
			"session_id", string(session),
			"backoff_ms", delay.Milliseconds(),
			"err", cause,
		)
	}
	retry := &viewRetry{bo: bo}
	retry.timer = time.AfterFunc(delay, func() {
		send[viewSignal](ctx, c.viewSignals, viewRetryDue{session: session, from: retry})
	})
	c.viewRetries[session] = retry
}

func (c *hostConn) launchViewQuery(ctx context.Context, session rex.SessionID, bo *backoff.ExponentialBackOff, gen uint64) {
	queryCtx, cancel := context.WithCancel(ctx)
	retry := &viewRetry{bo: bo, cancel: cancel}
	c.viewRetries[session] = retry

	c.wg.Go(func() {
		defer cancel()
		view, err := c.client.ViewSession(queryCtx, session)
		if queryCtx.Err() != nil {
			return
		}
		send[viewSignal](ctx, c.viewSignals, viewFetched{
			session: session,
			from:    retry,
			gen:     gen,
			view:    view,
			err:     err,
		})
	})
}

func (c *hostConn) cancelViewRetry(session rex.SessionID) {
	if retry, ok := c.viewRetries[session]; ok {
		retry.stop()
		delete(c.viewRetries, session)
	}
}

func (c *hostConn) stopAllViewRetries() {
	for id, retry := range c.viewRetries {
		retry.stop()
		delete(c.viewRetries, id)
	}
}

func (c *hostConn) cleanDeferredForwards(ctx context.Context, session rex.SessionID) {
	c.wg.Go(func() {
		forwards, err := c.client.ListSSHAgentForwards(ctx, session)
		if err != nil {
			if ctx.Err() == nil {
				c.logger.Warn("failed to list ssh-agent forwards after session inspect",
					"session_id", string(session),
					"err", err,
				)
			}
			return
		}
		for _, fwd := range forwards {
			if fwd.State == rex.ForwardStateActive {
				continue
			}
			if err := c.client.CloseForward(ctx, session, fwd.BlockID); err != nil {
				if ctx.Err() != nil {
					return
				}
				c.logger.Warn("failed to close dead ssh-agent forward after session inspect",
					"session_id", string(session),
					"block_id", string(fwd.BlockID),
					"state", string(fwd.State),
					"err", err,
				)
			}
		}
	})
}

func (c *hostConn) reconcile(ctx context.Context, session rex.SessionID) {
	user, inUse := c.usage.userOf(session)
	switch {
	case !inUse:
		c.forwards.release(session, "nobody_using")
	case user != c.device:
		c.forwards.release(session, "other_device")
	default:
		c.forwards.ensure(ctx, session)
	}
}
