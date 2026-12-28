// Package follow keeps this device's SSH agent forwarded to the Rex sessions the
// device is using, one host at a time.
package follow

import (
	"context"
	"log/slog"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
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
	conn := &hostConn{device: cfg.Device, usage: current, forwards: forwards}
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
		view, err := client.ViewSession(ctx, session.SessionID)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			// The session gets no forward until a device next claims a block in it.
			logger.Warn("failed to inspect session", "session_id", string(session.SessionID), "err", err)
			continue
		}
		current.load(session.SessionID, view)
	}
	return current, nil
}

// hostConn matches forwards to session use over one connection.
// Only the goroutine in run touches its fields.
type hostConn struct {
	device   rex.Device
	usage    *usage
	forwards *forwarder
}

func (c *hostConn) run(ctx context.Context, items <-chan feedItem) error {
	for session := range c.usage.sessions {
		c.reconcile(ctx, session)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case item := <-items:
			if item.err != nil {
				return item.err
			}
			for _, session := range c.usage.apply(item.ev) {
				c.reconcile(ctx, session)
			}
		case signal := <-c.forwards.signals:
			c.forwards.handle(ctx, signal)
		}
	}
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
