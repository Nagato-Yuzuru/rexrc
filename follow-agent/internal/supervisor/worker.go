package supervisor

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

var (
	errHostIDChanged = errors.New("address leads to another rex server")
	errUnreachable   = errors.New("rex server cannot be reached")
)

// worker is one running follow.Host call.
type worker struct {
	address rex.Host
	hostID  rex.HostID
	cancel  context.CancelFunc
}

type workerEnd struct {
	from   *worker
	ranFor time.Duration
	cause  error
}

// startWorker follows the server that r found, which must have no owner.
func (s *supervisor) startWorker(ctx context.Context, r probeResult) *worker {
	workerCtx, stop := context.WithCancelCause(ctx)
	w := &worker{address: r.address, hostID: r.hostID, cancel: func() { stop(nil) }}
	s.owners[w.hostID] = w
	guarded := &guardedClient{HostClient: r.client, hostID: r.hostID, stop: stop}
	s.wg.Go(func() {
		defer stop(nil)
		started := time.Now()
		follow.Host(workerCtx, guarded, follow.Config{
			Host:        w.address,
			Device:      s.cfg.Device,
			AgentSocket: s.cfg.AgentSocket,
			Logger:      s.cfg.Logger,
		})
		// workerCtx is already cancelled here, so sending with it could lose the
		// message and leave the server owned forever.
		send(ctx, s.ended, workerEnd{from: w, ranFor: time.Since(started), cause: context.Cause(workerCtx)})
	})
	return w
}

// guardedClient checks that the address still leads to the server that was
// probed, before each reconnect and each forward. Every rex command opens its own
// connection, so a repointed Unix socket or DNS entry could otherwise lead the
// worker to this machine, or to a server that another worker follows.
type guardedClient struct {
	HostClient
	hostID rex.HostID
	stop   context.CancelCauseFunc // ends the worker
	opened atomic.Bool
}

// OpenEvents ends the worker when a reconnect cannot reach the server, so that
// another address of the server can take over.
func (g *guardedClient) OpenEvents(ctx context.Context) (follow.EventReader, error) {
	if g.opened.Swap(true) {
		if err := g.verify(ctx); err != nil {
			if !errors.Is(err, errHostIDChanged) {
				g.stop(errors.Join(errUnreachable, err))
			}
			return nil, err
		}
	}
	return g.HostClient.OpenEvents(ctx)
}

func (g *guardedClient) StartForward(ctx context.Context, session rex.SessionID, agentSocket fspath.Path) (follow.ForwardProc, error) {
	if err := g.verify(ctx); err != nil {
		return nil, err
	}
	return g.HostClient.StartForward(ctx, session, agentSocket)
}

// verify ends the worker and returns errHostIDChanged if another server answers.
func (g *guardedClient) verify(ctx context.Context) error {
	hostID, err := readHostID(ctx, g.HostClient)
	if err != nil && !errors.Is(err, errMissingHostID) {
		return err
	}
	if hostID != g.hostID {
		g.stop(errHostIDChanged)
		return errHostIDChanged
	}
	return nil
}
