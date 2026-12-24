package supervisor

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

var (
	errIdentityRejected = errors.New("remote server identity rejected by policy or self-check")
	errUnverified       = errors.New("remote server identity could not be verified")
)

// guardSnapshot is what workers check identities against, published by the event loop.
type guardSnapshot struct {
	localHostID rex.HostID
	pol         policy.Policy
}

type eviction struct {
	worker *activeWorker
	reason string
}

// guardedClient checks that the endpoint still leads to the server that was
// approved, before each reconnect and each forward. Every rex command opens its own
// connection, so a repointed Unix socket or DNS entry could otherwise inherit the
// earlier approval.
type guardedClient struct {
	HostClient
	worker  *activeWorker
	guard   *atomic.Pointer[guardSnapshot]
	evictCh chan<- eviction
	opened  atomic.Bool
}

// OpenEvents gives the worker up when a reconnect cannot reach the server, so that
// the supervisor can try the host's other endpoints.
func (g *guardedClient) OpenEvents(ctx context.Context) (follow.EventReader, error) {
	if g.opened.Swap(true) {
		if err := g.verify(ctx); err != nil {
			if errors.Is(err, errUnverified) {
				g.evict(ctx, "unreachable")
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

// verify returns errUnverified if the server did not answer. If another identity
// answered, or policy no longer allows this one, it evicts the worker and returns
// errIdentityRejected.
func (g *guardedClient) verify(ctx context.Context) error {
	statusCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	status, err := g.ServerStatus(statusCtx)
	if err != nil {
		return errors.Join(errUnverified, err)
	}
	snap := g.guard.Load()
	if status.HostID != g.worker.id.hostID || status.HostID == snap.localHostID {
		return g.reject(ctx, "host_id_changed")
	}

	id := g.worker.id
	if snap.pol.NeedsAccount(string(g.worker.endpoint), id.hostID) {
		accCtx, accCancel := context.WithTimeout(ctx, probeTimeout)
		defer accCancel()
		account, err := g.ServerAccount(accCtx)
		if err != nil {
			return errors.Join(errUnverified, err)
		}
		if id.accountKnown && account != id.account {
			return g.reject(ctx, "account_changed")
		}
		id.account, id.accountKnown = account, true
	}
	if !snap.pol.Allows(id.target(g.worker.endpoint)) {
		return g.reject(ctx, "disallowed_by_policy")
	}
	return nil
}

func (g *guardedClient) reject(ctx context.Context, reason string) error {
	g.evict(ctx, reason)
	return errIdentityRejected
}

func (g *guardedClient) evict(ctx context.Context, reason string) {
	select {
	case g.evictCh <- eviction{worker: g.worker, reason: reason}:
	case <-ctx.Done():
	}
}
