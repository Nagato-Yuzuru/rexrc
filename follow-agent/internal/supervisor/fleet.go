package supervisor

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// activeWorker is immutable. A server whose identity changes gets a new worker.
type activeWorker struct {
	endpoint rex.Host
	id       identity
	cancel   context.CancelFunc
}

// fleet starts, stops, and evicts follow.Host workers, publishing the latest
// policy and local host_id snapshot to every worker's guardedClient.
type fleet struct {
	device      rex.Device
	agentSocket fspath.Path
	hostLogger  *slog.Logger
	logger      *slog.Logger

	running map[rex.Host]*activeWorker
	evictCh chan eviction
	guard   atomic.Pointer[guardSnapshot]
	wg      sync.WaitGroup
}

func newFleet(cfg Config, logger *slog.Logger, initialPol policy.Policy) *fleet {
	f := &fleet{
		device:      cfg.Device,
		agentSocket: cfg.AgentSocket,
		hostLogger:  cfg.Logger,
		logger:      logger,
		running:     make(map[rex.Host]*activeWorker),
		evictCh:     make(chan eviction, 8),
	}
	f.publishGuard("", initialPol)
	return f
}

func (f *fleet) publishGuard(localHostID rex.HostID, pol policy.Policy) {
	f.guard.Store(&guardSnapshot{
		localHostID: localHostID,
		pol:         pol,
	})
}

func (f *fleet) evictions() <-chan eviction {
	return f.evictCh
}

// start follows target unless a worker already covers its endpoint or server.
// It reports whether target.endpoint is now covered by a worker.
func (f *fleet) start(ctx context.Context, target verifiedTarget) bool {
	for endpoint, w := range f.running {
		if endpoint == target.endpoint || w.id.hostID == target.id.hostID {
			return endpoint == target.endpoint
		}
	}
	hostCtx, cancel := context.WithCancel(ctx)
	worker := &activeWorker{endpoint: target.endpoint, id: target.id, cancel: cancel}
	f.running[target.endpoint] = worker
	guarded := &guardedClient{
		HostClient: target.client,
		worker:     worker,
		guard:      &f.guard,
		evictCh:    f.evictCh,
	}
	f.wg.Go(func() {
		follow.Host(hostCtx, guarded, follow.Config{
			Host:        target.endpoint,
			Device:      f.device,
			AgentSocket: f.agentSocket,
			Logger:      f.hostLogger,
		})
	})
	return true
}

func (f *fleet) stopDisallowed(pol policy.Policy, localHostID rex.HostID) {
	f.stopWhere(func(w *activeWorker) bool {
		return decideApproval(w.endpoint, w.id, pol, localHostID, &w.id) != verdictApproved
	}, "disallowed_by_policy")
}

func (f *fleet) stopRemoved(listed map[rex.Host]struct{}) {
	f.stopWhere(func(w *activeWorker) bool {
		_, ok := listed[w.endpoint]
		return !ok
	}, "removed_from_hosts")
}

func (f *fleet) stopWhere(drop func(*activeWorker) bool, reason string) {
	for endpoint, w := range f.running {
		if drop(w) {
			w.cancel()
			delete(f.running, endpoint)
			f.logger.Info("dropped host", "host", string(endpoint), "reason", reason)
		}
	}
}

func (f *fleet) evict(ev eviction) bool {
	if f.running[ev.worker.endpoint] != ev.worker {
		return false
	}
	ev.worker.cancel()
	delete(f.running, ev.worker.endpoint)
	f.logger.Warn("evicted host", "host", string(ev.worker.endpoint), "reason", ev.reason)
	return true
}

func (f *fleet) coveredHostIDs() map[rex.HostID]struct{} {
	covered := make(map[rex.HostID]struct{}, len(f.running))
	for _, w := range f.running {
		covered[w.id.hostID] = struct{}{}
	}
	return covered
}

func (f *fleet) hasRunningEndpoint(host rex.SavedHost) bool {
	return slices.ContainsFunc(host.Endpoints, func(raw string) bool {
		_, ok := f.running[rex.Host(strings.TrimSpace(raw))]
		return ok
	})
}

func (f *fleet) close() {
	for _, w := range f.running {
		w.cancel()
	}
	f.wg.Wait()
}
