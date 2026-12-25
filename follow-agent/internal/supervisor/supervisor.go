// Package supervisor discovers remote Rex servers from the local Rex host list,
// filters out the local machine and unauthorized servers against TOML policy
// files, and starts or stops follow.Host workers as hosts or rules change.
package supervisor

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

const (
	probeTimeout        = 5 * time.Second
	listTimeout         = 15 * time.Second // rex waits up to 10s for an unreachable home, then prints its last known list
	maxConcurrentProbes = 8
	policySettleDelay   = 150 * time.Millisecond // coalesces non-atomic truncate+write saves after a file event
)

// HostClient combines session-following operations with read-only server identity RPCs.
type HostClient interface {
	follow.Client
	ServerStatus(ctx context.Context) (rex.ServerStatus, error)
	ServerAccount(ctx context.Context) (string, error)
}

// LocalClient queries the local machine's Rex server and saved host list.
type LocalClient interface {
	follow.EventSource
	ServerStatus(ctx context.Context) (rex.ServerStatus, error)
	ListHosts(ctx context.Context) (rex.HostList, error)
}

// Env supplies external capabilities to Run.
type Env struct {
	Local       LocalClient
	NewClient   func(endpoint rex.Host) (HostClient, error)
	SocketStat  func(path fspath.Path) bool // nil defaults to os.Stat(path) == nil
	WatchPolicy PolicyWatchFunc             // nil defaults to fsnotify directory watching
}

// Config configures the outer host supervisor.
type Config struct {
	Device        rex.Device
	AgentSocket   fspath.Path
	PolicySources []policy.Source
	ReloadSignals <-chan os.Signal
	Logger        *slog.Logger
}

// Run loads the initial policy, watches Rex host list changes and policy file
// edits, and supervises follow.Host workers until ctx is cancelled.
func Run(ctx context.Context, env Env, cfg Config) error {
	pol, fp, err := policy.Load(cfg.PolicySources, cfg.Device)
	if err != nil {
		return err
	}

	socketStat := env.SocketStat
	if socketStat == nil {
		socketStat = func(p fspath.Path) bool {
			_, statErr := os.Stat(p.String())
			return statErr == nil
		}
	}
	watchPolicy := env.WatchPolicy
	if watchPolicy == nil {
		watchPolicy = watchPolicyFiles
	}

	logger := cfg.Logger.With("device", string(cfg.Device))
	sup := &supervisor{
		logger:   logger,
		pol:      pol,
		policies: newPolicySource(cfg.PolicySources, cfg.Device, cfg.ReloadSignals, watchPolicy, fp, logger),
		watcher:  newHostWatcher(env.Local, env.NewClient, logger),
		scanner:  newScanner(env, socketStat, logger),
		fleet:    newFleet(cfg, logger, pol),
	}

	if pol.IsEmpty() {
		logger.Warn("policy has no allow rules; no remote hosts will be followed until configured")
	}

	sup.run(ctx)
	return nil
}

// supervisor coordinates policy changes, host list events, host scanning, and
// worker lifecycle on a single event-loop goroutine.
type supervisor struct {
	logger         *slog.Logger
	pol            policy.Policy
	localHostID    rex.HostID
	hasLocalStream bool

	policies *policySource
	watcher  *hostWatcher
	scanner  *scanner
	fleet    *fleet
}

func (s *supervisor) run(ctx context.Context) {
	runCtx, stopAll := context.WithCancel(ctx)
	defer func() {
		stopAll()
		s.scanner.close()
		s.watcher.close()
		s.fleet.close()
		s.policies.wait()
	}()

	s.watcher.start(runCtx)
	s.policies.start(runCtx)

	for {
		select {
		case <-runCtx.Done():
			return
		case pol := <-s.policies.changes():
			s.onPolicyChanged(runCtx, pol)
		case <-s.watcher.events():
			s.onHostsWake(runCtx)
		case ev := <-s.fleet.evictions():
			if s.fleet.evict(ev) {
				s.scanner.resetBackoff()
				s.scanner.queue(runCtx, s.pol, s.localHostID, s.fleet)
			}
		case <-s.scanner.retryC():
			s.scanner.queue(runCtx, s.pol, s.localHostID, s.fleet)
		case result := <-s.scanner.results():
			s.onScanResult(runCtx, result)
		}
	}
}

// onPolicyChanged stops forwards that the new policy denies before scanning, so
// a deny rule works even while the host list cannot be read.
func (s *supervisor) onPolicyChanged(ctx context.Context, pol policy.Policy) {
	s.pol = pol
	s.fleet.publishGuard(s.localHostID, s.pol)
	s.fleet.stopDisallowed(s.pol, s.localHostID)
	s.logger.Info("reloaded policy")
	s.scanner.onPolicyChanged()
	if s.hasLocalStream {
		s.scanner.start(ctx, s.pol, s.localHostID, s.fleet)
	}
}

func (s *supervisor) onHostsWake(ctx context.Context) {
	localConnected := s.watcher.consumeWake()
	if localConnected {
		s.hasLocalStream = true
	}
	s.scanner.onHostsWake(localConnected)
	s.scanner.start(ctx, s.pol, s.localHostID, s.fleet)
}

func (s *supervisor) onScanResult(ctx context.Context, result scanResult) {
	switch r := result.(type) {
	case hostsListed:
		if s.scanner.isCurrent(r.from) {
			s.onListed(ctx, r)
		}
	case hostsProbed:
		if s.scanner.isCurrent(r.from) {
			s.onProbed(ctx, r)
		}
	}
}

func (s *supervisor) onListed(ctx context.Context, r hostsListed) {
	if r.fetchedStatus {
		switch {
		case r.statusErr != nil:
			s.logger.Warn("failed to query local rex server status", "err", r.statusErr)
			s.setLocalHostID("")
		case r.status.HostID == "":
			s.logger.Warn("local rex server reported empty host_id")
			s.setLocalHostID("")
		default:
			s.setLocalHostID(r.status.HostID)
			s.scanner.markLocalStatusReady()
		}
	}
	if s.localHostID == "" {
		s.scanner.finish(ctx, true, s.pol, s.localHostID, s.fleet) // without it, this machine could be taken for a remote host
		return
	}
	if r.fetchedHosts {
		if r.hostsErr != nil {
			s.logger.Warn("failed to list rex hosts", "err", r.hostsErr)
			s.scanner.finish(ctx, true, s.pol, s.localHostID, s.fleet)
			return
		}
		s.scanner.setHostList(r.hosts)
		s.watcher.syncHome(ctx, r.hosts.Home)
		s.fleet.stopRemoved(collectListedEndpoints(r.hosts.Hosts))
		s.fleet.stopDisallowed(s.pol, s.localHostID)
	}

	s.scanner.probeKnownHosts(ctx, r.from, s.pol, s.localHostID, s.fleet)
}

func (s *supervisor) onProbed(ctx context.Context, r hostsProbed) {
	for _, entry := range r.entries {
		s.scanner.rememberSelf(entry)
		if entry.target == nil {
			s.scanner.noteSkip(entry.host, entry.skip, entry.err)
			continue
		}
		if s.fleet.start(ctx, *entry.target) {
			s.scanner.clearSkip(entry.host)
		} else {
			s.scanner.noteSkip(entry.host, hostSkip{
				reason:   skipAlreadyFollowed,
				endpoint: string(entry.target.endpoint),
			}, nil)
		}
	}
	s.scanner.finish(ctx, r.pending, s.pol, s.localHostID, s.fleet)
}

func (s *supervisor) setLocalHostID(id rex.HostID) {
	s.localHostID = id
	s.fleet.publishGuard(s.localHostID, s.pol)
}

func collectListedEndpoints(entries []rex.ListedHostEntry) map[rex.Host]struct{} {
	set := make(map[rex.Host]struct{})
	for _, entry := range entries {
		for _, raw := range entry.Host.Endpoints {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				set[rex.Host(trimmed)] = struct{}{}
			}
		}
	}
	return set
}
