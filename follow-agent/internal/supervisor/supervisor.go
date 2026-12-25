// Package supervisor discovers remote Rex servers from the local Rex host list,
// filters out the local machine and unauthorized servers against TOML policy
// files, and starts or stops follow.Host workers as hosts or rules change.
package supervisor

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

const (
	probeTimeout          = 5 * time.Second
	listTimeout           = 15 * time.Second // rex waits up to 10s for an unreachable home, then prints its last known list
	maxConcurrentProbes   = 8
	policySettleDelay     = 150 * time.Millisecond // coalesces non-atomic truncate+write saves after a file event
	pendingRescanInterval = 10 * time.Second
	steadyRescanInterval  = 60 * time.Second
)

// HostClient combines session-following operations with read-only server identity RPCs.
type HostClient interface {
	follow.Client
	ServerStatus(ctx context.Context) (rex.ServerStatus, error)
	ServerAccount(ctx context.Context) (string, error)
}

// LocalClient queries the local machine's Rex server and saved host list.
type LocalClient interface {
	ServerStatus(ctx context.Context) (rex.ServerStatus, error)
	ListHosts(ctx context.Context) (rex.HostList, error)
	OpenEvents(ctx context.Context) (follow.EventReader, error)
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

// identity is what a remote server said about itself when it was approved.
type identity struct {
	hostID       rex.HostID
	account      string
	accountKnown bool // false if no rule needed the account, so nobody asked
}

func (id identity) target(endpoint rex.Host) policy.Target {
	return policy.Target{Endpoint: string(endpoint), HostID: id.hostID, Account: id.account}
}

// activeWorker is immutable. A server whose identity changes gets a new worker.
type activeWorker struct {
	endpoint rex.Host
	id       identity
	cancel   context.CancelFunc
}

type verifiedTarget struct {
	endpoint rex.Host
	id       identity
	client   HostClient
}

// localIdentity recognizes this machine's own server. It is immutable once built.
type localIdentity struct {
	hostID        rex.HostID
	selfUnixPaths map[fspath.Path]struct{}
	selfEndpoints map[string]struct{}
}

func newLocalIdentity(status rex.ServerStatus) localIdentity {
	l := localIdentity{
		hostID:        status.HostID,
		selfUnixPaths: make(map[fspath.Path]struct{}),
		selfEndpoints: make(map[string]struct{}),
	}
	if status.Tailscale != nil {
		l.markSelf(status.Tailscale.DNSName)
	}
	for _, ln := range status.Listeners {
		l.markSelf(ln.Endpoint)
		for _, addr := range ln.Addresses {
			l.markSelf(addr)
		}
	}
	return l
}

func (l localIdentity) markSelf(endpoint string) {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		return
	}
	if sock, ok := policy.UnixSocketPath(trimmed); ok {
		l.selfUnixPaths[sock] = struct{}{}
		return
	}
	l.selfEndpoints[strings.ToLower(trimmed)] = struct{}{}
}

func (l localIdentity) isSelfEndpoint(endpoint string) bool {
	trimmed := strings.TrimSpace(endpoint)
	if sock, ok := policy.UnixSocketPath(trimmed); ok {
		_, found := l.selfUnixPaths[sock]
		return found
	}
	lower := strings.ToLower(trimmed)
	if _, found := l.selfEndpoints[lower]; found {
		return true
	}
	if _, afterScheme, hasScheme := strings.Cut(lower, "://"); hasScheme {
		hostOnly, _, _ := strings.Cut(afterScheme, "/")
		if _, found := l.selfEndpoints[hostOnly]; found {
			return true
		}
	}
	return false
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

	sup := &supervisor{
		env:         env,
		socketStat:  socketStat,
		watchPolicy: watchPolicy,
		cfg:         cfg,
		logger:      cfg.Logger.With("device", string(cfg.Device)),
		pol:         pol,
		polFP:       fp,
		running:     make(map[rex.Host]*activeWorker),
		skipStates:  make(map[string]hostSkip),
		scanCh:      make(chan scanResult),
		wakeCh:      make(chan struct{}, 1),
		policyCh:    make(chan struct{}, 1),
		evictCh:     make(chan eviction, 8),
	}
	sup.publishGuard()

	if pol.IsEmpty() {
		sup.logger.Warn("policy has no allow rules; no remote hosts will be followed until configured")
	}

	sup.run(ctx)
	return nil
}

// supervisor's fields belong to the goroutine in run, except env, socketStat,
// watchPolicy, cfg, logger, guard and the channels, which any goroutine may use.
type supervisor struct {
	env         Env
	socketStat  func(fspath.Path) bool
	watchPolicy PolicyWatchFunc
	cfg         Config
	logger      *slog.Logger

	pol         policy.Policy
	polFP       policy.Fingerprint // files that pol came from
	lastLoadErr string
	local       localIdentity
	guard       atomic.Pointer[guardSnapshot]

	running    map[rex.Host]*activeWorker
	skipStates map[string]hostSkip
	homeTarget rex.Host
	homeCancel context.CancelFunc

	scan     *scan // nil when no scan is in flight
	rescan   *time.Timer
	scanCh   chan scanResult
	wakeCh   chan struct{} // capacity 1: one pending wake covers any number of changes
	policyCh chan struct{} // capacity 1: coalesces bursts of file watcher notifications
	evictCh  chan eviction
	wg       sync.WaitGroup
}

func (s *supervisor) publishGuard() {
	s.guard.Store(&guardSnapshot{
		localHostID: s.local.hostID,
		pol:         s.pol,
	})
}

func (s *supervisor) run(ctx context.Context) {
	runCtx, stopAll := context.WithCancel(ctx)
	defer func() {
		if s.homeCancel != nil {
			s.homeCancel()
		}
		for _, w := range s.running {
			w.cancel()
		}
		stopAll()
		s.wg.Wait()
	}()

	s.wg.Go(func() {
		s.watchHostEvents(runCtx, s.env.Local, true)
	})
	s.startPolicyWatcher(runCtx)

	s.rescan = time.NewTimer(steadyRescanInterval)
	defer s.rescan.Stop()
	policySettle := time.NewTimer(policySettleDelay)
	policySettle.Stop()
	defer policySettle.Stop()

	s.startScan(runCtx)
	for {
		select {
		case <-runCtx.Done():
			return
		case <-s.cfg.ReloadSignals:
			policySettle.Stop()
			s.logger.Info("received reload signal; reloading policy")
			s.reloadPolicy(runCtx, false)
		case <-s.policyCh:
			policySettle.Reset(policySettleDelay)
		case <-policySettle.C:
			if s.policyFilesChanged() {
				s.reloadPolicy(runCtx, true)
			}
		case <-s.wakeCh:
			s.startScan(runCtx)
		case ev := <-s.evictCh:
			s.evict(runCtx, ev)
		case <-s.rescan.C:
			s.queueScan(runCtx)
		case result := <-s.scanCh:
			s.handleScan(runCtx, result)
		}
	}
}

func (s *supervisor) startPolicyWatcher(ctx context.Context) {
	paths := make([]fspath.Path, 0, len(s.cfg.PolicySources))
	for _, src := range s.cfg.PolicySources {
		if !src.Path.IsZero() {
			paths = append(paths, src.Path)
		}
	}
	if len(paths) == 0 {
		return
	}
	s.wg.Go(func() {
		_ = s.watchPolicy(ctx, paths, s.logger, s.notifyPolicyEvent) //nolint:errcheck // watcher logs any init failure and SIGHUP stays active
	})
}

func (s *supervisor) notifyPolicyEvent() {
	select {
	case s.policyCh <- struct{}{}:
	default:
	}
}

func (s *supervisor) policyFilesChanged() bool {
	fp, err := policy.Stat(s.cfg.PolicySources)
	if err != nil {
		s.logLoadError("failed to stat policy files; keeping current policy", err, true)
		return false
	}
	return !fp.Equal(s.polFP)
}

// reloadPolicy stops forwards that the new policy denies before anything else, so a
// deny rule works even while the host list cannot be read.
func (s *supervisor) reloadPolicy(ctx context.Context, dedupErr bool) {
	pol, fp, err := policy.Load(s.cfg.PolicySources, s.cfg.Device)
	if err != nil {
		s.logLoadError("failed to reload policy; keeping current policy", err, dedupErr)
		return
	}
	s.lastLoadErr = ""
	s.pol = pol
	s.polFP = fp
	s.publishGuard()
	s.dropWorkers(func(w *activeWorker) bool { return !s.stillAllowed(w) }, "disallowed_by_policy")
	s.logger.Info("reloaded policy")
	s.startScan(ctx)
}

// logLoadError suppresses repeated identical errors from file events, while always
// reporting direct SIGHUP failures.
func (s *supervisor) logLoadError(msg string, err error, dedup bool) {
	if dedup && err.Error() == s.lastLoadErr {
		return
	}
	s.lastLoadErr = err.Error()
	s.logger.Error(msg, "err", err) //nolint:sloglint // callers pass static literals
}

// startScan begins a scan, abandoning one in flight because its inputs are stale.
func (s *supervisor) startScan(ctx context.Context) {
	if s.scan != nil {
		s.scan.cancel()
	}
	scanCtx, cancel := context.WithCancel(ctx)
	sc := &scan{ctx: scanCtx, cancel: cancel}
	s.scan = sc
	s.rescan.Stop() // finishScan sets it again
	s.wg.Go(func() { s.listHosts(scanCtx, sc) })
}

// queueScan begins a scan once any in flight has finished. A host that keeps
// failing must not stop slower hosts from ever being probed.
func (s *supervisor) queueScan(ctx context.Context) {
	if s.scan != nil {
		s.scan.again = true
		return
	}
	s.startScan(ctx)
}

func (s *supervisor) finishScan(ctx context.Context, pending bool) {
	again := s.scan.again
	s.scan.cancel()
	s.scan = nil
	if again {
		s.startScan(ctx)
		return
	}
	delay := steadyRescanInterval
	if pending {
		delay = pendingRescanInterval
	}
	s.rescan.Reset(delay)
}

func (s *supervisor) handleScan(ctx context.Context, result scanResult) {
	switch r := result.(type) {
	case hostsListed:
		if r.from == s.scan {
			s.onListed(ctx, r)
		}
	case hostsProbed:
		if r.from == s.scan {
			s.onProbed(ctx, r)
		}
	}
}

func (s *supervisor) onProbed(ctx context.Context, r hostsProbed) {
	for _, entry := range r.entries {
		if entry.target == nil {
			s.noteSkip(entry.host, entry.skip, entry.err)
			continue
		}
		if s.startWorker(ctx, *entry.target) {
			delete(s.skipStates, savedHostKey(entry.host))
		} else {
			s.noteSkip(entry.host, hostSkip{
				reason:   skipAlreadyFollowed,
				endpoint: string(entry.target.endpoint),
			}, nil)
		}
	}
	s.finishScan(ctx, r.pending)
}

func (s *supervisor) onListed(ctx context.Context, r hostsListed) {
	switch {
	case r.statusErr != nil:
		s.logger.Warn("failed to query local rex server status", "err", r.statusErr)
	case r.status.HostID == "":
		s.logger.Warn("local rex server reported empty host_id")
	default:
		s.local = newLocalIdentity(r.status)
		s.publishGuard()
	}
	if s.local.hostID == "" {
		s.finishScan(ctx, true) // without it, this machine could be taken for a remote host
		return
	}
	if r.hostsErr != nil {
		s.logger.Warn("failed to list rex hosts", "err", r.hostsErr)
		s.finishScan(ctx, true)
		return
	}

	s.syncHomeWatcher(ctx, r.hosts.Home)
	listed := collectListedEndpoints(r.hosts.Hosts)
	s.dropWorkers(func(w *activeWorker) bool {
		_, ok := listed[w.endpoint]
		return !ok
	}, "removed_from_hosts")
	s.dropWorkers(func(w *activeWorker) bool { return !s.stillAllowed(w) }, "disallowed_by_policy")

	covered := make(map[rex.HostID]struct{}, len(s.running))
	for _, w := range s.running {
		covered[w.id.hostID] = struct{}{}
	}
	entries := s.selectEntriesToProbe(r.hosts.Hosts, covered)
	p := &prober{
		env:        s.env,
		socketStat: s.socketStat,
		logger:     s.logger,
		pol:        s.pol,
		local:      s.local,
		covered:    covered,
	}
	s.wg.Go(func() {
		probed, pending := p.run(r.from.ctx, entries)
		s.deliver(r.from.ctx, hostsProbed{from: r.from, entries: probed, pending: pending})
	})
}

func (s *supervisor) selectEntriesToProbe(
	listed []rex.ListedHostEntry,
	covered map[rex.HostID]struct{},
) []rex.SavedHost {
	present := make(map[string]struct{}, len(listed))
	var entries []rex.SavedHost
	for _, item := range listed {
		host := item.Host
		key := savedHostKey(host)
		present[key] = struct{}{}
		switch {
		case s.hasRunningEndpoint(host):
			delete(s.skipStates, key)
		case host.HostID != "" && host.HostID == s.local.hostID:
			s.noteSkip(host, hostSkip{
				reason:   skipThisMachine,
				endpoint: firstEndpoint(host.Endpoints),
			}, nil)
		case host.HostID != "" && hasKey(covered, host.HostID):
			s.noteSkip(host, hostSkip{
				reason:   skipAlreadyFollowed,
				endpoint: firstEndpoint(host.Endpoints),
			}, nil)
		default:
			entries = append(entries, host)
		}
	}
	maps.DeleteFunc(s.skipStates, func(k string, _ hostSkip) bool {
		_, ok := present[k]
		return !ok
	})
	return entries
}

func (s *supervisor) hasRunningEndpoint(host rex.SavedHost) bool {
	return slices.ContainsFunc(host.Endpoints, func(raw string) bool {
		_, ok := s.running[rex.Host(strings.TrimSpace(raw))]
		return ok
	})
}

func (s *supervisor) noteSkip(host rex.SavedHost, skip hostSkip, err error) {
	key := savedHostKey(host)
	if prev, ok := s.skipStates[key]; ok && prev == skip {
		return
	}
	s.skipStates[key] = skip

	displayHost := cmp.Or(skip.endpoint, host.Label, host.ID)
	attrs := make([]any, 0, 8)
	if displayHost != "" {
		attrs = append(attrs, "host", displayHost)
	}
	if host.Label != "" {
		attrs = append(attrs, "label", host.Label)
	}
	attrs = append(attrs, "reason", skip.reason.String())

	switch skip.reason {
	case skipUnreachable:
		if err != nil {
			attrs = append(attrs, "err", err)
		}
		s.logger.Warn("cannot reach allowed host", attrs...)
	case skipMissingHostID:
		s.logger.Warn("skipping saved host", attrs...)
	case skipUnspecified,
		skipNoEndpoints,
		skipDisallowedByPolicy,
		skipThisMachine,
		skipAlreadyFollowed,
		skipMissingUnixSocket:
		s.logger.Info("skipping saved host", attrs...)
	default:
		s.logger.Info("skipping saved host", attrs...)
	}
}

func savedHostKey(host rex.SavedHost) string {
	if host.ID != "" {
		return "id:" + host.ID
	}
	if host.Label != "" {
		return "label:" + host.Label
	}
	return "ep:" + strings.Join(host.Endpoints, "\x00")
}

func firstEndpoint(endpoints []string) string {
	for _, raw := range endpoints {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func hasKey[K comparable, V any](m map[K]V, k K) bool {
	_, ok := m[k]
	return ok
}

func (s *supervisor) syncHomeWatcher(ctx context.Context, home rex.HomeStatus) {
	var want rex.Host
	if !home.ThisMachine {
		if trimmed := strings.TrimSpace(home.Endpoint); trimmed != "" && !s.local.isSelfEndpoint(trimmed) {
			want = rex.Host(trimmed)
		}
	}
	if want == s.homeTarget {
		return
	}
	if s.homeCancel != nil {
		s.homeCancel()
		s.homeCancel = nil
		s.homeTarget = ""
	}
	if want == "" {
		return
	}
	client, err := s.env.NewClient(want)
	if err != nil {
		s.logger.Warn("failed to configure remote home event client", "home", string(want), "err", err)
		return
	}
	homeCtx, cancel := context.WithCancel(ctx)
	s.homeTarget = want
	s.homeCancel = cancel
	s.wg.Go(func() {
		s.watchHostEvents(homeCtx, client, false)
	})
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

// stillAllowed judges a worker by its approved identity. If policy now needs an
// account that nobody asked for, the worker has to be probed again.
func (s *supervisor) stillAllowed(w *activeWorker) bool {
	endpoint := string(w.endpoint)
	if w.id.hostID == s.local.hostID || s.local.isSelfEndpoint(endpoint) {
		return false
	}
	if s.pol.NeedsAccount(endpoint, w.id.hostID) && !w.id.accountKnown {
		return false
	}
	return s.pol.Allows(w.id.target(w.endpoint))
}

func (s *supervisor) dropWorkers(drop func(*activeWorker) bool, reason string) {
	for endpoint, w := range s.running {
		if drop(w) {
			w.cancel()
			delete(s.running, endpoint)
			s.logger.Info("dropped host", "host", string(endpoint), "reason", reason)
		}
	}
}

func (s *supervisor) evict(ctx context.Context, ev eviction) {
	if s.running[ev.worker.endpoint] != ev.worker {
		return
	}
	ev.worker.cancel()
	delete(s.running, ev.worker.endpoint)
	s.logger.Warn("evicted host", "host", string(ev.worker.endpoint), "reason", ev.reason)
	s.queueScan(ctx)
}

// startWorker follows target unless a worker already covers its endpoint or server.
func (s *supervisor) startWorker(ctx context.Context, target verifiedTarget) bool {
	for endpoint, w := range s.running {
		if endpoint == target.endpoint || w.id.hostID == target.id.hostID {
			return endpoint == target.endpoint
		}
	}
	hostCtx, cancel := context.WithCancel(ctx)
	worker := &activeWorker{endpoint: target.endpoint, id: target.id, cancel: cancel}
	s.running[target.endpoint] = worker
	guarded := &guardedClient{
		HostClient: target.client,
		worker:     worker,
		guard:      &s.guard,
		evictCh:    s.evictCh,
	}
	s.wg.Go(func() {
		follow.Host(hostCtx, guarded, follow.Config{
			Host:        target.endpoint,
			Device:      s.cfg.Device,
			AgentSocket: s.cfg.AgentSocket,
			Logger:      s.cfg.Logger,
		})
	})
	return true
}

type eventOpener interface {
	OpenEvents(ctx context.Context) (follow.EventReader, error)
}

func (s *supervisor) watchHostEvents(ctx context.Context, source eventOpener, notifyConnect bool) {
	bo := follow.NewBackoff()
	var hadConnect bool
	for {
		started := time.Now()
		err := s.consumeHostEvents(ctx, source, notifyConnect && hadConnect)
		hadConnect = true
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= follow.HealthyResetAfter {
			bo.Reset()
		}
		delay := bo.NextBackOff()
		s.logger.Debug("host list event stream ended; retrying",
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

func (s *supervisor) consumeHostEvents(ctx context.Context, source eventOpener, notifyReady bool) error {
	stream, err := source.OpenEvents(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = stream.Close() //nolint:errcheck // closing broken or cancelled stream during teardown
	}()

	if notifyReady {
		s.wake()
	}
	for {
		ev, err := stream.Next()
		if err != nil {
			return err
		}
		if _, ok := ev.(rex.HostsChanged); ok {
			s.wake()
		}
	}
}

func (s *supervisor) wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}
