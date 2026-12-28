package supervisor

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v5"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// scan is one pass over the saved hosts. Its rex calls run off the event loop,
// which applies each step's result as it arrives:
//
//	list hosts ──hostsListed──▶ drop workers, probe the rest ──hostsProbed──▶ start workers
//
// The loop ignores results from any scan but the current one.
type scan struct {
	ctx    context.Context //nolint:containedctx // the scan is the scope that ctx cancels
	cancel context.CancelFunc
	again  bool // something changed meanwhile that a new scan must pick up
}

// scanResult is a finished step of a scan.
//
//sumtype:decl
type scanResult interface{ isScanResult() }

type hostsListed struct {
	from          *scan
	fetchedStatus bool
	status        rex.ServerStatus
	statusErr     error
	fetchedHosts  bool
	hosts         rex.HostList
	hostsErr      error
}

type skipReason int

const (
	skipUnspecified skipReason = iota
	skipNoEndpoints
	skipDisallowedByPolicy
	skipThisMachine
	skipAlreadyFollowed
	skipMissingUnixSocket
	skipMissingHostID
	skipUnreachable
)

func (r skipReason) String() string {
	switch r {
	case skipUnspecified:
		return "unspecified"
	case skipNoEndpoints:
		return "no_endpoints"
	case skipDisallowedByPolicy:
		return "disallowed_by_policy"
	case skipThisMachine:
		return "this_machine"
	case skipAlreadyFollowed:
		return "already_followed"
	case skipMissingUnixSocket:
		return "missing_unix_socket"
	case skipMissingHostID:
		return "missing_host_id"
	case skipUnreachable:
		return "unreachable"
	default:
		return "unknown"
	}
}

type hostSkip struct {
	reason   skipReason
	endpoint string
}

type hostsProbed struct {
	from    *scan
	entries []probedEntry // in probed host order
	pending bool          // some endpoint may become usable without a host list change
}

type probedEntry struct {
	host    rex.SavedHost
	target  *verifiedTarget
	isLocal bool
	pending bool
	skip    hostSkip
	err     error
}

func (hostsListed) isScanResult() {}
func (hostsProbed) isScanResult() {}

type runningSet interface {
	coveredHostIDs() map[rex.HostID]struct{}
	hasRunningEndpoint(host rex.SavedHost) bool
}

// scanner lists and probes saved hosts, cancels outdated scans, caches endpoints
// known to lead to this machine, and schedules backoff retries while probes are pending.
type scanner struct {
	env        Env
	socketStat func(fspath.Path) bool
	logger     *slog.Logger

	scan            *scan // nil when no scan is in flight
	rescan          *time.Timer
	retryBackoff    *backoff.ExponentialBackOff
	scanCh          chan scanResult
	needLocalStatus bool
	needHostList    bool
	hostList        rex.HostList
	selfEndpoints   map[string]struct{}
	skipStates      map[string]hostSkip
	wg              sync.WaitGroup
}

func newScanner(env Env, socketStat func(fspath.Path) bool, logger *slog.Logger) *scanner {
	rescan := time.NewTimer(0)
	rescan.Stop()
	return &scanner{
		env:             env,
		socketStat:      socketStat,
		logger:          logger,
		rescan:          rescan,
		retryBackoff:    follow.NewBackoff(),
		scanCh:          make(chan scanResult),
		needLocalStatus: true,
		needHostList:    true,
		selfEndpoints:   make(map[string]struct{}),
		skipStates:      make(map[string]hostSkip),
	}
}

func (sc *scanner) results() <-chan scanResult {
	return sc.scanCh
}

func (sc *scanner) retryC() <-chan time.Time {
	return sc.rescan.C
}

func (sc *scanner) isCurrent(from *scan) bool {
	return from != nil && from == sc.scan
}

func (sc *scanner) onPolicyChanged() {
	sc.needHostList = true
	sc.retryBackoff.Reset()
}

func (sc *scanner) onHostsWake(localConnected bool) {
	if localConnected {
		sc.needLocalStatus = true
	}
	sc.needHostList = true
	clear(sc.selfEndpoints)
	sc.retryBackoff.Reset()
}

func (sc *scanner) resetBackoff() {
	sc.retryBackoff.Reset()
}

func (sc *scanner) markLocalStatusReady() {
	sc.needLocalStatus = false
}

func (sc *scanner) setHostList(hosts rex.HostList) {
	sc.hostList = hosts
	sc.needHostList = false
}

// start begins a scan, abandoning one in flight because its inputs are stale.
func (sc *scanner) start(ctx context.Context, pol policy.Policy, localHostID rex.HostID, active runningSet) {
	if sc.scan != nil {
		sc.scan.cancel()
	}
	scanCtx, cancel := context.WithCancel(ctx)
	cur := &scan{ctx: scanCtx, cancel: cancel}
	sc.scan = cur
	sc.rescan.Stop()

	fetchStatus := sc.needLocalStatus || localHostID == ""
	fetchHosts := sc.needHostList
	if fetchStatus || fetchHosts {
		sc.wg.Go(func() { sc.fetchLocal(scanCtx, cur, fetchStatus, fetchHosts) })
		return
	}
	sc.probeKnownHosts(ctx, cur, pol, localHostID, active)
}

// queue begins a scan once any in flight has finished. A host that keeps
// failing must not stop slower hosts from ever being probed.
func (sc *scanner) queue(ctx context.Context, pol policy.Policy, localHostID rex.HostID, active runningSet) {
	if sc.scan != nil {
		sc.scan.again = true
		return
	}
	sc.start(ctx, pol, localHostID, active)
}

func (sc *scanner) finish(
	ctx context.Context,
	pending bool,
	pol policy.Policy,
	localHostID rex.HostID,
	active runningSet,
) {
	again := sc.scan.again
	sc.scan.cancel()
	sc.scan = nil
	if again {
		sc.start(ctx, pol, localHostID, active)
		return
	}
	if pending {
		sc.rescan.Reset(sc.retryBackoff.NextBackOff())
		return
	}
	sc.retryBackoff.Reset()
}

func (sc *scanner) probeKnownHosts(
	ctx context.Context,
	cur *scan,
	pol policy.Policy,
	localHostID rex.HostID,
	active runningSet,
) {
	covered := active.coveredHostIDs()
	entries := sc.selectEntriesToProbe(sc.hostList.Hosts, localHostID, covered, active)
	if len(entries) == 0 {
		sc.finish(ctx, false, pol, localHostID, active)
		return
	}
	p := &prober{
		env:           sc.env,
		socketStat:    sc.socketStat,
		logger:        sc.logger,
		pol:           pol,
		localHostID:   localHostID,
		selfEndpoints: maps.Clone(sc.selfEndpoints),
		covered:       covered,
	}
	sc.wg.Go(func() {
		probed, pending := p.run(cur.ctx, entries)
		sc.deliver(cur.ctx, hostsProbed{from: cur, entries: probed, pending: pending})
	})
}

func (sc *scanner) selectEntriesToProbe(
	listed []rex.ListedHostEntry,
	localHostID rex.HostID,
	covered map[rex.HostID]struct{},
	active runningSet,
) []rex.SavedHost {
	present := make(map[string]struct{}, len(listed))
	var entries []rex.SavedHost
	for _, item := range listed {
		host := item.Host
		key := savedHostKey(host)
		present[key] = struct{}{}
		switch {
		case active.hasRunningEndpoint(host):
			delete(sc.skipStates, key)
		case host.HostID != "" && host.HostID == localHostID:
			sc.noteSkip(host, hostSkip{
				reason:   skipThisMachine,
				endpoint: firstEndpoint(host.Endpoints),
			}, nil)
		case host.HostID != "" && hasKey(covered, host.HostID):
			sc.noteSkip(host, hostSkip{
				reason:   skipAlreadyFollowed,
				endpoint: firstEndpoint(host.Endpoints),
			}, nil)
		default:
			entries = append(entries, host)
		}
	}
	maps.DeleteFunc(sc.skipStates, func(k string, _ hostSkip) bool {
		_, ok := present[k]
		return !ok
	})
	return entries
}

func (sc *scanner) rememberSelf(entry probedEntry) {
	if entry.isLocal && entry.skip.endpoint != "" {
		sc.selfEndpoints[entry.skip.endpoint] = struct{}{}
	}
}

func (sc *scanner) clearSkip(host rex.SavedHost) {
	delete(sc.skipStates, savedHostKey(host))
}

func (sc *scanner) noteSkip(host rex.SavedHost, skip hostSkip, err error) {
	key := savedHostKey(host)
	if prev, ok := sc.skipStates[key]; ok && prev == skip {
		return
	}
	sc.skipStates[key] = skip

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
		sc.logger.Warn("cannot reach allowed host", attrs...)
	case skipMissingHostID:
		sc.logger.Warn("skipping saved host", attrs...)
	case skipUnspecified,
		skipNoEndpoints,
		skipDisallowedByPolicy,
		skipThisMachine,
		skipAlreadyFollowed,
		skipMissingUnixSocket:
		sc.logger.Info("skipping saved host", attrs...)
	default:
		sc.logger.Info("skipping saved host", attrs...)
	}
}

func (sc *scanner) close() {
	sc.rescan.Stop()
	if sc.scan != nil {
		sc.scan.cancel()
		sc.scan = nil
	}
	sc.wg.Wait()
}

func (sc *scanner) deliver(ctx context.Context, result scanResult) {
	select {
	case sc.scanCh <- result:
	case <-ctx.Done():
	}
}

// fetchLocal asks the local server for its identity and/or the saved host list.
func (sc *scanner) fetchLocal(ctx context.Context, cur *scan, fetchStatus, fetchHosts bool) {
	result := hostsListed{
		from:          cur,
		fetchedStatus: fetchStatus,
		fetchedHosts:  fetchHosts,
	}

	if fetchStatus {
		statusCtx, cancelStatus := context.WithTimeout(ctx, probeTimeout)
		defer cancelStatus()
		result.status, result.statusErr = sc.env.Local.ServerStatus(statusCtx)
		if result.statusErr != nil || result.status.HostID == "" {
			result.fetchedHosts = false
			sc.deliver(ctx, result)
			return
		}
	}

	if fetchHosts {
		listCtx, cancelList := context.WithTimeout(ctx, listTimeout)
		defer cancelList()
		result.hosts, result.hostsErr = sc.env.Local.ListHosts(listCtx)
	}

	sc.deliver(ctx, result)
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

// prober checks saved hosts against one policy and local host_id.
// It only reads its fields, so entries can be probed concurrently.
type prober struct {
	env           Env
	socketStat    func(fspath.Path) bool
	logger        *slog.Logger
	pol           policy.Policy
	localHostID   rex.HostID
	selfEndpoints map[string]struct{}
	covered       map[rex.HostID]struct{} // hosts already followed
}

// endpointProbe is the outcome of checking one endpoint of a saved host.
type endpointProbe struct {
	target  *verifiedTarget // set if the server may be followed
	isLocal bool
	pending bool
	skip    hostSkip
	err     error
}

func (p *prober) run(ctx context.Context, entries []rex.SavedHost) ([]probedEntry, bool) {
	results := make([]probedEntry, len(entries))
	slots := make(chan struct{}, maxConcurrentProbes)
	var wg sync.WaitGroup
	for i, entry := range entries {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i] = p.probeEntry(ctx, entry)
		})
	}
	wg.Wait()

	var pending bool
	for _, r := range results {
		pending = pending || r.pending
	}
	return results, pending
}

// probeEntry returns the first endpoint that may be followed, or the highest-priority
// reason why none of the host's endpoints could be followed.
func (p *prober) probeEntry(ctx context.Context, host rex.SavedHost) probedEntry {
	var best hostSkip
	var bestErr error
	var pending bool

	record := func(candidate hostSkip, err error) {
		if candidate.reason > best.reason {
			best = candidate
			bestErr = err
		}
	}

	for _, raw := range host.Endpoints {
		endpoint := strings.TrimSpace(raw)
		if endpoint == "" {
			continue
		}
		if _, isSelf := p.selfEndpoints[endpoint]; isSelf {
			return probedEntry{
				host:    host,
				isLocal: true,
				skip:    hostSkip{reason: skipThisMachine, endpoint: endpoint},
			}
		}
		if !p.pol.NeedsProbe(endpoint) {
			record(hostSkip{reason: skipDisallowedByPolicy, endpoint: endpoint}, nil)
			continue
		}
		if sock, isUnix := policy.UnixSocketPath(endpoint); isUnix && !p.socketStat(sock) {
			pending = true
			record(hostSkip{reason: skipMissingUnixSocket, endpoint: endpoint}, nil)
			continue
		}
		r := p.probeEndpoint(ctx, rex.Host(endpoint))
		if r.isLocal {
			return probedEntry{
				host:    host,
				isLocal: true,
				skip:    hostSkip{reason: skipThisMachine, endpoint: endpoint},
			}
		}
		if r.target != nil {
			return probedEntry{
				host:   host,
				target: r.target,
			}
		}
		pending = pending || r.pending
		record(r.skip, r.err)
	}
	if best.reason == skipUnspecified {
		best = hostSkip{reason: skipNoEndpoints}
	}
	return probedEntry{
		host:    host,
		pending: pending,
		skip:    best,
		err:     bestErr,
	}
}

func (p *prober) probeEndpoint(ctx context.Context, endpoint rex.Host) endpointProbe {
	addresses := policy.DialAddresses(string(endpoint))
	if len(addresses) == 0 {
		return endpointProbe{
			skip: hostSkip{reason: skipDisallowedByPolicy, endpoint: string(endpoint)},
		}
	}
	var statusErr, clientErr error
	for _, address := range addresses {
		client, err := p.env.NewClient(rex.Host(address))
		if err != nil {
			if clientErr == nil {
				clientErr = err
			}
			p.logger.Debug("failed to configure client for endpoint", "host", address, "err", err)
			continue
		}
		id, v, reachedStatus, err := fetchIdentity(ctx, client, endpoint, p.pol, p.localHostID, nil)
		if !reachedStatus {
			statusErr = err
			p.logger.Debug("candidate server.status probe failed", "host", address, "err", err)
			continue
		}
		if err != nil {
			p.logger.Debug("candidate server.whoami probe failed", "host", string(endpoint), "err", err)
			return endpointProbe{
				pending: true,
				skip:    hostSkip{reason: skipUnreachable, endpoint: string(endpoint)},
				err:     err,
			}
		}
		return p.outcomeFromVerdict(endpoint, client, id, v)
	}
	reachErr := statusErr
	if reachErr == nil {
		reachErr = clientErr
	}
	return endpointProbe{
		pending: true,
		skip:    hostSkip{reason: skipUnreachable, endpoint: string(endpoint)},
		err:     reachErr,
	}
}

func (p *prober) outcomeFromVerdict(
	endpoint rex.Host,
	client HostClient,
	id identity,
	v verdict,
) endpointProbe {
	switch v {
	case verdictApproved:
		if _, dup := p.covered[id.hostID]; dup {
			return endpointProbe{
				skip: hostSkip{reason: skipAlreadyFollowed, endpoint: string(endpoint)},
			}
		}
		return endpointProbe{
			target: &verifiedTarget{endpoint: endpoint, id: id, client: client},
		}
	case verdictMissingHostID:
		p.logger.Debug("skipping remote server without host_id", "host", string(endpoint))
		return endpointProbe{
			skip: hostSkip{reason: skipMissingHostID, endpoint: string(endpoint)},
		}
	case verdictThisMachine:
		p.logger.Debug("excluding local rex server endpoint", "host", string(endpoint))
		return endpointProbe{
			isLocal: true,
			skip:    hostSkip{reason: skipThisMachine, endpoint: string(endpoint)},
		}
	case verdictNeedsAccount, verdictHostIDChanged, verdictAccountChanged, verdictDisallowedByPolicy:
		return endpointProbe{
			skip: hostSkip{reason: skipDisallowedByPolicy, endpoint: string(endpoint)},
		}
	default:
		return endpointProbe{
			skip: hostSkip{reason: skipDisallowedByPolicy, endpoint: string(endpoint)},
		}
	}
}
