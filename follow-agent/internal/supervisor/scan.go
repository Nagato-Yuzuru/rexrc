package supervisor

import (
	"context"
	"log/slog"
	"strings"
	"sync"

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

func (s *supervisor) deliver(ctx context.Context, result scanResult) {
	select {
	case s.scanCh <- result:
	case <-ctx.Done():
	}
}

// fetchLocal asks the local server for its identity and/or the saved host list.
func (s *supervisor) fetchLocal(ctx context.Context, sc *scan, fetchStatus, fetchHosts bool) {
	result := hostsListed{
		from:          sc,
		fetchedStatus: fetchStatus,
		fetchedHosts:  fetchHosts,
	}

	if fetchStatus {
		statusCtx, cancelStatus := context.WithTimeout(ctx, probeTimeout)
		defer cancelStatus()
		result.status, result.statusErr = s.env.Local.ServerStatus(statusCtx)
		if result.statusErr != nil || result.status.HostID == "" {
			result.fetchedHosts = false
			s.deliver(ctx, result)
			return
		}
	}

	if fetchHosts {
		listCtx, cancelList := context.WithTimeout(ctx, listTimeout)
		defer cancelList()
		result.hosts, result.hostsErr = s.env.Local.ListHosts(listCtx)
	}

	s.deliver(ctx, result)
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
		statusCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		status, err := client.ServerStatus(statusCtx)
		cancel()
		if err != nil {
			statusErr = err
			p.logger.Debug("candidate server.status probe failed", "host", address, "err", err)
			continue
		}
		return p.judge(ctx, endpoint, client, status.HostID)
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

func (p *prober) judge(ctx context.Context, endpoint rex.Host, client HostClient, hostID rex.HostID) endpointProbe {
	if hostID == "" {
		p.logger.Debug("skipping remote server without host_id", "host", string(endpoint))
		return endpointProbe{
			skip: hostSkip{reason: skipMissingHostID, endpoint: string(endpoint)},
		}
	}
	if hostID == p.localHostID {
		p.logger.Debug("excluding local rex server endpoint", "host", string(endpoint))
		return endpointProbe{
			isLocal: true,
			skip:    hostSkip{reason: skipThisMachine, endpoint: string(endpoint)},
		}
	}
	if _, dup := p.covered[hostID]; dup {
		return endpointProbe{
			skip: hostSkip{reason: skipAlreadyFollowed, endpoint: string(endpoint)},
		}
	}

	id := identity{hostID: hostID}
	if p.pol.NeedsAccount(string(endpoint), hostID) {
		callCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()
		account, err := client.ServerAccount(callCtx)
		if err != nil {
			p.logger.Debug("candidate server.whoami probe failed", "host", string(endpoint), "err", err)
			return endpointProbe{
				pending: true,
				skip:    hostSkip{reason: skipUnreachable, endpoint: string(endpoint)},
				err:     err,
			}
		}
		id.account, id.accountKnown = account, true
	}
	if !p.pol.Allows(id.target(endpoint)) {
		return endpointProbe{
			skip: hostSkip{reason: skipDisallowedByPolicy, endpoint: string(endpoint)},
		}
	}
	return endpointProbe{target: &verifiedTarget{endpoint: endpoint, id: id, client: client}}
}
