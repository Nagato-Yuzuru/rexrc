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
	from      *scan
	status    rex.ServerStatus
	statusErr error
	hosts     rex.HostList
	hostsErr  error
}

type hostsProbed struct {
	from    *scan
	targets []verifiedTarget // in saved host order
	pending bool             // some endpoint may become usable without a host list change
}

func (hostsListed) isScanResult() {}
func (hostsProbed) isScanResult() {}

func (s *supervisor) deliver(ctx context.Context, result scanResult) {
	select {
	case s.scanCh <- result:
	case <-ctx.Done():
	}
}

// listHosts asks the local server for its identity and the saved hosts.
func (s *supervisor) listHosts(ctx context.Context, sc *scan) {
	result := hostsListed{from: sc}

	statusCtx, cancelStatus := context.WithTimeout(ctx, probeTimeout)
	defer cancelStatus()
	result.status, result.statusErr = s.env.Local.ServerStatus(statusCtx)

	listCtx, cancelList := context.WithTimeout(ctx, listTimeout)
	defer cancelList()
	result.hosts, result.hostsErr = s.env.Local.ListHosts(listCtx)

	s.deliver(ctx, result)
}

// prober checks saved hosts against one policy and local identity.
// It only reads its fields, so entries can be probed concurrently.
type prober struct {
	env        Env
	socketStat func(fspath.Path) bool
	logger     *slog.Logger
	pol        policy.Policy
	local      localIdentity
	saved      []rex.ListedHostEntry
	covered    map[rex.HostID]struct{} // hosts already followed
}

// probeResult is the zero value when the endpoint is of no use.
type probeResult struct {
	target  *verifiedTarget // set if the server may be followed
	isLocal bool
	pending bool
}

func (p *prober) run(ctx context.Context, entries []rex.SavedHost) ([]verifiedTarget, bool) {
	results := make([]probeResult, len(entries))
	slots := make(chan struct{}, maxConcurrentProbes)
	var wg sync.WaitGroup
	for i, entry := range entries {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i] = p.probeEntry(ctx, entry.Endpoints)
		})
	}
	wg.Wait()

	var targets []verifiedTarget
	var pending bool
	for _, r := range results {
		pending = pending || r.pending
		if r.target != nil {
			targets = append(targets, *r.target)
		}
	}
	return targets, pending
}

// probeEntry returns the first endpoint that may be followed.
func (p *prober) probeEntry(ctx context.Context, endpoints []string) probeResult {
	var pending bool
	for _, raw := range endpoints {
		endpoint := strings.TrimSpace(raw)
		if endpoint == "" || p.local.isSelfEndpoint(endpoint) || !p.pol.NeedsProbe(endpoint) {
			continue
		}
		if sock, isUnix := policy.UnixSocketPath(endpoint); isUnix && !p.socketStat(sock) {
			pending = true
			continue
		}
		r := p.probeEndpoint(ctx, rex.Host(endpoint))
		pending = pending || r.pending
		if r.isLocal || r.target != nil {
			r.pending = pending
			return r
		}
	}
	return probeResult{pending: pending}
}

func (p *prober) probeEndpoint(ctx context.Context, endpoint rex.Host) probeResult {
	addresses := dialAddresses(string(endpoint), p.saved)
	if len(addresses) == 0 {
		p.logger.Warn("skipping endpoint that is also the label of a host with other endpoints; add a port to it",
			"host", string(endpoint))
		return probeResult{}
	}
	for _, address := range addresses {
		client, err := p.env.NewClient(rex.Host(address))
		if err != nil {
			p.logger.Warn("failed to configure client for endpoint", "host", address, "err", err)
			return probeResult{}
		}
		statusCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		status, err := client.ServerStatus(statusCtx)
		cancel()
		if err != nil {
			p.logger.Debug("candidate server.status probe failed", "host", address, "err", err)
			continue
		}
		return p.judge(ctx, endpoint, client, status.HostID)
	}
	return probeResult{pending: true}
}

func (p *prober) judge(ctx context.Context, endpoint rex.Host, client HostClient, hostID rex.HostID) probeResult {
	if hostID == "" {
		p.logger.Debug("skipping remote server without host_id", "host", string(endpoint))
		return probeResult{}
	}
	if hostID == p.local.hostID {
		p.logger.Debug("excluding local rex server endpoint", "host", string(endpoint))
		return probeResult{isLocal: true}
	}
	if _, dup := p.covered[hostID]; dup {
		return probeResult{}
	}

	id := identity{hostID: hostID}
	if p.pol.NeedsAccount(string(endpoint), hostID) {
		callCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()
		account, err := client.ServerAccount(callCtx)
		if err != nil {
			p.logger.Debug("candidate server.whoami probe failed", "host", string(endpoint), "err", err)
			return probeResult{pending: true}
		}
		id.account, id.accountKnown = account, true
	}
	if !p.pol.Allows(id.target(endpoint)) {
		return probeResult{}
	}
	return probeResult{target: &verifiedTarget{endpoint: endpoint, id: id, client: client}}
}

// dialAddresses returns what to pass to `rex -S` to reach endpoint itself.
// Rex reads a value without a port as a host label first, so an endpoint spelled like
// the label of a host with other endpoints could lead to an address that policy
// never saw. The result is empty if no unambiguous spelling exists.
func dialAddresses(endpoint string, saved []rex.ListedHostEntry) []string {
	if policy.HasPort(endpoint) || !isLabelOfOtherEndpoints(endpoint, saved) {
		return []string{endpoint}
	}
	return policy.ExplicitAddresses(endpoint)
}

func isLabelOfOtherEndpoints(name string, saved []rex.ListedHostEntry) bool {
	for _, entry := range saved {
		if !strings.EqualFold(strings.TrimSpace(entry.Host.Label), name) {
			continue
		}
		for _, other := range entry.Host.Endpoints {
			if !strings.EqualFold(strings.TrimSpace(other), name) {
				return true
			}
		}
	}
	return false
}
