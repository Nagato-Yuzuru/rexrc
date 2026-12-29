package supervisor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/hosts"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

var errMissingHostID = errors.New("rex server reported no host_id")

// probeID tells a probe from the ones it replaced. Zero means no probe.
type probeID uint64

// probeResult says which server an address leads to, or why that is unknown.
type probeResult struct {
	address rex.Host
	from    probeID

	hostID rex.HostID
	client HostClient // nil if no server was identified

	skip skipReason // set if client is nil
	err  error
}

// skipReason says why a listed address is not followed.
type skipReason int

const (
	skipNone skipReason = iota
	skipThisMachine
	skipAlreadyFollowed
	skipMissingUnixSocket
	skipMissingHostID
	skipUnreachable
)

func (r skipReason) String() string {
	switch r {
	case skipNone:
		return "none"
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

// startProbe replaces whatever entry was doing with a probe that starts after delay.
func (s *supervisor) startProbe(ctx context.Context, address rex.Host, entry *hostEntry, delay time.Duration) {
	probeCtx, cancel := context.WithCancel(ctx)
	s.lastProbe++
	id := s.lastProbe
	entry.state = stateProbing
	entry.probe = id
	entry.cancel = cancel
	s.wg.Go(func() { s.probe(probeCtx, id, address, delay) })
}

// probe retries address until a server identifies itself, reporting each attempt.
func (s *supervisor) probe(ctx context.Context, id probeID, address rex.Host, delay time.Duration) {
	bo := follow.NewBackoff()
	for sleep(ctx, delay) {
		select {
		case s.probeSlots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		result := s.identify(ctx, address)
		<-s.probeSlots

		result.address = address
		result.from = id
		send(ctx, s.probed, result)
		if result.client != nil {
			return
		}
		delay = bo.NextBackOff()
	}
}

// identify asks the first server that answers at address who it is.
func (s *supervisor) identify(ctx context.Context, address rex.Host) probeResult {
	if sock, isUnix := hosts.UnixSocketPath(string(address)); isUnix && !s.env.SocketStat(sock) {
		return probeResult{skip: skipMissingUnixSocket}
	}
	var failures []error
	for _, dial := range hosts.DialAddresses(address) {
		client, err := s.env.NewClient(dial)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", dial, err))
			continue
		}
		hostID, err := readHostID(ctx, client)
		switch {
		case err == nil:
			return probeResult{hostID: hostID, client: client}
		case errors.Is(err, errMissingHostID):
			return probeResult{skip: skipMissingHostID}
		default:
			failures = append(failures, fmt.Errorf("%s: %w", dial, err))
		}
	}
	return probeResult{skip: skipUnreachable, err: errors.Join(failures...)}
}

// readHostID returns errMissingHostID if the server answered without a host_id.
func readHostID(ctx context.Context, client StatusClient) (rex.HostID, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	status, err := client.ServerStatus(ctx)
	if err != nil {
		return "", err
	}
	if status.HostID == "" {
		return "", errMissingHostID
	}
	return status.HostID, nil
}
