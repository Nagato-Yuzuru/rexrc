package supervisor

import (
	"context"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// identity is what a remote server said about itself when it was approved.
type identity struct {
	hostID       rex.HostID
	account      string
	accountKnown bool // false if no rule needed the account, so nobody asked
}

func (id identity) target(endpoint rex.Host) policy.Target {
	return policy.Target{Endpoint: string(endpoint), HostID: id.hostID, Account: id.account}
}

type verifiedTarget struct {
	endpoint rex.Host
	id       identity
	client   HostClient
}

type verdict int

const (
	verdictApproved verdict = iota
	verdictNeedsAccount
	verdictMissingHostID
	verdictThisMachine
	verdictHostIDChanged
	verdictAccountChanged
	verdictDisallowedByPolicy
)

type identityClient interface {
	ServerStatus(ctx context.Context) (rex.ServerStatus, error)
	ServerAccount(ctx context.Context) (string, error)
}

// decideApproval judges whether endpoint with id is approved under pol and localHostID.
// When prev is non-nil, it also rejects a server whose host_id or known account changed.
func decideApproval(
	endpoint rex.Host,
	id identity,
	pol policy.Policy,
	localHostID rex.HostID,
	prev *identity,
) verdict {
	switch {
	case id.hostID == "":
		return verdictMissingHostID
	case id.hostID == localHostID:
		return verdictThisMachine
	case prev != nil && id.hostID != prev.hostID:
		return verdictHostIDChanged
	}
	if pol.NeedsAccount(string(endpoint), id.hostID) {
		if !id.accountKnown {
			return verdictNeedsAccount
		}
		if prev != nil && prev.accountKnown && id.account != prev.account {
			return verdictAccountChanged
		}
	}
	if !pol.Allows(id.target(endpoint)) {
		return verdictDisallowedByPolicy
	}
	return verdictApproved
}

// fetchIdentity queries client for its server.status and, when policy requires it
// for an otherwise eligible host_id, its server.whoami account.
// The boolean reports whether server.status succeeded before any error.
func fetchIdentity(
	ctx context.Context,
	client identityClient,
	endpoint rex.Host,
	pol policy.Policy,
	localHostID rex.HostID,
	prev *identity,
) (identity, verdict, bool, error) {
	statusCtx, cancelStatus := context.WithTimeout(ctx, probeTimeout)
	status, err := client.ServerStatus(statusCtx)
	cancelStatus()
	if err != nil {
		return identity{}, verdictDisallowedByPolicy, false, err
	}

	id := identity{hostID: status.HostID}
	v := decideApproval(endpoint, id, pol, localHostID, prev)
	if v != verdictNeedsAccount {
		return id, v, true, nil
	}

	accCtx, cancelAcc := context.WithTimeout(ctx, probeTimeout)
	account, err := client.ServerAccount(accCtx)
	cancelAcc()
	if err != nil {
		return id, verdictDisallowedByPolicy, true, err
	}
	id.account = account
	id.accountKnown = true
	return id, decideApproval(endpoint, id, pol, localHostID, prev), true, nil
}
