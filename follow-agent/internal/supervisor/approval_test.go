package supervisor

import (
	"context"
	"errors"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

type stubIdentityClient struct {
	status       rex.ServerStatus
	statusErr    error
	account      string
	accountErr   error
	accountCalls int
}

func (s *stubIdentityClient) ServerStatus(_ context.Context) (rex.ServerStatus, error) {
	if s.statusErr != nil {
		return rex.ServerStatus{}, s.statusErr
	}
	return s.status, nil
}

func (s *stubIdentityClient) ServerAccount(_ context.Context) (string, error) {
	s.accountCalls++
	if s.accountErr != nil {
		return "", s.accountErr
	}
	return s.account, nil
}

func mustPolicy(t *testing.T, raw string) policy.Policy {
	t.Helper()
	pol, err := policy.Parse([]byte(raw), "Laptop")
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	return pol
}

func TestDecideApproval(t *testing.T) {
	t.Parallel()

	polWithAcct := mustPolicy(t, `
[[allow]]
endpoint = "*.ts.net"
account = "yuzuru"
`)
	polNoAcct := mustPolicy(t, `
[[allow]]
endpoint = "*.ts.net"
`)
	prevAlice := &identity{hostID: "host-a", account: "yuzuru", accountKnown: true}
	prevNoAcct := &identity{hostID: "host-a"}

	tests := []struct {
		name     string
		endpoint rex.Host
		id       identity
		pol      policy.Policy
		prev     *identity
		want     verdict
	}{
		{
			name:     "missing host_id rejected",
			endpoint: "box.ts.net",
			id:       identity{},
			pol:      polNoAcct,
			want:     verdictMissingHostID,
		},
		{
			name:     "local host_id rejected",
			endpoint: "box.ts.net",
			id:       identity{hostID: "host-self"},
			pol:      polNoAcct,
			want:     verdictThisMachine,
		},
		{
			name:     "changed host_id rejected",
			endpoint: "box.ts.net",
			id:       identity{hostID: "host-b", account: "yuzuru", accountKnown: true},
			pol:      polWithAcct,
			prev:     prevAlice,
			want:     verdictHostIDChanged,
		},
		{
			name:     "account needed when unknown",
			endpoint: "box.ts.net",
			id:       identity{hostID: "host-a"},
			pol:      polWithAcct,
			prev:     prevNoAcct,
			want:     verdictNeedsAccount,
		},
		{
			name:     "changed account rejected",
			endpoint: "box.ts.net",
			id:       identity{hostID: "host-a", account: "other", accountKnown: true},
			pol:      polWithAcct,
			prev:     prevAlice,
			want:     verdictAccountChanged,
		},
		{
			name:     "wrong account disallowed by policy",
			endpoint: "box.ts.net",
			id:       identity{hostID: "host-a", account: "other", accountKnown: true},
			pol:      polWithAcct,
			want:     verdictDisallowedByPolicy,
		},
		{
			name:     "matching target approved",
			endpoint: "box.ts.net",
			id:       identity{hostID: "host-a", account: "yuzuru", accountKnown: true},
			pol:      polWithAcct,
			prev:     prevAlice,
			want:     verdictApproved,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := decideApproval(tc.endpoint, tc.id, tc.pol, "host-self", tc.prev)
			if got != tc.want {
				t.Fatalf("decideApproval() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFetchIdentitySkipsAccountWhenHostIDRejectedOrNotNeeded(t *testing.T) {
	t.Parallel()

	polWithAcct := mustPolicy(t, `
[[allow]]
endpoint = "*.ts.net"
account = "yuzuru"
`)
	prev := &identity{hostID: "host-a", account: "yuzuru", accountKnown: true}

	impostor := &stubIdentityClient{
		status:     rex.ServerStatus{HostID: "host-impostor"},
		accountErr: errors.New("whoami broken on impostor"),
	}
	_, v, reached, err := fetchIdentity(t.Context(), impostor, "box.ts.net", polWithAcct, "host-self", prev)
	if err != nil || !reached || v != verdictHostIDChanged || impostor.accountCalls != 0 {
		t.Fatalf("impostor fetchIdentity = (v=%v, reached=%v, err=%v, accountCalls=%d), want host_id_changed with 0 account calls",
			v, reached, err, impostor.accountCalls)
	}

	wantErr := errors.New("whoami timeout")
	whoamiDown := &stubIdentityClient{
		status:     rex.ServerStatus{HostID: "host-a"},
		accountErr: wantErr,
	}
	_, _, reached, err = fetchIdentity(t.Context(), whoamiDown, "box.ts.net", polWithAcct, "host-self", nil)
	if !reached || !errors.Is(err, wantErr) || whoamiDown.accountCalls != 1 {
		t.Fatalf("whoami failure = (reached=%v, err=%v, calls=%d), want reached=true err=%v calls=1",
			reached, err, whoamiDown.accountCalls, wantErr)
	}
}
