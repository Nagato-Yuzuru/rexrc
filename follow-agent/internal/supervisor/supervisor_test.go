package supervisor_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/supervisor"
)

type fakeEventStream struct {
	ctx    context.Context //nolint:containedctx // test double ties stream read to OpenEvents ctx
	events chan rex.Event
	errCh  chan error
}

func (s *fakeEventStream) Next() (rex.Event, error) {
	select {
	case ev := <-s.events:
		return ev, nil
	case err := <-s.errCh:
		return nil, err
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *fakeEventStream) Close() error { return nil }

type fakeForwardProc struct {
	ctx  context.Context //nolint:containedctx // test double unblocks Wait when forward ctx cancels
	fail chan error
}

func (f *fakeForwardProc) Wait() error {
	select {
	case err := <-f.fail:
		return err
	case <-f.ctx.Done():
		return f.ctx.Err()
	}
}

type fakeRemote struct {
	mu           sync.Mutex
	status       rex.ServerStatus
	statusErr    error
	statusDelay  time.Duration
	account      string
	accountErr   error
	statusCalls  int
	accountCalls int

	clients       []rex.ClientInfo
	sessions      []rex.Session
	views         map[rex.SessionID]rex.SessionView
	activeStream  *fakeEventStream
	activeForward map[rex.SessionID]context.Context
	forwardStarts int
	failForward   chan error
}

func newFakeRemote(hostID rex.HostID, account string, activeDevice rex.Device) *fakeRemote {
	r := &fakeRemote{
		status:        rex.ServerStatus{HostID: hostID},
		account:       account,
		views:         make(map[rex.SessionID]rex.SessionView),
		activeForward: make(map[rex.SessionID]context.Context),
		failForward:   make(chan error),
	}
	if activeDevice != "" {
		r.clients = []rex.ClientInfo{{
			ClientID: "c1",
			Info:     rex.ClientMeta{Kind: "app", Label: activeDevice},
		}}
		r.sessions = []rex.Session{{SessionID: "s1"}}
		r.views["s1"] = rex.SessionView{
			SessionID:      "s1",
			ActiveWindowID: "w1",
			Windows: []rex.Window{{
				WindowID:       "w1",
				FocusedBlockID: "b1",
				Layers:         []rex.Layer{{Blocks: []rex.Block{{BlockID: "b1", Owner: "c1"}}}},
			}},
		}
	}
	return r
}

func (r *fakeRemote) ServerStatus(ctx context.Context) (rex.ServerStatus, error) {
	r.mu.Lock()
	delay := r.statusDelay
	r.mu.Unlock()
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return rex.ServerStatus{}, ctx.Err()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statusCalls++
	if r.statusErr != nil {
		return rex.ServerStatus{}, r.statusErr
	}
	return r.status, nil
}

func (r *fakeRemote) ServerAccount(_ context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accountCalls++
	if r.accountErr != nil {
		return "", r.accountErr
	}
	return r.account, nil
}

func (r *fakeRemote) OpenEvents(ctx context.Context) (follow.EventReader, error) {
	st := &fakeEventStream{
		ctx:    ctx,
		events: make(chan rex.Event, 32),
		errCh:  make(chan error, 1),
	}
	r.mu.Lock()
	r.activeStream = st
	r.mu.Unlock()
	return st, nil
}

func (r *fakeRemote) SendSubscriptionProbe(_ context.Context, label string) error {
	r.mu.Lock()
	st := r.activeStream
	r.mu.Unlock()
	if st != nil {
		st.events <- rex.ClientUpserted{
			Client: rex.ClientInfo{
				ClientID: "probe",
				Info:     rex.ClientMeta{Kind: "cli", Label: rex.Device(label)},
			},
		}
	}
	return nil
}

func (r *fakeRemote) ListClients(_ context.Context) ([]rex.ClientInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.clients), nil
}

func (r *fakeRemote) ListSessions(_ context.Context) ([]rex.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.sessions), nil
}

func (r *fakeRemote) ViewSession(_ context.Context, id rex.SessionID) (rex.SessionView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.views[id], nil
}

func (r *fakeRemote) StartForward(ctx context.Context, session rex.SessionID, _ fspath.Path) (follow.ForwardProc, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forwardStarts++
	r.activeForward[session] = ctx
	context.AfterFunc(ctx, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.activeForward[session] == ctx {
			delete(r.activeForward, session)
		}
	})
	return &fakeForwardProc{ctx: ctx, fail: r.failForward}, nil
}

func (r *fakeRemote) CloseOrphanedForwards(_ context.Context, _ rex.SessionID) error { return nil }

func (r *fakeRemote) isForwarding(session rex.SessionID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, ok := r.activeForward[session]
	return ok && ctx.Err() == nil
}

func (r *fakeRemote) probeCounts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.statusCalls, r.accountCalls
}

type fakeLocal struct {
	mu           sync.Mutex
	status       rex.ServerStatus
	hostList     rex.HostList
	hostListErr  error
	activeStream *fakeEventStream
}

func newFakeLocal(localHostID rex.HostID, dnsName string) *fakeLocal {
	return &fakeLocal{
		status: rex.ServerStatus{
			HostID:    localHostID,
			Tailscale: &rex.TailscaleStatus{DNSName: dnsName},
			Listeners: []rex.ListenerStatus{{
				Endpoint:  "unix:///Users/yuzuru/Library/Application%20Support/rex/server.sock",
				Addresses: []string{"/Users/yuzuru/Library/Application Support/rex/server.sock"},
			}},
		},
		hostList: rex.HostList{
			Home: rex.HomeStatus{ThisMachine: true, Reached: true},
		},
	}
}

func (l *fakeLocal) ServerStatus(_ context.Context) (rex.ServerStatus, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status, nil
}

func (l *fakeLocal) ListHosts(_ context.Context) (rex.HostList, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hostListErr != nil {
		return rex.HostList{}, l.hostListErr
	}
	out := l.hostList
	out.Hosts = slices.Clone(l.hostList.Hosts)
	return out, nil
}

func (l *fakeLocal) OpenEvents(ctx context.Context) (follow.EventReader, error) {
	st := &fakeEventStream{
		ctx:    ctx,
		events: make(chan rex.Event, 16),
		errCh:  make(chan error, 1),
	}
	l.mu.Lock()
	l.activeStream = st
	l.mu.Unlock()
	return st, nil
}

func (l *fakeLocal) setHosts(entries ...rex.SavedHost) {
	l.mu.Lock()
	l.hostList.Hosts = make([]rex.ListedHostEntry, 0, len(entries))
	for _, h := range entries {
		l.hostList.Hosts = append(l.hostList.Hosts, rex.ListedHostEntry{Host: h})
	}
	st := l.activeStream
	l.mu.Unlock()
	if st != nil {
		st.events <- rex.HostsChanged{}
	}
}

type harness struct {
	local        *fakeLocal
	remotesMu    sync.Mutex
	remotes      map[rex.Host]*fakeRemote
	socketsMu    sync.Mutex
	sockets      map[fspath.Path]bool
	reloadCh     chan os.Signal
	policyEvents chan struct{}
	sharedPath   fspath.Path
	localPath    fspath.Path
}

func newHarness(t *testing.T, sharedTOML string) *harness {
	t.Helper()
	dir := fspath.MustParse(t.TempDir())
	sharedPath := dir.Join("follow-agent.toml")
	localPath := dir.Join("follow-agent.local.toml")
	if err := os.WriteFile(sharedPath.String(), []byte(sharedTOML), 0o600); err != nil {
		t.Fatalf("writing shared policy: %v", err)
	}
	return &harness{
		local:        newFakeLocal("host-self", "self-rex.tail43b480.ts.net"),
		remotes:      make(map[rex.Host]*fakeRemote),
		sockets:      make(map[fspath.Path]bool),
		reloadCh:     make(chan os.Signal, 2),
		policyEvents: make(chan struct{}, 8),
		sharedPath:   sharedPath,
		localPath:    localPath,
	}
}

func (h *harness) writePolicy(t *testing.T, path fspath.Path, text string) {
	t.Helper()
	if err := os.WriteFile(path.String(), []byte(text), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	select {
	case h.policyEvents <- struct{}{}:
	default:
	}
}

func (h *harness) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	env := supervisor.Env{
		Local: h.local,
		NewClient: func(ep rex.Host) (supervisor.HostClient, error) {
			h.remotesMu.Lock()
			r, ok := h.remotes[ep]
			h.remotesMu.Unlock()
			if !ok {
				return nil, errors.New("unknown test endpoint " + string(ep))
			}
			return r, nil
		},
		SocketStat: func(p fspath.Path) bool {
			h.socketsMu.Lock()
			defer h.socketsMu.Unlock()
			return h.sockets[p]
		},
		WatchPolicy: func(watchCtx context.Context, _ []fspath.Path, _ *slog.Logger, onChange func()) error {
			for {
				select {
				case <-watchCtx.Done():
					return nil
				case <-h.policyEvents:
					onChange()
				}
			}
		},
	}
	cfg := supervisor.Config{
		Device:      "Laptop",
		AgentSocket: fspath.MustParse("/tmp/1p.sock"),
		PolicySources: []policy.Source{
			{Path: h.sharedPath, Optional: true},
			{Path: h.localPath, Optional: true},
		},
		ReloadSignals: h.reloadCh,
		Logger:        slog.New(slog.DiscardHandler),
	}
	go func() {
		done <- supervisor.Run(ctx, env, cfg)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("supervisor.Run exited with error: %v", err)
		}
	})
}

func TestDynamicHostAddRemoveSelfExclusionAndAllowlist(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, `
[[allow]]
endpoint = "*.tail43b480.ts.net"
account = "yuzuru"

[[allow]]
endpoint = "unix:///tmp/linux-lab-*.sock"
host_id = "host-lab"
account = "yuzuru"
`)

		colas := newFakeRemote("host-colas", "yuzuru", "Laptop")
		selfAlias := newFakeRemote("host-self", "yuzuru", "Laptop")
		sharedAcct := newFakeRemote("host-shared", "rex", "Laptop")
		untrusted := newFakeRemote("host-evil", "yuzuru", "Laptop")
		lab := newFakeRemote("host-lab", "yuzuru", "Laptop")

		h.remotes["https://colas.tail43b480.ts.net:443"] = colas
		h.remotes["https://alias-to-self.tail43b480.ts.net:443"] = selfAlias
		h.remotes["https://shared.tail43b480.ts.net:443"] = sharedAcct
		h.remotes["https://evil.example.com:443"] = untrusted
		h.remotes["unix:///tmp/linux-lab-1.sock"] = lab

		// Initial host list includes self (both direct DNS and alias returning host-self),
		// an untrusted outside domain, and a tailnet box running under a shared "rex" account.
		h.local.setHosts(
			rex.SavedHost{Label: "self-direct", Endpoints: []string{"self-rex.tail43b480.ts.net"}},
			rex.SavedHost{Label: "self-alias", Endpoints: []string{"alias-to-self.tail43b480.ts.net"}},
			rex.SavedHost{Label: "shared", Endpoints: []string{"shared.tail43b480.ts.net"}},
			rex.SavedHost{Label: "outside", Endpoints: []string{"evil.example.com"}},
		)

		h.start(t)
		synctest.Wait()

		if selfAlias.isForwarding("s1") {
			t.Fatal("expected self alias with matching host_id to be excluded at outer boundary")
		}
		if sharedAcct.isForwarding("s1") {
			t.Fatal("expected server running under 'rex' account to be rejected")
		}
		if statusCalls, _ := untrusted.probeCounts(); statusCalls != 0 {
			t.Fatalf("unmatched endpoint evil.example.com received %d ServerStatus calls, want 0", statusCalls)
		}

		// User adds colas and linux-lab in the Rex client UI mid-run (linux-lab tunnel not open yet).
		h.local.setHosts(
			rex.SavedHost{Label: "colas", Endpoints: []string{"colas.tail43b480.ts.net"}},
			rex.SavedHost{Label: "lab", Endpoints: []string{"unix:///tmp/linux-lab-1.sock"}},
		)
		synctest.Wait()

		if !colas.isForwarding("s1") {
			t.Fatal("expected newly added colas host to start forwarding on hosts_changed")
		}
		if lab.isForwarding("s1") {
			t.Fatal("did not expect unix socket host to forward before socket file exists")
		}
		if statusCalls, _ := lab.probeCounts(); statusCalls != 0 {
			t.Fatalf("missing unix socket received %d probes, want 0", statusCalls)
		}

		// Opening the ssh -L unix socket tunnel is picked up by the pending rescan timer.
		h.socketsMu.Lock()
		h.sockets[fspath.MustParse("/tmp/linux-lab-1.sock")] = true
		h.socketsMu.Unlock()
		time.Sleep(10 * time.Second)
		synctest.Wait()

		if !lab.isForwarding("s1") {
			t.Fatal("expected unix socket host to start forwarding once socket appeared")
		}

		// User removes colas in the Rex client UI -> active forward stops cleanly while lab continues.
		h.local.setHosts(
			rex.SavedHost{Label: "lab", Endpoints: []string{"unix:///tmp/linux-lab-1.sock"}},
		)
		synctest.Wait()

		if colas.isForwarding("s1") {
			t.Fatal("expected removed colas host to stop forwarding")
		}
		if !lab.isForwarding("s1") {
			t.Fatal("expected lab host to remain forwarding")
		}
	})
}

func TestPolicyHotReloadAndReconnectIdentityGuard(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, `
[[allow]]
endpoint = "unix:///tmp/lab.sock"
host_id = "host-lab-trusted"
account = "yuzuru"
`)
		lab := newFakeRemote("host-lab-trusted", "yuzuru", "Laptop")
		box2 := newFakeRemote("host-box2", "yuzuru", "Laptop")
		h.remotes["unix:///tmp/lab.sock"] = lab
		h.remotes["https://box2.tail43b480.ts.net:443"] = box2
		h.sockets[fspath.MustParse("/tmp/lab.sock")] = true

		h.local.setHosts(
			rex.SavedHost{Label: "lab", Endpoints: []string{"unix:///tmp/lab.sock"}},
			rex.SavedHost{Label: "box2", Endpoints: []string{"box2.tail43b480.ts.net"}},
		)

		h.start(t)
		synctest.Wait()

		if !lab.isForwarding("s1") || box2.isForwarding("s1") {
			t.Fatalf("initial forwarding: lab=%v box2=%v, want true/false", lab.isForwarding("s1"), box2.isForwarding("s1"))
		}

		// Saving malformed TOML keeps the existing valid policy running.
		if err := os.WriteFile(h.localPath.String(), []byte("[[allow\n"), 0o600); err != nil {
			t.Fatalf("writing broken local policy: %v", err)
		}
		h.reloadCh <- syscall.SIGHUP
		synctest.Wait()
		if !lab.isForwarding("s1") {
			t.Fatal("broken hot-reload dropped active valid forward")
		}

		// Writing a valid local override emits a watcher event and reloads after the settle window.
		h.writePolicy(t, h.localPath, `
[[allow]]
endpoint = "*.tail43b480.ts.net"
account = "yuzuru"
`)
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()

		if !box2.isForwarding("s1") {
			t.Fatal("expected hot-reloaded local policy to start following box2")
		}

		// Mid-run TOCTOU check: /tmp/lab.sock disconnects and reconnects to an impostor host_id.
		lab.mu.Lock()
		lab.status = rex.ServerStatus{HostID: "host-impostor"}
		droppedStream := lab.activeStream
		lab.mu.Unlock()
		droppedStream.errCh <- rex.ErrStreamEnded
		time.Sleep(2 * time.Second)
		synctest.Wait()

		if lab.isForwarding("s1") {
			t.Fatal("expected repointed unix socket with impostor host_id to be evicted")
		}
		if !box2.isForwarding("s1") {
			t.Fatal("expected box2 to stay unaffected by lab eviction")
		}
	})
}

func TestMultiEndpointDeduplicationFailoverAndRemoteHome(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, `
[[allow]]
endpoint = "unix:///tmp/lab.sock"
host_id = "host-lab"

[[allow]]
endpoint = "*.tail43b480.ts.net"
`)
		labViaSock := newFakeRemote("host-lab", "yuzuru", "Laptop")
		labViaTail := newFakeRemote("host-lab", "yuzuru", "Laptop")
		remoteHome := newFakeRemote("host-home", "yuzuru", "")
		extra := newFakeRemote("host-extra", "yuzuru", "Laptop")

		h.remotes["unix:///tmp/lab.sock"] = labViaSock
		h.remotes["https://lab.tail43b480.ts.net:443"] = labViaTail
		h.remotes["home.tail43b480.ts.net"] = remoteHome
		h.remotes["https://extra.tail43b480.ts.net:443"] = extra

		// Configure a remote Home server and a host with two endpoints (unix socket offline initially).
		h.local.mu.Lock()
		h.local.hostList.Home = rex.HomeStatus{
			Endpoint:    "home.tail43b480.ts.net",
			ThisMachine: false,
			Reached:     true,
		}
		h.local.hostList.Hosts = []rex.ListedHostEntry{{
			Host: rex.SavedHost{
				Label:     "lab",
				Endpoints: []string{"unix:///tmp/lab.sock", "lab.tail43b480.ts.net"},
			},
		}}
		h.local.mu.Unlock()

		h.start(t)
		synctest.Wait()

		// Primary unix socket is absent, so supervisor falls back to the tailnet endpoint.
		if !labViaTail.isForwarding("s1") || labViaSock.isForwarding("s1") {
			t.Fatalf("failover state: tail=%v sock=%v, want true/false", labViaTail.isForwarding("s1"), labViaSock.isForwarding("s1"))
		}

		// When the unix socket later appears, the healthy tailnet forward is kept without churn or duplicate workers.
		h.socketsMu.Lock()
		h.sockets[fspath.MustParse("/tmp/lab.sock")] = true
		h.socketsMu.Unlock()
		time.Sleep(10 * time.Second)
		synctest.Wait()

		if !labViaTail.isForwarding("s1") || labViaSock.isForwarding("s1") {
			t.Fatalf("dedup stability: tail=%v sock=%v, want true/false", labViaTail.isForwarding("s1"), labViaSock.isForwarding("s1"))
		}

		// Emitting HostsChanged on the remote Home stream immediately triggers discovery.
		h.local.mu.Lock()
		h.local.hostList.Hosts = append(h.local.hostList.Hosts, rex.ListedHostEntry{
			Host: rex.SavedHost{
				Label:     "extra",
				Endpoints: []string{"extra.tail43b480.ts.net"},
			},
		})
		h.local.mu.Unlock()

		remoteHome.mu.Lock()
		homeStream := remoteHome.activeStream
		remoteHome.mu.Unlock()
		if homeStream == nil {
			t.Fatal("expected remote home event stream to be open")
		}
		homeStream.events <- rex.HostsChanged{}
		synctest.Wait()

		if !extra.isForwarding("s1") {
			t.Fatal("expected remote Home hosts_changed event to start following extra")
		}
	})
}

func TestInvalidInitialPolicyFailsFast(t *testing.T) {
	t.Parallel()

	badPath := fspath.MustParse(t.TempDir()).Join("bad.toml")
	if err := os.WriteFile(badPath.String(), []byte(`[[allow]]`+"\n"+`account = "only"`), 0o600); err != nil {
		t.Fatalf("writing bad policy: %v", err)
	}

	err := supervisor.Run(t.Context(), supervisor.Env{
		Local: newFakeLocal("host-self", ""),
		NewClient: func(rex.Host) (supervisor.HostClient, error) {
			return nil, errors.New("unexpected client creation")
		},
	}, supervisor.Config{
		Device:        "Laptop",
		AgentSocket:   fspath.MustParse("/tmp/1p.sock"),
		PolicySources: []policy.Source{{Path: badPath, Optional: false}},
		Logger:        slog.New(slog.DiscardHandler),
	})
	if !errors.Is(err, policy.ErrInvalidConfig) {
		t.Fatalf("Run error = %v, want errors.Is(_, policy.ErrInvalidConfig)", err)
	}
}
