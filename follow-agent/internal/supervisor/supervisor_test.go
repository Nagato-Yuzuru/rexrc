package supervisor_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/hosts"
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
	ctx    context.Context //nolint:containedctx // test double unblocks Wait when forward ctx cancels
	fail   chan error
	exited func()
	delay  time.Duration
}

func (f *fakeForwardProc) Wait() error {
	defer f.exited()
	select {
	case err := <-f.fail:
		return err
	case <-f.ctx.Done():
		time.Sleep(f.delay)
		return f.ctx.Err()
	}
}

type fakeRemote struct {
	mu           sync.Mutex
	status       rex.ServerStatus
	statusErr    error
	statusDelay  time.Duration
	statusCalls  int
	activeProbes int
	maxProbes    int
	statusTimes  []time.Time
	newIDPerCall bool
	rpcCalls     int

	clients       []rex.ClientInfo
	sessions      []rex.Session
	views         map[rex.SessionID]rex.SessionView
	activeStream  *fakeEventStream
	activeForward map[rex.SessionID]context.Context
	forwardStarts int
	failForward   chan error
	stopDelay     time.Duration // how long a cancelled forward takes to exit
	runningProcs  int
	maxProcs      int
}

func newFakeRemote(hostID rex.HostID) *fakeRemote {
	r := &fakeRemote{
		status:        rex.ServerStatus{HostID: hostID},
		views:         make(map[rex.SessionID]rex.SessionView),
		activeForward: make(map[rex.SessionID]context.Context),
		failForward:   make(chan error),
	}
	r.clients = []rex.ClientInfo{{
		ClientID: "c1",
		Info:     rex.ClientMeta{Kind: "app", Label: "Laptop"},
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
	return r
}

func (r *fakeRemote) ServerStatus(ctx context.Context) (rex.ServerStatus, error) {
	r.mu.Lock()
	delay := r.statusDelay
	r.activeProbes++
	r.maxProbes = max(r.maxProbes, r.activeProbes)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.activeProbes--
	}()
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return rex.ServerStatus{}, ctx.Err()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statusCalls++
	r.statusTimes = append(r.statusTimes, time.Now())
	r.rpcCalls++
	if r.statusErr != nil {
		return rex.ServerStatus{}, r.statusErr
	}
	if r.newIDPerCall {
		return rex.ServerStatus{HostID: rex.HostID(fmt.Sprintf("host-%d", r.statusCalls))}, nil
	}
	return r.status, nil
}

func (r *fakeRemote) OpenEvents(ctx context.Context) (follow.EventReader, error) {
	r.mu.Lock()
	r.rpcCalls++
	st := &fakeEventStream{
		ctx:    ctx,
		events: make(chan rex.Event, 32),
		errCh:  make(chan error, 1),
	}
	r.activeStream = st
	r.mu.Unlock()
	return st, nil
}

func (r *fakeRemote) SendSubscriptionProbe(_ context.Context, label string) error {
	r.mu.Lock()
	r.rpcCalls++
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
	r.rpcCalls++
	return slices.Clone(r.clients), nil
}

func (r *fakeRemote) ListSessions(_ context.Context) ([]rex.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rpcCalls++
	return slices.Clone(r.sessions), nil
}

func (r *fakeRemote) ViewSession(_ context.Context, id rex.SessionID) (rex.SessionView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rpcCalls++
	return r.views[id], nil
}

func (r *fakeRemote) StartForward(ctx context.Context, session rex.SessionID, _ fspath.Path) (follow.ForwardProc, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rpcCalls++
	r.forwardStarts++
	r.activeForward[session] = ctx
	context.AfterFunc(ctx, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.activeForward[session] == ctx {
			delete(r.activeForward, session)
		}
	})
	r.runningProcs++
	r.maxProcs = max(r.maxProcs, r.runningProcs)
	return &fakeForwardProc{ctx: ctx, fail: r.failForward, delay: r.stopDelay, exited: func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.runningProcs--
	}}, nil
}

func (r *fakeRemote) ListSSHAgentForwards(_ context.Context, _ rex.SessionID) ([]rex.SSHAgentForward, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rpcCalls++
	return nil, nil
}

func (r *fakeRemote) CloseForward(_ context.Context, _ rex.SessionID, _ rex.BlockID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rpcCalls++
	return nil
}

func (r *fakeRemote) totalRPCCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rpcCalls
}

func (r *fakeRemote) isForwarding(session rex.SessionID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, ok := r.activeForward[session]
	return ok && ctx.Err() == nil
}

func (r *fakeRemote) set(change func(*fakeRemote)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change(r)
}

func (r *fakeRemote) setHostID(id rex.HostID) { r.set(func(r *fakeRemote) { r.status.HostID = id }) }
func (r *fakeRemote) setStatusErr(err error)  { r.set(func(r *fakeRemote) { r.statusErr = err }) }

func (r *fakeRemote) dropStream() {
	r.mu.Lock()
	st := r.activeStream
	r.mu.Unlock()
	st.errCh <- rex.ErrStreamEnded
}

func (r *fakeRemote) startCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.forwardStarts
}

func (r *fakeRemote) statusCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.statusCalls
}

type harness struct {
	local        *fakeRemote
	mu           sync.Mutex
	remotes      map[rex.Host]*fakeRemote
	sockets      map[string]bool
	reloadCh     chan os.Signal
	configEvents chan struct{}
	sharedPath   fspath.Path
	localPath    fspath.Path
	logs         *logSink
}

func hostsTOML(addresses ...string) string {
	return "hosts = ['" + strings.Join(addresses, "', '") + "']\n"
}

func newHarness(t *testing.T, addresses ...string) *harness {
	t.Helper()
	dir := fspath.MustParse(t.TempDir())
	h := &harness{
		local:        newFakeRemote("host-self"),
		remotes:      make(map[rex.Host]*fakeRemote),
		sockets:      make(map[string]bool),
		reloadCh:     make(chan os.Signal, 2),
		configEvents: make(chan struct{}, 8),
		sharedPath:   dir.Join("follow-agent.toml"),
		localPath:    dir.Join("follow-agent.local.toml"),
		logs:         &logSink{},
	}
	writeFile(t, h.sharedPath, hostsTOML(addresses...))
	return h
}

func writeFile(t *testing.T, path fspath.Path, text string) {
	t.Helper()
	if err := os.WriteFile(path.String(), []byte(text), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func (h *harness) addRemote(address rex.Host, id rex.HostID) *fakeRemote {
	r := newFakeRemote(id)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.remotes[address] = r
	return r
}

func (h *harness) setSocket(path string, exists bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sockets[path] = exists
}

// save edits a config file, reports it as the file watcher would, and waits
// until the edit is applied.
func (h *harness) save(t *testing.T, path fspath.Path, text string) {
	t.Helper()
	writeFile(t, path, text)
	h.fileEvent()
}

func (h *harness) fileEvent() {
	h.configEvents <- struct{}{}
	time.Sleep(200 * time.Millisecond)
	synctest.Wait()
}

func (h *harness) list(t *testing.T, addresses ...string) {
	t.Helper()
	h.save(t, h.sharedPath, hostsTOML(addresses...))
}

func (h *harness) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	env := supervisor.Env{
		Local: h.local,
		NewClient: func(address rex.Host) (supervisor.HostClient, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if r, ok := h.remotes[address]; ok {
				return r, nil
			}
			return nil, errors.New("unknown test address " + string(address))
		},
		SocketStat: func(p fspath.Path) bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.sockets[p.String()]
		},
		WatchConfig: func(watchCtx context.Context, _ []fspath.Path, _ *slog.Logger, onChange func()) error {
			for {
				select {
				case <-watchCtx.Done():
					return nil
				case <-h.configEvents:
					onChange()
				}
			}
		},
	}
	cfg := supervisor.Config{
		Device:        "Laptop",
		AgentSocket:   fspath.MustParse("/tmp/1p.sock"),
		Sources:       []hosts.Source{{Path: h.sharedPath}, {Path: h.localPath, Optional: true}},
		ReloadSignals: h.reloadCh,
		Logger:        slog.New(h.logs.handler()),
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
	synctest.Wait()
}

func requireForwarding(t *testing.T, r *fakeRemote, want bool, when string) {
	t.Helper()
	synctest.Wait()
	if got := r.isForwarding("s1"); got != want {
		t.Fatalf("%s: forwarding = %v, want %v", when, got, want)
	}
}

func TestConfigEditsStartAndStopOnlyWhatChanged(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net", "gone.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		gone := h.addRemote("https://gone.ts.net:443", "host-gone")
		added := h.addRemote("https://added.ts.net:443", "host-added")
		localOnly := h.addRemote("ssh://build", "host-build")
		h.start(t)
		requireForwarding(t, box, true, "box at start")
		requireForwarding(t, gone, true, "gone at start")

		h.list(t, "box.ts.net", "added.ts.net")
		requireForwarding(t, gone, false, "removed address")
		requireForwarding(t, added, true, "added address")

		h.save(t, h.localPath, hostsTOML("ssh://build", "box.ts.net"))
		requireForwarding(t, localOnly, true, "address from the local file")

		h.save(t, h.sharedPath, "hosts = []\n")
		requireForwarding(t, added, false, "emptied shared file")
		requireForwarding(t, box, true, "address that the local file still lists")
		if got := box.startCount(); got != 1 {
			t.Fatalf("box forward started %d times, want 1: edits interrupted it", got)
		}
	})
}

func TestUnusableConfigKeepsForwards(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		h.start(t)

		const failed = "failed to load config; keeping the current hosts"
		h.save(t, h.sharedPath, "[[allow]]\nendpoint = \"*.ts.net\"\n")
		requireForwarding(t, box, true, "old config format")

		if err := os.Remove(h.sharedPath.String()); err != nil {
			t.Fatal(err)
		}
		h.fileEvent()
		h.fileEvent()
		requireForwarding(t, box, true, "missing config")
		if got := h.logs.countAttr(slog.LevelWarn, failed, "", ""); got != 2 {
			t.Fatalf("load failures logged = %d, want one for each of the 2 problems", got)
		}

		h.list(t)
		requireForwarding(t, box, true, "hosts with a blank address")
		h.save(t, h.sharedPath, "hosts = []\n")
		requireForwarding(t, box, false, "explicitly empty list")
	})
}

func TestReloadSignalAlwaysReportsBrokenConfig(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		h.start(t)
		const failed = "failed to load config; keeping the current hosts"

		for range 2 {
			h.save(t, h.localPath, "hosts = [\n")
		}
		if got := h.logs.countAttr(slog.LevelWarn, failed, "", ""); got != 1 {
			t.Fatalf("failures logged after 2 identical broken saves = %d, want 1", got)
		}
		for range 2 {
			h.reloadCh <- syscall.SIGHUP
			synctest.Wait()
		}
		if got := h.logs.countAttr(slog.LevelWarn, failed, "", ""); got != 3 {
			t.Fatalf("failures logged after 2 more SIGHUPs = %d, want 3", got)
		}
	})
}

func TestHalfSavedConfigIsNotLoaded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		h.start(t)

		// A non-atomic save truncates the file before it writes the new text.
		writeFile(t, h.sharedPath, "")
		h.configEvents <- struct{}{}
		time.Sleep(80 * time.Millisecond)
		h.list(t, "box.ts.net", "other.ts.net")
		requireForwarding(t, box, true, "after the save")
		if got := box.startCount(); got != 1 {
			t.Fatalf("forward started %d times, want 1: the empty file was loaded", got)
		}
	})
}

const unreportedEdit = "found a config edit that no file event reported"

func TestUnreportedEditsApplyWithin30Seconds(t *testing.T) {
	t.Parallel()
	symlink := func(t *testing.T, target, link fspath.Path) {
		t.Helper()
		if err := os.Symlink(target.String(), link.String()); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(t *testing.T, path fspath.Path) {
		t.Helper()
		if err := os.RemoveAll(path.String()); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, config fspath.Path)
	}{
		{"symlink pointed at another file", func(t *testing.T, config fspath.Path) {
			target := config.Dir().Join("other.toml")
			writeFile(t, target, hostsTOML("new.ts.net"))
			remove(t, config)
			symlink(t, target, config)
		}},
		{"directory deleted and recreated", func(t *testing.T, config fspath.Path) {
			remove(t, config.Dir())
			mkdir(t, config.Dir())
			writeFile(t, config, hostsTOML("new.ts.net"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := newHarness(t)
				first := h.sharedPath.Dir().Join("first.toml")
				writeFile(t, first, hostsTOML("old.ts.net"))
				remove(t, h.sharedPath)
				symlink(t, first, h.sharedPath)
				before := h.addRemote("https://old.ts.net:443", "host-old")
				after := h.addRemote("https://new.ts.net:443", "host-new")
				h.start(t)
				requireForwarding(t, before, true, "start")

				tc.edit(t, h.sharedPath)
				time.Sleep(31 * time.Second)
				requireForwarding(t, before, false, "removed host")
				requireForwarding(t, after, true, "added host")
				time.Sleep(10 * time.Minute)
				if got := h.logs.countAttr(slog.LevelWarn, unreportedEdit, "", ""); got != 1 {
					t.Fatalf("logged the unreported edit %d times, want 1", got)
				}
			})
		})
	}
}

func TestPeriodicCheckLetsASaveFinish(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		h.start(t)

		// The file is empty when the check runs, and complete 100ms later.
		time.Sleep(30*time.Second - time.Millisecond)
		writeFile(t, h.sharedPath, "")
		time.Sleep(100 * time.Millisecond)
		writeFile(t, h.sharedPath, hostsTOML("box.ts.net", "other.ts.net"))
		time.Sleep(time.Minute)
		requireForwarding(t, box, true, "after the save")
		if got := box.startCount(); got != 1 {
			t.Fatalf("forward started %d times, want 1: the empty file was loaded", got)
		}
	})
}

func TestPeriodicCheckIsSilentAboutKnownState(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		h.start(t)
		h.save(t, h.sharedPath, "hosts = [\n")
		// The event arrives just before the check, which must not take the edit for a missed one.
		time.Sleep(29*time.Second + 750*time.Millisecond)
		writeFile(t, h.sharedPath, "hosts = []\n")
		h.configEvents <- struct{}{}
		time.Sleep(10 * time.Minute)
		if got := h.logs.countAttr(slog.LevelWarn, unreportedEdit, "", ""); got != 0 {
			t.Errorf("logged %d unreported edits, want 0", got)
		}
		if got := h.logs.countAttr(slog.LevelWarn, "failed to load config; keeping the current hosts", "", ""); got != 1 {
			t.Errorf("logged the broken file %d times, want 1", got)
		}
	})
}

func TestInvalidInitialConfigFailsFast(t *testing.T) {
	t.Parallel()

	dir := fspath.MustParse(t.TempDir())
	bad := dir.Join("bad.toml")
	writeFile(t, bad, "[[allow]]\nendpoint = \"*\"\n")
	for _, path := range []fspath.Path{bad, dir.Join("missing.toml")} {
		err := supervisor.Run(t.Context(), supervisor.Env{Local: newFakeRemote("host-self")}, supervisor.Config{
			Sources: []hosts.Source{{Path: path}},
			Logger:  slog.New(slog.DiscardHandler),
		})
		if !errors.Is(err, hosts.ErrInvalidConfig) {
			t.Fatalf("Run with %s: error = %v, want ErrInvalidConfig", path, err)
		}
	}
}

func TestUnreachableHostDoesNotDelayOthers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "asleep.ts.net", "unix:///tmp/lab.sock")
		for _, dial := range []rex.Host{"https://asleep.ts.net:443", "https://asleep.ts.net:7297", "http://asleep.ts.net:7297"} {
			h.addRemote(dial, "host-asleep").statusDelay = time.Hour
		}
		lab := h.addRemote("unix:///tmp/lab.sock", "host-lab")
		h.setSocket("/tmp/lab.sock", true)
		h.start(t)
		time.Sleep(100 * time.Millisecond)
		requireForwarding(t, lab, true, "100ms after start")

		// The tunnel is down long enough for the retry delay to reach its maximum.
		h.setSocket("/tmp/lab.sock", false)
		lab.setStatusErr(errors.New("connection refused"))
		lab.dropStream()
		time.Sleep(2 * time.Minute)
		requireForwarding(t, lab, false, "tunnel down")
		h.setSocket("/tmp/lab.sock", true)
		lab.setStatusErr(nil)
		time.Sleep(15*time.Second + 100*time.Millisecond)
		requireForwarding(t, lab, true, "15s after the tunnel came back")
	})
}

func TestProbesAreLimited(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var addresses []string
		for i := range 20 {
			addresses = append(addresses, fmt.Sprintf("ssh://box%d", i))
		}
		h := newHarness(t, addresses...)
		slow := newFakeRemote("host-self") // skipped after the probe, so that no worker calls it
		slow.statusDelay = time.Second
		for _, address := range addresses {
			h.remotes[rex.Host(address)] = slow
		}
		h.start(t)
		time.Sleep(10 * time.Second)
		slow.set(func(r *fakeRemote) {
			if r.maxProbes != 8 || r.statusCalls != 20 {
				t.Errorf("probes at a time = %d, total = %d, want 8 and 20", r.maxProbes, r.statusCalls)
			}
		})
	})
}

func TestReaddedHostIsFollowedAfterOldForwardExits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		box.stopDelay = 17 * time.Second
		h.start(t)
		requireForwarding(t, box, true, "start")

		for range 5 {
			h.list(t, "other.ts.net")
			h.list(t, "box.ts.net")
		}
		requireForwarding(t, box, false, "while the old forward is still exiting")
		time.Sleep(20 * time.Second)
		requireForwarding(t, box, true, "after the old forward exited")
		box.set(func(r *fakeRemote) {
			if r.maxProcs != 1 {
				t.Errorf("forwards at the same time = %d, want 1", r.maxProcs)
			}
		})
	})
}

func TestHostRemovedWhileProbedIsNeverFollowed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		box.statusDelay = time.Second
		h.start(t)
		h.list(t, "other.ts.net")
		time.Sleep(time.Minute)
		if got := box.startCount(); got != 0 {
			t.Fatalf("started %d forwards to a removed host", got)
		}
	})
}

func TestTwoAddressesOfOneServer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "unix:///tmp/lab.sock", "lab.ts.net")
		sock := h.addRemote("unix:///tmp/lab.sock", "host-lab")
		tail := h.addRemote("https://lab.ts.net:443", "host-lab")
		tail.statusDelay = 10 * time.Millisecond // the socket answers first
		h.setSocket("/tmp/lab.sock", true)
		h.start(t)
		time.Sleep(time.Minute)
		requireForwarding(t, sock, true, "first to answer")
		requireForwarding(t, tail, false, "second address")

		sock.setStatusErr(errors.New("connection refused")) // a dead ssh tunnel leaves its socket file behind
		sock.dropStream()
		time.Sleep(2 * time.Second)
		requireForwarding(t, sock, false, "dead address")
		requireForwarding(t, tail, true, "other address takes over")

		sock.setStatusErr(nil)
		time.Sleep(time.Minute)
		requireForwarding(t, sock, false, "recovered address")
		h.list(t, "unix:///tmp/lab.sock")
		requireForwarding(t, tail, false, "address in use was removed")
		requireForwarding(t, sock, true, "remaining address takes over")
	})
}

func TestOwnAddressIsSkippedUntilConfigChanges(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-self")
		h.start(t)
		box.setHostID("host-box")
		time.Sleep(time.Hour)
		requireForwarding(t, box, false, "own address")
		if got := box.statusCount(); got != 1 {
			t.Fatalf("probed own address %d times, want 1", got)
		}

		h.list(t, "box.ts.net", "other.ts.net")
		requireForwarding(t, box, true, "moved address after a config change")
	})
}

func TestWaitingAddressIsProbedAgainAfterConfigChange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "ssh://first", "ssh://second")
		first := h.addRemote("ssh://first", "host-lab")
		second := h.addRemote("ssh://second", "host-lab")
		second.statusDelay = 10 * time.Millisecond
		h.start(t)
		time.Sleep(time.Second)
		requireForwarding(t, second, false, "while it leads to the same server")

		second.setHostID("host-other")
		h.list(t, "ssh://first", "ssh://second", "ssh://third")
		requireForwarding(t, second, true, "moved address after a config change")
		requireForwarding(t, first, true, "first address")
	})
}

func TestOfflineHostIsProbedWithBackoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "ssh://offline")
		offline := h.addRemote("ssh://offline", "host-offline")
		offline.statusErr = errors.New("connection refused")
		h.start(t)
		time.Sleep(10 * time.Minute)
		// 1s, 2s, 4s and 8s, then every 15s.
		if got := offline.statusCount(); got < 40 || got > 45 {
			t.Fatalf("probed an offline host %d times in 10 minutes, want about 43", got)
		}
	})
}

func TestAddressThatStartsLeadingElsewhere(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		newHost    rex.HostID
		wantStarts int
		breakIt    func(*fakeRemote)
	}{
		{"this machine, seen on reconnect", "host-self", 1, (*fakeRemote).dropStream},
		{"this machine, seen before a forward", "host-self", 1, func(r *fakeRemote) { r.failForward <- errors.New("tunnel broke") }},
		{"no host_id", "", 1, (*fakeRemote).dropStream},
		{"another server", "host-new", 2, (*fakeRemote).dropStream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := newHarness(t, "box.ts.net")
				box := h.addRemote("https://box.ts.net:443", "host-box")
				h.start(t)
				requireForwarding(t, box, true, "start")

				box.setHostID(tc.newHost)
				tc.breakIt(box)
				time.Sleep(time.Minute)
				requireForwarding(t, box, tc.wantStarts == 2, "after the change")
				if got := box.startCount(); got != tc.wantStarts {
					t.Fatalf("started %d forwards, want %d", got, tc.wantStarts)
				}
			})
		})
	}
}

func TestWorkerThatKeepsEndingIsRestartedMoreSlowly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-0")
		// Every answer names another server, so each worker ends as soon as it
		// checks the server before its first forward.
		box.set(func(r *fakeRemote) { r.newIDPerCall = true })
		h.start(t)
		time.Sleep(10 * time.Minute)

		var gaps []time.Duration
		box.set(func(r *fakeRemote) {
			for i := 2; i < len(r.statusTimes); i += 2 {
				gaps = append(gaps, r.statusTimes[i].Sub(r.statusTimes[i-1]).Round(time.Second))
			}
			r.newIDPerCall = false
		})
		if want := []time.Duration{1, 2, 4, 8, 15, 15}; len(gaps) < len(want) || !slices.EqualFunc(gaps[:len(want)], want, func(got, want time.Duration) bool {
			return got == want*time.Second
		}) {
			t.Fatalf("delays between restarts = %v, want 1s 2s 4s 8s 15s 15s ...", gaps)
		}

		// A worker that ran for a minute is replaced quickly again.
		time.Sleep(2 * time.Minute)
		requireForwarding(t, box, true, "stable server")
		box.setHostID("host-new")
		box.dropStream()
		time.Sleep(2*time.Second + 100*time.Millisecond) // reconnect after 1s, restart after 1s
		requireForwarding(t, box, true, "after a long run")
	})
}

func TestLocalServerDown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		h.local.statusErr = errors.New("connection refused")
		h.start(t)
		time.Sleep(10 * time.Minute)
		const down = "cannot reach the local rex server; no host is followed until it answers"
		if got := h.logs.countAttr(slog.LevelWarn, down, "err", "connection refused"); got != 1 {
			t.Fatalf("logged the same failure %d times, want 1", got)
		}
		if got := box.statusCount(); got != 0 {
			t.Fatalf("probed a host %d times without knowing the local host_id", got)
		}

		h.list(t, "box.ts.net", "self.ts.net")
		if got := box.statusCount(); got != 0 {
			t.Fatalf("a config edit started %d probes without knowing the local host_id", got)
		}

		h.local.setStatusErr(errors.New("permission denied"))
		time.Sleep(time.Minute)
		if got := h.logs.countAttr(slog.LevelWarn, down, "", ""); got != 2 {
			t.Fatalf("failures logged after the error changed = %d, want 2", got)
		}

		h.local.setStatusErr(nil)
		time.Sleep(16 * time.Second)
		requireForwarding(t, box, true, "after the local server started")
		if got := h.logs.countAttr(slog.LevelInfo, "reached the local rex server", "", ""); got != 1 {
			t.Fatalf("recovery logged %d times, want 1", got)
		}
	})
}

func TestNormalStartLogsNoWarning(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net", "self.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		h.addRemote("https://self.ts.net:443", "host-self")
		h.start(t)
		requireForwarding(t, box, true, "start")
		h.logs.mu.Lock()
		defer h.logs.mu.Unlock()
		for _, rec := range h.logs.records {
			if rec.level >= slog.LevelWarn {
				t.Errorf("unexpected warning: %+v", rec)
			}
		}
	})
}

func TestLogsOnceWhyHostsAreNotFollowed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "ssh://self", "unix:///tmp/tunnel.sock", "ssh://noid", "ssh://offline", "ssh://box", "ssh://alias")
		h.addRemote("ssh://self", "host-self")
		h.addRemote("ssh://noid", "")
		h.addRemote("ssh://box", "host-box")
		h.addRemote("ssh://alias", "host-box").statusDelay = 10 * time.Millisecond
		offline := h.addRemote("ssh://offline", "host-offline")
		offline.statusErr = errors.New("connection refused")
		h.start(t)
		time.Sleep(time.Minute)

		const message = "not following host"
		reasons := map[string]slog.Level{
			"this_machine":        slog.LevelInfo,
			"missing_unix_socket": slog.LevelInfo,
			"already_followed":    slog.LevelInfo,
			"missing_host_id":     slog.LevelWarn,
			"unreachable":         slog.LevelWarn,
		}
		for reason, level := range reasons {
			if got := h.logs.countAttr(level, message, "reason", reason); got != 1 {
				t.Errorf("reason %s logged %d times at %s, want 1", reason, got, level)
			}
		}

		offline.setStatusErr(nil)
		time.Sleep(16 * time.Second)
		requireForwarding(t, offline, true, "recovered")
		offline.setStatusErr(errors.New("network down"))
		offline.dropStream()
		time.Sleep(20 * time.Second)
		if got := h.logs.countAttr(slog.LevelWarn, message, "reason", "unreachable"); got != 2 {
			t.Errorf("unreachable logged %d times after recovering and failing again, want 2", got)
		}
	})
}

func TestBareNameIsDialedExplicitly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "devbox")
		viaLabel := h.addRemote("devbox", "host-other")
		direct := h.addRemote("http://devbox:7297", "host-devbox")
		h.start(t)
		requireForwarding(t, direct, true, "last address that Rex tries for a bare name")
		if got := viaLabel.statusCount(); got != 0 {
			t.Fatalf("dialed the ambiguous name %d times, want 0", got)
		}
	})
}

func TestNoRexCallsAtSteadyState(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "box.ts.net", "self.ts.net")
		box := h.addRemote("https://box.ts.net:443", "host-box")
		self := h.addRemote("https://self.ts.net:443", "host-self")
		h.start(t)
		requireForwarding(t, box, true, "start")
		before := box.totalRPCCalls() + self.totalRPCCalls() + h.local.totalRPCCalls()
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if after := box.totalRPCCalls() + self.totalRPCCalls() + h.local.totalRPCCalls(); after != before {
			t.Fatalf("rex calls went from %d to %d while idle", before, after)
		}
	})
}
