package follow

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

type fakeForward struct {
	ctx        context.Context //nolint:containedctx // test double ties fake process lifetime to caller ctx
	exit       chan error
	holdOnStop chan struct{}
	stopErr    error
}

func (f *fakeForward) Wait() error {
	select {
	case err := <-f.exit:
		return err
	case <-f.ctx.Done():
		if f.holdOnStop != nil {
			<-f.holdOnStop
		}
		if f.stopErr != nil {
			return f.stopErr
		}
		return f.ctx.Err()
	}
}

type fakeStream struct {
	ctx    context.Context //nolint:containedctx // test double unblocks Next when stream ctx cancels
	events chan rex.Event
	errCh  chan error
	closed atomic.Bool
}

func (s *fakeStream) Next() (rex.Event, error) {
	select {
	case ev := <-s.events:
		return ev, nil
	case err := <-s.errCh:
		return nil, err
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *fakeStream) Close() error {
	s.closed.Store(true)
	return nil
}

type forwardAttempt struct {
	session rex.SessionID
	socket  fspath.Path
	at      time.Time
	proc    *fakeForward
}

type fakeHostClient struct {
	mu       sync.Mutex
	clients  []rex.ClientInfo
	sessions []rex.Session
	views    map[rex.SessionID]rex.SessionView

	streams           chan *fakeStream
	currentStream     *fakeStream
	openErr           error
	dropProbes        int
	probeErr          error
	onProbe           func(label string, st *fakeStream) error
	listClientsErr    error
	listSessionsErr   error
	viewErrs          map[rex.SessionID]error
	onViewSession     func(rex.SessionID)
	startErr          error
	nextStopErr       error
	holdNextStop      chan struct{}
	holdOrphanCleanup chan struct{}
	attempts          []forwardAttempt
	active            map[rex.SessionID]*fakeForward
	orphanCleanups    []rex.SessionID
}

func newFakeHostClient() *fakeHostClient {
	return &fakeHostClient{
		views:    make(map[rex.SessionID]rex.SessionView),
		viewErrs: make(map[rex.SessionID]error),
		streams:  make(chan *fakeStream, 8),
		active:   make(map[rex.SessionID]*fakeForward),
	}
}

func (f *fakeHostClient) OpenEvents(ctx context.Context) (EventReader, error) {
	f.mu.Lock()
	err := f.openErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}

	st := &fakeStream{
		ctx:    ctx,
		events: make(chan rex.Event, 32),
		errCh:  make(chan error, 1),
	}
	f.mu.Lock()
	f.currentStream = st
	f.mu.Unlock()

	f.streams <- st
	return st, nil
}

func (f *fakeHostClient) SendSubscriptionProbe(_ context.Context, label string) error {
	f.mu.Lock()
	onProbe := f.onProbe
	probeErr := f.probeErr
	st := f.currentStream
	if onProbe == nil && probeErr == nil && f.dropProbes > 0 {
		f.dropProbes--
		f.mu.Unlock()
		return nil
	}
	f.mu.Unlock()

	if onProbe != nil {
		return onProbe(label, st)
	}
	if probeErr != nil {
		return probeErr
	}
	if st != nil {
		st.events <- rex.ClientUpserted{
			Client: rex.ClientInfo{
				ClientID: "c-probe",
				Info:     rex.ClientMeta{Kind: "cli", Label: rex.Device(label)},
			},
		}
	}
	return nil
}

func (f *fakeHostClient) ListClients(_ context.Context) ([]rex.ClientInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listClientsErr != nil {
		return nil, f.listClientsErr
	}
	return slices.Clone(f.clients), nil
}

func (f *fakeHostClient) ListSessions(_ context.Context) ([]rex.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listSessionsErr != nil {
		return nil, f.listSessionsErr
	}
	return slices.Clone(f.sessions), nil
}

func (f *fakeHostClient) ViewSession(_ context.Context, id rex.SessionID) (rex.SessionView, error) {
	f.mu.Lock()
	onView := f.onViewSession
	err := f.viewErrs[id]
	view := f.views[id]
	f.mu.Unlock()
	if onView != nil {
		onView(id)
	}
	if err != nil {
		return rex.SessionView{}, err
	}
	return view, nil
}

func (f *fakeHostClient) StartForward(ctx context.Context, session rex.SessionID, agentSocket fspath.Path) (ForwardProc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.startErr != nil {
		err := f.startErr
		f.attempts = append(f.attempts, forwardAttempt{
			session: session,
			socket:  agentSocket,
			at:      time.Now(),
		})
		return nil, err
	}

	proc := &fakeForward{
		ctx:        ctx,
		exit:       make(chan error, 1),
		holdOnStop: f.holdNextStop,
		stopErr:    f.nextStopErr,
	}
	f.holdNextStop = nil
	f.nextStopErr = nil
	f.active[session] = proc
	f.attempts = append(f.attempts, forwardAttempt{
		session: session,
		socket:  agentSocket,
		at:      time.Now(),
		proc:    proc,
	})
	context.AfterFunc(ctx, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.active[session] == proc {
			delete(f.active, session)
		}
	})
	return proc, nil
}

func (f *fakeHostClient) CloseOrphanedForwards(ctx context.Context, session rex.SessionID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return errors.New("orphan cleanup ctx has no deadline")
	}
	f.mu.Lock()
	hold := f.holdOrphanCleanup
	f.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.orphanCleanups = append(f.orphanCleanups, session)
	return nil
}

func (f *fakeHostClient) setSinglePaneView(session rex.SessionID, owner rex.ClientID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.views[session] = rex.SessionView{
		SessionID:      session,
		ActiveWindowID: "w1",
		Windows: []rex.Window{{
			WindowID:       "w1",
			FocusedBlockID: "b1",
			Layers:         []rex.Layer{{Blocks: []rex.Block{{BlockID: "b1", Owner: owner}}}},
		}},
	}
}

func (f *fakeHostClient) isForwarding(session rex.SessionID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	proc := f.active[session]
	return proc != nil && proc.ctx.Err() == nil
}

func (f *fakeHostClient) snapshotAttempts() []forwardAttempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.attempts)
}

func (f *fakeHostClient) snapshotOrphanCleanups() []rex.SessionID {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.orphanCleanups)
}

func silentLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func startTestHost(t *testing.T, fake *fakeHostClient) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Host(ctx, fake, Config{
			Host:        "mac-mini",
			Device:      "Laptop",
			AgentSocket: fspath.MustParse("/tmp/1p.sock"),
			Logger:      silentLogger(),
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel, done
}

func expectNoStream(t *testing.T, fake *fakeHostClient) {
	t.Helper()
	select {
	case <-fake.streams:
		t.Fatal("reconnected before backoff elapsed")
	default:
	}
}

func expectReconnectAfter(t *testing.T, fake *fakeHostClient, delay time.Duration) *fakeStream {
	t.Helper()
	time.Sleep(delay - time.Nanosecond)
	synctest.Wait()
	expectNoStream(t, fake)

	time.Sleep(time.Nanosecond)
	synctest.Wait()
	select {
	case st := <-fake.streams:
		return st
	default:
		t.Fatalf("expected reconnect after %v", delay)
		return nil
	}
}

func assertForwarding(t *testing.T, fake *fakeHostClient, session rex.SessionID, want bool) {
	t.Helper()
	if got := fake.isForwarding(session); got != want {
		t.Fatalf("isForwarding(%q) = %v, want %v", session, got, want)
	}
}

func TestHostFollowsSessionUse(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			appClient("c-laptop", "Laptop"),
			appClient("c-studio", "Studio"),
			{ClientID: "c-cli", Info: rex.ClientMeta{Kind: "cli", Label: "Laptop"}},
		}
		fake.sessions = []rex.Session{
			{SessionID: "s-mine"},
			{SessionID: "s-second"},
			{SessionID: "s-other"},
		}
		fake.setSinglePaneView("s-mine", "c-laptop")
		fake.setSinglePaneView("s-second", "c-laptop")
		fake.setSinglePaneView("s-other", "c-studio")

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		assertForwarding(t, fake, "s-mine", true)
		assertForwarding(t, fake, "s-second", true)
		assertForwarding(t, fake, "s-other", false)
		attempts := fake.snapshotAttempts()
		if len(attempts) != 2 {
			t.Fatalf("initial attempts = %d, want 2", len(attempts))
		}
		for _, a := range attempts {
			if a.socket != fspath.MustParse("/tmp/1p.sock") {
				t.Fatalf("attempt socket = %q, want %q", a.socket, "/tmp/1p.sock")
			}
		}

		// CLI popup claiming a second block leaves s-mine forwarding without restarting the tunnel.
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-mine", BlockID: "b-popup", Owner: "c-cli"}
		synctest.Wait()
		assertForwarding(t, fake, "s-mine", true)
		if got := len(fake.snapshotAttempts()); got != 2 {
			t.Fatalf("CLI popup restarted forward: attempts = %d, want 2", got)
		}

		// Studio taking s-mine releases s-mine without disturbing s-second.
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-mine", BlockID: "b1", Owner: "c-studio"}
		synctest.Wait()
		assertForwarding(t, fake, "s-mine", false)
		assertForwarding(t, fake, "s-second", true)

		// Multi-device fallback through Host: Laptop owns b1, Studio takes b2, then Studio disconnects.
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-other", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()
		assertForwarding(t, fake, "s-other", true)
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-other", BlockID: "b2", Owner: "c-studio"}
		synctest.Wait()
		assertForwarding(t, fake, "s-other", false)
		stream.events <- rex.ClientLeft{ClientID: "c-studio"}
		synctest.Wait()
		assertForwarding(t, fake, "s-other", true)

		// SessionDestroyed stops s-second without affecting s-other.
		stream.events <- rex.SessionDestroyed{SessionID: "s-second"}
		synctest.Wait()
		assertForwarding(t, fake, "s-second", false)
		assertForwarding(t, fake, "s-other", true)
	})
}

func TestHostReconnectBackoffAndHealthyReset(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")

		startTestHost(t, fake)

		stream1 := <-fake.streams
		synctest.Wait()
		if !fake.isForwarding("s1") {
			t.Fatal("expected s1 forward on initial connection")
		}

		// First drop closes stream and stops active forward; next attempt fails ListClients.
		fake.mu.Lock()
		fake.listClientsErr = errors.New("rpc down")
		fake.mu.Unlock()
		stream1.errCh <- rex.ErrStreamEnded
		synctest.Wait()
		if fake.isForwarding("s1") {
			t.Fatal("expected active forward to stop when stream dropped")
		}
		if !stream1.closed.Load() {
			t.Fatal("expected dropped stream to be closed")
		}

		stream2 := expectReconnectAfter(t, fake, time.Second)
		if !stream2.closed.Load() {
			t.Fatal("expected stream closed after ListClients error")
		}

		// Second retry fails ListSessions -> backs off to 4s.
		fake.mu.Lock()
		fake.listClientsErr = nil
		fake.listSessionsErr = errors.New("sessions down")
		fake.mu.Unlock()
		stream3 := expectReconnectAfter(t, fake, 2*time.Second)
		if !stream3.closed.Load() {
			t.Fatal("expected stream closed after ListSessions error")
		}

		// Third retry succeeds and restores forwarding.
		fake.mu.Lock()
		fake.listSessionsErr = nil
		fake.mu.Unlock()
		stream4 := expectReconnectAfter(t, fake, 4*time.Second)
		if !fake.isForwarding("s1") {
			t.Fatal("expected s1 forward restored after reconnect")
		}

		// Dropping just before 30s does not reset reconnect backoff (continues to 8s).
		time.Sleep(30*time.Second - time.Nanosecond)
		synctest.Wait()
		stream4.errCh <- rex.ErrStreamEnded
		synctest.Wait()

		stream5 := expectReconnectAfter(t, fake, 8*time.Second)
		if !fake.isForwarding("s1") {
			t.Fatal("expected s1 forward restored after 8s backoff")
		}

		// Staying connected for a full 30s resets reconnect backoff back to 1s.
		time.Sleep(30 * time.Second)
		synctest.Wait()
		stream5.errCh <- rex.ErrStreamEnded
		synctest.Wait()

		expectReconnectAfter(t, fake, time.Second)
		if !fake.isForwarding("s1") {
			t.Fatal("expected s1 forward restored after healthy reset to 1s")
		}
	})
}

func TestQuickTakeoverDoesNotLeakForward(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		holdFirstExit := make(chan struct{})
		fake.holdNextStop = holdFirstExit
		fake.clients = []rex.ClientInfo{
			appClient("c-laptop", "Laptop"),
			appClient("c-studio", "Studio"),
		}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
		synctest.Wait()

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()

		close(holdFirstExit)
		synctest.Wait()
		if !fake.isForwarding("s1") {
			t.Fatal("delayed exit of forward #1 killed replacement forward #2")
		}

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
		synctest.Wait()
		if fake.isForwarding("s1") {
			t.Fatal("forward #2 leaked and stayed running after Studio took focus")
		}
	})
}

func TestStartupSubscriptionBarrierAndSnapshotRace(t *testing.T) {
	t.Parallel()

	t.Run("waits for subscription before taking snapshot", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.dropProbes = 2
			fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
			fake.sessions = []rex.Session{{SessionID: "s1"}}
			fake.setSinglePaneView("s1", "")

			startTestHost(t, fake)
			<-fake.streams
			synctest.Wait()

			// Ownership changes while subscription is still pending (no event emitted).
			time.Sleep(100 * time.Millisecond)
			fake.setSinglePaneView("s1", "c-laptop")

			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			if !fake.isForwarding("s1") {
				t.Fatal("missed ownership state present when subscription completed")
			}
		})
	})

	t.Run("applies events queued while snapshot is in flight", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.clients = []rex.ClientInfo{
				appClient("c-laptop", "Laptop"),
				appClient("c-studio", "Studio"),
			}
			fake.sessions = []rex.Session{{SessionID: "s1"}}
			fake.setSinglePaneView("s1", "c-studio")
			fake.onViewSession = func(id rex.SessionID) {
				fake.mu.Lock()
				st := fake.currentStream
				fake.mu.Unlock()
				if id == "s1" && st != nil {
					st.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-laptop"}
				}
			}

			startTestHost(t, fake)
			<-fake.streams
			synctest.Wait()

			if !fake.isForwarding("s1") {
				t.Fatal("lost ownership event emitted while snapshot was in flight")
			}
		})
	})
}

func TestOneBadSessionDoesNotAbortHostSync(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
		fake.sessions = []rex.Session{
			{SessionID: "s-broken"},
			{SessionID: "s-healthy"},
		}
		fake.viewErrs["s-broken"] = errors.New("session corrupted")
		fake.setSinglePaneView("s-healthy", "c-laptop")

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		if !fake.isForwarding("s-healthy") {
			t.Fatal("ViewSession error on s-broken aborted sync for s-healthy")
		}
		if fake.isForwarding("s-broken") {
			t.Fatal("did not expect forward on s-broken before live event")
		}

		stream.events <- rex.BlockOwnerChanged{SessionID: "s-broken", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()
		if !fake.isForwarding("s-broken") {
			t.Fatal("expected s-broken to start forwarding after live ownership event")
		}
	})
}

func TestForceKilledForwardCleansUpOrphans(t *testing.T) {
	t.Parallel()

	t.Run("on takeover", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.nextStopErr = rex.ErrForwardKilled
			fake.clients = []rex.ClientInfo{
				appClient("c-laptop", "Laptop"),
				appClient("c-studio", "Studio"),
			}
			fake.sessions = []rex.Session{{SessionID: "s1"}}
			fake.setSinglePaneView("s1", "c-laptop")

			startTestHost(t, fake)
			stream := <-fake.streams
			synctest.Wait()

			stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
			synctest.Wait()

			if cleanups := fake.snapshotOrphanCleanups(); !slices.Equal(cleanups, []rex.SessionID{"s1"}) {
				t.Fatalf("orphanCleanups = %v, want [s1]", cleanups)
			}
		})
	})

	t.Run("on host shutdown outlives cancelled ctx", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			holdCleanup := make(chan struct{})
			fake.nextStopErr = rex.ErrForwardKilled
			fake.holdOrphanCleanup = holdCleanup
			fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
			fake.sessions = []rex.Session{{SessionID: "s1"}}
			fake.setSinglePaneView("s1", "c-laptop")

			cancel, done := startTestHost(t, fake)
			<-fake.streams
			synctest.Wait()

			cancel()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("Host returned before orphan cleanup finished")
			default:
			}

			close(holdCleanup)
			<-done
			if cleanups := fake.snapshotOrphanCleanups(); !slices.Equal(cleanups, []rex.SessionID{"s1"}) {
				t.Fatalf("orphanCleanups = %v, want [s1]", cleanups)
			}
		})
	})

	t.Run("clean stop does not clean up orphans", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.clients = []rex.ClientInfo{
				appClient("c-laptop", "Laptop"),
				appClient("c-studio", "Studio"),
			}
			fake.sessions = []rex.Session{{SessionID: "s1"}, {SessionID: "s2"}}
			fake.setSinglePaneView("s1", "c-laptop")
			fake.setSinglePaneView("s2", "c-laptop")

			cancel, done := startTestHost(t, fake)
			stream := <-fake.streams
			synctest.Wait()

			stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
			synctest.Wait()

			cancel()
			<-done
			if cleanups := fake.snapshotOrphanCleanups(); len(cleanups) != 0 {
				t.Fatalf("orphanCleanups = %v, want empty", cleanups)
			}
		})
	})
}

func TestForwardCooldownIgnoresUnchangedClientUpserts(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")
		fake.startErr = errors.New("host busy")

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		if got := len(fake.snapshotAttempts()); got != 1 {
			t.Fatalf("initial attempts = %d, want 1", got)
		}
		assertForwarding(t, fake, "s1", false)

		fake.mu.Lock()
		fake.startErr = nil
		fake.mu.Unlock()

		time.Sleep(100 * time.Millisecond)
		stream.events <- rex.ClientUpserted{Client: appClient("c-laptop", "Laptop")}
		stream.events <- rex.ClientUpserted{Client: rex.ClientInfo{
			ClientID: "c-probe",
			Info:     rex.ClientMeta{Kind: "cli", Label: "probe-1"},
		}}
		synctest.Wait()

		if got := len(fake.snapshotAttempts()); got != 1 {
			t.Fatalf("unchanged client upserts cut cooldown short: attempts = %d, want 1", got)
		}
		assertForwarding(t, fake, "s1", false)

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()

		if got := len(fake.snapshotAttempts()); got != 2 {
			t.Fatalf("ownership event did not cut cooldown short: attempts = %d, want 2", got)
		}
		assertForwarding(t, fake, "s1", true)
	})
}
