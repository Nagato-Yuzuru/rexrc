package follow

import (
	"context"
	"errors"
	"fmt"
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
	blockID    rex.BlockID
	exit       chan error
	holdOnStop chan struct{}
	stopErr    error
	onKilled   func()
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
			if errors.Is(f.stopErr, rex.ErrForwardKilled) && f.onKilled != nil {
				f.onKilled()
			}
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

type closedForward struct {
	session rex.SessionID
	block   rex.BlockID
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
	viewCounts        map[rex.SessionID]int
	onViewSession     func(rex.SessionID)
	startErr          error
	startDelays       map[rex.SessionID]time.Duration
	nextStopErr       error
	holdNextStop      chan struct{}
	holdOrphanCleanup chan struct{}
	attempts          []forwardAttempt
	active            map[rex.SessionID]*fakeForward
	sshForwards       []rex.SSHAgentForward
	closedForwards    []closedForward
}

func newFakeHostClient() *fakeHostClient {
	return &fakeHostClient{
		views:       make(map[rex.SessionID]rex.SessionView),
		viewErrs:    make(map[rex.SessionID]error),
		viewCounts:  make(map[rex.SessionID]int),
		startDelays: make(map[rex.SessionID]time.Duration),
		streams:     make(chan *fakeStream, 8),
		active:      make(map[rex.SessionID]*fakeForward),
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
	f.viewCounts[id]++
	onView := f.onViewSession
	f.mu.Unlock()
	if onView != nil {
		onView(id)
	}
	f.mu.Lock()
	err := f.viewErrs[id]
	view := f.views[id]
	f.mu.Unlock()
	if err != nil {
		return rex.SessionView{}, err
	}
	return view, nil
}

func (f *fakeHostClient) StartForward(ctx context.Context, session rex.SessionID, agentSocket fspath.Path) (ForwardProc, error) {
	f.mu.Lock()
	delay := f.startDelays[session]
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if f.startErr != nil {
		err := f.startErr
		f.attempts = append(f.attempts, forwardAttempt{
			session: session,
			socket:  agentSocket,
			at:      time.Now(),
		})
		return nil, err
	}

	blockID := rex.BlockID(fmt.Sprintf("b-fwd-%d", len(f.attempts)+1))
	proc := &fakeForward{
		ctx:        ctx,
		blockID:    blockID,
		exit:       make(chan error, 1),
		holdOnStop: f.holdNextStop,
		stopErr:    f.nextStopErr,
	}
	proc.onKilled = func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.sshForwards = append(f.sshForwards, rex.SSHAgentForward{
			SessionID: session,
			BlockID:   blockID,
			State:     rex.ForwardStateAway,
		})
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

func (f *fakeHostClient) ListSSHAgentForwards(ctx context.Context, session rex.SessionID) ([]rex.SSHAgentForward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if session == "" {
		return slices.Clone(f.sshForwards), nil
	}
	var out []rex.SSHAgentForward
	for _, fwd := range f.sshForwards {
		if fwd.SessionID == session {
			out = append(out, fwd)
		}
	}
	return out, nil
}

func (f *fakeHostClient) CloseForward(ctx context.Context, session rex.SessionID, block rex.BlockID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	hold := f.holdOrphanCleanup
	f.mu.Unlock()
	if hold != nil {
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			return errors.New("orphan cleanup ctx has no deadline")
		}
		select {
		case <-hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closedForwards = append(f.closedForwards, closedForward{session: session, block: block})
	f.sshForwards = slices.DeleteFunc(f.sshForwards, func(fwd rex.SSHAgentForward) bool {
		return fwd.SessionID == session && fwd.BlockID == block
	})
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

func (f *fakeHostClient) setStartErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startErr = err
}

func (f *fakeHostClient) setStartDelay(session rex.SessionID, d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d <= 0 {
		delete(f.startDelays, session)
		return
	}
	f.startDelays[session] = d
}

func (f *fakeHostClient) viewCallCount(session rex.SessionID) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.viewCounts[session]
}

func (f *fakeHostClient) snapshotClosedForwards() []closedForward {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.closedForwards)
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

func TestForceKilledForwardCleansUpDeadSSHAgentForwards(t *testing.T) {
	t.Parallel()

	t.Run("on takeover closes away and orphaned forwards without touching active", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.nextStopErr = rex.ErrForwardKilled
			fake.clients = []rex.ClientInfo{
				appClient("c-laptop", "Laptop"),
				appClient("c-studio", "Studio"),
			}
			fake.sessions = []rex.Session{{SessionID: "s1"}, {SessionID: "s2"}}
			fake.setSinglePaneView("s1", "c-laptop")
			fake.setSinglePaneView("s2", "c-studio")

			startTestHost(t, fake)
			stream := <-fake.streams
			synctest.Wait()

			// Simulate an already-active takeover forward from Studio plus an older orphan on s1
			// and an away forward on Studio's session s2.
			fake.mu.Lock()
			fake.sshForwards = []rex.SSHAgentForward{
				{SessionID: "s1", BlockID: "b-studio-active", State: rex.ForwardStateActive},
				{SessionID: "s1", BlockID: "b-old-orphan", State: rex.ForwardStateOrphaned},
				{SessionID: "s2", BlockID: "b-s2-away", State: rex.ForwardStateAway},
			}
			fake.mu.Unlock()

			stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
			synctest.Wait()

			wantClosed := []closedForward{
				{session: "s1", block: "b-old-orphan"},
				{session: "s1", block: "b-fwd-1"},
			}
			if closed := fake.snapshotClosedForwards(); !slices.Equal(closed, wantClosed) {
				t.Fatalf("closedForwards = %v, want %v", closed, wantClosed)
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
				t.Fatal("Host returned before dead-forward cleanup finished")
			default:
			}

			close(holdCleanup)
			<-done
			wantClosed := []closedForward{{session: "s1", block: "b-fwd-1"}}
			if closed := fake.snapshotClosedForwards(); !slices.Equal(closed, wantClosed) {
				t.Fatalf("closedForwards = %v, want %v", closed, wantClosed)
			}
		})
	})

	t.Run("clean stop does not close forwards", func(t *testing.T) {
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
			if closed := fake.snapshotClosedForwards(); len(closed) != 0 {
				t.Fatalf("closedForwards = %v, want empty", closed)
			}
		})
	})
}

func TestStartupCleansUpDeadSSHAgentForwards(t *testing.T) {
	t.Parallel()

	t.Run("with another Mac connected preserves away forwards on its active and uninspected sessions", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.clients = []rex.ClientInfo{
				appClient("c-laptop", "Laptop"),
				appClient("c-studio", "Studio"),
			}
			fake.sessions = []rex.Session{
				{SessionID: "s-unused"},
				{SessionID: "s-mine"},
				{SessionID: "s-studio"},
				{SessionID: "s-broken"},
			}
			fake.setSinglePaneView("s-unused", "")
			fake.setSinglePaneView("s-mine", "c-laptop")
			fake.setSinglePaneView("s-studio", "c-studio")
			fake.viewErrs["s-broken"] = errors.New("inspect timeout")

			fake.sshForwards = []rex.SSHAgentForward{
				{SessionID: "s-unused", BlockID: "b-unused-away", State: rex.ForwardStateAway},
				{SessionID: "s-unused", BlockID: "b-unused-orph", State: rex.ForwardStateOrphaned},
				{SessionID: "s-mine", BlockID: "b-mine-away", State: rex.ForwardStateAway},
				{SessionID: "s-mine", BlockID: "b-mine-active", State: rex.ForwardStateActive},
				{SessionID: "s-studio", BlockID: "b-studio-away", State: rex.ForwardStateAway},
				{SessionID: "s-studio", BlockID: "b-studio-orph", State: rex.ForwardStateOrphaned},
				{SessionID: "s-studio", BlockID: "b-studio-active", State: rex.ForwardStateActive},
				{SessionID: "s-broken", BlockID: "b-broken-away", State: rex.ForwardStateAway},
				{SessionID: "s-broken", BlockID: "b-broken-orph", State: rex.ForwardStateOrphaned},
			}

			startTestHost(t, fake)
			<-fake.streams
			synctest.Wait()

			wantClosed := []closedForward{
				{session: "s-unused", block: "b-unused-away"},
				{session: "s-unused", block: "b-unused-orph"},
				{session: "s-mine", block: "b-mine-away"},
				{session: "s-studio", block: "b-studio-orph"},
				{session: "s-broken", block: "b-broken-orph"},
			}
			if closed := fake.snapshotClosedForwards(); !slices.Equal(closed, wantClosed) {
				t.Fatalf("startup closedForwards = %v, want %v", closed, wantClosed)
			}
		})
	})

	t.Run("with no other Mac connected closes away forwards across all sessions", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			fake := newFakeHostClient()
			fake.clients = []rex.ClientInfo{
				appClient("c-laptop", "Laptop"),
				{ClientID: "c-cli", Info: rex.ClientMeta{Kind: "cli", Label: "Studio"}},
			}
			fake.sessions = []rex.Session{
				{SessionID: "s-unused"},
				{SessionID: "s-broken"},
			}
			fake.setSinglePaneView("s-unused", "")
			fake.viewErrs["s-broken"] = errors.New("inspect timeout")
			fake.sshForwards = []rex.SSHAgentForward{
				{SessionID: "s-unused", BlockID: "b-unused-away", State: rex.ForwardStateAway},
				{SessionID: "s-broken", BlockID: "b-broken-away", State: rex.ForwardStateAway},
				{SessionID: "s-unused", BlockID: "b-unused-active", State: rex.ForwardStateActive},
			}

			startTestHost(t, fake)
			<-fake.streams
			synctest.Wait()

			wantClosed := []closedForward{
				{session: "s-unused", block: "b-unused-away"},
				{session: "s-broken", block: "b-broken-away"},
			}
			if closed := fake.snapshotClosedForwards(); !slices.Equal(closed, wantClosed) {
				t.Fatalf("startup closedForwards = %v, want %v", closed, wantClosed)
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

func TestStartupViewSessionRetryBackoffAndDeferredCleanup(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			appClient("c-laptop", "Laptop"),
			appClient("c-studio", "Studio"),
		}
		fake.sessions = []rex.Session{
			{SessionID: "s-broken"},
			{SessionID: "s-destroyed"},
		}
		fake.setSinglePaneView("s-broken", "c-laptop")
		fake.viewErrs["s-broken"] = errors.New("temporary inspect failure")
		fake.viewErrs["s-destroyed"] = errors.New("temporary inspect failure")
		fake.sshForwards = []rex.SSHAgentForward{
			{SessionID: "s-broken", BlockID: "b-deferred-away", State: rex.ForwardStateAway},
		}

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		assertForwarding(t, fake, "s-broken", false)
		if closed := fake.snapshotClosedForwards(); len(closed) != 0 {
			t.Fatalf("initial closedForwards = %v, want deferred empty", closed)
		}

		// Destroying s-destroyed cancels its pending ViewSession retry.
		time.Sleep(200 * time.Millisecond)
		stream.events <- rex.SessionDestroyed{SessionID: "s-destroyed"}
		synctest.Wait()

		// First retry for s-broken at 1s still fails; clear error so the 2s retry (at t=3s) succeeds.
		time.Sleep(800 * time.Millisecond)
		synctest.Wait()
		if got := fake.viewCallCount("s-broken"); got != 2 {
			t.Fatalf("s-broken ViewSession calls at 1s = %d, want 2", got)
		}
		assertForwarding(t, fake, "s-broken", false)

		fake.mu.Lock()
		delete(fake.viewErrs, "s-broken")
		fake.mu.Unlock()

		time.Sleep(2*time.Second - time.Nanosecond)
		synctest.Wait()
		assertForwarding(t, fake, "s-broken", false)

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		assertForwarding(t, fake, "s-broken", true)

		wantClosed := []closedForward{{session: "s-broken", block: "b-deferred-away"}}
		if closed := fake.snapshotClosedForwards(); !slices.Equal(closed, wantClosed) {
			t.Fatalf("deferred closedForwards = %v, want %v", closed, wantClosed)
		}

		// Confirm s-destroyed never retried ViewSession after SessionDestroyed.
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if got := fake.viewCallCount("s-destroyed"); got != 1 {
			t.Fatalf("s-destroyed ViewSession calls = %d, want only the 1 startup call", got)
		}
	})
}

func TestStartupViewSessionRetryDoesNotClobberConcurrentEvent(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			appClient("c-laptop", "Laptop"),
			appClient("c-studio", "Studio"),
		}
		fake.sessions = []rex.Session{{SessionID: "s-race"}}
		fake.viewErrs["s-race"] = errors.New("startup timeout")
		// Stale pre-event view: only Studio owns focused b1 (b2 not yet claimed by Laptop).
		fake.views["s-race"] = rex.SessionView{
			SessionID:      "s-race",
			ActiveWindowID: "w1",
			Windows: []rex.Window{{
				WindowID:       "w1",
				FocusedBlockID: "b1",
				Layers:         []rex.Layer{{Blocks: []rex.Block{{BlockID: "b1", Owner: "c-studio"}}}},
			}},
		}

		inFlight := make(chan struct{})
		releaseStaleView := make(chan struct{})
		fake.onViewSession = func(id rex.SessionID) {
			if id == "s-race" && fake.viewCallCount("s-race") == 2 {
				close(inFlight)
				<-releaseStaleView
			}
		}

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		fake.mu.Lock()
		delete(fake.viewErrs, "s-race")
		fake.mu.Unlock()

		// At t=1s retry #1 starts and blocks inside ViewSession with the pre-event snapshot ready.
		time.Sleep(time.Second)
		<-inFlight

		// While retry #1 is in flight, Laptop claims b2 live; server view updates to include b2
		// while b1 (owned by Studio) remains the window's FocusedBlockID.
		fake.mu.Lock()
		fake.views["s-race"] = rex.SessionView{
			SessionID:      "s-race",
			ActiveWindowID: "w1",
			Windows: []rex.Window{{
				WindowID:       "w1",
				FocusedBlockID: "b1",
				Layers: []rex.Layer{{Blocks: []rex.Block{
					{BlockID: "b1", Owner: "c-studio"},
					{BlockID: "b2", Owner: "c-laptop"},
				}}},
			}},
		}
		fake.mu.Unlock()
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-race", BlockID: "b2", Owner: "c-laptop"}
		synctest.Wait()
		assertForwarding(t, fake, "s-race", true)

		// Now let the stale pre-event ViewSession return: eventGen mismatch must discard it,
		// re-query immediately (call #3), and preserve Laptop's live claim over FocusedBlockID b1.
		close(releaseStaleView)
		synctest.Wait()

		if got := fake.viewCallCount("s-race"); got != 3 {
			t.Fatalf("s-race ViewSession calls = %d, want 3 (startup + stale-gen discard + immediate re-query)", got)
		}
		assertForwarding(t, fake, "s-race", true)

		// Closing b2 transfers usage to Studio, proving b1 from re-queried ViewSession was merged into owners.
		stream.events <- rex.BlockClosed{SessionID: "s-race", BlockID: "b2"}
		synctest.Wait()
		assertForwarding(t, fake, "s-race", false)
	})
}

func TestSlowForwardStartDoesNotDelayOtherSessions(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			appClient("c-laptop", "Laptop"),
			appClient("c-studio", "Studio"),
		}
		fake.sessions = []rex.Session{
			{SessionID: "s-slow"},
			{SessionID: "s-fast"},
			{SessionID: "s-cancel"},
		}
		fake.setSinglePaneView("s-slow", "c-studio")
		fake.setSinglePaneView("s-fast", "c-laptop")
		fake.setSinglePaneView("s-cancel", "c-studio")
		fake.setStartDelay("s-slow", 10*time.Second)
		fake.setStartDelay("s-cancel", 10*time.Second)

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		assertForwarding(t, fake, "s-fast", true)
		assertForwarding(t, fake, "s-slow", false)

		// Laptop claims s-slow and s-cancel (both take 10s in StartForward), then 50ms later
		// Studio takes s-fast and s-cancel. Both releases must happen immediately at 50ms!
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-slow", BlockID: "b1", Owner: "c-laptop"}
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-cancel", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()

		time.Sleep(50 * time.Millisecond)
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-fast", BlockID: "b1", Owner: "c-studio"}
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-cancel", BlockID: "b1", Owner: "c-studio"}
		synctest.Wait()

		assertForwarding(t, fake, "s-fast", false)
		assertForwarding(t, fake, "s-slow", false)
		assertForwarding(t, fake, "s-cancel", false)

		// After the remaining 9.95s elapses, s-slow finishes starting while s-cancel stays released.
		time.Sleep(10 * time.Second)
		synctest.Wait()
		assertForwarding(t, fake, "s-slow", true)
		assertForwarding(t, fake, "s-cancel", false)
	})
}

func TestCleanExitRestartsWhenNoActiveForwardRemains(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()
		assertForwarding(t, fake, "s1", true)

		first := fake.snapshotAttempts()[0]
		first.proc.exit <- nil
		stream.events <- rex.BlockClosed{SessionID: "s1", BlockID: first.proc.blockID}
		synctest.Wait()

		assertForwarding(t, fake, "s1", false)
		if got := len(fake.snapshotAttempts()); got != 1 {
			t.Fatalf("attempts before exitRecheckDelay = %d, want 1", got)
		}

		time.Sleep(exitRecheckDelay)
		synctest.Wait()
		assertForwarding(t, fake, "s1", true)
		if got := len(fake.snapshotAttempts()); got != 2 {
			t.Fatalf("attempts after recheck = %d, want 2", got)
		}
	})
}

func TestCleanExitYieldsToActiveManualForwardAndResumesOnClose(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.views["s1"] = rex.SessionView{
			SessionID:      "s1",
			ActiveWindowID: "w1",
			Windows: []rex.Window{{
				WindowID:       "w1",
				FocusedBlockID: "b1",
				Layers: []rex.Layer{{Blocks: []rex.Block{
					{BlockID: "b1", Owner: "c-laptop"},
					{BlockID: "b2", Owner: "c-laptop"},
				}}},
			}},
		}

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()
		assertForwarding(t, fake, "s1", true)

		// Manual `rex forward ssh-agent` takes over on s1, causing our forward to exit 0
		// and the server to emit BlockClosed for our replaced tunnel block.
		first := fake.snapshotAttempts()[0]
		fake.mu.Lock()
		fake.sshForwards = []rex.SSHAgentForward{
			{SessionID: "s1", BlockID: "b-manual", State: rex.ForwardStateActive},
		}
		fake.mu.Unlock()

		first.proc.exit <- nil
		stream.events <- rex.BlockClosed{SessionID: "s1", BlockID: first.proc.blockID}
		time.Sleep(5 * time.Second)
		synctest.Wait()

		assertForwarding(t, fake, "s1", false)
		if got := len(fake.snapshotAttempts()); got != 1 {
			t.Fatalf("attempts while manual forward active = %d, want 1", got)
		}

		// Closing an unrelated split pane b2 in s1 must not kill the manual forward.
		stream.events <- rex.BlockClosed{SessionID: "s1", BlockID: "b2"}
		synctest.Wait()
		if got := len(fake.snapshotAttempts()); got != 1 {
			t.Fatalf("unrelated BlockClosed triggered forward start: attempts = %d, want 1", got)
		}

		// Re-focusing b1 on Laptop rechecks ListSSHAgentForwards and keeps manual priority while active.
		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()
		if got := len(fake.snapshotAttempts()); got != 1 {
			t.Fatalf("focus claim while manual forward active started forward: attempts = %d, want 1", got)
		}

		// User stops manual `rex forward ssh-agent` (Ctrl-C emits BlockClosed for b-manual).
		fake.mu.Lock()
		fake.sshForwards = nil
		fake.mu.Unlock()
		stream.events <- rex.BlockClosed{SessionID: "s1", BlockID: "b-manual"}
		synctest.Wait()

		assertForwarding(t, fake, "s1", true)
		if got := len(fake.snapshotAttempts()); got != 2 {
			t.Fatalf("attempts after manual forward closed = %d, want 2", got)
		}
	})
}

func TestYieldedForwardRecoversOnFocusClaimAfterSilentDeath(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{appClient("c-laptop", "Laptop")}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")

		startTestHost(t, fake)
		stream := <-fake.streams
		synctest.Wait()

		first := fake.snapshotAttempts()[0]
		fake.mu.Lock()
		fake.sshForwards = []rex.SSHAgentForward{
			{SessionID: "s1", BlockID: "b-manual", State: rex.ForwardStateActive},
		}
		fake.mu.Unlock()

		first.proc.exit <- nil
		time.Sleep(exitRecheckDelay)
		synctest.Wait()
		assertForwarding(t, fake, "s1", false)

		// Manual forward is SIGKILLed (transitions to away without emitting BlockClosed).
		fake.mu.Lock()
		fake.sshForwards = []rex.SSHAgentForward{
			{SessionID: "s1", BlockID: "b-manual", State: rex.ForwardStateAway},
		}
		fake.mu.Unlock()

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()

		assertForwarding(t, fake, "s1", true)
		if got := len(fake.snapshotAttempts()); got != 2 {
			t.Fatalf("attempts after dead yielded forward recheck = %d, want 2", got)
		}
	})
}
