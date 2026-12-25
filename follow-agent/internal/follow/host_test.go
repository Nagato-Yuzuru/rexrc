package follow

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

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
	return nil
}

type forwardAttempt struct {
	session rex.SessionID
	socket  string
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
	dropProbes        int
	probesSent        int
	listSessionsAtSub int
	startErr          error
	nextStopErr       error
	viewErrs          map[rex.SessionID]error
	holdNextStop      chan struct{}
	attempts          []forwardAttempt
	active            map[rex.SessionID]*fakeForward
	orphanCleanups    []rex.SessionID
	openCalls         int
	clientCalls       int
	sessionCalls      int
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
	st := &fakeStream{
		ctx:    ctx,
		events: make(chan rex.Event, 32),
		errCh:  make(chan error, 1),
	}
	f.mu.Lock()
	f.openCalls++
	f.currentStream = st
	f.mu.Unlock()

	f.streams <- st
	return st, nil
}

func (f *fakeHostClient) SendSubscriptionProbe(_ context.Context, label string) error {
	f.mu.Lock()
	f.probesSent++
	if f.dropProbes > 0 {
		f.dropProbes--
		f.mu.Unlock()
		return nil
	}
	st := f.currentStream
	f.listSessionsAtSub = f.sessionCalls
	f.mu.Unlock()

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
	f.clientCalls++
	return slices.Clone(f.clients), nil
}

func (f *fakeHostClient) ListSessions(_ context.Context) ([]rex.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessionCalls++
	return slices.Clone(f.sessions), nil
}

func (f *fakeHostClient) ViewSession(_ context.Context, id rex.SessionID) (rex.SessionView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.viewErrs[id]; err != nil {
		return rex.SessionView{}, err
	}
	return f.views[id], nil
}

func (f *fakeHostClient) StartForward(ctx context.Context, session rex.SessionID, agentSocket string) (ForwardProc, error) {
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

func (f *fakeHostClient) CloseOrphanedForwards(_ context.Context, session rex.SessionID) error {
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

func TestHostFocusAndDisconnect(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
			{ClientID: "c-studio", Info: rex.ClientMeta{Kind: "app", Label: "Studio"}},
			{ClientID: "c-cli", Info: rex.ClientMeta{Kind: "cli", Label: "Laptop"}},
		}
		fake.sessions = []rex.Session{
			{SessionID: "s-mine"},
			{SessionID: "s-other"},
		}
		fake.setSinglePaneView("s-mine", "c-laptop")
		fake.setSinglePaneView("s-other", "c-studio")

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		stream := <-fake.streams
		synctest.Wait()

		if !fake.isForwarding("s-mine") {
			t.Fatal("expected initial forward on s-mine owned by Laptop")
		}
		if fake.isForwarding("s-other") {
			t.Fatal("did not expect forward on s-other owned by Studio")
		}

		// CLI popup opening a second block in the same window while Laptop still owns b1 keeps the forward.
		stream.events <- rex.BlockOwnerChanged{
			SessionID: "s-mine",
			BlockID:   "b-popup",
			Owner:     "c-cli",
		}
		synctest.Wait()
		if !fake.isForwarding("s-mine") {
			t.Fatal("CLI popup block should not drop forward while Laptop still owns b1 in that window")
		}

		// If Laptop's only block passes ownership to a CLI client (0 Laptop blocks left), release!
		stream.events <- rex.BlockOwnerChanged{
			SessionID: "s-mine",
			BlockID:   "b1",
			Owner:     "c-cli",
		}
		synctest.Wait()
		if fake.isForwarding("s-mine") {
			t.Fatal("expected forward on s-mine to release once Laptop owns no blocks (block passed to CLI)")
		}

		// Another desktop app taking focus releases our forward.
		stream.events <- rex.BlockOwnerChanged{SessionID: "s-mine", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()
		if !fake.isForwarding("s-mine") {
			t.Fatal("expected Laptop forward on s-mine to resume")
		}

		stream.events <- rex.BlockOwnerChanged{
			SessionID: "s-mine",
			BlockID:   "b1",
			Owner:     "c-studio",
		}
		synctest.Wait()
		if fake.isForwarding("s-mine") {
			t.Fatal("expected Laptop forward on s-mine to stop when Studio took focus")
		}

		// A newly connected Laptop app client focuses s-other and then disconnects.
		stream.events <- rex.ClientUpserted{
			Client: rex.ClientInfo{ClientID: "c-laptop-2", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
		}
		stream.events <- rex.BlockOwnerChanged{
			SessionID: "s-other",
			BlockID:   "b2",
			Owner:     "c-laptop-2",
		}
		synctest.Wait()
		if !fake.isForwarding("s-other") {
			t.Fatal("expected Laptop forward on s-other after c-laptop-2 took focus")
		}

		stream.events <- rex.ClientLeft{ClientID: "c-laptop-2"}
		stream.events <- rex.BlockOwnerChanged{
			SessionID: "s-other",
			BlockID:   "b2",
		}
		synctest.Wait()
		if fake.isForwarding("s-other") {
			t.Fatal("expected forward on s-other to release on Laptop disconnect")
		}

		cancel()
		<-done
	})
}

func TestHostRetryBackoffAndHealthyReset(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		stream := <-fake.streams
		synctest.Wait()

		t0 := time.Now()
		stream.events <- rex.BlockOwnerChanged{
			SessionID: "s1",
			BlockID:   "b1",
			Owner:     "c-laptop",
		}
		synctest.Wait()
		if got := len(fake.snapshotAttempts()); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}

		wantDelays := []time.Duration{
			1 * time.Second,
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			15 * time.Second,
		}
		elapsed := time.Duration(0)
		for i, delay := range wantDelays {
			attempts := fake.snapshotAttempts()
			lastProc := attempts[len(attempts)-1].proc
			lastProc.exit <- errors.New("tunnel contention")
			synctest.Wait()

			time.Sleep(delay - time.Nanosecond)
			synctest.Wait()
			if got := len(fake.snapshotAttempts()); got != i+1 {
				t.Fatalf("retried prematurely before %v: attempts=%d", delay, got)
			}

			time.Sleep(time.Nanosecond)
			synctest.Wait()
			elapsed += delay
			attempts = fake.snapshotAttempts()
			if len(attempts) != i+2 {
				t.Fatalf("expected retry after %v: attempts=%d, want %d", delay, len(attempts), i+2)
			}
			if got := attempts[len(attempts)-1].at.Sub(t0); got != elapsed {
				t.Fatalf("retry %d at = %v, want %v", i, got, elapsed)
			}
		}

		time.Sleep(healthyResetAfter)
		synctest.Wait()
		attempts := fake.snapshotAttempts()
		healthyProc := attempts[len(attempts)-1].proc
		healthyProc.exit <- errors.New("network blip after long run")
		synctest.Wait()

		countBefore := len(fake.snapshotAttempts())
		time.Sleep(1 * time.Second)
		synctest.Wait()
		if got := len(fake.snapshotAttempts()); got != countBefore+1 {
			t.Fatalf("expected backoff to reset to 1s after healthy run: attempts=%d, want %d", got, countBefore+1)
		}

		attempts = fake.snapshotAttempts()
		replacedProc := attempts[len(attempts)-1].proc
		replacedProc.exit <- nil
		synctest.Wait()

		countAfterTakeover := len(fake.snapshotAttempts())
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if got := len(fake.snapshotAttempts()); got != countAfterTakeover {
			t.Fatalf("clean exit 0 must not retry: attempts=%d, want %d", got, countAfterTakeover)
		}

		cancel()
		<-done
	})
}

func TestHostReconnectsOnStreamDrop(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
		}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		stream1 := <-fake.streams
		synctest.Wait()
		if !fake.isForwarding("s1") {
			t.Fatal("expected s1 forward on initial connection")
		}

		stream1.errCh <- rex.ErrStreamEnded
		synctest.Wait()
		if fake.isForwarding("s1") {
			t.Fatal("expected active forward to stop when host event stream drops")
		}

		time.Sleep(1 * time.Second)
		<-fake.streams
		synctest.Wait()
		if !fake.isForwarding("s1") {
			t.Fatal("expected s1 forward restored after stream reconnect")
		}

		cancel()
		<-done
	})
}

func TestQuickTakeoverDoesNotLeakForward(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		holdFirstExit := make(chan struct{})
		fake.holdNextStop = holdFirstExit
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
			{ClientID: "c-studio", Info: rex.ClientMeta{Kind: "app", Label: "Studio"}},
		}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		stream := <-fake.streams
		synctest.Wait()

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
		synctest.Wait()

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-laptop"}
		synctest.Wait()

		close(holdFirstExit)
		synctest.Wait()

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
		synctest.Wait()

		if fake.isForwarding("s1") {
			t.Fatal("forward #2 leaked and stayed running after Studio took focus")
		}

		cancel()
		<-done
	})
}

func TestForwardLastsUntilLastBlockIsGivenUp(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop-1", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
			{ClientID: "c-laptop-2", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
			{ClientID: "c-cli", Info: rex.ClientMeta{Kind: "cli", Label: "Laptop"}},
		}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.mu.Lock()
		fake.views["s1"] = rex.SessionView{
			SessionID:      "s1",
			ActiveWindowID: "w1",
			Windows: []rex.Window{{
				WindowID:       "w1",
				FocusedBlockID: "b1",
				Layers: []rex.Layer{{Blocks: []rex.Block{
					{BlockID: "b1", Owner: "c-laptop-1"},
					{BlockID: "b2", Owner: "c-laptop-2"},
				}}},
			}},
		}
		fake.mu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		stream := <-fake.streams
		synctest.Wait()
		if !fake.isForwarding("s1") {
			t.Fatal("expected initial forward on s1")
		}

		// Secondary block disconnects while Laptop still owns b1: forward stays alive.
		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b2"}
		synctest.Wait()
		if !fake.isForwarding("s1") {
			t.Fatal("disconnect of secondary block b2 dropped forward while Laptop still owns b1")
		}

		// Last Laptop block is disowned: forward releases immediately.
		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1"}
		synctest.Wait()
		if fake.isForwarding("s1") {
			t.Fatal("disown of last Laptop block failed to release forward")
		}

		cancel()
		<-done
	})
}

func TestStartupWaitsForSubscriptionBeforeSnapshot(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		fake.dropProbes = 2 // simulate `rex events` not yet subscribed during first 2 probes
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
		}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "") // unowned before subscription completes

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		<-fake.streams
		synctest.Wait()

		// After initial probe dropped, ListSessions must NOT have run yet!
		fake.mu.Lock()
		callsBeforeSub := fake.sessionCalls
		fake.mu.Unlock()
		if callsBeforeSub != 0 {
			t.Fatalf("ListSessions ran before rex events subscribed: calls=%d", callsBeforeSub)
		}

		// Ownership changes while rex events is still connecting (before probe #3 succeeds).
		fake.setSinglePaneView("s1", "c-laptop")
		time.Sleep(2 * probeRetryInterval)
		synctest.Wait()

		fake.mu.Lock()
		atSub := fake.listSessionsAtSub
		probes := fake.probesSent
		fake.mu.Unlock()
		if probes < 3 {
			t.Fatalf("probesSent = %d, want >= 3", probes)
		}
		if atSub != 0 {
			t.Fatalf("snapshot ran before subscription probe succeeded: sessionCalls=%d", atSub)
		}
		if !fake.isForwarding("s1") {
			t.Fatal("missed ownership state present when subscription completed")
		}

		cancel()
		<-done
	})
}

func TestOneBadSessionDoesNotAbortHostSync(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
		}
		fake.sessions = []rex.Session{
			{SessionID: "s-broken"},
			{SessionID: "s-healthy"},
		}
		fake.viewErrs["s-broken"] = errors.New("session corrupted")
		fake.setSinglePaneView("s-healthy", "c-laptop")

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		<-fake.streams
		synctest.Wait()

		if !fake.isForwarding("s-healthy") {
			t.Fatal("ViewSession error on s-broken aborted sync for s-healthy")
		}

		cancel()
		<-done
	})
}

func TestForceKilledForwardCleansUpOrphans(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		fake := newFakeHostClient()
		fake.nextStopErr = rex.ErrForwardKilled
		fake.clients = []rex.ClientInfo{
			{ClientID: "c-laptop", Info: rex.ClientMeta{Kind: "app", Label: "Laptop"}},
			{ClientID: "c-studio", Info: rex.ClientMeta{Kind: "app", Label: "Studio"}},
		}
		fake.sessions = []rex.Session{{SessionID: "s1"}}
		fake.setSinglePaneView("s1", "c-laptop")

		done := make(chan struct{})
		go func() {
			defer close(done)
			Host(ctx, fake, Config{
				Host:        "mac-mini",
				Device:      "Laptop",
				AgentSocket: "/tmp/1p.sock",
				Logger:      silentLogger(),
			})
		}()

		stream := <-fake.streams
		synctest.Wait()

		stream.events <- rex.BlockOwnerChanged{SessionID: "s1", BlockID: "b1", Owner: "c-studio"}
		synctest.Wait()

		cleanups := fake.snapshotOrphanCleanups()
		if !slices.Equal(cleanups, []rex.SessionID{"s1"}) {
			t.Fatalf("orphanCleanups = %v, want [s1]", cleanups)
		}

		cancel()
		<-done
	})
}

func TestForwardTracksEveryKindOfUseChange(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		owner rex.ClientID // owns s1's only block in the snapshot
		event rex.Event
		want  bool
	}{
		{"block closed", "laptop", rex.BlockClosed{SessionID: "s1", BlockID: "b1"}, false},
		{"session destroyed", "laptop", rex.SessionDestroyed{SessionID: "s1"}, false},
		{"client left", "laptop", rex.ClientLeft{ClientID: "laptop"}, false},
		{"owner identified as this device", "unnamed", rex.ClientUpserted{Client: appClient("unnamed", "Laptop")}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				fake := newFakeHostClient()
				fake.clients = []rex.ClientInfo{appClient("laptop", "Laptop"), appClient("unnamed", "")}
				fake.sessions = []rex.Session{{SessionID: "s1"}}
				fake.setSinglePaneView("s1", tc.owner)

				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() {
					defer close(done)
					Host(ctx, fake, Config{Host: "mac-mini", Device: "Laptop", AgentSocket: "/tmp/1p.sock", Logger: silentLogger()})
				}()
				defer func() {
					cancel()
					<-done
				}()

				stream := <-fake.streams
				synctest.Wait()
				if got := fake.isForwarding("s1"); got == tc.want {
					t.Fatalf("forwarding before the event = %v, want %v", got, !tc.want)
				}
				stream.events <- tc.event
				synctest.Wait()
				if got := fake.isForwarding("s1"); got != tc.want {
					t.Fatalf("forwarding after the event = %v, want %v", got, tc.want)
				}
			})
		})
	}
}
