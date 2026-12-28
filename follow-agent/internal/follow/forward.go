package follow

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
	"github.com/cenkalti/backoff/v5"
)

const orphanCleanupTimeout = 5 * time.Second

type forwardStarter interface {
	StartForward(ctx context.Context, session rex.SessionID, agentSocket fspath.Path) (ForwardProc, error)
	ListSSHAgentForwards(ctx context.Context, session rex.SessionID) ([]rex.SSHAgentForward, error)
	CloseForward(ctx context.Context, session rex.SessionID, block rex.BlockID) error
}

// ForwardProc waits for a running `rex forward ssh-agent` tunnel to exit.
type ForwardProc interface {
	Wait() error
}

// forwardState is the state of one session's forward. A session without one is idle.
//
//	idle ──ensure──▶ running ──failed──▶ coolingDown ──elapsed or ensure──▶ running
//	running ──exited cleanly──▶ idle
//	running, coolingDown ──release──▶ idle
//
// States are pointers, so each one is distinct: a signal applies only while the
// state that raised it is still current.
//
//sumtype:decl
type forwardState interface {
	// leave stops whatever the state has in flight.
	leave()
}

type running struct {
	cancel    context.CancelFunc
	startedAt time.Time
	bo        *backoff.ExponentialBackOff
}

type coolingDown struct {
	timer *time.Timer
	bo    *backoff.ExponentialBackOff
}

func (r *running) leave()     { r.cancel() }
func (c *coolingDown) leave() { c.timer.Stop() }

// forwardSignal reports that a state ended by itself.
//
//sumtype:decl
type forwardSignal interface{ isForwardSignal() }

type forwardExited struct {
	session rex.SessionID
	from    *running
	err     error
}

type cooldownElapsed struct {
	session rex.SessionID
	from    *coolingDown
}

func (forwardExited) isForwardSignal()   {}
func (cooldownElapsed) isForwardSignal() {}

// forwarder keeps SSH-agent forwards running for the sessions it is told to.
// Its owner must receive from signals and pass each one to handle, on the same
// goroutine that calls ensure and release.
type forwarder struct {
	starter     forwardStarter
	agentSocket fspath.Path
	logger      *slog.Logger
	states      map[rex.SessionID]forwardState
	signals     chan forwardSignal
	wg          sync.WaitGroup
}

func newForwarder(starter forwardStarter, agentSocket fspath.Path, logger *slog.Logger) *forwarder {
	return &forwarder{
		starter:     starter,
		agentSocket: agentSocket,
		logger:      logger,
		states:      make(map[rex.SessionID]forwardState),
		signals:     make(chan forwardSignal, 16),
	}
}

// ensure starts a forward unless one is running, cutting any cooldown short.
func (f *forwarder) ensure(ctx context.Context, session rex.SessionID) {
	switch state := f.states[session].(type) {
	case nil:
		f.start(ctx, session, NewBackoff())
	case *running:
	case *coolingDown:
		state.leave()
		f.start(ctx, session, state.bo)
	}
}

func (f *forwarder) release(session rex.SessionID, reason string) {
	state, ok := f.states[session]
	if !ok {
		return
	}
	state.leave()
	delete(f.states, session)
	f.logger.Info("released ssh-agent", "session_id", string(session), "reason", reason)
}

func (f *forwarder) handle(ctx context.Context, signal forwardSignal) {
	switch s := signal.(type) {
	case forwardExited:
		if f.states[s.session] == s.from {
			f.onExit(ctx, s)
		}
	case cooldownElapsed:
		if f.states[s.session] == s.from {
			f.start(ctx, s.session, s.from.bo)
		}
	}
}

// wait blocks until every forward has exited. Cancel the ctx given to ensure first.
func (f *forwarder) wait() {
	f.wg.Wait()
}

func (f *forwarder) start(ctx context.Context, session rex.SessionID, bo *backoff.ExponentialBackOff) {
	runCtx, cancel := context.WithCancel(ctx)
	proc, err := f.starter.StartForward(runCtx, session, f.agentSocket)
	if err != nil {
		cancel()
		f.coolDown(ctx, session, bo, err)
		return
	}
	run := &running{cancel: cancel, startedAt: time.Now(), bo: bo}
	f.states[session] = run
	f.logger.Info("forwarding ssh-agent", "session_id", string(session))

	f.wg.Go(func() {
		defer cancel()
		err := proc.Wait()
		if errors.Is(err, rex.ErrForwardKilled) {
			f.closeOrphan(ctx, session)
		}
		send[forwardSignal](ctx, f.signals, forwardExited{session: session, from: run, err: err})
	})
}

func (f *forwarder) onExit(ctx context.Context, exit forwardExited) {
	// Exit status 0 means another device's forward took over, or the session closed.
	if exit.err == nil {
		delete(f.states, exit.session)
		f.logger.Info("forward ended cleanly", "session_id", string(exit.session))
		return
	}
	if ctx.Err() != nil {
		return
	}
	if time.Since(exit.from.startedAt) >= HealthyResetAfter {
		exit.from.bo.Reset()
	}
	f.coolDown(ctx, exit.session, exit.from.bo, exit.err)
}

func (f *forwarder) coolDown(ctx context.Context, session rex.SessionID, bo *backoff.ExponentialBackOff, cause error) {
	delay := bo.NextBackOff()
	state := &coolingDown{bo: bo}
	state.timer = time.AfterFunc(delay, func() {
		send[forwardSignal](ctx, f.signals, cooldownElapsed{session: session, from: state})
	})
	f.states[session] = state
	f.logger.Warn("forward failed; scheduling retry",
		"session_id", string(session),
		"backoff_ms", delay.Milliseconds(),
		"err", cause,
	)
}

// closeOrphan outlives ctx: a kill usually follows cancellation, and the remote
// session cannot reach any agent until its dead tunnel is closed.
func (f *forwarder) closeOrphan(ctx context.Context, session rex.SessionID) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), orphanCleanupTimeout)
	defer cancel()
	forwards, err := f.starter.ListSSHAgentForwards(cleanupCtx, session)
	if err != nil {
		f.logger.Warn("failed to list ssh-agent forwards after kill",
			"session_id", string(session),
			"err", err,
		)
		return
	}
	for _, fwd := range forwards {
		if fwd.State == rex.ForwardStateActive {
			continue
		}
		if err := f.starter.CloseForward(cleanupCtx, session, fwd.BlockID); err != nil {
			f.logger.Warn("failed to close dead ssh-agent forward after kill",
				"session_id", string(session),
				"block_id", string(fwd.BlockID),
				"state", string(fwd.State),
				"err", err,
			)
		}
	}
}
