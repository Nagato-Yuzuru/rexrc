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

const (
	orphanCleanupTimeout = 5 * time.Second
	exitRecheckDelay     = 500 * time.Millisecond
)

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
//	idle ──ensure──▶ starting ──started──▶ running
//	starting, running ──failed──▶ coolingDown ──elapsed or ensure──▶ starting
//	running ──exited 0──▶ rechecking ──active forward──▶ yielded ──block closed──▶ idle
//	rechecking ──no active forward──▶ starting
//	yielded ──device claimed focus──▶ rechecking
//	any state ──release──▶ idle
//
// States are pointers, so each one is distinct: a signal applies only while the
// state that raised it is still current.
//
//sumtype:decl
type forwardState interface {
	// leave stops whatever the state has in flight.
	leave()
}

type starting struct {
	cancel context.CancelFunc
	bo     *backoff.ExponentialBackOff
}

type running struct {
	origin    *starting
	cancel    context.CancelFunc
	startedAt time.Time
	bo        *backoff.ExponentialBackOff
}

type rechecking struct {
	cancel      context.CancelFunc
	bo          *backoff.ExponentialBackOff
	closed      map[rex.BlockID]struct{}
	prevYielded rex.BlockID
}

type yielded struct {
	blockID rex.BlockID
}

type coolingDown struct {
	timer *time.Timer
	bo    *backoff.ExponentialBackOff
}

func (s *starting) leave()    { s.cancel() }
func (r *running) leave()     { r.cancel() }
func (r *rechecking) leave()  { r.cancel() }
func (*yielded) leave()       {}
func (c *coolingDown) leave() { c.timer.Stop() }

// forwardSignal reports that an asynchronous forward operation completed.
//
//sumtype:decl
type forwardSignal interface{ isForwardSignal() }

type forwardStartFailed struct {
	session rex.SessionID
	from    *starting
	err     error
}

type forwardStarted struct {
	session   rex.SessionID
	from      *starting
	cancel    context.CancelFunc
	startedAt time.Time
}

type forwardExited struct {
	session rex.SessionID
	from    *starting
	err     error
}

type recheckFinished struct {
	session  rex.SessionID
	from     *rechecking
	forwards []rex.SSHAgentForward
	err      error
}

type cooldownElapsed struct {
	session rex.SessionID
	from    *coolingDown
}

func (forwardStartFailed) isForwardSignal() {}
func (forwardStarted) isForwardSignal()     {}
func (forwardExited) isForwardSignal()      {}
func (recheckFinished) isForwardSignal()    {}
func (cooldownElapsed) isForwardSignal()    {}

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
		signals:     make(chan forwardSignal, 64),
	}
}

// ensure starts a forward unless one is starting, running, rechecking, or yielded,
// cutting any failure cooldown short.
func (f *forwarder) ensure(ctx context.Context, session rex.SessionID) {
	switch state := f.states[session].(type) {
	case nil:
		f.start(ctx, session, NewBackoff())
	case *starting, *running, *rechecking, *yielded:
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

// onBlockClosed clears a yielded state when the active forward block it yielded to
// closes, and records closed blocks during an in-flight recheck to avoid yielding
// to a snapshot taken just before the block closed.
func (f *forwarder) onBlockClosed(session rex.SessionID, block rex.BlockID) {
	switch state := f.states[session].(type) {
	case nil, *starting, *running, *coolingDown:
	case *rechecking:
		state.closed[block] = struct{}{}
	case *yielded:
		if state.blockID == block {
			state.leave()
			delete(f.states, session)
		}
	}
}

// onDeviceClaimed re-verifies whether the yielded forward is still active when
// this device claims block focus, recovering if that forward died without emitting
// BlockClosed while preserving priority if a manual forward is still active.
func (f *forwarder) onDeviceClaimed(ctx context.Context, session rex.SessionID) {
	switch state := f.states[session].(type) {
	case nil, *starting, *running, *rechecking, *coolingDown:
	case *yielded:
		prev := state.blockID
		state.leave()
		f.startRecheck(ctx, session, 0, NewBackoff(), prev)
	}
}

func (f *forwarder) handle(ctx context.Context, signal forwardSignal) {
	switch s := signal.(type) {
	case forwardStartFailed:
		if f.states[s.session] == s.from && ctx.Err() == nil {
			f.coolDown(ctx, s.session, s.from.bo, s.err)
		}
	case forwardStarted:
		if f.states[s.session] == s.from {
			f.states[s.session] = &running{
				origin:    s.from,
				cancel:    s.cancel,
				startedAt: s.startedAt,
				bo:        s.from.bo,
			}
			f.logger.Info("forwarding ssh-agent", "session_id", string(s.session))
		}
	case forwardExited:
		if run, ok := f.states[s.session].(*running); ok && run.origin == s.from {
			f.onExit(ctx, s, run)
		}
	case recheckFinished:
		if f.states[s.session] == s.from && ctx.Err() == nil {
			f.onRecheck(ctx, s)
		}
	case cooldownElapsed:
		if f.states[s.session] == s.from && ctx.Err() == nil {
			f.start(ctx, s.session, s.from.bo)
		}
	}
}

// wait blocks until every forward and recheck goroutine has exited. Cancel the ctx given to ensure first.
func (f *forwarder) wait() {
	f.wg.Wait()
}

func (f *forwarder) start(ctx context.Context, session rex.SessionID, bo *backoff.ExponentialBackOff) {
	runCtx, cancel := context.WithCancel(ctx)
	st := &starting{cancel: cancel, bo: bo}
	f.states[session] = st

	f.wg.Go(func() {
		defer cancel()
		proc, err := f.starter.StartForward(runCtx, session, f.agentSocket)
		if err != nil {
			if runCtx.Err() == nil {
				send[forwardSignal](ctx, f.signals, forwardStartFailed{session: session, from: st, err: err})
			}
			return
		}
		startedAt := time.Now()
		if runCtx.Err() == nil {
			send[forwardSignal](ctx, f.signals, forwardStarted{
				session:   session,
				from:      st,
				cancel:    cancel,
				startedAt: startedAt,
			})
		}
		waitErr := proc.Wait()
		if errors.Is(waitErr, rex.ErrForwardKilled) {
			f.closeOrphan(ctx, session)
		}
		if runCtx.Err() == nil {
			send[forwardSignal](ctx, f.signals, forwardExited{session: session, from: st, err: waitErr})
		}
	})
}

func (f *forwarder) onExit(ctx context.Context, exit forwardExited, run *running) {
	if ctx.Err() != nil {
		return
	}
	// Exit status 0 means another forward took over on the server, or the session closed.
	// Delay before inspecting active forwards so a trailing BlockClosed for our own
	// replaced tunnel block does not immediately re-trigger ensure and kill a manual forward.
	if exit.err == nil {
		f.logger.Info("forward ended cleanly; checking active forwards", "session_id", string(exit.session))
		f.startRecheck(ctx, exit.session, exitRecheckDelay, NewBackoff(), "")
		return
	}
	if time.Since(run.startedAt) >= HealthyResetAfter {
		run.bo.Reset()
	}
	f.coolDown(ctx, exit.session, run.bo, exit.err)
}

func (f *forwarder) startRecheck(
	ctx context.Context,
	session rex.SessionID,
	delay time.Duration,
	bo *backoff.ExponentialBackOff,
	prevYielded rex.BlockID,
) {
	checkCtx, cancel := context.WithCancel(ctx)
	state := &rechecking{
		cancel:      cancel,
		bo:          bo,
		closed:      make(map[rex.BlockID]struct{}),
		prevYielded: prevYielded,
	}
	f.states[session] = state

	f.wg.Go(func() {
		defer cancel()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-checkCtx.Done():
				return
			}
		}
		forwards, err := f.starter.ListSSHAgentForwards(checkCtx, session)
		if checkCtx.Err() != nil {
			return
		}
		send[forwardSignal](ctx, f.signals, recheckFinished{
			session:  session,
			from:     state,
			forwards: forwards,
			err:      err,
		})
	})
}

func (f *forwarder) onRecheck(ctx context.Context, res recheckFinished) {
	if res.err != nil {
		delay := res.from.bo.NextBackOff()
		f.logger.Warn("failed to check active ssh-agent forwards; scheduling retry",
			"session_id", string(res.session),
			"backoff_ms", delay.Milliseconds(),
			"err", res.err,
		)
		f.startRecheck(ctx, res.session, delay, res.from.bo, res.from.prevYielded)
		return
	}
	for _, fwd := range res.forwards {
		if fwd.State != rex.ForwardStateActive {
			continue
		}
		if _, wasClosed := res.from.closed[fwd.BlockID]; wasClosed {
			continue
		}
		f.states[res.session] = &yielded{blockID: fwd.BlockID}
		if fwd.BlockID != res.from.prevYielded {
			f.logger.Info("yielding to active ssh-agent forward",
				"session_id", string(res.session),
				"block_id", string(fwd.BlockID),
			)
		}
		return
	}
	delete(f.states, res.session)
	f.start(ctx, res.session, NewBackoff())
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
