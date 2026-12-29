// Package supervisor keeps one follow.Host worker running for each remote Rex
// server listed in the config files.
package supervisor

import (
	"context"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v5"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/hosts"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

const (
	probeTimeout        = 5 * time.Second
	maxConcurrentProbes = 8
	configSettleDelay   = 150 * time.Millisecond // coalesces non-atomic truncate+write saves after a file event
	configCheckInterval = 30 * time.Second       // bounds how long an edit that no file event reported goes unnoticed
	restartResetAfter   = time.Minute            // how long a worker must run before its address is retried quickly again
)

// StatusClient reads a Rex server's identity.
type StatusClient interface {
	ServerStatus(ctx context.Context) (rex.ServerStatus, error)
}

// HostClient follows one remote server and reads its identity.
type HostClient interface {
	follow.Client
	StatusClient
}

// Env supplies external capabilities to Run.
type Env struct {
	Local       StatusClient // this Mac's own server
	NewClient   func(address rex.Host) (HostClient, error)
	SocketStat  func(path fspath.Path) bool // nil defaults to os.Stat(path) == nil
	WatchConfig ConfigWatchFunc             // nil defaults to fsnotify directory watching
}

// Config configures the outer host supervisor.
type Config struct {
	Device        rex.Device
	AgentSocket   fspath.Path
	Sources       []hosts.Source
	ReloadSignals <-chan os.Signal
	Logger        *slog.Logger
}

// Run follows the hosts listed in cfg.Sources, and applies edits to those files,
// until ctx is cancelled. It returns hosts.ErrInvalidConfig if the files are
// invalid at startup. Later on, an invalid file keeps the current list.
func Run(ctx context.Context, env Env, cfg Config) error {
	files := &configFiles{sources: cfg.Sources, seen: hosts.Stat(cfg.Sources)}
	listed, err := hosts.Load(cfg.Sources)
	if err != nil {
		return err
	}

	if env.SocketStat == nil {
		env.SocketStat = func(p fspath.Path) bool {
			_, statErr := os.Stat(p.String())
			return statErr == nil
		}
	}
	if env.WatchConfig == nil {
		env.WatchConfig = watchConfigFiles
	}

	s := &supervisor{
		env:        env,
		cfg:        cfg,
		logger:     cfg.Logger.With("device", string(cfg.Device)),
		files:      files,
		fileEvents: make(chan struct{}, 1),
		localID:    make(chan rex.HostID),
		probed:     make(chan probeResult),
		ended:      make(chan workerEnd),
		probeSlots: make(chan struct{}, maxConcurrentProbes),
		hosts:      make(map[rex.Host]*hostEntry),
		owners:     make(map[rex.HostID]*worker),
	}
	s.setListed(listed)
	s.run(ctx)
	return nil
}

type hostState int

const (
	stateProbing   hostState = iota
	stateWaiting             // another address of the same server is followed
	stateFollowing           // entry.worker follows it
	stateSkipped             // it leads to this machine
)

// hostEntry is what the event loop knows about one listed address.
type hostEntry struct {
	state        hostState
	cancel       context.CancelFunc // stops the entry's probe or worker
	probe        probeID            // the only probe whose results count
	worker       *worker            // set in stateFollowing
	waitsFor     rex.HostID         // set in stateWaiting
	restartDelay *backoff.ExponentialBackOff
	notedSkip    skipReason // last logged reason for not following it
}

// supervisor compares the listed addresses with what is running, and fixes the
// difference. Only the goroutine in run touches the fields below the channels.
// Probes and workers do the network calls, and report back over the channels.
type supervisor struct {
	env    Env
	cfg    Config
	logger *slog.Logger
	wg     sync.WaitGroup

	fileEvents chan struct{} // capacity 1: coalesces bursts of file watcher notifications
	localID    chan rex.HostID
	probed     chan probeResult
	ended      chan workerEnd
	probeSlots chan struct{}

	files       *configFiles
	listed      []rex.Host
	localHostID rex.HostID // "" until read; without it, this machine could be taken for a remote host
	lastProbe   probeID
	hosts       map[rex.Host]*hostEntry
	owners      map[rex.HostID]*worker // holds a server until its worker has returned
}

func (s *supervisor) run(ctx context.Context) {
	ctx, stopAll := context.WithCancel(ctx)
	defer s.wg.Wait()
	defer stopAll()

	s.wg.Go(func() { s.readLocalID(ctx) })
	s.wg.Go(func() { s.watchConfig(ctx) })

	settle := time.NewTimer(configSettleDelay)
	settle.Stop()
	defer settle.Stop()
	settling := false   // settle is running
	unreported := false // only the periodic check found the edit that settle waits for
	check := time.NewTicker(configCheckInterval)
	defer check.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.fileEvents:
			settle.Reset(configSettleDelay)
			settling, unreported = true, false
		case <-check.C:
			// The edit may still be in progress, so let it settle too.
			if !settling && s.files.changed() {
				settle.Reset(configSettleDelay)
				settling, unreported = true, true
			}
		case <-settle.C:
			settling = false
			s.applyEdit(unreported)
		case <-s.cfg.ReloadSignals:
			settle.Stop()
			settling = false
			s.logger.Info("received reload signal; reloading config")
			s.loadConfig(true)
		case id := <-s.localID:
			s.localHostID = id
		case r := <-s.probed:
			s.onProbed(ctx, r)
		case end := <-s.ended:
			s.onEnded(ctx, end)
		}
		s.reconcile(ctx)
	}
}

// reconcile stops what is no longer listed and starts what is missing. It never
// waits for the network, and does nothing when there is no difference.
func (s *supervisor) reconcile(ctx context.Context) {
	for address, entry := range s.hosts {
		if !slices.Contains(s.listed, address) {
			entry.cancel()
			delete(s.hosts, address)
			s.logger.Info("dropped host", "host", string(address), "reason", "removed_from_config")
		}
	}
	if s.localHostID == "" {
		return
	}
	for _, address := range s.listed {
		entry, ok := s.hosts[address]
		if !ok {
			entry = &hostEntry{restartDelay: follow.NewBackoff()}
			s.hosts[address] = entry
			s.startProbe(ctx, address, entry, 0)
			continue
		}
		if entry.state == stateWaiting && s.owners[entry.waitsFor] == nil {
			s.startProbe(ctx, address, entry, 0)
		}
	}
}

// applyEdit loads the config files if they changed since the last load.
func (s *supervisor) applyEdit(unreported bool) {
	if !s.files.changed() {
		return
	}
	if unreported {
		s.logger.Warn("found a config edit that no file event reported")
	}
	s.loadConfig(false)
}

// loadConfig applies the config files, or keeps the current list if they are
// invalid. Unless always is set, it logs a repeated error only once.
func (s *supervisor) loadConfig(always bool) {
	listed, err := s.files.load()
	if err != nil {
		if always || err.Error() != s.files.lastErr {
			s.logger.Warn("failed to load config; keeping the current hosts", "err", err)
		}
		s.files.lastErr = err.Error()
		return
	}
	s.files.lastErr = ""
	s.logger.Info("reloaded config")
	if !slices.Equal(listed, s.listed) {
		s.setListed(listed)
	}
}

func (s *supervisor) setListed(listed []rex.Host) {
	s.listed = listed
	if len(listed) == 0 {
		s.logger.Warn("config lists no hosts; nothing is followed")
	}
	// An address that is not followed may lead elsewhere by now, so probe it again.
	for address, entry := range s.hosts {
		if entry.state == stateSkipped || entry.state == stateWaiting {
			delete(s.hosts, address)
		}
	}
}

func (s *supervisor) onProbed(ctx context.Context, r probeResult) {
	entry, ok := s.hosts[r.address]
	if !ok || entry.probe != r.from {
		return // the address was removed, or is probed again
	}
	if r.client == nil {
		s.noteSkip(ctx, r.address, entry, r.skip, r.err) // the probe keeps trying
		return
	}
	entry.cancel()
	entry.probe = 0
	switch {
	case r.hostID == s.localHostID:
		entry.state = stateSkipped
		s.noteSkip(ctx, r.address, entry, skipThisMachine, nil)
	case s.owners[r.hostID] != nil:
		entry.state = stateWaiting
		entry.waitsFor = r.hostID
		s.noteSkip(ctx, r.address, entry, skipAlreadyFollowed, nil)
	default:
		entry.state = stateFollowing
		entry.notedSkip = skipNone
		entry.worker = s.startWorker(ctx, r)
		entry.cancel = entry.worker.cancel
	}
}

// onEnded is the only place that frees a server, so an old and a new worker
// never compete for one.
func (s *supervisor) onEnded(ctx context.Context, end workerEnd) {
	delete(s.owners, end.from.hostID)
	entry, ok := s.hosts[end.from.address]
	if !ok || entry.worker != end.from {
		return // the address was removed
	}
	entry.worker = nil
	if end.ranFor >= restartResetAfter {
		entry.restartDelay.Reset()
	}
	delay := entry.restartDelay.NextBackOff()
	s.logger.Warn("lost host; probing it again",
		"host", string(end.from.address),
		"backoff_ms", delay.Milliseconds(),
		"err", end.cause,
	)
	s.startProbe(ctx, end.from.address, entry, delay)
}

func (s *supervisor) noteSkip(ctx context.Context, address rex.Host, entry *hostEntry, skip skipReason, err error) {
	if entry.notedSkip == skip {
		return
	}
	entry.notedSkip = skip
	attrs := []any{"host", string(address), "reason", skip.String()}
	if err != nil {
		attrs = append(attrs, "err", err)
	}
	level := slog.LevelInfo
	if skip == skipUnreachable || skip == skipMissingHostID {
		level = slog.LevelWarn
	}
	s.logger.Log(ctx, level, "not following host", attrs...)
}

// readLocalID reports this machine's host_id once its Rex server answers.
func (s *supervisor) readLocalID(ctx context.Context) {
	bo := follow.NewBackoff()
	var lastErr string
	for {
		id, err := readHostID(ctx, s.env.Local)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			if lastErr != "" {
				s.logger.Info("reached the local rex server")
			}
			send(ctx, s.localID, id)
			return
		}
		if err.Error() != lastErr {
			lastErr = err.Error()
			s.logger.Warn("cannot reach the local rex server; no host is followed until it answers", "err", err)
		}
		if !sleep(ctx, bo.NextBackOff()) {
			return
		}
	}
}

// configFiles tracks which version of the config files was last loaded, whether
// or not they were valid.
type configFiles struct {
	sources []hosts.Source
	seen    hosts.Fingerprint
	lastErr string
}

func (f *configFiles) changed() bool {
	return !hosts.Stat(f.sources).Equal(f.seen)
}

// load takes the fingerprint first, so an edit during the read still counts as a change.
func (f *configFiles) load() ([]rex.Host, error) {
	f.seen = hosts.Stat(f.sources)
	return hosts.Load(f.sources)
}

// send delivers msg to the event loop, giving up once ctx ends.
func send[T any](ctx context.Context, ch chan<- T, msg T) {
	select {
	case ch <- msg:
	case <-ctx.Done():
	}
}

// sleep reports whether d passed before ctx ended.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}
