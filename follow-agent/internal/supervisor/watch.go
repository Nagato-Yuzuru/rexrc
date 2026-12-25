package supervisor

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// PolicyWatchFunc watches paths until ctx ends, calling onChange whenever any
// listed policy file (or its directory / symlink target) changes on disk.
type PolicyWatchFunc func(ctx context.Context, paths []fspath.Path, logger *slog.Logger, onChange func()) error

// policySource watches policy files and SIGHUP reload signals, coalesces bursts
// of file edits behind a settle timer, and emits each newly loaded Policy.
type policySource struct {
	sources       []policy.Source
	device        rex.Device
	reloadSignals <-chan os.Signal
	watchPolicy   PolicyWatchFunc
	logger        *slog.Logger

	polFP       policy.Fingerprint
	lastLoadErr string
	policyCh    chan struct{} // capacity 1: coalesces bursts of file watcher notifications
	changesCh   chan policy.Policy
	wg          sync.WaitGroup
}

func newPolicySource(
	sources []policy.Source,
	device rex.Device,
	reloadSignals <-chan os.Signal,
	watchPolicy PolicyWatchFunc,
	initialFP policy.Fingerprint,
	logger *slog.Logger,
) *policySource {
	return &policySource{
		sources:       sources,
		device:        device,
		reloadSignals: reloadSignals,
		watchPolicy:   watchPolicy,
		logger:        logger,
		polFP:         initialFP,
		policyCh:      make(chan struct{}, 1),
		changesCh:     make(chan policy.Policy),
	}
}

func (p *policySource) start(ctx context.Context) {
	paths := make([]fspath.Path, 0, len(p.sources))
	for _, src := range p.sources {
		if !src.Path.IsZero() {
			paths = append(paths, src.Path)
		}
	}
	if len(paths) > 0 {
		p.wg.Go(func() {
			_ = p.watchPolicy(ctx, paths, p.logger, p.notifyEvent) //nolint:errcheck // watcher logs any init failure and SIGHUP stays active
		})
	}
	p.wg.Go(func() {
		p.run(ctx)
	})
}

func (p *policySource) changes() <-chan policy.Policy {
	return p.changesCh
}

func (p *policySource) wait() {
	p.wg.Wait()
}

func (p *policySource) notifyEvent() {
	select {
	case p.policyCh <- struct{}{}:
	default:
	}
}

func (p *policySource) run(ctx context.Context) {
	settle := time.NewTimer(policySettleDelay)
	settle.Stop()
	defer settle.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.reloadSignals:
			settle.Stop()
			p.logger.Info("received reload signal; reloading policy")
			p.reload(ctx, false)
		case <-p.policyCh:
			settle.Reset(policySettleDelay)
		case <-settle.C:
			if p.filesChanged() {
				p.reload(ctx, true)
			}
		}
	}
}

func (p *policySource) filesChanged() bool {
	fp, err := policy.Stat(p.sources)
	if err != nil {
		p.logLoadError("failed to stat policy files; keeping current policy", err, true)
		return false
	}
	return !fp.Equal(p.polFP)
}

func (p *policySource) reload(ctx context.Context, dedupErr bool) {
	pol, fp, err := policy.Load(p.sources, p.device)
	if err != nil {
		p.logLoadError("failed to reload policy; keeping current policy", err, dedupErr)
		return
	}
	p.lastLoadErr = ""
	p.polFP = fp
	select {
	case p.changesCh <- pol:
	case <-ctx.Done():
	}
}

// logLoadError suppresses repeated identical errors from file events, while always
// reporting direct SIGHUP failures.
func (p *policySource) logLoadError(msg string, err error, dedup bool) {
	if dedup && err.Error() == p.lastLoadErr {
		return
	}
	p.lastLoadErr = err.Error()
	p.logger.Error(msg, "err", err) //nolint:sloglint // callers pass static literals
}

type policyWatchPlan struct {
	dirs  map[fspath.Path]struct{}
	files map[fspath.Path]struct{}
}

func watchPolicyFiles(ctx context.Context, paths []fspath.Path, logger *slog.Logger, onChange func()) error {
	targets := normalizeWatchTargets(paths)
	if len(targets) == 0 {
		return nil
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		logger.Warn("failed to initialize filesystem policy watcher; SIGHUP reload remains active", "err", err)
		return err
	}
	defer func() {
		_ = watcher.Close() //nolint:errcheck // closing fsnotify handle during shutdown
	}()

	plan := buildWatchPlan(targets)
	warned := make(map[fspath.Path]struct{})
	activeDirs := applyWatchPlan(watcher, nil, plan.dirs, warned, logger)
	// Close the startup gap between initial policy.Load and watcher registration.
	onChange()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			logger.Warn("policy file watcher reported error", "err", err)
		case ev, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			matchedFile, needsResync := planMatchesEvent(plan, ev)
			if needsResync {
				plan = buildWatchPlan(targets)
				activeDirs = applyWatchPlan(watcher, activeDirs, plan.dirs, warned, logger)
			}
			if matchedFile {
				onChange()
			}
		}
	}
}

func normalizeWatchTargets(paths []fspath.Path) []fspath.Path {
	out := make([]fspath.Path, 0, len(paths))
	for _, p := range paths {
		if p.IsZero() {
			continue
		}
		if abs, err := p.ToAbs(); err == nil {
			out = append(out, abs)
		} else {
			out = append(out, p)
		}
	}
	return out
}

func buildWatchPlan(targets []fspath.Path) policyWatchPlan {
	plan := policyWatchPlan{
		dirs:  make(map[fspath.Path]struct{}),
		files: make(map[fspath.Path]struct{}),
	}
	for _, target := range targets {
		planOneTarget(target, &plan)
	}
	return plan
}

func planOneTarget(target fspath.Path, plan *policyWatchPlan) {
	registerTargetFile(plan, target.Dir(), target.Base())
	if linfo, lerr := os.Lstat(target.String()); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		if realTarget, rerr := target.EvalSymlinks(); rerr == nil {
			registerTargetFile(plan, realTarget.Dir(), realTarget.Base())
		}
	}
}

func registerTargetFile(plan *policyWatchPlan, dir fspath.Path, base string) {
	plan.dirs[dir] = struct{}{}
	plan.files[dir.Join(base)] = struct{}{}
	if realDir, err := dir.EvalSymlinks(); err == nil {
		plan.files[realDir.Join(base)] = struct{}{}
	}
}

func applyWatchPlan(
	watcher *fsnotify.Watcher,
	prev, next, warned map[fspath.Path]struct{},
	logger *slog.Logger,
) map[fspath.Path]struct{} {
	active := make(map[fspath.Path]struct{}, len(next))
	for dir := range prev {
		if _, keep := next[dir]; !keep {
			_ = watcher.Remove(dir.String()) //nolint:errcheck // directory may already have been deleted from disk
		}
	}
	for dir := range next {
		if _, already := prev[dir]; already {
			active[dir] = struct{}{}
			continue
		}
		if err := watcher.Add(dir.String()); err != nil {
			if _, seen := warned[dir]; !seen {
				logger.Warn("failed to watch policy directory", "dir", dir, "err", err)
				warned[dir] = struct{}{}
			}
			continue
		}
		delete(warned, dir)
		active[dir] = struct{}{}
	}
	return active
}

func planMatchesEvent(plan policyWatchPlan, ev fsnotify.Event) (bool, bool) {
	evPath, ok := fspath.Parse(ev.Name)
	if !ok {
		return false, false
	}
	if _, isDir := plan.dirs[evPath]; isDir && ev.Has(fsnotify.Remove|fsnotify.Rename) {
		return true, false
	}
	if _, isTarget := plan.files[evPath]; !isTarget {
		return false, false
	}
	resync := ev.Has(fsnotify.Create | fsnotify.Remove | fsnotify.Rename)
	return true, resync
}
