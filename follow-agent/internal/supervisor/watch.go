package supervisor

import (
	"context"
	"log/slog"
	"os"

	"github.com/fsnotify/fsnotify"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
)

// ConfigWatchFunc watches paths until ctx ends, calling onChange whenever any
// listed config file (or its directory / symlink target) changes on disk.
type ConfigWatchFunc func(ctx context.Context, paths []fspath.Path, logger *slog.Logger, onChange func()) error

func (s *supervisor) watchConfig(ctx context.Context) {
	paths := make([]fspath.Path, 0, len(s.cfg.Sources))
	for _, src := range s.cfg.Sources {
		paths = append(paths, src.Path)
	}
	notify := func() {
		select {
		case s.fileEvents <- struct{}{}:
		default:
		}
	}
	_ = s.env.WatchConfig(ctx, paths, s.logger, notify) //nolint:errcheck // watcher logs any init failure and SIGHUP stays active
}

type configWatchPlan struct {
	dirs  map[fspath.Path]struct{}
	files map[fspath.Path]struct{}
}

func watchConfigFiles(ctx context.Context, paths []fspath.Path, logger *slog.Logger, onChange func()) error {
	targets := normalizeWatchTargets(paths)
	if len(targets) == 0 {
		return nil
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		logger.Warn("failed to initialize filesystem config watcher; SIGHUP reload remains active", "err", err)
		return err
	}
	defer func() {
		_ = watcher.Close() //nolint:errcheck // closing fsnotify handle during shutdown
	}()

	plan := buildWatchPlan(targets)
	warned := make(map[fspath.Path]struct{})
	activeDirs := applyWatchPlan(watcher, nil, plan.dirs, warned, logger)
	// Close the startup gap between the initial load and watcher registration.
	onChange()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			logger.Warn("config file watcher reported error", "err", err)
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

func buildWatchPlan(targets []fspath.Path) configWatchPlan {
	plan := configWatchPlan{
		dirs:  make(map[fspath.Path]struct{}),
		files: make(map[fspath.Path]struct{}),
	}
	for _, target := range targets {
		planOneTarget(target, &plan)
	}
	return plan
}

func planOneTarget(target fspath.Path, plan *configWatchPlan) {
	registerTargetFile(plan, target.Dir(), target.Base())
	if linfo, lerr := os.Lstat(target.String()); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		if realTarget, rerr := target.EvalSymlinks(); rerr == nil {
			registerTargetFile(plan, realTarget.Dir(), realTarget.Base())
		}
	}
}

func registerTargetFile(plan *configWatchPlan, dir fspath.Path, base string) {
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
				logger.Warn("failed to watch config directory", "dir", dir, "err", err)
				warned[dir] = struct{}{}
			}
			continue
		}
		delete(warned, dir)
		active[dir] = struct{}{}
	}
	return active
}

func planMatchesEvent(plan configWatchPlan, ev fsnotify.Event) (bool, bool) {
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
