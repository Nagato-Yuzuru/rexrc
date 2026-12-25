package supervisor

import (
	"context"
	"log/slog"
	"os"

	"github.com/fsnotify/fsnotify"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
)

// PolicyWatchFunc watches paths until ctx ends, calling onChange whenever any
// listed policy file (or its directory / symlink target) changes on disk.
type PolicyWatchFunc func(ctx context.Context, paths []fspath.Path, logger *slog.Logger, onChange func()) error

type policyWatchPlan struct {
	dirs     map[fspath.Path]struct{}
	files    map[fspath.Path]struct{}
	stepDirs map[fspath.Path]struct{}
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
	activeDirs, _ := applyWatchPlan(watcher, nil, plan.dirs, logger)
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
			var addedDir bool
			if needsResync {
				plan = buildWatchPlan(targets)
				activeDirs, addedDir = applyWatchPlan(watcher, activeDirs, plan.dirs, logger)
			}
			if matchedFile || addedDir {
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
		dirs:     make(map[fspath.Path]struct{}),
		files:    make(map[fspath.Path]struct{}),
		stepDirs: make(map[fspath.Path]struct{}),
	}
	for _, target := range targets {
		planOneTarget(target, &plan)
	}
	return plan
}

func planOneTarget(target fspath.Path, plan *policyWatchPlan) {
	dir := target.Dir()
	base := target.Base()

	if info, err := os.Stat(dir.String()); err == nil && info.IsDir() {
		registerTargetFile(plan, dir, base)
		if linfo, lerr := os.Lstat(target.String()); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			if realTarget, rerr := target.EvalSymlinks(); rerr == nil {
				registerTargetFile(plan, realTarget.Dir(), realTarget.Base())
			}
		}
		return
	}

	ancestor, nextChild := nearestExistingAncestor(dir)
	if !ancestor.IsZero() {
		plan.dirs[ancestor] = struct{}{}
		if !nextChild.IsZero() {
			recordStepPath(plan, nextChild)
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

func recordStepPath(plan *policyWatchPlan, stepPath fspath.Path) {
	plan.stepDirs[stepPath] = struct{}{}
	if realParent, err := stepPath.Dir().EvalSymlinks(); err == nil {
		plan.stepDirs[realParent.Join(stepPath.Base())] = struct{}{}
	}
}

func nearestExistingAncestor(missingDir fspath.Path) (fspath.Path, fspath.Path) {
	child := missingDir
	for {
		parent := child.Dir()
		if parent == child || parent.IsZero() {
			return fspath.Path{}, fspath.Path{}
		}
		if info, err := os.Stat(parent.String()); err == nil && info.IsDir() {
			return parent, child
		}
		child = parent
	}
}

func applyWatchPlan(
	watcher *fsnotify.Watcher,
	prev, next map[fspath.Path]struct{},
	logger *slog.Logger,
) (map[fspath.Path]struct{}, bool) {
	active := make(map[fspath.Path]struct{}, len(next))
	for dir := range prev {
		if _, keep := next[dir]; !keep {
			_ = watcher.Remove(dir.String()) //nolint:errcheck // directory may already have been deleted from disk
		}
	}
	var added bool
	for dir := range next {
		if _, already := prev[dir]; already {
			active[dir] = struct{}{}
			continue
		}
		if err := watcher.Add(dir.String()); err != nil {
			logger.Debug("failed to watch policy directory", "dir", dir, "err", err)
			continue
		}
		active[dir] = struct{}{}
		added = true
	}
	return active, added
}

func planMatchesEvent(plan policyWatchPlan, ev fsnotify.Event) (bool, bool) {
	evPath, ok := fspath.Parse(ev.Name)
	if !ok {
		return false, false
	}
	if _, isStep := plan.stepDirs[evPath]; isStep {
		return false, true
	}
	if _, isDir := plan.dirs[evPath]; isDir && ev.Has(fsnotify.Remove|fsnotify.Rename) {
		return true, true
	}
	if _, isTarget := plan.files[evPath]; !isTarget {
		return false, false
	}
	resync := ev.Has(fsnotify.Create | fsnotify.Remove | fsnotify.Rename)
	return true, resync
}
