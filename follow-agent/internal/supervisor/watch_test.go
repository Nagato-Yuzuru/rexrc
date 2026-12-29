package supervisor_test

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/hosts"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/supervisor"
)

func waitForForwardState(t *testing.T, r *fakeRemote, want bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if r.isForwarding("s1") == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s (forwarding=%v, want %v)", desc, r.isForwarding("s1"), want)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func atomicWriteFile(t *testing.T, targetPath fspath.Path, content string) {
	t.Helper()
	tmpPath := targetPath.String() + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(content), 0o600); err != nil {
		t.Fatalf("writing temp file %s: %v", tmpPath, err)
	}
	if err := os.Rename(tmpPath, targetPath.String()); err != nil {
		t.Fatalf("renaming %s -> %s: %v", tmpPath, targetPath, err)
	}
}

type logRecord struct {
	level   slog.Level
	message string
	attrs   map[string]string
}

type logSink struct {
	mu       sync.Mutex
	minLevel slog.Level
	records  []logRecord
}

type recordingHandler struct {
	sink  *logSink
	attrs map[string]string
}

func (s *logSink) handler() slog.Handler {
	return &recordingHandler{sink: s}
}

func (h *recordingHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.sink.minLevel
}

func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]string, len(h.attrs)+r.NumAttrs())
	maps.Copy(attrs, h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Resolve().String()
		return true
	})

	h.sink.mu.Lock()
	h.sink.records = append(h.sink.records, logRecord{
		level:   r.Level,
		message: r.Message,
		attrs:   attrs,
	})
	h.sink.mu.Unlock()
	return nil
}

func (h *recordingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make(map[string]string, len(h.attrs)+len(attrs))
	maps.Copy(next, h.attrs)
	for _, a := range attrs {
		next[a.Key] = a.Value.Resolve().String()
	}
	return &recordingHandler{sink: h.sink, attrs: next}
}

func (h *recordingHandler) WithGroup(_ string) slog.Handler { return h }

func (s *logSink) countAttr(level slog.Level, message, key, val string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	for _, rec := range s.records {
		if rec.level == level && rec.message == message && (key == "" || rec.attrs[key] == val) {
			n++
		}
	}
	return n
}

func (s *logSink) count(level slog.Level, message, dir string) int {
	return s.countAttr(level, message, "dir", dir)
}

func waitForLogCount(t *testing.T, s *logSink, level slog.Level, message, dir string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := s.count(level, message, dir); got >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d log(s) (%s %q dir=%s), got %d", want, level, message, dir, s.count(level, message, dir))
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func startWithRealWatcher(t *testing.T, box *fakeRemote, logger *slog.Logger, sources ...hosts.Source) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- supervisor.Run(ctx, supervisor.Env{
			Local: newFakeRemote("host-self"),
			NewClient: func(address rex.Host) (supervisor.HostClient, error) {
				if address == "ssh://box" {
					return box, nil
				}
				return nil, errors.New("unknown address " + string(address))
			},
		}, supervisor.Config{
			Device:      "Laptop",
			AgentSocket: fspath.MustParse("/tmp/1p.sock"),
			Sources:     sources,
			Logger:      logger,
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("supervisor.Run: %v", err)
		}
	})
}

func mkdir(t *testing.T, dir fspath.Path) {
	t.Helper()
	if err := os.MkdirAll(dir.String(), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
}

func TestRealFSNotifyReloadsDirectEditsAtomicRenamesAndSymlinks(t *testing.T) {
	t.Parallel()

	const without = "hosts = []\n"
	with := hostsTOML("ssh://box")

	root := fspath.MustParse(t.TempDir())
	configDir, dotfiles := root.Join("rex"), root.Join("dotfiles")
	mkdir(t, configDir)
	mkdir(t, dotfiles)
	shared, local := configDir.Join("follow-agent.toml"), configDir.Join("follow-agent.local.toml")
	target := dotfiles.Join("hosts.toml")
	writeFile(t, target, with)
	if err := os.Symlink(target.String(), shared.String()); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	box := newFakeRemote("host-box")
	startWithRealWatcher(t, box, slog.New(slog.DiscardHandler),
		hosts.Source{Path: shared}, hosts.Source{Path: local, Optional: true})
	waitForForwardState(t, box, true, "initial symlinked config")

	writeFile(t, target, without)
	waitForForwardState(t, box, false, "editing the symlink's target")
	writeFile(t, local, with)
	waitForForwardState(t, box, true, "creating the local file")
	writeFile(t, local, without)
	waitForForwardState(t, box, false, "editing the local file in place")
	atomicWriteFile(t, local, with)
	waitForForwardState(t, box, true, "replacing the local file")
	atomicWriteFile(t, local, without)
	waitForForwardState(t, box, false, "replacing the local file again")
	atomicWriteFile(t, target, with)
	waitForForwardState(t, box, true, "replacing the symlink's target")
}

func TestRealFSNotifyMissingConfigDirLogsWarnOnce(t *testing.T) {
	t.Parallel()

	root := fspath.MustParse(t.TempDir())
	shared := root.Join("follow-agent.toml")
	writeFile(t, shared, hostsTOML("ssh://box"))
	missingDir := root.Join("missing")

	box := newFakeRemote("host-box")
	sink := &logSink{}
	startWithRealWatcher(t, box, slog.New(sink.handler()),
		hosts.Source{Path: shared}, hosts.Source{Path: missingDir.Join("hosts.toml"), Optional: true})
	waitForForwardState(t, box, true, "present config")
	const message = "failed to watch config directory"
	waitForLogCount(t, sink, slog.LevelWarn, message, missingDir.String(), 1)

	// Replacing the other file rebuilds the watch plan, which must not warn again.
	atomicWriteFile(t, shared, "hosts = []\n")
	waitForForwardState(t, box, false, "replaced config")
	if got := sink.count(slog.LevelWarn, message, missingDir.String()); got != 1 {
		t.Fatalf("missing config dir warnings = %d, want 1", got)
	}
}
