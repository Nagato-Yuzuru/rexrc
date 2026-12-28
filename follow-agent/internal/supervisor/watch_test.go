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
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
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

func (s *logSink) findHostRecords(label string) []logRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []logRecord
	for _, rec := range s.records {
		if rec.attrs["label"] == label || rec.attrs["host"] == label {
			out = append(out, rec)
		}
	}
	return out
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

func TestRealFSNotifyReloadsDirectEditsAtomicRenamesAndSymlinks(t *testing.T) {
	t.Parallel()

	root := fspath.MustParse(t.TempDir())
	configDir := root.Join("rex")
	if err := os.MkdirAll(configDir.String(), 0o755); err != nil {
		t.Fatalf("mkdir configDir: %v", err)
	}
	sharedPath := configDir.Join("follow-agent.toml")
	localPath := configDir.Join("follow-agent.local.toml")

	dotfilesDir := root.Join("dotfiles")
	if err := os.MkdirAll(dotfilesDir.String(), 0o755); err != nil {
		t.Fatalf("mkdir dotfiles: %v", err)
	}
	realDotfile := dotfilesDir.Join("policy.toml")
	if err := os.WriteFile(realDotfile.String(), []byte("[[allow]]\nendpoint = \"*.ts.net\"\n"), 0o600); err != nil {
		t.Fatalf("writing dotfile: %v", err)
	}
	if err := os.Symlink(realDotfile.String(), sharedPath.String()); err != nil {
		t.Fatalf("symlink sharedPath: %v", err)
	}

	local := newFakeLocal("host-self", "self.ts.net")
	box := newFakeRemote("host-box", "yuzuru", "Laptop")
	local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- supervisor.Run(ctx, supervisor.Env{
			Local: local,
			NewClient: func(ep rex.Host) (supervisor.HostClient, error) {
				if ep == "https://box.ts.net:443" {
					return box, nil
				}
				return nil, errors.New("unknown endpoint " + string(ep))
			},
		}, supervisor.Config{
			Device:      "Laptop",
			AgentSocket: fspath.MustParse("/tmp/1p.sock"),
			PolicySources: []policy.Source{
				{Path: sharedPath, Optional: true},
				{Path: localPath, Optional: true},
			},
			Logger: slog.New(slog.DiscardHandler),
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("supervisor.Run: %v", err)
		}
	})

	waitForForwardState(t, box, true, "initial symlinked policy")

	// 1. Direct write to a regular policy file stops forwarding.
	if err := os.WriteFile(localPath.String(), []byte("[[deny]]\nendpoint = \"box.ts.net\"\n"), 0o600); err != nil {
		t.Fatalf("direct write localPath: %v", err)
	}
	waitForForwardState(t, box, false, "direct write adding deny")

	// 2. Direct in-place edit clearing deny resumes forwarding.
	if err := os.WriteFile(localPath.String(), []byte("# cleared local deny\n"), 0o600); err != nil {
		t.Fatalf("direct edit localPath: %v", err)
	}
	waitForForwardState(t, box, true, "direct edit clearing deny")

	// 3. Replacing policy file via atomic rename stops forwarding.
	atomicWriteFile(t, localPath, "[[deny]]\nendpoint = \"box.ts.net\"\n")
	waitForForwardState(t, box, false, "first atomic rename adding deny")

	// 4. Second atomic rename replacing the inode again proves directory watch stays live.
	atomicWriteFile(t, localPath, "# cleared local deny\n")
	waitForForwardState(t, box, true, "second atomic rename clearing deny")

	// 5. Editing the symlink's target file directly triggers live reload.
	if err := os.WriteFile(realDotfile.String(), []byte("# no allow rules\n"), 0o600); err != nil {
		t.Fatalf("updating symlink target: %v", err)
	}
	waitForForwardState(t, box, false, "editing symlink target in dotfilesDir")

	// 6. Replacing the symlink's target file via atomic rename restores forwarding.
	atomicWriteFile(t, realDotfile, "[[allow]]\nendpoint = \"*.ts.net\"\n")
	waitForForwardState(t, box, true, "replacing symlink target via atomic rename")
}

func TestRealFSNotifyMissingPolicyDirLogsWarnOnce(t *testing.T) {
	t.Parallel()

	root := fspath.MustParse(t.TempDir())
	presentDir := root.Join("present")
	if err := os.MkdirAll(presentDir.String(), 0o755); err != nil {
		t.Fatalf("mkdir presentDir: %v", err)
	}
	presentPath := presentDir.Join("follow-agent.toml")
	if err := os.WriteFile(presentPath.String(), []byte("[[allow]]\nendpoint = \"*.ts.net\"\n"), 0o600); err != nil {
		t.Fatalf("writing presentPath: %v", err)
	}

	missingDir := root.Join("missing")
	missingPath := missingDir.Join("follow-agent.toml")
	missingLocalPath := missingDir.Join("follow-agent.local.toml")

	local := newFakeLocal("host-self", "self.ts.net")
	box := newFakeRemote("host-box", "yuzuru", "Laptop")
	local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})

	sink := &logSink{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- supervisor.Run(ctx, supervisor.Env{
			Local: local,
			NewClient: func(ep rex.Host) (supervisor.HostClient, error) {
				if ep == "https://box.ts.net:443" {
					return box, nil
				}
				return nil, errors.New("unknown endpoint " + string(ep))
			},
		}, supervisor.Config{
			Device:      "Laptop",
			AgentSocket: fspath.MustParse("/tmp/1p.sock"),
			PolicySources: []policy.Source{
				{Path: presentPath, Optional: true},
				{Path: missingPath, Optional: true},
				{Path: missingLocalPath, Optional: true},
			},
			Logger: slog.New(sink.handler()),
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("supervisor.Run: %v", err)
		}
	})

	waitForForwardState(t, box, true, "present policy active")
	waitForLogCount(t, sink, slog.LevelWarn, "failed to watch policy directory", missingDir.String(), 1)

	// Triggering a resync event on another watched file must not re-warn for missingDir.
	atomicWriteFile(t, presentPath, "[[deny]]\nendpoint = \"box.ts.net\"\n")
	waitForForwardState(t, box, false, "present policy atomic rename")

	if got := sink.count(slog.LevelWarn, "failed to watch policy directory", missingDir.String()); got != 1 {
		t.Fatalf("missing policy dir warning count = %d, want 1", got)
	}
}
