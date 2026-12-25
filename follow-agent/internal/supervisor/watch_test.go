package supervisor_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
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

func TestRealFSNotifyWatchesMissingDirsAtomicRenamesAndSymlinks(t *testing.T) {
	t.Parallel()

	root := fspath.MustParse(t.TempDir())
	nestedDir := root.Join("nested")
	configDir := nestedDir.Join("rex") // intentionally absent at startup
	sharedPath := configDir.Join("follow-agent.toml")
	localPath := configDir.Join("follow-agent.local.toml")

	dotfilesDir := root.Join("dotfiles")
	if err := os.MkdirAll(dotfilesDir.String(), 0o755); err != nil {
		t.Fatalf("mkdir dotfiles: %v", err)
	}
	realDotfile := dotfilesDir.Join("policy.toml")

	local := newFakeLocal("host-self", "self.ts.net")
	box := newFakeRemote("host-box", "yuzuru", "Laptop")
	local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- supervisor.Run(ctx, supervisor.Env{
			Local: local,
			NewClient: func(ep rex.Host) (supervisor.HostClient, error) {
				if ep == "box.ts.net" {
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

	// 1. Creating the missing nested config directory and symlinked shared policy starts forwarding.
	if err := os.WriteFile(realDotfile.String(), []byte("[[allow]]\nendpoint = \"*.ts.net\"\n"), 0o600); err != nil {
		t.Fatalf("writing dotfile: %v", err)
	}
	if err := os.MkdirAll(configDir.String(), 0o755); err != nil {
		t.Fatalf("mkdir configDir: %v", err)
	}
	if err := os.Symlink(realDotfile.String(), sharedPath.String()); err != nil {
		t.Fatalf("symlink sharedPath: %v", err)
	}
	waitForForwardState(t, box, true, "nested dir + symlink creation")

	// 2. Creating optional local override via atomic rename (1st rename) stops forwarding.
	atomicWriteFile(t, localPath, "[[deny]]\nendpoint = \"box.ts.net\"\n")
	waitForForwardState(t, box, false, "first atomic rename adding deny")

	// 3. Second atomic rename replacing the inode again proves directory watch stays live.
	atomicWriteFile(t, localPath, "# cleared local deny\n")
	waitForForwardState(t, box, true, "second atomic rename clearing deny")

	// 4. Editing the symlink's target file in dotfilesDir also triggers live reload.
	if err := os.WriteFile(realDotfile.String(), []byte("# no allow rules\n"), 0o600); err != nil {
		t.Fatalf("updating symlink target: %v", err)
	}
	waitForForwardState(t, box, false, "editing symlink target in dotfilesDir")

	// 5. Removing local override and restoring allow rule via atomic write on symlink target.
	if err := os.Remove(localPath.String()); err != nil {
		t.Fatalf("removing localPath: %v", err)
	}
	atomicWriteFile(t, realDotfile, "[[allow]]\nendpoint = \"*.ts.net\"\n")
	waitForForwardState(t, box, true, "restoring allow rule on symlink target")

	// 6. Deleting the entire config directory drops rules and climbs back to ancestor watch;
	// recreating the directory hierarchy step-by-step re-attaches and reloads without polling.
	if err := os.RemoveAll(nestedDir.String()); err != nil {
		t.Fatalf("removing nested tree: %v", err)
	}
	waitForForwardState(t, box, false, "deleting entire config directory tree")

	if err := os.Mkdir(nestedDir.String(), 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := os.Mkdir(configDir.String(), 0o755); err != nil {
		t.Fatalf("mkdir rex: %v", err)
	}
	atomicWriteFile(t, sharedPath, "[[allow]]\nendpoint = \"*.ts.net\"\n")
	waitForForwardState(t, box, true, "recreating nested directory tree step-by-step")
}
