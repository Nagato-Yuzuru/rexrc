package hosts_test

import (
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/hosts"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

func writeConfig(t *testing.T, path fspath.Path, text string) {
	t.Helper()
	if err := os.WriteFile(path.String(), []byte(text), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func TestLoadMergesFilesAndFingerprintsChanges(t *testing.T) {
	t.Parallel()

	dir := fspath.MustParse(t.TempDir())
	shared := dir.Join("follow-agent.toml")
	local := dir.Join("follow-agent.local.toml")
	sources := []hosts.Source{{Path: shared}, {Path: local, Optional: true}}

	missing := hosts.Stat(sources)
	if _, err := hosts.Load(sources); !errors.Is(err, hosts.ErrInvalidConfig) {
		t.Fatalf("Load without the shared file: error = %v, want ErrInvalidConfig", err)
	}

	writeConfig(t, shared, `hosts = ["unix:///tmp/lab.sock", " box.ts.net "]`)
	sharedOnly := hosts.Stat(sources)
	if sharedOnly.Equal(missing) {
		t.Fatal("fingerprint did not change when the shared file appeared")
	}
	if !sharedOnly.Equal(hosts.Stat(sources)) {
		t.Fatal("fingerprint changed without an edit")
	}

	writeConfig(t, local, `hosts = ["box.ts.net", "ssh://build"]`)
	if sharedOnly.Equal(hosts.Stat(sources)) {
		t.Fatal("fingerprint did not change when the local file appeared")
	}
	got, err := hosts.Load(sources)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := []rex.Host{"unix:///tmp/lab.sock", "box.ts.net", "ssh://build"}; !slices.Equal(got, want) {
		t.Fatalf("Load = %v, want %v", got, want)
	}

	writeConfig(t, local, `hosts = [`)
	if got, err := hosts.Load(sources); !errors.Is(err, hosts.ErrInvalidConfig) || got != nil {
		t.Fatalf("Load with a broken local file = (%v, %v), want ErrInvalidConfig", got, err)
	}
}

func TestFingerprintSeesRepointedSymlink(t *testing.T) {
	t.Parallel()

	dir := fspath.MustParse(t.TempDir())
	link := dir.Join("link.toml")
	sources := []hosts.Source{{Path: link}}
	modTime := time.Unix(1_700_000_000, 0)
	var prints []hosts.Fingerprint
	for _, name := range []string{"a.toml", "b.toml"} {
		target := dir.Join(name)
		writeConfig(t, target, "hosts = []")
		if err := os.Chtimes(target.String(), modTime, modTime); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(link.String()) //nolint:errcheck // missing the first time
		if err := os.Symlink(target.String(), link.String()); err != nil {
			t.Fatal(err)
		}
		prints = append(prints, hosts.Stat(sources))
	}
	if prints[0].Equal(prints[1]) {
		t.Fatal("fingerprint did not change when the symlink was pointed at a file with the same size and time")
	}
}

func TestParseRejectsOtherFormats(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"[[allow]]\nendpoint = \"*.ts.net\"\n",
		"hosts = [\"box.ts.net\"]\n[[deny]]\nhost_id = \"h1\"\n",
		"[devices.\"Work-MBP\"]\nallow = []\n",
		"hosts = \"box.ts.net\"\n",
		"hosts = [1]\n",
	} {
		if got, err := hosts.Parse([]byte(text)); !errors.Is(err, hosts.ErrInvalidConfig) {
			t.Errorf("Parse(%q) = (%v, %v), want ErrInvalidConfig", text, got, err)
		}
	}
}
