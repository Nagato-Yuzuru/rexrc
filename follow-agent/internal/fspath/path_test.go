package fspath_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
)

func TestParseNormalizationAndMapIdentity(t *testing.T) {
	t.Parallel()

	if p, ok := fspath.Parse("   "); ok || !p.IsZero() || p.String() != "" {
		t.Fatalf("Parse(blank) = (%q, %v), want zero/false", p, ok)
	}

	a := fspath.MustParse("/tmp//rex/../rex/follow-agent.toml/")
	b := fspath.MustParse(" /tmp/rex/follow-agent.toml ")
	if a != b {
		t.Fatalf("normalized paths differ: %q != %q", a, b)
	}
	if a.Dir() != fspath.MustParse("/tmp/rex") {
		t.Fatalf("Dir() = %q, want /tmp/rex", a.Dir())
	}
	if a.Base() != "follow-agent.toml" {
		t.Fatalf("Base() = %q, want follow-agent.toml", a.Base())
	}
	if a.Dir().Join("follow-agent.local.toml") != fspath.MustParse("/tmp/rex/follow-agent.local.toml") {
		t.Fatalf("Join() = %q", a.Dir().Join("follow-agent.local.toml"))
	}

	set := map[fspath.Path]bool{a: true}
	if !set[b] {
		t.Fatal("expected equivalent paths to collide as map keys")
	}
}

func TestAbsAndEvalSymlinks(t *testing.T) {
	t.Parallel()

	if _, err := (fspath.Path{}).ToAbs(); !errors.Is(err, fspath.ErrEmptyPath) {
		t.Fatalf("zero ToAbs error = %v, want ErrEmptyPath", err)
	}

	rel := fspath.MustParse("./sub/../file.toml")
	abs, err := rel.ToAbs()
	if err != nil {
		t.Fatalf("ToAbs: %v", err)
	}
	if !filepath.IsAbs(abs.String()) || abs.Base() != "file.toml" {
		t.Fatalf("ToAbs = %q, want absolute path ending in file.toml", abs)
	}

	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.toml")
	linkFile := filepath.Join(dir, "link.toml")
	if err := os.WriteFile(realFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("writing realFile: %v", err)
	}
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	resolved, err := fspath.MustParse(linkFile).EvalSymlinks()
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	wantReal, err := fspath.MustParse(realFile).EvalSymlinks()
	if err != nil {
		t.Fatalf("EvalSymlinks(real): %v", err)
	}
	if resolved != wantReal {
		t.Fatalf("EvalSymlinks = %q, want %q", resolved, wantReal)
	}
}
