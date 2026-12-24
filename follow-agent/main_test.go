package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
)

func TestParseFlags(t *testing.T) {
	t.Parallel()

	var errBuf bytes.Buffer
	opts, err := parseFlags([]string{
		"--agent", "/tmp/agent.sock",
		"--config", "/etc/rex/base.toml",
		"--config", "/etc/rex/base.toml",
		"--config", "/etc/rex/local.toml",
		"--device", "Laptop",
	}, &errBuf)
	if err != nil {
		t.Fatalf("parseFlags unexpected error: %v", err)
	}
	wantConfigs := []string{"/etc/rex/base.toml", "/etc/rex/local.toml"}
	if !slices.Equal(opts.configs, wantConfigs) {
		t.Fatalf("configs = %v, want %v", opts.configs, wantConfigs)
	}
	if opts.device != "Laptop" || opts.agentSocket != "/tmp/agent.sock" {
		t.Fatalf("opts = %#v", opts)
	}

	if _, err := parseFlags([]string{"--device", "Laptop"}, &errBuf); !errors.Is(err, errMissingAgent) {
		t.Fatalf("missing --agent error = %v, want errMissingAgent", err)
	}
}

func TestResolvePolicySources(t *testing.T) {
	xdgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)

	defaults, err := resolvePolicySources(nil)
	if err != nil {
		t.Fatalf("resolvePolicySources(nil): %v", err)
	}
	wantDefaults := []policy.Source{
		{Path: filepath.Join(xdgDir, "rex", "follow-agent.toml"), Optional: true},
		{Path: filepath.Join(xdgDir, "rex", "follow-agent.local.toml"), Optional: true},
	}
	if !slices.Equal(defaults, wantDefaults) {
		t.Fatalf("default sources = %#v, want %#v", defaults, wantDefaults)
	}

	explicit, err := resolvePolicySources([]string{"/custom/one.toml", "/custom/two.toml"})
	if err != nil {
		t.Fatalf("resolvePolicySources(explicit): %v", err)
	}
	wantExplicit := []policy.Source{
		{Path: "/custom/one.toml", Optional: false},
		{Path: "/custom/two.toml", Optional: false},
	}
	if !slices.Equal(explicit, wantExplicit) {
		t.Fatalf("explicit sources = %#v, want %#v", explicit, wantExplicit)
	}
}
