package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/hosts"
)

func TestParseFlags(t *testing.T) {
	t.Parallel()

	var errBuf bytes.Buffer
	opts, err := parseFlags([]string{
		"--agent", "/tmp//agent.sock",
		"--config", "/etc/rex/base.toml",
		"--config", "/etc/rex//base.toml",
		"--config", "/etc/rex/local.toml",
		"--device", "Laptop",
		"--rex", "/opt/homebrew/bin//rex",
		"--log-level", "debug",
	}, &errBuf)
	if err != nil {
		t.Fatalf("parseFlags unexpected error: %v", err)
	}
	wantConfigs := []fspath.Path{
		fspath.MustParse("/etc/rex/base.toml"),
		fspath.MustParse("/etc/rex/local.toml"),
	}
	if !slices.Equal(opts.configs, wantConfigs) {
		t.Fatalf("configs = %v, want %v", opts.configs, wantConfigs)
	}
	if opts.device != "Laptop" ||
		opts.agentSocket != fspath.MustParse("/tmp/agent.sock") ||
		opts.rexBinary != fspath.MustParse("/opt/homebrew/bin/rex") ||
		opts.logLevel != slog.LevelDebug {
		t.Fatalf("opts = %#v", opts)
	}

	defaults, err := parseFlags([]string{"--agent", "/a"}, &errBuf)
	if err != nil {
		t.Fatalf("parseFlags minimal unexpected error: %v", err)
	}
	if !defaults.rexBinary.IsZero() || len(defaults.configs) != 0 || defaults.logLevel != slog.LevelInfo {
		t.Fatalf("default opts = %#v", defaults)
	}

	rejectCases := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{name: "missing agent", args: []string{"--device", "Laptop"}, wantErr: errMissingAgent},
		{name: "blank agent", args: []string{"--agent", ""}, wantErr: errInvalidFlag},
		{name: "whitespace agent", args: []string{"--agent", "   "}, wantErr: errInvalidFlag},
		{name: "blank config", args: []string{"--agent", "/a", "--config", ""}, wantErr: errInvalidFlag},
		{name: "second config blank", args: []string{"--agent", "/a", "--config", "/etc/a.toml", "--config", "  "}, wantErr: errInvalidFlag},
		{name: "blank rex", args: []string{"--agent", "/a", "--rex", ""}, wantErr: errInvalidFlag},
		{name: "invalid log level", args: []string{"--agent", "/a", "--log-level", "verbose"}, wantErr: errInvalidFlag},
		{name: "leftover positional argument", args: []string{"--agent", "/a", "stray"}, wantErr: errUnexpectedArgs},
		{name: "help flag", args: []string{"--help"}, wantErr: flag.ErrHelp},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			if _, err := parseFlags(tc.args, &buf); !errors.Is(err, tc.wantErr) {
				t.Fatalf("parseFlags(%v) error = %v, want errors.Is(_, %v)", tc.args, err, tc.wantErr)
			}
		})
	}
}

func TestRunRejectsBadInputAndSetsLogLevel(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"--agent", "/a", "--config", ""},
		{"--agent", "/a", "stray"},
	} {
		var errBuf bytes.Buffer
		var level slog.LevelVar
		logger := slog.New(slog.NewTextHandler(&errBuf, &slog.HandlerOptions{Level: &level}))
		if err := run(t.Context(), args, nil, logger, &level, &errBuf); err == nil {
			t.Fatalf("run(%v) = nil, want error", args)
		}
	}

	dir := t.TempDir()
	cfgPath := dir + "/hosts.toml"
	if err := os.WriteFile(cfgPath, []byte("hosts = []\n"), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	fakeRex := dir + "/fake-rex"
	if err := os.WriteFile(fakeRex, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("writing fake-rex: %v", err)
	}

	var logBuf, errBuf bytes.Buffer
	var level slog.LevelVar
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: &level}))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := run(ctx, []string{
		"--agent", "/tmp/agent.sock",
		"--config", cfgPath,
		"--device", "Laptop",
		"--rex", fakeRex,
		"--log-level", "debug",
	}, nil, logger, &level, &errBuf)
	if err != nil {
		t.Fatalf("run with --log-level debug: %v", err)
	}
	if level.Level() != slog.LevelDebug {
		t.Fatalf("level = %v, want %v", level.Level(), slog.LevelDebug)
	}
	logger.Debug("debug probe visible")
	if !strings.Contains(logBuf.String(), "debug probe visible") {
		t.Fatalf("expected debug output in log buffer, got %q", logBuf.String())
	}
}

func TestResolveConfigSources(t *testing.T) {
	xdgDir := fspath.MustParse(t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", xdgDir.String())

	defaults, err := resolveConfigSources(nil)
	if err != nil {
		t.Fatalf("resolveConfigSources(nil): %v", err)
	}
	wantDefaults := []hosts.Source{
		{Path: xdgDir.Join("rex", "follow-agent.toml"), Optional: false},
		{Path: xdgDir.Join("rex", "follow-agent.local.toml"), Optional: true},
	}
	if !slices.Equal(defaults, wantDefaults) {
		t.Fatalf("default sources = %#v, want %#v", defaults, wantDefaults)
	}

	explicitInput := []fspath.Path{
		fspath.MustParse("/custom/one.toml"),
		fspath.MustParse("/custom/two.toml"),
	}
	explicit, err := resolveConfigSources(explicitInput)
	if err != nil {
		t.Fatalf("resolveConfigSources(explicit): %v", err)
	}
	wantExplicit := []hosts.Source{
		{Path: fspath.MustParse("/custom/one.toml"), Optional: false},
		{Path: fspath.MustParse("/custom/two.toml"), Optional: false},
	}
	if !slices.Equal(explicit, wantExplicit) {
		t.Fatalf("explicit sources = %#v, want %#v", explicit, wantExplicit)
	}
}
