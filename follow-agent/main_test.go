package main

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

func TestParseFlags(t *testing.T) {
	t.Parallel()

	var errBuf bytes.Buffer
	opts, err := parseFlags([]string{
		"--agent", "/tmp/agent.sock",
		"--host", "mac-mini,devbox",
		"--host", "mac-mini",
		"--host", "homelab",
		"--device", "Laptop",
	}, &errBuf)
	if err != nil {
		t.Fatalf("parseFlags unexpected error: %v", err)
	}
	wantHosts := []rex.Host{"mac-mini", "devbox", "homelab"}
	if !slices.Equal(opts.hosts, wantHosts) {
		t.Fatalf("hosts = %v, want %v", opts.hosts, wantHosts)
	}
	if opts.device != "Laptop" || opts.agentSocket != "/tmp/agent.sock" {
		t.Fatalf("opts = %#v", opts)
	}

	if _, err := parseFlags([]string{"--host", "mac-mini"}, &errBuf); !errors.Is(err, errMissingAgent) {
		t.Fatalf("missing --agent error = %v, want errMissingAgent", err)
	}
	if _, err := parseFlags([]string{"--agent", "/tmp/agent.sock"}, &errBuf); !errors.Is(err, errMissingHost) {
		t.Fatalf("missing --host error = %v, want errMissingHost", err)
	}
}
