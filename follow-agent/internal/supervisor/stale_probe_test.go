package supervisor

import (
	"log/slog"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// A probe can hand over its result just as the loop cancels it, so the loop has
// to recognize a result from a probe that it has replaced.
func TestResultOfReplacedProbeIsIgnored(t *testing.T) {
	t.Parallel()

	const address rex.Host = "ssh://box"
	entry := &hostEntry{state: stateProbing, probe: 2}
	s := &supervisor{
		logger: slog.New(slog.DiscardHandler),
		hosts:  map[rex.Host]*hostEntry{address: entry},
		owners: make(map[rex.HostID]*worker),
	}
	s.onProbed(t.Context(), probeResult{address: address, from: 1, skip: skipUnreachable})
	s.onProbed(t.Context(), probeResult{address: "ssh://removed", from: 1, skip: skipUnreachable})
	if entry.notedSkip != skipNone || entry.probe != 2 {
		t.Fatalf("entry = %+v, want it unchanged by the old probe", entry)
	}
}
