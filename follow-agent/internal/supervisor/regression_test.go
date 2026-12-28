package supervisor_test

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

const allowTailnet = `
[[allow]]
endpoint = "*.ts.net"
`

func (r *fakeRemote) setHostID(id rex.HostID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.HostID = id
}

func (r *fakeRemote) setStatusErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statusErr = err
}

func (r *fakeRemote) dropStream() {
	r.mu.Lock()
	st := r.activeStream
	r.mu.Unlock()
	st.errCh <- rex.ErrStreamEnded
}

func (r *fakeRemote) startCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.forwardStarts
}

func (l *fakeLocal) setListErr(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hostListErr = err
}

func (h *harness) addRemote(ep rex.Host, id rex.HostID) *fakeRemote {
	r := newFakeRemote(id, "yuzuru", "Laptop")
	h.remotesMu.Lock()
	defer h.remotesMu.Unlock()
	h.remotes[ep] = r
	return r
}

func requireForwarding(t *testing.T, r *fakeRemote, want bool, when string) {
	t.Helper()
	synctest.Wait()
	if got := r.isForwarding("s1"); got != want {
		t.Fatalf("%s: forwarding = %v, want %v", when, got, want)
	}
}

func TestDenyAppliesToServerReachedAfterReconnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		box := h.addRemote("https://box.ts.net:443", "host-a")
		h.local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})
		h.start(t)
		requireForwarding(t, box, true, "start")

		box.setHostID("host-b")
		box.dropStream()
		time.Sleep(3 * time.Second)
		requireForwarding(t, box, true, "after reconnecting to another allowed server")

		h.writePolicy(t, h.localPath, "[[deny]]\nhost_id = \"host-b\"\n")
		time.Sleep(300 * time.Millisecond)
		requireForwarding(t, box, false, "after denying the new server")
	})
}

func TestForwardRetryVerifiesServerWhileStreamStaysUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, "[[allow]]\nendpoint = \"*.ts.net\"\nhost_id = \"host-a\"\n")
		box := h.addRemote("https://box.ts.net:443", "host-a")
		h.local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})
		h.start(t)
		requireForwarding(t, box, true, "start")

		box.setHostID("host-impostor")
		box.failForward <- errors.New("tunnel broke")
		time.Sleep(time.Minute)
		requireForwarding(t, box, false, "after repointing")
		if got := box.startCount(); got != 1 {
			t.Fatalf("started %d forwards, want only the one before repointing", got)
		}
	})
}

func TestDenyAppliesWhileHostListFails(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		box := h.addRemote("https://box.ts.net:443", "host-a")
		h.local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})
		h.start(t)
		requireForwarding(t, box, true, "start")

		h.local.setListErr(errors.New("conflict"))
		h.writePolicy(t, h.localPath, "[[deny]]\nendpoint = \"box.ts.net\"\n")
		time.Sleep(300 * time.Millisecond)
		requireForwarding(t, box, false, "after deny with an unreadable host list")
	})
}

func TestHalfSavedPolicyIsNotLoaded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		deny := "[[deny]]\nendpoint = \"box.ts.net\"\n"
		if err := os.WriteFile(h.localPath.String(), []byte(deny), 0o600); err != nil {
			t.Fatalf("writing initial local policy: %v", err)
		}
		box := h.addRemote("https://box.ts.net:443", "host-a")
		h.local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})
		h.start(t)
		requireForwarding(t, box, false, "start")

		// Non-atomic save truncates first, then writes final bytes within the settle window.
		h.writePolicy(t, h.localPath, "")
		time.Sleep(80 * time.Millisecond)
		requireForwarding(t, box, false, "mid-save before settle timer elapses")
		h.writePolicy(t, h.localPath, deny+"# edited\n")
		time.Sleep(time.Second)
		requireForwarding(t, box, false, "after the save finished")
		if got := box.startCount(); got != 0 {
			t.Fatalf("started %d forwards to a denied host", got)
		}
	})
}

func TestFailsOverWhenFollowedEndpointDies(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet+"[[allow]]\nendpoint = \"/tmp/lab.sock\"\n")
		sock := h.addRemote("unix:///tmp/lab.sock", "host-lab")
		tail := h.addRemote("https://lab.ts.net:443", "host-lab")
		h.sockets[fspath.MustParse("/tmp/lab.sock")] = true // a dead ssh tunnel leaves its socket file behind
		h.local.setHosts(rex.SavedHost{Label: "lab", Endpoints: []string{"unix:///tmp/lab.sock", "lab.ts.net"}})
		h.start(t)
		requireForwarding(t, sock, true, "start")

		sock.setStatusErr(errors.New("connection refused"))
		sock.dropStream()
		time.Sleep(5 * time.Second)
		requireForwarding(t, sock, false, "dead endpoint")
		requireForwarding(t, tail, true, "other endpoint")
	})
}

func TestRemovalDoesNotWaitForSlowProbes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		box := h.addRemote("https://box.ts.net:443", "host-a")
		asleep := h.addRemote("https://asleep.ts.net:443", "host-asleep")
		asleep.statusDelay = time.Hour
		sleeping := rex.SavedHost{Label: "asleep", Endpoints: []string{"asleep.ts.net"}}
		h.local.setHosts(sleeping, rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})
		h.start(t)
		time.Sleep(6 * time.Second)
		requireForwarding(t, box, true, "start")

		h.local.setHosts(sleeping)
		requireForwarding(t, box, false, "right after removal, with a probe still waiting")
	})
}

func TestEndpointThatOnceReachedSelfIsProbedAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		box := h.addRemote("https://box.ts.net:443", "host-self")
		h.local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})
		h.start(t)
		requireForwarding(t, box, false, "while it leads to this machine")

		box.setHostID("host-a")
		time.Sleep(time.Minute)
		requireForwarding(t, box, true, "once it leads to a remote server")
	})
}

func TestEndpointSpelledLikeLabelIsDialedExplicitly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet+"[[allow]]\nendpoint = \"devbox\"\n")
		viaLabel := h.addRemote("box.ts.net", "host-lan")
		direct := h.addRemote("https://box.ts.net:443", "host-box")
		devboxViaLabel := h.addRemote("devbox", "host-other")
		devboxDirect := h.addRemote("https://devbox:443", "host-devbox")
		h.local.setHosts(
			rex.SavedHost{Label: "box.ts.net", Endpoints: []string{"10.0.0.5:7297", "box.ts.net"}},
			rex.SavedHost{Label: "devbox", Endpoints: []string{"10.0.0.6:7297"}},
			rex.SavedHost{Label: "other", Endpoints: []string{"devbox"}},
		)
		h.start(t)
		requireForwarding(t, direct, true, "explicit address")
		requireForwarding(t, devboxDirect, true, "explicit devbox address")
		if calls, _ := viaLabel.probeCounts(); calls != 0 {
			t.Fatalf("dialed the ambiguous name %d times, want 0", calls)
		}
		if calls, _ := devboxViaLabel.probeCounts(); calls != 0 {
			t.Fatalf("dialed bare devbox %d times, want 0", calls)
		}
	})
}
