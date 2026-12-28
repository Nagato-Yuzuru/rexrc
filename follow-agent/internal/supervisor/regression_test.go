package supervisor_test

import (
	"errors"
	"os"
	"syscall"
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

		// Moving the endpoint without a host list change or local reconnect stays cached,
		// even across a policy reload.
		box.setHostID("host-a")
		h.reloadCh <- syscall.SIGHUP
		time.Sleep(time.Minute)
		requireForwarding(t, box, false, "before host list change or local reconnect")
		if statusCalls, _ := box.probeCounts(); statusCalls != 1 {
			t.Fatalf("self endpoint ServerStatus calls = %d, want 1 cached probe", statusCalls)
		}

		// A host list change drops the self-endpoint cache and probes again.
		h.local.setHosts(rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}})
		requireForwarding(t, box, true, "after hosts_changed")

		// Reset back to self, then move again and verify local stream reconnect also drops the cache.
		box.setHostID("host-self")
		box.dropStream()
		time.Sleep(3 * time.Second)
		requireForwarding(t, box, false, "back on this machine")

		box.setHostID("host-b")
		h.local.dropStream()
		time.Sleep(3 * time.Second)
		requireForwarding(t, box, true, "after local event stream reconnect")
	})
}

func TestZeroRexCallsAtSteadyStateForTenMinutes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		box := h.addRemote("https://box.ts.net:443", "host-a")
		self := h.addRemote("https://self.ts.net:443", "host-self")
		untrusted := h.addRemote("https://outside.example.com:443", "host-out")
		remoteHome := newFakeRemote("host-home", "yuzuru", "")
		h.remotes["home.ts.net"] = remoteHome

		h.local.mu.Lock()
		h.local.hostList.Home = rex.HomeStatus{
			Endpoint:    "home.ts.net",
			ThisMachine: false,
			Reached:     true,
		}
		h.local.hostList.Hosts = []rex.ListedHostEntry{
			{Host: rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}}},
			{Host: rex.SavedHost{Label: "self", Endpoints: []string{"self.ts.net"}}},
			{Host: rex.SavedHost{Label: "outside", Endpoints: []string{"outside.example.com"}}},
		}
		h.local.mu.Unlock()

		h.start(t)
		requireForwarding(t, box, true, "steady state")

		statusBefore, listBefore, localRPCBefore := h.local.counts()
		if statusBefore != 1 {
			t.Fatalf("initial Local.ServerStatus calls = %d, want 1", statusBefore)
		}
		boxBefore := box.totalRPCCalls()
		selfBefore := self.totalRPCCalls()
		untrustedBefore := untrusted.totalRPCCalls()
		homeBefore := remoteHome.totalRPCCalls()

		time.Sleep(10 * time.Minute)
		synctest.Wait()

		statusAfter, listAfter, localRPCAfter := h.local.counts()
		if statusAfter != statusBefore || listAfter != listBefore || localRPCAfter != localRPCBefore {
			t.Fatalf("local RPCs during 10m idle = (%d, %d, %d), want unchanged (%d, %d, %d)",
				statusAfter, listAfter, localRPCAfter, statusBefore, listBefore, localRPCBefore)
		}
		if box.totalRPCCalls() != boxBefore ||
			self.totalRPCCalls() != selfBefore ||
			untrusted.totalRPCCalls() != untrustedBefore ||
			remoteHome.totalRPCCalls() != homeBefore {
			t.Fatalf("remote RPCs changed during 10m idle: box=%d->%d self=%d->%d out=%d->%d home=%d->%d",
				boxBefore, box.totalRPCCalls(),
				selfBefore, self.totalRPCCalls(),
				untrustedBefore, untrusted.totalRPCCalls(),
				homeBefore, remoteHome.totalRPCCalls())
		}
	})
}

func TestHostAddedWhileEventStreamDownIsFoundOnReconnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		box1 := h.addRemote("https://box1.ts.net:443", "host-1")
		box2 := h.addRemote("https://box2.ts.net:443", "host-2")
		box3 := h.addRemote("https://box3.ts.net:443", "host-3")
		offline := h.addRemote("https://offline.ts.net:443", "host-4")
		offline.setStatusErr(errors.New("dial timeout"))
		remoteHome := newFakeRemote("host-home", "yuzuru", "")
		h.remotes["home.ts.net"] = remoteHome

		h.local.mu.Lock()
		h.local.hostList.Home = rex.HomeStatus{
			Endpoint:    "home.ts.net",
			ThisMachine: false,
			Reached:     true,
		}
		h.local.hostList.Hosts = []rex.ListedHostEntry{
			{Host: rex.SavedHost{Label: "box1", Endpoints: []string{"box1.ts.net"}}},
			{Host: rex.SavedHost{Label: "offline", Endpoints: []string{"offline.ts.net"}}},
		}
		h.local.mu.Unlock()

		h.start(t)
		requireForwarding(t, box1, true, "initial box1")

		// Pending remote retries must use exponential backoff without re-calling Local.ServerStatus or Local.ListHosts.
		statusBeforeRetries, listBeforeRetries, _ := h.local.counts()
		time.Sleep(15 * time.Second)
		synctest.Wait()
		statusAfterRetries, listAfterRetries, _ := h.local.counts()
		if statusAfterRetries != statusBeforeRetries || listAfterRetries != listBeforeRetries {
			t.Fatalf("local calls during remote probe retries = (status %d->%d, list %d->%d), want no new calls",
				statusBeforeRetries, statusAfterRetries, listBeforeRetries, listAfterRetries)
		}
		offline.setStatusErr(nil)
		time.Sleep(20 * time.Second)
		requireForwarding(t, offline, true, "offline host recovered via backoff")

		// 1. Local stream drops; box2 is added while the stream is down.
		h.local.setOpenEventsErr(errors.New("local daemon restarting"))
		h.local.dropStream()
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()

		h.local.mu.Lock()
		h.local.hostList.Hosts = append(h.local.hostList.Hosts, rex.ListedHostEntry{
			Host: rex.SavedHost{Label: "box2", Endpoints: []string{"box2.ts.net"}},
		})
		h.local.mu.Unlock()
		requireForwarding(t, box2, false, "while local stream is down")

		h.local.setOpenEventsErr(nil)
		time.Sleep(3 * time.Second)
		requireForwarding(t, box2, true, "after local stream reconnects")

		// 2. Remote home stream drops; box3 is added while the home stream is down.
		statusBeforeHomeDrop, _, _ := h.local.counts()
		remoteHome.setOpenEventsErr(errors.New("home tunnel interrupted"))
		remoteHome.dropStream()
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()

		h.local.mu.Lock()
		h.local.hostList.Hosts = append(h.local.hostList.Hosts, rex.ListedHostEntry{
			Host: rex.SavedHost{Label: "box3", Endpoints: []string{"box3.ts.net"}},
		})
		h.local.mu.Unlock()
		requireForwarding(t, box3, false, "while remote home stream is down")

		remoteHome.setOpenEventsErr(nil)
		time.Sleep(3 * time.Second)
		requireForwarding(t, box3, true, "after remote home stream reconnects")
		statusAfterHomeReconnect, _, _ := h.local.counts()
		if statusAfterHomeReconnect != statusBeforeHomeDrop {
			t.Fatalf("Local.ServerStatus calls on home reconnect = %d, want unchanged %d",
				statusAfterHomeReconnect, statusBeforeHomeDrop)
		}
	})
}

func TestHostListWaitsForSubscriptionBarrierAndRetriesInitialLocalStatus(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, allowTailnet)
		box := h.addRemote("https://box.ts.net:443", "host-a")

		// Drop the first subscription probe (retried at 200ms) and fail the first Local.ServerStatus.
		h.local.mu.Lock()
		h.local.dropProbes = 1
		h.local.statusErr = errors.New("server warming up")
		h.local.mu.Unlock()

		h.start(t)
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()

		// Before the subscription probe echoes at 200ms, neither ServerStatus nor ListHosts may run.
		if statusCalls, listCalls, _ := h.local.counts(); statusCalls != 0 || listCalls != 0 {
			t.Fatalf("before subscription barrier: statusCalls=%d listCalls=%d, want 0/0", statusCalls, listCalls)
		}

		// Host added before the barrier completes must be picked up once the barrier finishes.
		h.local.mu.Lock()
		h.local.hostList.Hosts = []rex.ListedHostEntry{
			{Host: rex.SavedHost{Label: "box", Endpoints: []string{"box.ts.net"}}},
		}
		h.local.mu.Unlock()

		// At 200ms the barrier completes and the first ServerStatus fails; clear statusErr for backoff retry.
		time.Sleep(150 * time.Millisecond)
		synctest.Wait()
		h.local.mu.Lock()
		h.local.statusErr = nil
		h.local.mu.Unlock()

		time.Sleep(2 * time.Second)
		requireForwarding(t, box, true, "after barrier and Local.ServerStatus backoff recovery")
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
