package rex_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

func writeFakeRex(t *testing.T, scriptBody string) fspath.Path {
	t.Helper()
	path := fspath.MustParse(t.TempDir()).Join("fake-rex")
	content := "#!/bin/sh\nset -eu\n" +
		`[ "$1" = "--autostart=false" ] || { echo "missing --autostart=false: $*" >&2; exit 2; }` + "\nshift\n" +
		scriptBody + "\n"
	if err := os.WriteFile(path.String(), []byte(content), 0o755); err != nil {
		t.Fatalf("writing fake rex: %v", err)
	}
	return path
}

// waitForFile waits for a fake rex to report progress. The limit only bounds a hang:
// starting a process can take seconds on a busy machine.
func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestClientCallsAndLargeEventStream(t *testing.T) {
	t.Parallel()

	bigPayload := strings.Repeat("a", 90*1024)
	fakeBin := writeFakeRex(t, `
if [ "$1" != "-S" ] || [ "$2" != "mac-mini" ]; then
	echo "unexpected server args: $*" >&2
	exit 2
fi
shift 2

case "$1" in
api)
	method="$3"
	stdin_body="$(cat)"
	case "$method" in
	client.list)
		echo '{"clients":[{"client_id":"client:1","info":{"kind":"app","label":"Laptop"}}]}'
		;;
	session.list)
		echo '{"sessions":[{"session_id":"session:main","label":"work"}]}'
		;;
	session.view)
		case "$stdin_body" in
		*'"session_id":"session:main"'*)
			echo '{"session_id":"session:main","active_window_id":"w1","windows":[{"window_id":"w1","focused_block_id":"b1","layers":[{"blocks":[{"block_id":"b1","owner":"client:1"}]}]}]}'
			;;
		*)
			echo "bad session.view input: $stdin_body" >&2
			exit 1
			;;
		esac
		;;
	client.set_label)
		case "$stdin_body" in
		*'{"label":"follow-agent-probe-xyz"}'*)
			echo '{}'
			;;
		*)
			echo "bad client.set_label input: $stdin_body" >&2
			exit 1
			;;
		esac
		;;
	*)
		echo "unknown method $method" >&2
		exit 1
		;;
	esac
	;;
events)
	printf '{"type":"session_event","payload":{"session_id":"session:main","event":{"type":"block_event","payload":{"blob":"%s"}}}}\n' "`+bigPayload+`"
	printf '{"type":"session_event","payload":{"session_id":"session:main","event":{"type":"block_owner_changed","payload":{"block_id":"b1","owner":"client:1","reason":"take"}}}}\n'
	;;
*)
	echo "unexpected subcommand $1" >&2
	exit 1
	;;
esac
`)

	client, err := rex.NewClient("mac-mini", rex.WithBinary(fakeBin))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx := t.Context()
	clients, err := client.ListClients(ctx)
	if err != nil {
		t.Fatalf("ListClients: %v", err)
	}
	if len(clients) != 1 || clients[0].Info.Label != "Laptop" {
		t.Fatalf("ListClients = %#v, want Laptop", clients)
	}

	sessions, err := client.ListSessions(ctx)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].SessionID != "session:main" {
		t.Fatalf("ListSessions = %#v, want session:main", sessions)
	}

	view, err := client.ViewSession(ctx, "session:main")
	if err != nil {
		t.Fatalf("ViewSession: %v", err)
	}
	if owner, ok := view.FocusedOwner(); !ok || owner != "client:1" {
		t.Fatalf("FocusedOwner = (%q, %v), want (\"client:1\", true)", owner, ok)
	}

	if err := client.SendSubscriptionProbe(ctx, "follow-agent-probe-xyz"); err != nil {
		t.Fatalf("SendSubscriptionProbe: %v", err)
	}

	stream, err := client.OpenEvents(ctx)
	if err != nil {
		t.Fatalf("OpenEvents: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := stream.Close(); closeErr != nil && !errors.Is(closeErr, rex.ErrStreamEnded) {
			t.Errorf("stream.Close: %v", closeErr)
		}
	})

	ev1, err := stream.Next()
	if err != nil {
		t.Fatalf("Next(1): %v", err)
	}
	if ev1 != (rex.IgnoredEvent{Type: "block_event"}) {
		t.Fatalf("Next(1) = %#v, want IgnoredEvent{block_event}", ev1)
	}

	ev2, err := stream.Next()
	if err != nil {
		t.Fatalf("Next(2): %v", err)
	}
	wantEv2 := rex.BlockOwnerChanged{
		SessionID: "session:main",
		BlockID:   "b1",
		Owner:     "client:1",
	}
	if ev2 != wantEv2 {
		t.Fatalf("Next(2) = %#v, want %#v", ev2, wantEv2)
	}

	_, err = stream.Next()
	if !errors.Is(err, rex.ErrStreamEnded) {
		t.Fatalf("Next(EOF) error = %v, want errors.Is(_, ErrStreamEnded)", err)
	}
}

func TestStartForwardSendsSIGINTOnCancel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	readyFile := filepath.Join(dir, "ready")
	sigintFile := filepath.Join(dir, "sigint")

	fakeBin := writeFakeRex(t, `
if [ "$1" != "-S" ] || [ "$2" != "mac-mini" ] || [ "$3" != "forward" ] || [ "$4" != "ssh-agent" ] || [ "$5" != "-s" ] || [ "$6" != "session:1" ] || [ "$7" != "--agent" ] || [ "$8" != "/tmp/test.sock" ]; then
	echo "unexpected forward args: $*" >&2
	exit 2
fi
trap 'printf "clean" > "`+sigintFile+`"; exit 0' INT
printf "up" > "`+readyFile+`"
while :; do
	sleep 0.05
done
`)

	client, err := rex.NewClient("mac-mini", rex.WithBinary(fakeBin))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	fwdCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fwd, err := client.StartForward(fwdCtx, "session:1", fspath.MustParse("/tmp/test.sock"))
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}

	waitForFile(t, readyFile)

	cancel()
	if err := fwd.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("fwd.Wait after cancel: %v", err)
	}

	marker, err := os.ReadFile(sigintFile)
	if err != nil || string(marker) != "clean" {
		t.Fatalf("forward did not receive SIGINT cleanly: marker=%q err=%v", string(marker), err)
	}
}

func TestClientCommandFailureIncludesStderr(t *testing.T) {
	t.Parallel()

	fakeBin := writeFakeRex(t, `
echo "connection refused by remote" >&2
exit 1
`)
	client, err := rex.NewClient("broken-host", rex.WithBinary(fakeBin))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	_, err = client.ListSessions(t.Context())
	if !errors.Is(err, rex.ErrCommandFailed) {
		t.Fatalf("ListSessions error = %v, want errors.Is(_, ErrCommandFailed)", err)
	}
	if !strings.Contains(err.Error(), "connection refused by remote") {
		t.Fatalf("ListSessions error = %q, want stderr detail included", err.Error())
	}
}

func TestForwardForceKillAndCloseForward(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	readyFile := filepath.Join(dir, "ready")
	closedFile := filepath.Join(dir, "closed")

	fakeBin := writeFakeRex(t, `
if [ "$1" != "-S" ] || [ "$2" != "mac-mini" ]; then
	echo "unexpected server args: $*" >&2
	exit 2
fi
shift 2

if [ "$1" = "forward" ] && [ "$2" = "close" ]; then
	if [ "$3" = "-s" ] && [ "$4" = "session:1" ] && [ "$5" = "block:dead-1" ]; then
		printf "closed" > "`+closedFile+`"
		exit 0
	fi
	echo "unexpected forward close args: $*" >&2
	exit 2
fi

trap '' INT
printf "up" > "`+readyFile+`"
while :; do
	sleep 1
done
`)

	client, err := rex.NewClient(
		"mac-mini",
		rex.WithBinary(fakeBin),
		rex.WithForwardStopDelay(80*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	fwdCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fwd, err := client.StartForward(fwdCtx, "session:1", fspath.MustParse("/tmp/test.sock"))
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}

	waitForFile(t, readyFile)

	cancel()
	waitErr := fwd.Wait()
	if !errors.Is(waitErr, rex.ErrForwardKilled) {
		t.Fatalf("fwd.Wait error = %v, want errors.Is(_, ErrForwardKilled)", waitErr)
	}

	if err := client.CloseForward(t.Context(), "session:1", "block:dead-1"); err != nil {
		t.Fatalf("CloseForward: %v", err)
	}
	marker, err := os.ReadFile(closedFile)
	if err != nil || string(marker) != "closed" {
		t.Fatalf("CloseForward did not invoke forward close by ID: marker=%q err=%v", string(marker), err)
	}
}

func TestListSSHAgentForwardsFiltersManualAndToleratesNotFound(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	localQueriedFile := filepath.Join(dir, "local-queried")

	fakeBin := writeFakeRex(t, `
if [ "$1" != "-S" ] || [ "$2" != "mac-mini" ]; then
	echo "unexpected server args: $*" >&2
	exit 2
fi
shift 2

case "$1" in
forward)
	if [ "$2" != "ls" ]; then
		echo "unexpected forward subcommand: $*" >&2
		exit 2
	fi
	if [ "$3" = "-A" ] && [ "$4" = "--short=false" ] && [ "$5" = "--json" ]; then
		cat <<'EOF'
{
  "forwards": [
    {"session_id":"session:1","block_id":"block:agent-active","state":"active","direction":"remote"},
    {"session_id":"session:1","block_id":"block:agent-away","state":"away","direction":"remote"},
    {"session_id":"session:2","block_id":"block:agent-orphaned","state":"orphaned","direction":"remote"},
    {"session_id":"session:1","block_id":"block:manual-r","state":"away","direction":"remote"},
    {"session_id":"session:1","block_id":"block:manual-l","state":"active","direction":"local"},
    {"session_id":"session:2","block_id":"block:vanished","state":"away","direction":"remote"}
  ]
}
EOF
		exit 0
	fi
	if [ "$3" = "-s" ] && [ "$4" = "session:fail" ] && [ "$5" = "--short=false" ] && [ "$6" = "--json" ]; then
		echo '{"forwards":[{"session_id":"session:fail","block_id":"block:broken","state":"away","direction":"remote"}]}'
		exit 0
	fi
	echo "unexpected forward ls args: $*" >&2
	exit 2
	;;
api)
	if [ "$2" != "call" ] || [ "$3" != "block.method" ] || [ "$4" != "-" ]; then
		echo "unexpected api args: $*" >&2
		exit 2
	fi
	stdin_body="$(cat)"
	case "$stdin_body" in
	*'"block_id":"block:manual-l"'*)
		printf "queried" > "`+localQueriedFile+`"
		exit 2
		;;
	*'"block_id":"block:agent-'*)
		echo '{"flavor":"listen","ssh_agent":true,"connections":0}'
		;;
	*'"block_id":"block:manual-r"'*)
		echo '{"flavor":"listen","address":"127.0.0.1:9000","connections":0}'
		;;
	*'"block_id":"block:vanished"'*)
		echo 'Error: stream response "control-2" failed: block not found: block:vanished (status=404 code=not_found)' >&2
		exit 3
		;;
	*'"block_id":"block:broken"'*)
		echo 'Error: connection reset by peer' >&2
		exit 1
		;;
	*)
		echo "unexpected block.method stdin: $stdin_body" >&2
		exit 2
		;;
	esac
	;;
*)
	echo "unexpected subcommand: $*" >&2
	exit 2
	;;
esac
`)

	client, err := rex.NewClient("mac-mini", rex.WithBinary(fakeBin))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	got, err := client.ListSSHAgentForwards(t.Context(), "")
	if err != nil {
		t.Fatalf("ListSSHAgentForwards(all): %v", err)
	}
	want := []rex.SSHAgentForward{
		{SessionID: "session:1", BlockID: "block:agent-active", State: rex.ForwardStateActive},
		{SessionID: "session:1", BlockID: "block:agent-away", State: rex.ForwardStateAway},
		{SessionID: "session:2", BlockID: "block:agent-orphaned", State: rex.ForwardStateOrphaned},
	}
	if len(got) != len(want) {
		t.Fatalf("ListSSHAgentForwards = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ListSSHAgentForwards[%d] = %#v, want %#v", i, got[i], want[i])
		}
	}
	if _, statErr := os.Stat(localQueriedFile); statErr == nil {
		t.Fatal("ListSSHAgentForwards queried block.method for a local (-L) forward")
	}

	_, err = client.ListSSHAgentForwards(t.Context(), "session:fail")
	if !errors.Is(err, rex.ErrCommandFailed) {
		t.Fatalf("ListSSHAgentForwards(session:fail) error = %v, want errors.Is(_, ErrCommandFailed)", err)
	}
}

func TestLocalClientDiscoveryAndIdentityCalls(t *testing.T) {
	t.Parallel()

	fakeBin := writeFakeRex(t, `
case "$1" in
hosts)
	if [ "$2" != "list" ] || [ "$3" != "--json" ]; then
		echo "unexpected hosts args: $*" >&2
		exit 2
	fi
	echo '{"home":{"endpoint":"unix:///tmp/local.sock","this_machine":true,"reached":true},"hosts":[{"host":{"id":"host:1","label":"lab","endpoints":["unix:///tmp/lab.sock","lab.tail.ts.net"]}}]}'
	;;
api)
	case "$3" in
	server.status)
		echo '{"host_id":"host-uuid-self","tailscale":{"dns_name":"self.tail.ts.net"},"listeners":[{"endpoint":"unix:///tmp/local.sock","addresses":["/tmp/local.sock"]}]}'
		;;
	server.whoami)
		echo '{"principal":{"kind":"peer","transport":"unix","display":"uid 501"},"account":"yuzuru"}'
		;;
	*)
		echo "unexpected local api method: $3" >&2
		exit 2
		;;
	esac
	;;
*)
	echo "unexpected args without -S: $*" >&2
	exit 2
	;;
esac
`)

	localClient, err := rex.NewClient("", rex.WithBinary(fakeBin))
	if err != nil {
		t.Fatalf("NewClient(local): %v", err)
	}

	status, err := localClient.ServerStatus(t.Context())
	if err != nil {
		t.Fatalf("ServerStatus: %v", err)
	}
	if status.HostID != "host-uuid-self" {
		t.Fatalf("ServerStatus = %#v", status)
	}

	account, err := localClient.ServerAccount(t.Context())
	if err != nil {
		t.Fatalf("ServerAccount: %v", err)
	}
	if account != "yuzuru" {
		t.Fatalf("ServerAccount = %q, want yuzuru", account)
	}

	hosts, err := localClient.ListHosts(t.Context())
	if err != nil {
		t.Fatalf("ListHosts: %v", err)
	}
	if !hosts.Home.ThisMachine || len(hosts.Hosts) != 1 || len(hosts.Hosts[0].Host.Endpoints) != 2 {
		t.Fatalf("ListHosts = %#v", hosts)
	}
}

func TestOnlyLocalClientIgnoresRexServerVariable(t *testing.T) {
	t.Setenv("REX_SERVER", "devbox.ts.net")
	fakeBin := writeFakeRex(t, `printf '{"host_id":"%s"}' "${REX_SERVER-unset}"`)

	for host, want := range map[rex.Host]rex.HostID{"": "unset", "mac-mini": "devbox.ts.net"} {
		client, err := rex.NewClient(host, rex.WithBinary(fakeBin))
		if err != nil {
			t.Fatalf("NewClient(%q): %v", host, err)
		}
		status, err := client.ServerStatus(t.Context())
		if err != nil {
			t.Fatalf("ServerStatus(%q): %v", host, err)
		}
		if status.HostID != want {
			t.Errorf("client %q ran rex with REX_SERVER=%q, want %q", host, status.HostID, want)
		}
	}
}
