package rex

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
)

const (
	defaultCallTimeout      = 10 * time.Second
	eventStopWaitDelay      = 3 * time.Second
	defaultForwardStopDelay = 12 * time.Second // exceeds rex's 10s RPC timeout; 12s + 5s cleanup < launchd's 25s ExitTimeOut
	maxStderrBytes          = 4096
)

var (
	// ErrBinaryNotFound indicates the `rex` CLI executable could not be located.
	ErrBinaryNotFound = errors.New("rex CLI executable not found")
	// ErrCommandFailed indicates a `rex` CLI invocation exited unsuccessfully.
	ErrCommandFailed = errors.New("rex CLI command failed")
	// ErrStreamEnded indicates `rex events` closed its output stream.
	ErrStreamEnded = errors.New("rex event stream ended")
	// ErrForwardKilled indicates `rex forward ssh-agent` did not exit within its SIGINT grace period and was SIGKILLed.
	ErrForwardKilled = errors.New("rex forward force-killed before clean close")
)

// Client drives one target Rex server through the `rex` CLI.
type Client struct {
	bin              fspath.Path
	host             Host
	forwardStopDelay time.Duration
}

// Option configures a Client.
type Option func(*Client)

// WithBinary overrides the path to the `rex` CLI executable.
func WithBinary(path fspath.Path) Option {
	return func(c *Client) {
		c.bin = path
	}
}

// WithForwardStopDelay overrides how long StartForward waits after SIGINT before escalating to SIGKILL.
func WithForwardStopDelay(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.forwardStopDelay = d
		}
	}
}

// NewClient constructs a Client targeting host (`rex -S <host>`), or the local
// server when host is empty.
// It returns ErrBinaryNotFound if the `rex` binary cannot be resolved.
func NewClient(host Host, opts ...Option) (*Client, error) {
	c := &Client{
		host:             host,
		forwardStopDelay: defaultForwardStopDelay,
	}
	for _, opt := range opts {
		opt(c)
	}
	if !c.bin.IsZero() {
		return c, nil
	}
	bin, err := resolveBinary()
	if err != nil {
		return nil, err
	}
	c.bin = bin
	return c, nil
}

func resolveBinary() (fspath.Path, error) {
	if p, err := exec.LookPath("rex"); err == nil {
		if parsed, ok := fspath.Parse(p); ok {
			return parsed, nil
		}
	}
	var candidates []fspath.Path
	if dir, ok := fspath.Parse(os.Getenv("REX_BIN_DIR")); ok {
		candidates = append(candidates, dir.Join("rex"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		if homeDir, ok := fspath.Parse(home); ok {
			// LaunchAgents run with a minimal PATH, so check Rex for Mac's bundled
			// CLI and standard user install paths explicitly.
			candidates = append(candidates,
				homeDir.Join("Library", "Application Support", "com.superlogical.rex", "RexServer", "Versions", "Current", "Rex Server.app", "Contents", "MacOS", "rex"),
				homeDir.Join(".local", "bin", "rex"),
			)
		}
	}
	candidates = append(candidates,
		fspath.MustParse("/Applications/Rex.app/Contents/SharedSupport/bin/rex"),
		fspath.MustParse("/opt/homebrew/bin/rex"),
		fspath.MustParse("/usr/local/bin/rex"),
	)
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate.String()); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return fspath.Path{}, ErrBinaryNotFound
}

// ListClients calls `client.list` on the target server.
func (c *Client) ListClients(ctx context.Context) ([]ClientInfo, error) {
	var resp struct {
		Clients []ClientInfo `json:"clients"`
	}
	if err := c.call(ctx, "client.list", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Clients, nil
}

// ServerStatus calls `server.status` on the target server.
func (c *Client) ServerStatus(ctx context.Context) (ServerStatus, error) {
	var status ServerStatus
	if err := c.call(ctx, "server.status", nil, &status); err != nil {
		return ServerStatus{}, err
	}
	return status, nil
}

// ServerAccount calls `server.whoami` and returns the OS account the server runs as.
func (c *Client) ServerAccount(ctx context.Context) (string, error) {
	var resp struct {
		Account string `json:"account"`
	}
	if err := c.call(ctx, "server.whoami", nil, &resp); err != nil {
		return "", err
	}
	return resp.Account, nil
}

// ListHosts runs `rex hosts list --json` to read saved remote hosts.
func (c *Client) ListHosts(ctx context.Context) (HostList, error) {
	raw, err := c.runCommand(ctx, "rex hosts list", nil, "hosts", "list", "--json")
	if err != nil {
		return HostList{}, err
	}
	var list HostList
	if err := json.Unmarshal(bytes.TrimSpace(raw), &list); err != nil {
		return HostList{}, fmt.Errorf("decoding rex hosts list: %w: %v", ErrCommandFailed, err)
	}
	return list, nil
}

// ListSessions calls `session.list` on the target server.
func (c *Client) ListSessions(ctx context.Context) ([]Session, error) {
	var resp struct {
		Sessions []Session `json:"sessions"`
	}
	if err := c.call(ctx, "session.list", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

// ViewSession calls `session.view` for sessionID on the target server.
func (c *Client) ViewSession(ctx context.Context, sessionID SessionID) (SessionView, error) {
	req := struct {
		SessionID SessionID `json:"session_id"`
	}{SessionID: sessionID}
	var view SessionView
	if err := c.call(ctx, "session.view", req, &view); err != nil {
		return SessionView{}, err
	}
	return view, nil
}

// SendSubscriptionProbe sets a transient CLI client label so the server broadcasts
// a matching `client_changed` event to active `rex events --all` subscribers.
func (c *Client) SendSubscriptionProbe(ctx context.Context, label string) error {
	req := struct {
		Label string `json:"label"`
	}{Label: label}
	return c.call(ctx, "client.set_label", req, nil)
}

// ForwardState is the server-reported state of a tunnel forward (`rex forward ls --json`).
type ForwardState string

const (
	// ForwardStateActive means the client carrying the forward is currently connected.
	ForwardStateActive ForwardState = "active"
	// ForwardStateAway means the client disconnected recently and may still reconnect.
	ForwardStateAway ForwardState = "away"
	// ForwardStateOrphaned means no client carries the forward anymore.
	ForwardStateOrphaned ForwardState = "orphaned"
)

// SSHAgentForward describes one `rex forward ssh-agent` tunnel block on a server.
type SSHAgentForward struct {
	SessionID SessionID
	BlockID   BlockID
	State     ForwardState
}

// ListSSHAgentForwards lists `rex forward ssh-agent` tunnel blocks in sessionID,
// or across every session on the server when sessionID is empty.
// Manual `rex forward new` tunnels lack `"ssh_agent": true` and are excluded.
func (c *Client) ListSSHAgentForwards(ctx context.Context, sessionID SessionID) ([]SSHAgentForward, error) {
	args := []string{"forward", "ls"}
	if sessionID == "" {
		args = append(args, "-A")
	} else {
		args = append(args, "-s", string(sessionID))
	}
	args = append(args, "--short=false", "--json")

	raw, err := c.runCommand(ctx, "rex forward ls", nil, args...)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Forwards []struct {
			SessionID SessionID    `json:"session_id"`
			BlockID   BlockID      `json:"block_id"`
			State     ForwardState `json:"state"`
			Direction string       `json:"direction"`
		} `json:"forwards"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return nil, fmt.Errorf("decoding rex forward ls: %w: %v", ErrCommandFailed, err)
	}

	var forwards []SSHAgentForward
	for _, entry := range resp.Forwards {
		if entry.Direction != "remote" {
			continue
		}
		sid := cmp.Or(entry.SessionID, sessionID)
		if sid == "" || entry.BlockID == "" {
			continue
		}
		isAgent, err := c.isSSHAgentForwardBlock(ctx, sid, entry.BlockID)
		if err != nil {
			return nil, err
		}
		if !isAgent {
			continue
		}
		forwards = append(forwards, SSHAgentForward{
			SessionID: sid,
			BlockID:   entry.BlockID,
			State:     entry.State,
		})
	}
	return forwards, nil
}

func (c *Client) isSSHAgentForwardBlock(ctx context.Context, sessionID SessionID, blockID BlockID) (bool, error) {
	req := struct {
		SessionID SessionID `json:"session_id"`
		BlockID   BlockID   `json:"block_id"`
		Method    string    `json:"method"`
	}{
		SessionID: sessionID,
		BlockID:   blockID,
		Method:    "info",
	}
	body, err := json.Marshal(req)
	if err != nil {
		return false, fmt.Errorf("marshaling block.method request: %w: %v", ErrCommandFailed, err)
	}

	raw, stderr, err := c.runCommandRaw(ctx, body, "api", "call", "block.method", "-")
	if err != nil {
		if isMissingTarget(ctx, err, stderr) {
			return false, nil
		}
		return false, wrapExecError("rex api call block.method", err, stderr)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, nil
	}
	var info struct {
		SSHAgent bool `json:"ssh_agent"`
	}
	if err := json.Unmarshal(trimmed, &info); err != nil {
		return false, fmt.Errorf("decoding block.method response: %w: %v", ErrCommandFailed, err)
	}
	return info.SSHAgent, nil
}

func isMissingTarget(ctx context.Context, err error, stderr string) bool {
	if ctx.Err() != nil {
		return false
	}
	exitErr, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return false
	}
	if exitErr.ExitCode() == 3 {
		return true
	}
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "not_found") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "status=404")
}

// CloseForward runs `rex -S <host> forward close -s <sessionID> <blockID>`
// to close a specific forward tunnel block by ID.
func (c *Client) CloseForward(ctx context.Context, sessionID SessionID, blockID BlockID) error {
	_, err := c.runCommand(ctx, "rex forward close", nil, "forward", "close", "-s", string(sessionID), string(blockID))
	return err
}

func (c *Client) call(ctx context.Context, method string, in, out any) error {
	body := []byte("{}")
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("marshaling %s request: %w: %v", method, ErrCommandFailed, err)
		}
		body = encoded
	}

	raw, err := c.runCommand(ctx, "rex api call "+method, body, "api", "call", method, "-")
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if out == nil || len(trimmed) == 0 {
		return nil
	}
	if err := json.Unmarshal(trimmed, out); err != nil {
		return fmt.Errorf("decoding %s response: %w: %v", method, ErrCommandFailed, err)
	}
	return nil
}

func (c *Client) runCommand(ctx context.Context, op string, stdin []byte, args ...string) ([]byte, error) {
	stdout, stderr, err := c.runCommandRaw(ctx, stdin, args...)
	if err != nil {
		return nil, wrapExecError(op, err, stderr)
	}
	return stdout, nil
}

func (c *Client) runCommandRaw(ctx context.Context, stdin []byte, args ...string) ([]byte, string, error) {
	callCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		callCtx, cancel = context.WithTimeout(ctx, defaultCallTimeout)
		defer cancel()
	}

	cmd := c.command(callCtx, eventStopWaitDelay, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout bytes.Buffer
	var stderr tailBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, stderr.String(), err
	}
	return stdout.Bytes(), "", nil
}

// EventStream reads newline-delimited JSON events from `rex events --all --json`.
type EventStream struct {
	cancel   context.CancelFunc
	reader   *bufio.Reader
	cmd      *exec.Cmd
	stderr   *tailBuffer
	waitOnce sync.Once
	waitErr  error
}

// OpenEvents starts `rex -S <host> events --all --json`.
func (c *Client) OpenEvents(ctx context.Context) (*EventStream, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	cmd := c.command(streamCtx, eventStopWaitDelay, "events", "--all", "--json")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("opening events stdout pipe: %w: %v", ErrCommandFailed, err)
	}
	stderr := &tailBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, wrapExecError("starting rex events", err, stderr.String())
	}
	return &EventStream{
		cancel: cancel,
		reader: bufio.NewReader(stdout),
		cmd:    cmd,
		stderr: stderr,
	}, nil
}

// Next blocks until the next event arrives or the stream ends.
// Using bufio.Reader.ReadBytes avoids bufio.Scanner's 64 KiB token limit on large terminal events.
func (s *EventStream) Next() (Event, error) {
	for {
		line, err := s.reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			ev, parseErr := ParseEvent(trimmed)
			if parseErr != nil {
				return nil, parseErr
			}
			return ev, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, s.reap()
			}
			return nil, fmt.Errorf("reading rex events: %w: %v", ErrStreamEnded, errors.Join(err, s.reap()))
		}
	}
}

// Close interrupts `rex events` and waits for process exit.
func (s *EventStream) Close() error {
	s.cancel()
	return s.reap()
}

func (s *EventStream) reap() error {
	s.waitOnce.Do(func() {
		if err := s.cmd.Wait(); err != nil {
			s.waitErr = wrapExecError("rex events", err, s.stderr.String())
			return
		}
		s.waitErr = ErrStreamEnded
	})
	return s.waitErr
}

// Forward represents a running `rex forward ssh-agent` tunnel subprocess.
type Forward struct {
	cmd    *exec.Cmd
	stderr *tailBuffer
}

// StartForward launches `rex -S <host> forward ssh-agent -s <session> --agent <socket>`.
// Cancelling ctx sends SIGINT so the remote session cleanly falls back to its local SSH agent.
func (c *Client) StartForward(ctx context.Context, sessionID SessionID, agentSocket fspath.Path) (*Forward, error) {
	cmd := c.command(ctx, c.forwardStopDelay, "forward", "ssh-agent", "-s", string(sessionID), "--agent", agentSocket.String())
	stderr := &tailBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, wrapExecError("starting rex forward ssh-agent", err, stderr.String())
	}
	return &Forward{cmd: cmd, stderr: stderr}, nil
}

// Wait blocks until the forward subprocess exits.
// Exit status 0 returns nil (meaning another device's forward took over, or the session closed).
// If the process ignored SIGINT past WaitDelay and had to be SIGKILLed, Wait wraps ErrForwardKilled.
func (f *Forward) Wait() error {
	if err := f.cmd.Wait(); err != nil {
		if wasForceKilled(err, f.cmd.ProcessState) {
			return fmt.Errorf("rex forward ssh-agent: %w: %v", ErrForwardKilled, err)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return wrapExecError("rex forward ssh-agent", err, f.stderr.String())
	}
	return nil
}

func wasForceKilled(waitErr error, state *os.ProcessState) bool {
	if errors.Is(waitErr, exec.ErrWaitDelay) {
		return true
	}
	if state == nil {
		return false
	}
	ws, ok := state.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
}

func (c *Client) command(ctx context.Context, waitDelay time.Duration, args ...string) *exec.Cmd {
	// A monitor must not bring back a server that the user stopped.
	argv := []string{"--autostart=false"}
	if c.host != "" {
		argv = append(argv, "-S", string(c.host))
	}
	argv = append(argv, args...)
	cmd := exec.CommandContext(ctx, c.bin.String(), argv...)
	if c.host == "" {
		// REX_SERVER would redirect commands meant for this machine's own server.
		cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
			return strings.HasPrefix(kv, "REX_SERVER=")
		})
	}
	cmd.Cancel = func() error {
		return cmd.Process.Signal(os.Interrupt)
	}
	cmd.WaitDelay = waitDelay
	return cmd
}

func wrapExecError(op string, err error, stderr string) error {
	detail := strings.TrimSpace(stderr)
	if detail != "" {
		return fmt.Errorf("%s: %w: %v (%s)", op, ErrCommandFailed, err, detail)
	}
	return fmt.Errorf("%s: %w: %v", op, ErrCommandFailed, err)
}

type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > maxStderrBytes {
		b.buf = b.buf[len(b.buf)-maxStderrBytes:]
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
