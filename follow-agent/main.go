package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

const scutilTimeout = 5 * time.Second

var (
	errMissingAgent = errors.New("--agent SOCKET is required")
	errMissingHost  = errors.New("at least one --host LABEL is required")
	errDetectDevice = errors.New("cannot determine local device name")
)

type cliOptions struct {
	agentSocket string
	device      rex.Device
	rexBinary   string
	hosts       []rex.Host
}

type hostListFlag []rex.Host

func (h *hostListFlag) String() string {
	parts := make([]string, 0, len(*h))
	for _, host := range *h {
		parts = append(parts, string(host))
	}
	return strings.Join(parts, ",")
}

func (h *hostListFlag) Set(value string) error {
	for part := range strings.SplitSeq(value, ",") {
		label := rex.Host(strings.TrimSpace(part))
		if label != "" && !slices.Contains(*h, label) {
			*h = append(*h, label)
		}
	}
	return nil
}

func parseFlags(args []string, errOut io.Writer) (cliOptions, error) {
	fs := flag.NewFlagSet("follow-agent", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var opts cliOptions
	var device string
	var hosts hostListFlag

	fs.StringVar(&opts.agentSocket, "agent", "", "local SSH agent Unix socket path to forward (required)")
	fs.Var(&hosts, "host", "trusted Rex host label to follow (repeatable or comma-separated, required)")
	fs.StringVar(&device, "device", "", "Rex app device label (defaults to macOS ComputerName)")
	fs.StringVar(&opts.rexBinary, "rex", "", "path to rex CLI executable")

	if err := fs.Parse(args); err != nil {
		return cliOptions{}, err
	}
	if strings.TrimSpace(opts.agentSocket) == "" {
		return cliOptions{}, errMissingAgent
	}
	if len(hosts) == 0 {
		return cliOptions{}, errMissingHost
	}
	opts.device = rex.Device(strings.TrimSpace(device))
	opts.hosts = hosts
	return opts, nil
}

func detectComputerName(ctx context.Context) (rex.Device, error) {
	callCtx, cancel := context.WithTimeout(ctx, scutilTimeout)
	defer cancel()

	cmd := exec.CommandContext(callCtx, "scutil", "--get", "ComputerName")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("running scutil --get ComputerName: %w: %v (%s)", errDetectDevice, err, strings.TrimSpace(stderr.String()))
	}
	name := strings.TrimSpace(stdout.String())
	if name == "" {
		return "", fmt.Errorf("empty ComputerName: %w", errDetectDevice)
	}
	return rex.Device(name), nil
}

// followClient narrows rex.Client's concrete return types to the interfaces follow declares.
type followClient struct{ *rex.Client }

func (c followClient) OpenEvents(ctx context.Context) (follow.EventReader, error) {
	return c.Client.OpenEvents(ctx)
}

func (c followClient) StartForward(ctx context.Context, session rex.SessionID, agentSocket string) (follow.ForwardProc, error) {
	return c.Client.StartForward(ctx, session, agentSocket)
}

func run(ctx context.Context, args []string, logger *slog.Logger, errOut io.Writer) error {
	opts, err := parseFlags(args, errOut)
	if err != nil {
		return err
	}
	if opts.device == "" {
		dev, err := detectComputerName(ctx)
		if err != nil {
			return err
		}
		opts.device = dev
	}

	var clientOpts []rex.Option
	if opts.rexBinary != "" {
		clientOpts = append(clientOpts, rex.WithBinary(opts.rexBinary))
	}

	clients := make([]follow.Client, 0, len(opts.hosts))
	for _, host := range opts.hosts {
		c, err := rex.NewClient(host, clientOpts...)
		if err != nil {
			return fmt.Errorf("configuring host %s: %w", host, err)
		}
		clients = append(clients, followClient{c})
	}

	logger.Info("starting follow-agent",
		"device", string(opts.device),
		"hosts", opts.hosts,
		"agent_socket", opts.agentSocket,
	)

	var wg sync.WaitGroup
	for i, host := range opts.hosts {
		client := clients[i]
		wg.Go(func() {
			follow.Host(ctx, client, follow.Config{
				Host:        host,
				Device:      opts.device,
				AgentSocket: opts.agentSocket,
				Logger:      logger,
			})
		})
	}
	wg.Wait()
	logger.Info("follow-agent shut down")
	return nil
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], logger, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			logger.Error("follow-agent exited with error", "err", err)
			os.Exit(1)
		}
	}
}
