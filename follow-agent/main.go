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
	"syscall"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/fspath"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/policy"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/supervisor"
)

const scutilTimeout = 5 * time.Second

var (
	errMissingAgent     = errors.New("--agent SOCKET is required")
	errDetectDevice     = errors.New("cannot determine local device name")
	errResolveConfigDir = errors.New("cannot determine rex config directory")
)

type cliOptions struct {
	agentSocket fspath.Path
	device      rex.Device
	rexBinary   fspath.Path
	configs     []fspath.Path
}

type pathListFlag []fspath.Path

func (p *pathListFlag) String() string {
	parts := make([]string, 0, len(*p))
	for _, item := range *p {
		parts = append(parts, item.String())
	}
	return strings.Join(parts, ",")
}

func (p *pathListFlag) Set(value string) error {
	parsed, ok := fspath.Parse(value)
	if ok && !slices.Contains(*p, parsed) {
		*p = append(*p, parsed)
	}
	return nil
}

func parseFlags(args []string, errOut io.Writer) (cliOptions, error) {
	fs := flag.NewFlagSet("follow-agent", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var agentRaw string
	var device string
	var rexRaw string
	var configs pathListFlag

	fs.StringVar(&agentRaw, "agent", "", "local SSH agent Unix socket path to forward (required)")
	fs.Var(&configs, "config", "TOML policy file path (repeatable; defaults to follow-agent.toml + follow-agent.local.toml in Rex config dir)")
	fs.StringVar(&device, "device", "", "Rex app device label (defaults to macOS ComputerName)")
	fs.StringVar(&rexRaw, "rex", "", "path to rex CLI executable")

	if err := fs.Parse(args); err != nil {
		return cliOptions{}, err
	}
	agentSocket, ok := fspath.Parse(agentRaw)
	if !ok {
		return cliOptions{}, errMissingAgent
	}
	rexBinary, _ := fspath.Parse(rexRaw)
	return cliOptions{
		agentSocket: agentSocket,
		device:      rex.Device(strings.TrimSpace(device)),
		rexBinary:   rexBinary,
		configs:     configs,
	}, nil
}

func resolvePolicySources(explicit []fspath.Path) ([]policy.Source, error) {
	if len(explicit) > 0 {
		sources := make([]policy.Source, 0, len(explicit))
		for _, p := range explicit {
			sources = append(sources, policy.Source{Path: p, Optional: false})
		}
		return sources, nil
	}

	configDir, err := rexConfigDir()
	if err != nil {
		return nil, err
	}
	return []policy.Source{
		{Path: configDir.Join("follow-agent.toml"), Optional: true},
		{Path: configDir.Join("follow-agent.local.toml"), Optional: true},
	}, nil
}

func rexConfigDir() (fspath.Path, error) {
	if xdg, ok := fspath.Parse(os.Getenv("XDG_CONFIG_HOME")); ok {
		return xdg.Join("rex"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fspath.Path{}, fmt.Errorf("resolving home directory: %w: %v", errResolveConfigDir, err)
	}
	homeDir, ok := fspath.Parse(home)
	if !ok {
		return fspath.Path{}, fmt.Errorf("empty home directory: %w", errResolveConfigDir)
	}
	return homeDir.Join(".config", "rex"), nil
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

// followClient narrows rex.Client's concrete return types to the interfaces follow and supervisor declare.
type followClient struct{ *rex.Client }

func (c followClient) OpenEvents(ctx context.Context) (follow.EventReader, error) {
	return c.Client.OpenEvents(ctx)
}

func (c followClient) StartForward(ctx context.Context, session rex.SessionID, agentSocket fspath.Path) (follow.ForwardProc, error) {
	return c.Client.StartForward(ctx, session, agentSocket)
}

func run(ctx context.Context, args []string, reloadSignals <-chan os.Signal, logger *slog.Logger, errOut io.Writer) error {
	opts, err := parseFlags(args, errOut)
	if err != nil {
		return err
	}
	sources, err := resolvePolicySources(opts.configs)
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
	if !opts.rexBinary.IsZero() {
		clientOpts = append(clientOpts, rex.WithBinary(opts.rexBinary))
	}

	localClient, err := rex.NewClient("", clientOpts...)
	if err != nil {
		return fmt.Errorf("configuring local rex client: %w", err)
	}

	sourcePaths := make([]string, 0, len(sources))
	for _, src := range sources {
		sourcePaths = append(sourcePaths, src.Path.String())
	}
	logger.Info("starting follow-agent",
		"device", string(opts.device),
		"policy_files", sourcePaths,
		"agent_socket", opts.agentSocket,
	)

	env := supervisor.Env{
		Local: followClient{localClient},
		NewClient: func(endpoint rex.Host) (supervisor.HostClient, error) {
			c, clientErr := rex.NewClient(endpoint, clientOpts...)
			if clientErr != nil {
				return nil, clientErr
			}
			return followClient{c}, nil
		},
	}
	if err := supervisor.Run(ctx, env, supervisor.Config{
		Device:        opts.device,
		AgentSocket:   opts.agentSocket,
		PolicySources: sources,
		ReloadSignals: reloadSignals,
		Logger:        logger,
	}); err != nil {
		return err
	}

	logger.Info("follow-agent shut down")
	return nil
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reloadCh := make(chan os.Signal, 1)
	signal.Notify(reloadCh, syscall.SIGHUP)
	defer signal.Stop(reloadCh)

	if err := run(ctx, os.Args[1:], reloadCh, logger, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			logger.Error("follow-agent exited with error", "err", err)
			os.Exit(1)
		}
	}
}
