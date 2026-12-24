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
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/follow"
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
	agentSocket string
	device      rex.Device
	rexBinary   string
	configs     []string
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != "" && !slices.Contains(*s, trimmed) {
		*s = append(*s, trimmed)
	}
	return nil
}

func parseFlags(args []string, errOut io.Writer) (cliOptions, error) {
	fs := flag.NewFlagSet("follow-agent", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var opts cliOptions
	var device string
	var configs stringListFlag

	fs.StringVar(&opts.agentSocket, "agent", "", "local SSH agent Unix socket path to forward (required)")
	fs.Var(&configs, "config", "TOML policy file path (repeatable; defaults to follow-agent.toml + follow-agent.local.toml in Rex config dir)")
	fs.StringVar(&device, "device", "", "Rex app device label (defaults to macOS ComputerName)")
	fs.StringVar(&opts.rexBinary, "rex", "", "path to rex CLI executable")

	if err := fs.Parse(args); err != nil {
		return cliOptions{}, err
	}
	if strings.TrimSpace(opts.agentSocket) == "" {
		return cliOptions{}, errMissingAgent
	}
	opts.device = rex.Device(strings.TrimSpace(device))
	opts.configs = configs
	return opts, nil
}

func resolvePolicySources(explicit []string) ([]policy.Source, error) {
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
		{Path: filepath.Join(configDir, "follow-agent.toml"), Optional: true},
		{Path: filepath.Join(configDir, "follow-agent.local.toml"), Optional: true},
	}, nil
}

func rexConfigDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "rex"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("resolving home directory: %w: %v", errResolveConfigDir, err)
	}
	return filepath.Join(home, ".config", "rex"), nil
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

func (c followClient) StartForward(ctx context.Context, session rex.SessionID, agentSocket string) (follow.ForwardProc, error) {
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
	if opts.rexBinary != "" {
		clientOpts = append(clientOpts, rex.WithBinary(opts.rexBinary))
	}

	localClient, err := rex.NewClient("", clientOpts...)
	if err != nil {
		return fmt.Errorf("configuring local rex client: %w", err)
	}

	sourcePaths := make([]string, 0, len(sources))
	for _, src := range sources {
		sourcePaths = append(sourcePaths, src.Path)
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
