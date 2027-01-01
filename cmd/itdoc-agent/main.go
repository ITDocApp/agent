// Command itdoc-agent scans the networks configured in ITDoc, reports the
// devices it finds and monitors whether the linked ones are online.
//
//	itdoc-agent install -url https://acme.itdoc.cloud/api/v1 -key itd_ak_…   install and start the service
//	itdoc-agent run                                                          run in the foreground (containers, debugging)
//	itdoc-agent scan -network 192.168.1.0/24                                 one local scan, printed, nothing sent
//	itdoc-agent status | start | stop | uninstall | version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/itdocapp/agent/internal/agent"
	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/collect"
	"github.com/itdocapp/agent/internal/config"
	"github.com/itdocapp/agent/internal/keys"
	"github.com/itdocapp/agent/internal/secure"
	"github.com/itdocapp/agent/internal/service"
	"github.com/itdocapp/agent/internal/tlsutil"
	"github.com/itdocapp/agent/internal/updater"
	"github.com/itdocapp/agent/internal/version"
)

func main() {
	command := "run"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}

	var err error
	switch command {
	case "run":
		err = run(args)
	case "install":
		err = install(args)
	case "uninstall", "start", "stop", "restart":
		err = control(command, args)
	case "status":
		err = status(args)
	case "scan":
		err = scan(args)
	case "version":
		fmt.Printf("itdoc-agent %s %s/%s\n", version.Version, version.OS(), version.Arch())
	default:
		err = fmt.Errorf("unknown command %q (run, install, uninstall, start, stop, restart, status, scan, version)", command)
	}
	if errors.Is(err, updater.ErrRestart) {
		os.Exit(service.ExitRestart)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "itdoc-agent:", err)
		os.Exit(1)
	}
}

func configFlag(set *flag.FlagSet) *string {
	return set.String("config", config.DefaultPath(), "configuration file")
}

// run starts the agent, as a service when the manager launched it.
func run(args []string) error {
	set := flag.NewFlagSet("run", flag.ExitOnError)
	path := configFlag(set)
	_ = set.Parse(args)

	start := func(ctx context.Context) error {
		cfg, err := config.Load(*path)
		if err != nil {
			return err
		}
		// Before the log and the key are opened: on Windows the data folder
		// would otherwise inherit "Users: read" from C:\ProgramData.
		if err := secure.Prepare(cfg.DataDir, *path); err != nil {
			return err
		}
		log, err := logger(cfg)
		if err != nil {
			return err
		}
		a, err := build(cfg, log)
		if err != nil {
			log.Error("agent not started", "error", err)
			return err
		}
		log.Info("agent started", "agent", a.Describe(), "server", cfg.ServerURL)
		err = a.Run(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			log.Info("agent stopped", "reason", err)
		}
		return err
	}

	if !service.Interactive() {
		s, err := service.New(start, []string{"run", "-config", *path}, "")
		if err != nil {
			return err
		}
		return s.Run()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := start(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func build(cfg config.Config, log *slog.Logger) (*agent.Agent, error) {
	pair, created, err := keys.LoadOrCreate(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("agent key: %w", err)
	}
	if created {
		log.Info("new agent key created", "fingerprint", pair.Fingerprint())
	}
	roots, err := tlsutil.LoadPool(cfg.CABundle)
	if err != nil {
		return nil, err
	}
	client := api.New(cfg.ServerURL, cfg.APIKey, roots)
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	updater.CleanUp(executable)
	a := agent.New(client, pair, collect.NewKnownHosts(cfg.DataDir), log, executable)
	a.RootCAs = roots
	a.IntegrationSSH = cfg.IntegrationSSHAllowed()
	a.IntegrationSSHCommands = cfg.IntegrationSSHCommands
	return a, nil
}

// logger writes to standard error (journald, docker logs) and, on Windows, to agent.log.
func logger(cfg config.Config) (*slog.Logger, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		level = slog.LevelInfo
	}
	var out io.Writer = os.Stderr
	if runtime.GOOS == "windows" {
		file, err := agent.OpenLogFile(cfg.DataDir)
		if err != nil {
			return nil, err
		}
		out = io.MultiWriter(os.Stderr, file)
	}
	return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level})), nil
}

// install writes the configuration (when given) and installs and starts the service.
func install(args []string) error {
	set := flag.NewFlagSet("install", flag.ExitOnError)
	path := configFlag(set)
	url := set.String("url", "", "ITDoc API base, e.g. https://itdoc.acme.it/api/v1")
	key := set.String("key", "", "API key of the data source (itd_ak_…); \"-\" reads it from standard input")
	keyFile := set.String("key-file", "", "file holding the API key, instead of -key (stays out of the shell history)")
	dataDir := set.String("data-dir", "", "where to keep the agent key")
	caBundle := set.String("ca-bundle", "", "extra certificate authorities (PEM)")
	integrationSSH := set.String("integration-ssh", "", "on: run the SSH commands approved in ITDoc for integrations (off by default)")
	_ = set.Parse(args)

	if err := readKey(key, *keyFile); err != nil {
		return err
	}
	// The default folder holds both the configuration and the key: private
	// before anything is written in it.
	if *path == config.DefaultPath() {
		if err := secure.Dir(filepath.Dir(*path)); err != nil {
			return err
		}
	}

	if *url != "" || *key != "" || *integrationSSH != "" {
		cfg, _ := config.Load(*path)
		if *integrationSSH != "" {
			cfg.IntegrationSSH = *integrationSSH
		}
		if *url != "" {
			cfg.ServerURL = strings.TrimRight(*url, "/")
		}
		if *key != "" {
			cfg.APIKey = *key
		}
		if *dataDir != "" {
			cfg.DataDir = *dataDir
		}
		if *caBundle != "" {
			cfg.CABundle = *caBundle
		}
		if cfg.DataDir == "" {
			cfg.DataDir = config.DefaultDataDir()
		}
		if err := cfg.Validate(); err != nil {
			return err
		}
		if err := config.Save(*path, cfg); err != nil {
			return err
		}
		fmt.Println("configuration written to", *path)
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if err := secure.Prepare(cfg.DataDir, *path); err != nil {
		return err
	}

	// The service runs as SYSTEM/root: its binary goes where only
	// administrators can write, never where it was downloaded.
	executable, err := installBinary()
	if err != nil {
		return err
	}
	fmt.Println("binary installed at", executable)

	s, err := service.New(nil, []string{"run", "-config", *path}, executable)
	if err != nil {
		return err
	}
	if err := service.Control(s, "install"); err != nil {
		return err
	}
	if err := service.Control(s, "start"); err != nil {
		return err
	}
	fmt.Println("service installed and started")
	return nil
}

func control(action string, args []string) error {
	set := flag.NewFlagSet(action, flag.ExitOnError)
	path := configFlag(set)
	_ = set.Parse(args)
	s, err := service.New(nil, []string{"run", "-config", *path}, "")
	if err != nil {
		return err
	}
	return service.Control(s, action)
}

func status(args []string) error {
	set := flag.NewFlagSet("status", flag.ExitOnError)
	path := configFlag(set)
	_ = set.Parse(args)
	s, err := service.New(nil, []string{"run", "-config", *path}, "")
	if err != nil {
		return err
	}
	fmt.Println("service:", service.Status(s))
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Println("configuration:", err)
		return nil
	}
	fmt.Println("server:", cfg.ServerURL)
	if pair, _, err := keys.LoadOrCreate(cfg.DataDir); err == nil {
		fmt.Println("agent key:", pair.Fingerprint())
	}
	return nil
}

// scan runs one local scan and prints what would be sent; nothing reaches ITDoc.
func scan(args []string) error {
	set := flag.NewFlagSet("scan", flag.ExitOnError)
	network := set.String("network", "", "networks to scan, comma separated (192.168.1.0/24)")
	exclude := set.String("exclude", "", "addresses or networks to skip, comma separated")
	dnsServers := set.String("dns", "", "DNS servers for reverse lookup, comma separated")
	netbios := set.Bool("netbios", true, "ask NetBIOS names")
	ports := set.String("ports", "22,80,443,445,3389,9100,161", "TCP ports to try")
	verbose := set.Bool("v", false, "debug log")
	_ = set.Parse(args)
	if *network == "" {
		return errors.New("scan needs -network")
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	scope := api.Scope{
		ID:             "local",
		Name:           "local",
		CIDRs:          split(*network),
		Excluded:       split(*exclude),
		DNSServers:     split(*dnsServers),
		ResolveNetBIOS: *netbios,
	}
	for _, port := range split(*ports) {
		var value int
		if _, err := fmt.Sscan(port, &value); err == nil && value > 0 && value < 65536 {
			scope.TCPPorts = append(scope.TCPPorts, value)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a := agent.New(nil, nil, nil, log, "")
	observations, err := a.Observe(ctx, scope)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(observations)
}

func split(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
