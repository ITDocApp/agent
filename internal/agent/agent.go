// Package agent ties everything together: registration, configuration
// polling, network scans, presence monitoring and updates.
package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/backup"
	"github.com/itdocapp/agent/internal/collect"
	"github.com/itdocapp/agent/internal/keys"
	"github.com/itdocapp/agent/internal/monitor"
	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/scanner"
	"github.com/itdocapp/agent/internal/updater"
	"github.com/itdocapp/agent/internal/version"
)

const (
	defaultPoll     = 5 * time.Minute
	updateEvery     = 6 * time.Hour
	schedulerTick   = 30 * time.Second
	monitorTick     = 15 * time.Second
	backupTick      = time.Minute
	backupTimeout   = 20 * time.Second
	registerBackoff = time.Minute
)

// Agent is one running agent process.
type Agent struct {
	Client     *api.Client
	Keys       *keys.Pair
	KnownHosts *collect.KnownHosts
	Log        *slog.Logger
	Executable string
	// RootCAs are the authorities trusted on management systems (nil: the system ones).
	RootCAs *x509.CertPool
	// IntegrationSSH allows SSH integrations (commands approved in ITDoc).
	IntegrationSSH bool
	// IntegrationSSHCommands narrows the approved commands this agent runs (empty: all).
	IntegrationSSHCommands []string

	prober    *scanner.DefaultProber
	neighbors scanner.Neighbors
	monitor   *monitor.Monitor
	backups   *backup.Runner

	mu          sync.RWMutex
	config      api.RemoteConfig
	etag        string
	credentials map[string]remote.Credential
	templates   []collect.Template
	nextScan    map[string]time.Time

	nextCollect      map[string]time.Time // device ID → next direct reading
	collectSignature map[string]string    // device ID → address and credentials last planned

	integrationAttempts map[string]time.Time // integration ID → last reading started
	reach               map[string]reach     // integration ID → whether its address is in the networks
}

// New prepares an agent; Run starts it.
func New(client *api.Client, pair *keys.Pair, known *collect.KnownHosts, log *slog.Logger, executable string) *Agent {
	prober := &scanner.DefaultProber{Timeout: time.Second}
	neighbors := scanner.System()
	return &Agent{
		Client:     client,
		Keys:       pair,
		KnownHosts: known,
		Log:        log,
		Executable: executable,
		prober:     prober,
		neighbors:  neighbors,
		monitor:    &monitor.Monitor{Prober: prober, Neighbors: neighbors, Reporter: client, Log: log},
		backups:    &backup.Runner{Reporter: client, Read: backup.SSHReader(known, backupTimeout), Log: log},
		nextScan:   map[string]time.Time{},

		nextCollect:      map[string]time.Time{},
		collectSignature: map[string]string{},

		integrationAttempts: map[string]time.Time{},
		reach:               map[string]reach{},
	}
}

// Run works until the context ends; it returns updater.ErrRestart after an update.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.register(ctx); err != nil {
		return err
	}
	if err := a.refresh(ctx); err != nil {
		a.Log.Warn("configuration not loaded yet", "error", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	restart := make(chan struct{}, 1)

	var wg sync.WaitGroup
	wg.Add(6)
	go func() { defer wg.Done(); a.pollConfig(ctx) }()
	go func() { defer wg.Done(); a.scheduleScans(ctx) }()
	go func() { defer wg.Done(); a.scheduleCollections(ctx) }()
	go func() { defer wg.Done(); a.monitor.Run(ctx, monitorTick) }()
	go func() { defer wg.Done(); a.backups.Run(ctx, backupTick) }()
	go func() { defer wg.Done(); a.scheduleIntegrations(ctx) }()
	if reason := updater.Disabled(version.ReleasePublicKey); reason == "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a.update(ctx) {
				restart <- struct{}{}
			}
		}()
	} else {
		a.Log.Info("automatic updates off", "reason", reason)
	}

	restarted := false
	select {
	case <-ctx.Done():
	case <-restart:
		restarted = true
	}
	cancel()
	wg.Wait()
	if restarted {
		return updater.ErrRestart
	}
	return nil
}

// register binds this key to the credential (first time) or refreshes the installation.
func (a *Agent) register(ctx context.Context) error {
	hostname, _ := os.Hostname()
	for {
		registered, err := a.Client.Register(ctx, api.Registration{
			PublicKey: a.Keys.PublicKey(),
			Hostname:  hostname,
			OS:        version.OS(),
			Arch:      version.Arch(),
			Version:   version.Version,
		})
		if err == nil {
			a.Log.Info("registered", "installation", registered.InstallationID, "key", registered.PublicKeyFingerprint)
			return nil
		}
		var apiErr *api.Error
		if errors.As(err, &apiErr) && (apiErr.Status == 401 || apiErr.Status == 403 || apiErr.Status == 409) {
			// Wrong key, missing scope or another agent's key: retrying will not help until someone acts.
			a.Log.Error("registration refused", "error", err, "key", a.Keys.Fingerprint())
		} else {
			a.Log.Warn("ITDoc not reachable, retrying", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(registerBackoff):
		}
	}
}

func (a *Agent) pollConfig(ctx context.Context) {
	for {
		a.mu.RLock()
		interval := time.Duration(a.config.Agent.PollIntervalSeconds) * time.Second
		a.mu.RUnlock()
		if interval <= 0 {
			interval = defaultPoll
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		if err := a.refresh(ctx); err != nil && ctx.Err() == nil {
			a.Log.Warn("configuration not refreshed", "error", err)
		}
	}
}

// refresh downloads the configuration when it changed (ETag) and applies it.
func (a *Agent) refresh(ctx context.Context) error {
	a.mu.RLock()
	etag := a.etag
	a.mu.RUnlock()

	config, newEtag, err := a.Client.Config(ctx, etag)
	if errors.Is(err, api.ErrNotModified) {
		return nil
	}
	if errors.Is(err, api.ErrNotRegistered) {
		if err := a.register(ctx); err != nil {
			return err
		}
		config, newEtag, err = a.Client.Config(ctx, "")
	}
	if err != nil {
		return err
	}

	credentials, errs := remote.OpenCredentials(a.Keys, config.Credentials)
	for _, err := range errs {
		a.Log.Error("device credential not usable", "error", err)
	}
	templates, errs := collect.CompileTemplates(config.Templates)
	for _, err := range errs {
		a.Log.Warn("collection template skipped", "error", err)
	}

	a.mu.Lock()
	a.config, a.etag, a.credentials, a.templates = config, newEtag, credentials, templates
	known := map[string]bool{}
	for _, scope := range config.Scopes {
		known[scope.ID] = true
		if _, ok := a.nextScan[scope.ID]; !ok {
			a.nextScan[scope.ID] = time.Time{} // new network: scan now
		}
	}
	for id := range a.nextScan {
		if !known[id] {
			delete(a.nextScan, id)
		}
	}
	a.planCollections(config.CollectTargets)
	a.mu.Unlock()

	a.monitor.SetTargets(monitorTargets(config))
	a.backups.Set(config.ConfigBackups, credentials)
	a.Log.Info("configuration applied", "networks", len(config.Scopes), "credentials", len(credentials), "templates", len(templates), "monitored", len(config.MonitorTargets), "read_directly", len(config.CollectTargets), "config_backups", len(config.ConfigBackups), "integrations", len(config.Integrations))
	return nil
}

func monitorTargets(config api.RemoteConfig) []monitor.Target {
	intervals := map[string]time.Duration{}
	for _, scope := range config.Scopes {
		intervals[scope.ID] = time.Duration(scope.MonitorIntervalSeconds) * time.Second
	}
	targets := make([]monitor.Target, 0, len(config.MonitorTargets))
	for _, target := range config.MonitorTargets {
		if target.IP == nil {
			continue
		}
		addr, err := netip.ParseAddr(*target.IP)
		if err != nil {
			continue
		}
		interval := monitor.DefaultInterval
		if target.ScopeID != nil && intervals[*target.ScopeID] > 0 {
			interval = intervals[*target.ScopeID]
		}
		targets = append(targets, monitor.Target{DeviceID: target.DeviceID, IP: addr, MACs: target.MACs, Interval: interval})
	}
	return targets
}

// scheduleScans runs the due networks one at a time, to keep the load low.
func (a *Agent) scheduleScans(ctx context.Context) {
	ticker := time.NewTicker(schedulerTick)
	defer ticker.Stop()
	for {
		for _, scope := range a.dueScopes(time.Now()) {
			if ctx.Err() != nil {
				return
			}
			started := time.Now()
			if err := a.Scan(ctx, scope); err != nil && ctx.Err() == nil {
				a.Log.Warn("scan failed", "network", scope.Name, "error", err)
			}
			interval := time.Duration(scope.ScanIntervalMinutes) * time.Minute
			if interval < 5*time.Minute {
				interval = time.Hour
			}
			a.mu.Lock()
			if _, ok := a.nextScan[scope.ID]; ok {
				a.nextScan[scope.ID] = started.Add(interval)
			}
			a.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) dueScopes(now time.Time) []api.Scope {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var due []api.Scope
	for _, scope := range a.config.Scopes {
		if next, ok := a.nextScan[scope.ID]; ok && !now.Before(next) {
			due = append(due, scope)
		}
	}
	return due
}

// update checks now and then every few hours; true when a new binary is in place.
func (a *Agent) update(ctx context.Context) bool {
	u := &updater.Updater{Source: a.Client, PublicKey: version.ReleasePublicKey, Executable: a.Executable, Log: a.Log}
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
		}
		a.mu.RLock()
		enabled := a.config.Agent.AutoUpdate
		a.mu.RUnlock()
		if enabled {
			err := u.Check(ctx)
			if errors.Is(err, updater.ErrRestart) {
				a.Log.Info("update installed, restarting")
				return true
			}
			if err != nil && ctx.Err() == nil {
				a.Log.Warn("update not installed", "error", err)
			}
		}
		timer.Reset(updateEvery)
	}
}

// Describe is a short line for logs and the CLI.
func (a *Agent) Describe() string {
	return fmt.Sprintf("itdoc-agent %s (%s/%s), key %s", version.Version, version.OS(), version.Arch(), a.Keys.Fingerprint())
}
