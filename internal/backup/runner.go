package backup

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/collect"
	"github.com/itdocapp/agent/internal/remote"
)

// Reporter sends a result to ITDoc (the API client).
type Reporter interface {
	ConfigBackup(ctx context.Context, report api.ConfigBackupReport) (api.ConfigBackupResult, error)
}

// Reader reads one device configuration (SSH in production, a fake in tests).
type Reader func(ctx context.Context, addr netip.Addr, credential remote.Credential, driver string) (string, error)

// Runner reads the due devices one at a time and reports each result.
type Runner struct {
	Reporter Reporter
	Read     Reader
	Log      *slog.Logger
	// Resolve turns a host name into an address (net.DefaultResolver by default).
	Resolve func(ctx context.Context, host string) (netip.Addr, error)

	mu          sync.Mutex
	targets     []api.ConfigBackup
	credentials map[string]remote.Credential
	lastRun     map[string]time.Time
	lastRequest map[string]string
}

// SSHReader reads with the driver's fixed export command.
func SSHReader(known *collect.KnownHosts, timeout time.Duration) Reader {
	return func(ctx context.Context, addr netip.Addr, credential remote.Credential, driver string) (string, error) {
		session, err := collect.DialSSH(ctx, addr, credential, known, timeout)
		if err != nil {
			return "", err
		}
		defer session.Close()
		return session.Export(ctx, driver)
	}
}

// Set replaces the devices and credentials after a configuration refresh.
func (r *Runner) Set(targets []api.ConfigBackup, credentials map[string]remote.Credential) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targets = append([]api.ConfigBackup(nil), targets...)
	r.credentials = credentials
	if r.lastRun == nil {
		r.lastRun = map[string]time.Time{}
		r.lastRequest = map[string]string{}
	}
	known := map[string]bool{}
	for _, target := range targets {
		known[target.TargetID] = true
	}
	for id := range r.lastRun {
		if !known[id] {
			delete(r.lastRun, id)
			delete(r.lastRequest, id)
		}
	}
}

// Due returns the devices to read now: never read since start, interval
// elapsed, or a new "run now" request.
func (r *Runner) Due(now time.Time) []api.ConfigBackup {
	r.mu.Lock()
	defer r.mu.Unlock()
	var due []api.ConfigBackup
	for _, target := range r.targets {
		last, ran := r.lastRun[target.TargetID]
		interval := time.Duration(target.IntervalMinutes) * time.Minute
		if interval < 15*time.Minute {
			interval = 24 * time.Hour
		}
		requested := target.RunRequestedAt != nil && *target.RunRequestedAt != r.lastRequest[target.TargetID]
		if !ran || !now.Before(last.Add(interval)) || requested {
			due = append(due, target)
		}
	}
	return due
}

// Run checks every tick until the context ends.
func (r *Runner) Run(ctx context.Context, tick time.Duration) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		for _, target := range r.Due(time.Now()) {
			if ctx.Err() != nil {
				return
			}
			r.Backup(ctx, target)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Backup reads one device and reports the result; it never returns an error:
// failures are reported to ITDoc and logged.
func (r *Runner) Backup(ctx context.Context, target api.ConfigBackup) {
	r.mu.Lock()
	credential, ok := r.credentials[target.CredentialID]
	r.lastRun[target.TargetID] = time.Now()
	if target.RunRequestedAt != nil {
		r.lastRequest[target.TargetID] = *target.RunRequestedAt
	}
	r.mu.Unlock()

	report := api.ConfigBackupReport{TargetID: target.TargetID, Status: "failed"}
	content, err := r.read(ctx, target, credential, ok)
	if err != nil {
		report.Error = truncate(err.Error(), 1000)
	} else {
		sum := sha256.Sum256([]byte(content))
		report.Status = "ok"
		report.SHA256 = hex.EncodeToString(sum[:])
		if target.LastSHA256 == nil || *target.LastSHA256 != report.SHA256 {
			report.ContentBase64 = base64.StdEncoding.EncodeToString([]byte(content))
		}
	}

	result, err := r.Reporter.ConfigBackup(ctx, report)
	var apiErr *api.Error
	if err != nil && report.ContentBase64 == "" && report.Status == "ok" && errors.As(err, &apiErr) && apiErr.Status == 422 {
		// ITDoc has another version than we thought: send the content.
		report.ContentBase64 = base64.StdEncoding.EncodeToString([]byte(content))
		result, err = r.Reporter.ConfigBackup(ctx, report)
	}
	switch {
	case err != nil:
		r.Log.Warn("configuration backup not sent", "host", target.Host, "error", err)
	case report.Status == "failed":
		r.Log.Warn("configuration backup failed", "host", target.Host, "driver", target.Driver, "error", report.Error)
	default:
		r.Log.Info("configuration backup", "host", target.Host, "driver", target.Driver, "changed", result.Changed)
	}
}

func (r *Runner) read(ctx context.Context, target api.ConfigBackup, credential remote.Credential, ok bool) (string, error) {
	if !ok {
		return "", errors.New("credential not available to this agent")
	}
	if !credential.AllowedAt(target.Host) {
		return "", fmt.Errorf("the credential may not be sent to %s", target.Host)
	}
	if _, known := collect.ExportCommand(target.Driver); !known {
		return "", fmt.Errorf("driver %q not supported by this agent version", target.Driver)
	}
	addr, err := r.resolve(ctx, target.Host)
	if err != nil {
		return "", err
	}
	raw, err := r.Read(ctx, addr, credential, target.Driver)
	if err != nil {
		return "", err
	}
	content := Normalize(target.Driver, raw)
	if strings.TrimSpace(content) == "" {
		return "", errors.New("the device returned an empty configuration")
	}
	if target.MaskSecrets {
		content = Mask(target.Driver, content)
	}
	return content, nil
}

func (r *Runner) resolve(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr, nil
	}
	if r.Resolve != nil {
		return r.Resolve(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve %s: no address", host)
	}
	return addrs[0].Unmap(), nil
}

func truncate(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return text[:limit]
}
