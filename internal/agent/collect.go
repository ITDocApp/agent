package agent

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/collect"
	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/resolve"
	"github.com/itdocapp/agent/internal/scanner"
)

const (
	collectTick        = 30 * time.Second
	collectConcurrency = 8
	defaultCollection  = time.Hour
)

// scheduleCollections reads, each on its own interval, the devices
// ITDoc asks to read directly: devices with their own credentials and
// devices added by hand, also outside every network and also when they do
// not answer the ping.
func (a *Agent) scheduleCollections(ctx context.Context) {
	ticker := time.NewTicker(collectTick)
	defer ticker.Stop()
	for {
		if due := a.dueCollections(time.Now()); len(due) > 0 {
			if err := a.Collect(ctx, due); err != nil && ctx.Err() == nil {
				a.Log.Warn("device readings not sent", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// dueCollections returns the targets to read now and books their next reading.
func (a *Agent) dueCollections(now time.Time) []api.CollectTarget {
	a.mu.Lock()
	defer a.mu.Unlock()
	var due []api.CollectTarget
	for _, target := range a.config.CollectTargets {
		if next, ok := a.nextCollect[target.DeviceID]; ok && now.Before(next) {
			continue
		}
		interval := time.Duration(target.IntervalMinutes) * time.Minute
		if interval < 5*time.Minute {
			interval = defaultCollection
		}
		a.nextCollect[target.DeviceID] = now.Add(interval)
		due = append(due, target)
	}
	return due
}

// planCollections keeps the schedule of unchanged targets; a new target, or
// one whose address or credentials changed, is read at the next tick.
// The caller holds a.mu.
func (a *Agent) planCollections(targets []api.CollectTarget) {
	signatures := make(map[string]string, len(targets))
	for _, target := range targets {
		signature := target.IP + "|" + strings.Join(target.CredentialIDs, ",")
		signatures[target.DeviceID] = signature
		if a.collectSignature[target.DeviceID] != signature {
			delete(a.nextCollect, target.DeviceID)
		}
	}
	for id := range a.nextCollect {
		if _, ok := signatures[id]; !ok {
			delete(a.nextCollect, id)
		}
	}
	a.collectSignature = signatures
}

// Collect reads the targets and sends what it read to ITDoc.
func (a *Agent) Collect(ctx context.Context, targets []api.CollectTarget) error {
	a.mu.RLock()
	collector := &collect.Collector{Templates: a.templates, KnownHosts: a.KnownHosts, Log: a.Log}
	dnsServers := map[string][]string{}
	for _, scope := range a.config.Scopes {
		dnsServers[scope.ID] = scope.DNSServers
	}
	credentials := make([][]remote.Credential, len(targets))
	for i, target := range targets {
		credentials[i] = a.credentialsFor(target.CredentialIDs)
	}
	a.mu.RUnlock()

	reports := make([]api.CollectionReport, len(targets))
	var wg sync.WaitGroup
	limit := make(chan struct{}, collectConcurrency)
	for i, target := range targets {
		wg.Add(1)
		limit <- struct{}{}
		go func(i int, target api.CollectTarget) {
			defer wg.Done()
			defer func() { <-limit }()
			var servers []string
			if target.ScopeID != nil {
				servers = dnsServers[*target.ScopeID]
			}
			reports[i] = a.collectOne(ctx, target, servers, collector, credentials[i])
		}(i, target)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}

	counts := map[string]int{}
	for start := 0; start < len(reports); start += batchSize {
		end := min(start+batchSize, len(reports))
		results, err := a.Client.Collections(ctx, reports[start:end])
		if err != nil {
			return fmt.Errorf("sending %d device readings: %w", end-start, err)
		}
		for _, result := range results {
			counts[result.Result]++
		}
	}
	a.Log.Info("devices read", "devices", len(reports), "results", counts)
	return nil
}

// collectOne never fails: what cannot be read is simply missing.
func (a *Agent) collectOne(ctx context.Context, target api.CollectTarget, dnsServers []string, collector *collect.Collector, credentials []remote.Credential) api.CollectionReport {
	report := api.CollectionReport{DeviceID: target.DeviceID, Observation: api.Observation{IP: target.IP}}
	addr, err := netip.ParseAddr(target.IP)
	if err != nil {
		a.Log.Warn("device address not valid", "device", target.DeviceID, "ip", target.IP)
		return report
	}
	credentials = remote.UsableAt(credentials, addr.String())

	alive, rtt := a.prober.Probe(ctx, addr)
	if rtt > 0 {
		ms := int(rtt.Milliseconds())
		report.RTTMs = &ms
	}
	report.OpenPorts = scanner.OpenPorts(ctx, addr, target.TCPPorts, time.Second)
	report.Reachable = alive || len(report.OpenPorts) > 0
	if report.Reachable {
		report.DNSName = resolve.NewDNS(dnsServers).Reverse(ctx, addr)
	}

	// SNMP is UDP: it is tried even on a device that answered nothing else.
	if len(credentials) > 0 {
		result := collector.Collect(ctx, addr, nil, credentials, report.OpenPorts, target.TemplateIDs)
		report.SNMP = result.SNMP
		if len(result.Collected) > 0 {
			report.Collected = result.Collected
		}
		report.CollectionAttempted = true
		report.CredentialsUsed = result.CredentialsUsed
		report.TemplatesUsed = result.TemplatesUsed
		if len(result.CredentialsUsed) > 0 {
			report.Reachable = true
		}
	}
	a.Log.Debug("device read", "ip", addr, "reachable", report.Reachable, "credentials_used", report.CredentialsUsed)
	return report
}
