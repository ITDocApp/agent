package agent

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/collect"
	"github.com/itdocapp/agent/internal/oui"
	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/resolve"
	"github.com/itdocapp/agent/internal/scanner"
)

// batchSize is the most devices one /agent/discoveries call accepts.
const batchSize = 500

// Scan finds the hosts of a network, names them, reads what the credentials
// allow and sends the observations to ITDoc.
func (a *Agent) Scan(ctx context.Context, scope api.Scope) error {
	observations, err := a.Observe(ctx, scope)
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for start := 0; start < len(observations); start += batchSize {
		end := min(start+batchSize, len(observations))
		results, err := a.Client.Discoveries(ctx, scope.ID, observations[start:end])
		if err != nil {
			return fmt.Errorf("sending %d devices: %w", end-start, err)
		}
		for _, result := range results {
			counts[result.Result]++
		}
	}
	a.Log.Info("network scanned", "network", scope.Name, "devices", len(observations), "results", counts)
	return nil
}

// Observe scans without sending: used by Scan and by the CLI dry run.
func (a *Agent) Observe(ctx context.Context, scope api.Scope) ([]api.Observation, error) {
	targets, err := scanner.Targets(scope.CIDRs, scope.Excluded)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	a.Log.Info("scanning network", "network", scope.Name, "addresses", len(targets))

	sweep := scanner.Sweep{Prober: a.prober, Neighbors: a.neighbors}
	hosts := sweep.Run(ctx, targets, scope.TCPPorts)

	a.mu.RLock()
	credentials := a.credentialsFor(scope.CredentialIDs)
	// Devices with their own credentials: tried first on their address.
	own := map[netip.Addr][]remote.Credential{}
	// Devices with collection templates chosen by hand in ITDoc.
	chosen := map[netip.Addr][]string{}
	for _, target := range a.config.CollectTargets {
		if addr, err := netip.ParseAddr(target.IP); err == nil {
			own[addr] = a.credentialsFor(append(append([]string{}, target.CredentialIDs...), scope.CredentialIDs...))
			chosen[addr] = target.TemplateIDs
		}
	}
	collector := &collect.Collector{Templates: a.templates, KnownHosts: a.KnownHosts, Log: a.Log}
	a.mu.RUnlock()

	dns := resolve.NewDNS(scope.DNSServers)
	observations := make([]api.Observation, len(hosts))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 16)
	for i, host := range hosts {
		wg.Add(1)
		limit <- struct{}{}
		go func(i int, host scanner.Host) {
			defer wg.Done()
			defer func() { <-limit }()
			tried := credentials
			if list, ok := own[host.Addr]; ok {
				tried = list
			}
			observations[i] = a.observe(ctx, host, scope, dns, collector, tried, chosen[host.Addr])
		}(i, host)
	}
	wg.Wait()

	a.Log.Info("network observed", "network", scope.Name, "alive", len(hosts), "took", time.Since(started).Round(time.Second))
	return observations, ctx.Err()
}

func (a *Agent) observe(ctx context.Context, host scanner.Host, scope api.Scope, dns *resolve.DNS, collector *collect.Collector, credentials []remote.Credential, templateIDs []string) api.Observation {
	observation := api.Observation{IP: host.Addr.String(), OpenPorts: host.OpenPorts}
	if host.RTT != nil {
		ms := int(host.RTT.Milliseconds())
		observation.RTTMs = &ms
	}

	macs := []string{}
	if host.MAC != "" {
		macs = append(macs, host.MAC)
	}
	observation.DNSName = dns.Reverse(ctx, host.Addr)
	if scope.ResolveNetBIOS {
		if answer, err := resolve.NetBIOS(ctx, host.Addr, 0); err == nil {
			observation.NetBIOSName = answer.Name
			// The unit ID gives the MAC also behind a router.
			if answer.MAC != "" && oui.IsUsable(answer.MAC) && (len(macs) == 0 || oui.Normalize(answer.MAC) != oui.Normalize(macs[0])) {
				macs = append(macs, answer.MAC)
			}
		}
	}

	var vendors []string
	for _, mac := range macs {
		vendor := oui.Vendor(mac)
		observation.MACs = append(observation.MACs, api.ObservedMAC{MAC: oui.Format(mac), Vendor: vendor})
		if vendor != "" {
			vendors = append(vendors, vendor)
		}
	}

	// Credentials bound to other hosts are not even tried here.
	credentials = remote.UsableAt(credentials, host.Addr.String())
	if len(credentials) > 0 {
		result := collector.Collect(ctx, host.Addr, vendors, credentials, host.OpenPorts, templateIDs)
		observation.SNMP = result.SNMP
		if len(result.Collected) > 0 {
			observation.Collected = result.Collected
		}
		observation.CollectionAttempted = true
		observation.CredentialsUsed = result.CredentialsUsed
		observation.TemplatesUsed = result.TemplatesUsed
	}
	return observation
}

// credentialsFor opens the IDs in order, each once; the caller holds a.mu.
func (a *Agent) credentialsFor(ids []string) []remote.Credential {
	seen := map[string]bool{}
	credentials := make([]remote.Credential, 0, len(ids))
	for _, id := range ids {
		if credential, ok := a.credentials[id]; ok && !seen[id] {
			seen[id] = true
			credentials = append(credentials, credential)
		}
	}
	return credentials
}
