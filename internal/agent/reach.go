package agent

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/itdocapp/agent/internal/api"
)

// A system on site given by name goes to every agent of its company with
// networks: each one resolves the name itself (with the DNS of its site)
// and reads the system only when the address falls inside its networks.
// Its credential comes only after an agent of this source reported it
// inside (the first source to find it keeps it).
// Systems given by address are already routed by ITDoc.

const (
	reachRecheck  = 5 * time.Minute
	reachLookup   = 5 * time.Second
	reachMaxNames = 200
)

type reach struct {
	inside  bool
	checked time.Time
}

// checkAddresses resolves the names not checked in the last minutes.
func (a *Agent) checkAddresses(ctx context.Context) {
	a.mu.RLock()
	var todo []api.Integration
	scopes := append([]api.Scope(nil), a.config.Scopes...)
	now := time.Now()
	for _, integration := range a.config.Integrations {
		if integration.CheckAddress && now.Sub(a.reach[integration.ID].checked) >= reachRecheck && len(todo) < reachMaxNames {
			todo = append(todo, integration)
		}
	}
	a.mu.RUnlock()

	results := map[string]reach{}
	for _, integration := range todo {
		if ctx.Err() != nil {
			return
		}
		inside := a.inNetworks(ctx, integration.Endpoint, scopes)
		results[integration.ID] = reach{inside: inside, checked: now}
		if !inside {
			a.Log.Debug("integration outside the networks of this agent", "integration", integration.Name)
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	known := map[string]bool{}
	for _, integration := range a.config.Integrations {
		known[integration.ID] = true
	}
	for id, result := range results {
		a.reach[id] = result
	}
	for id := range a.reach {
		if !known[id] {
			delete(a.reach, id)
		}
	}
}

// reachableIntegrations: the systems given by name found in the networks.
func (a *Agent) reachableIntegrations() []string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var ids []string
	for id, state := range a.reach {
		if state.inside {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (a *Agent) inNetworks(ctx context.Context, endpoint string, scopes []api.Scope) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	host := parsed.Hostname()
	var addresses []netip.Addr
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = []netip.Addr{address}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, reachLookup)
		found, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
		cancel()
		if err != nil {
			return false
		}
		addresses = found
	}
	for _, address := range addresses {
		if insideScopes(address.Unmap(), scopes) {
			return true
		}
	}
	return false
}

// insideScopes: in a network of a scope and not among its exclusions
// (addresses or ranges).
func insideScopes(address netip.Addr, scopes []api.Scope) bool {
	for _, scope := range scopes {
		if matchesAny(address, scope.Excluded) {
			continue
		}
		if matchesAny(address, scope.CIDRs) {
			return true
		}
	}
	return false
}

func matchesAny(address netip.Addr, entries []string) bool {
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if strings.Contains(entry, "/") {
			if prefix, err := netip.ParsePrefix(entry); err == nil && prefix.Contains(address) {
				return true
			}
		} else if single, err := netip.ParseAddr(entry); err == nil && single.Unmap() == address {
			return true
		}
	}
	return false
}
