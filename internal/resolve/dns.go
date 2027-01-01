// Package resolve finds the names of a host: reverse DNS on the servers of
// the scope, and the NetBIOS name for Windows machines without a DNS record.
package resolve

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// DNS does reverse lookups (PTR) on the given servers, or on the system's
// resolvers when none is given.
type DNS struct {
	resolver *net.Resolver
}

// NewDNS uses the servers in turn ("192.168.1.10" or "192.168.1.10:53").
func NewDNS(servers []string) *DNS {
	if len(servers) == 0 {
		return &DNS{resolver: net.DefaultResolver}
	}
	addresses := make([]string, 0, len(servers))
	for _, server := range servers {
		server = strings.TrimSpace(server)
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		addresses = append(addresses, server)
	}
	var next atomic.Uint32
	return &DNS{resolver: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			server := addresses[int(next.Add(1)-1)%len(addresses)]
			dialer := net.Dialer{Timeout: 2 * time.Second}
			return dialer.DialContext(ctx, network, server)
		},
	}}
}

// Reverse returns the first PTR name without the trailing dot, "" when none.
func (d *DNS) Reverse(ctx context.Context, addr netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	names, err := d.resolver.LookupAddr(ctx, addr.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(names[0], "."))
}
