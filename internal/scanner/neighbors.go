package scanner

import (
	"bufio"
	"context"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"github.com/itdocapp/agent/internal/oui"
)

// Neighbors reads the operating system's neighbor (ARP) table: IPv4 → MAC.
// Probing a host fills the table when it is on the same network segment;
// hosts behind a router have no MAC here (only the router's).
type Neighbors interface {
	Table(ctx context.Context) (map[netip.Addr]string, error)
}

// System returns the reader of this operating system.
func System() Neighbors { return systemNeighbors{} }

var arpLine = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\D+?((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})`)

// parseArpOutput reads `arp -a` / `ip neigh` style output: an IPv4 and a MAC on the same line.
func parseArpOutput(r io.Reader) map[netip.Addr]string {
	table := map[netip.Addr]string{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(strings.ToLower(line), "incomplete") {
			continue
		}
		match := arpLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		addr, err := netip.ParseAddr(match[1])
		mac := oui.Format(padMac(match[2]))
		if err != nil || mac == "" || !oui.IsUsable(mac) {
			continue
		}
		table[addr] = mac
	}
	return table
}

// padMac turns macOS's "0:1b:2c:3:4:5" into "00:1b:2c:03:04:05".
func padMac(mac string) string {
	parts := strings.FieldsFunc(mac, func(r rune) bool { return r == ':' || r == '-' })
	for i, part := range parts {
		if len(part) == 1 {
			parts[i] = "0" + part
		}
	}
	return strings.Join(parts, ":")
}
