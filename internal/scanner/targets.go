// Package scanner finds the hosts alive in a network: ping, TCP probes and
// the operating system's neighbor (ARP) table for the MAC addresses.
package scanner

import (
	"fmt"
	"net/netip"
	"strings"
)

// MaxHosts bounds one scope (ITDoc allows at most /16 per network).
const MaxHosts = 1 << 17

// Targets lists the host addresses of the networks, minus the excluded ones
// (addresses or networks). Network and broadcast addresses are skipped.
func Targets(cidrs, excluded []string) ([]netip.Addr, error) {
	var skip []netip.Prefix
	for _, entry := range excluded {
		prefix, err := parsePrefix(entry)
		if err != nil {
			return nil, err
		}
		skip = append(skip, prefix)
	}

	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, entry := range cidrs {
		prefix, err := parsePrefix(entry)
		if err != nil {
			return nil, err
		}
		if !prefix.Addr().Is4() {
			return nil, fmt.Errorf("%s: only IPv4 networks are scanned", entry)
		}
		if prefix.Bits() < 16 {
			return nil, fmt.Errorf("%s: larger than /16", entry)
		}
		first, last := prefix.Masked().Addr(), broadcast(prefix)
		if prefix.Bits() < 31 {
			first, last = first.Next(), last.Prev()
		}
		for addr := first; addr.IsValid() && addr.Compare(last) <= 0; addr = addr.Next() {
			if seen[addr] || excludedBy(addr, skip) {
				continue
			}
			seen[addr] = true
			out = append(out, addr)
			if len(out) > MaxHosts {
				return nil, fmt.Errorf("more than %d addresses to scan", MaxHosts)
			}
		}
	}
	return out, nil
}

func parsePrefix(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	if !strings.Contains(entry, "/") {
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an address", entry)
		}
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(entry)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a network", entry)
	}
	return prefix.Masked(), nil
}

func broadcast(prefix netip.Prefix) netip.Addr {
	raw := prefix.Masked().Addr().As4()
	host := 32 - prefix.Bits()
	value := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
	value |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func excludedBy(addr netip.Addr, skip []netip.Prefix) bool {
	for _, prefix := range skip {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// InScope tells whether an address belongs to the networks and is not excluded.
func InScope(addr netip.Addr, cidrs, excluded []string) bool {
	inside := false
	for _, entry := range cidrs {
		if prefix, err := parsePrefix(entry); err == nil && prefix.Contains(addr) {
			inside = true
			break
		}
	}
	if !inside {
		return false
	}
	for _, entry := range excluded {
		if prefix, err := parsePrefix(entry); err == nil && prefix.Contains(addr) {
			return false
		}
	}
	return true
}
