// Package oui finds the manufacturer of a network card from its MAC address
// and tells the addresses phones make up for each Wi-Fi network.
package oui

import (
	"bufio"
	_ "embed"
	"strings"
	"sync"
)

//go:embed oui.txt
var table string

var (
	once    sync.Once
	vendors map[string]string
)

func load() {
	vendors = make(map[string]string, 40000)
	scanner := bufio.NewScanner(strings.NewReader(table))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, vendor, ok := strings.Cut(line, "\t")
		if ok {
			vendors[strings.ToUpper(prefix)] = strings.TrimSpace(vendor)
		}
	}
}

// Normalize returns the MAC as 12 uppercase hex digits, or "" when it is not one.
func Normalize(mac string) string {
	var b strings.Builder
	for _, r := range mac {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'F':
			b.WriteRune(r)
		case r >= 'a' && r <= 'f':
			b.WriteRune(r - 'a' + 'A')
		case r == ':' || r == '-' || r == '.' || r == ' ':
		default:
			return ""
		}
	}
	if b.Len() != 12 {
		return ""
	}
	return b.String()
}

// Format writes the MAC as aa:bb:cc:dd:ee:ff.
func Format(mac string) string {
	hex := Normalize(mac)
	if hex == "" {
		return ""
	}
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = strings.ToLower(hex[i*2 : i*2+2])
	}
	return strings.Join(parts, ":")
}

// IsRandomized: locally administered bit set, as phones do on Wi-Fi.
func IsRandomized(mac string) bool {
	hex := Normalize(mac)
	if hex == "" {
		return false
	}
	return hexNibble(hex[1])&0x2 != 0
}

// IsUsable excludes multicast, broadcast and all-zero addresses.
func IsUsable(mac string) bool {
	hex := Normalize(mac)
	if hex == "" || hex == "000000000000" || hex == "FFFFFFFFFFFF" {
		return false
	}
	return hexNibble(hex[1])&0x1 == 0
}

// Vendor of the card, "" when unknown or randomized.
func Vendor(mac string) string {
	hex := Normalize(mac)
	if hex == "" || IsRandomized(hex) {
		return ""
	}
	once.Do(load)
	return vendors[hex[:6]]
}

func hexNibble(c byte) byte {
	if c >= 'A' {
		return c - 'A' + 10
	}
	return c - '0'
}
