package scanner

import (
	"bufio"
	"context"
	"net/netip"
	"os"
	"strings"

	"github.com/itdocapp/agent/internal/oui"
)

type systemNeighbors struct{}

// Table reads /proc/net/arp: IP address, HW type, Flags, HW address, Mask, Device.
func (systemNeighbors) Table(context.Context) (map[netip.Addr]string, error) {
	file, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	table := map[netip.Addr]string{}
	scanner := bufio.NewScanner(file)
	scanner.Scan() // header
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 || fields[2] == "0x0" {
			continue // incomplete entry
		}
		addr, err := netip.ParseAddr(fields[0])
		mac := oui.Format(fields[3])
		if err != nil || mac == "" || !oui.IsUsable(mac) {
			continue
		}
		table[addr] = mac
	}
	return table, scanner.Err()
}
