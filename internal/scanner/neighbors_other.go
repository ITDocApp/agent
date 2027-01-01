//go:build !linux

package scanner

import (
	"bytes"
	"context"
	"net/netip"
	"os/exec"
)

type systemNeighbors struct{}

// Table runs `arp -a` (Windows, macOS, BSD) and reads its output.
func (systemNeighbors) Table(ctx context.Context) (map[netip.Addr]string, error) {
	output, err := exec.CommandContext(ctx, "arp", "-a").Output()
	if err != nil {
		return nil, err
	}
	return parseArpOutput(bytes.NewReader(output)), nil
}
