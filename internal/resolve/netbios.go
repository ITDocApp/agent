package resolve

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// NetBIOSAnswer is what a node status (NBSTAT) query returns.
type NetBIOSAnswer struct {
	Name string // workstation name (suffix 0x00, unique)
	MAC  string // "unit ID": the adapter's MAC, also across routers
}

// NetBIOS asks the host its names (UDP 137, RFC 1002 node status request).
func NetBIOS(ctx context.Context, addr netip.Addr, timeout time.Duration) (NetBIOSAnswer, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(addr.String(), "137"))
	if err != nil {
		return NetBIOSAnswer{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	query := nodeStatusRequest()
	if _, err := conn.Write(query); err != nil {
		return NetBIOSAnswer{}, err
	}
	buffer := make([]byte, 1500)
	n, err := conn.Read(buffer)
	if err != nil {
		return NetBIOSAnswer{}, err
	}
	if n < 2 || buffer[0] != query[0] || buffer[1] != query[1] {
		return NetBIOSAnswer{}, errors.New("netbios: unexpected answer")
	}
	return parseNodeStatus(buffer[:n])
}

func nodeStatusRequest() []byte {
	packet := make([]byte, 0, 50)
	id := make([]byte, 2)
	_, _ = rand.Read(id)
	packet = append(packet, id...)
	packet = append(packet, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	// "*" padded with zeros to 16 bytes, first-level encoded.
	name := make([]byte, 16)
	name[0] = '*'
	packet = append(packet, 0x20)
	for _, b := range name {
		packet = append(packet, 'A'+(b>>4), 'A'+(b&0x0F))
	}
	packet = append(packet, 0x00)
	return append(packet, 0x00, 0x21, 0x00, 0x01) // NBSTAT, IN
}

func parseNodeStatus(packet []byte) (NetBIOSAnswer, error) {
	if len(packet) < 12 || binary.BigEndian.Uint16(packet[6:8]) == 0 {
		return NetBIOSAnswer{}, errors.New("netbios: no answer record")
	}
	offset, err := skipName(packet, 12)
	if err != nil {
		return NetBIOSAnswer{}, err
	}
	// type, class, ttl, rdlength
	if offset+10 > len(packet) {
		return NetBIOSAnswer{}, errors.New("netbios: truncated answer")
	}
	offset += 10
	if offset >= len(packet) {
		return NetBIOSAnswer{}, errors.New("netbios: truncated answer")
	}
	count := int(packet[offset])
	offset++
	answer := NetBIOSAnswer{}
	for i := 0; i < count; i++ {
		if offset+18 > len(packet) {
			return answer, errors.New("netbios: truncated name table")
		}
		entry := packet[offset : offset+18]
		offset += 18
		suffix := entry[15]
		flags := binary.BigEndian.Uint16(entry[16:18])
		group := flags&0x8000 != 0
		if answer.Name == "" && suffix == 0x00 && !group {
			answer.Name = strings.TrimSpace(strings.TrimRight(string(entry[:15]), "\x00"))
		}
	}
	if offset+6 <= len(packet) {
		mac := packet[offset : offset+6]
		if mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5] != 0 {
			answer.MAC = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
		}
	}
	if answer.Name == "" {
		return answer, errors.New("netbios: no workstation name")
	}
	return answer, nil
}

func skipName(packet []byte, offset int) (int, error) {
	for offset < len(packet) {
		length := int(packet[offset])
		switch {
		case length == 0:
			return offset + 1, nil
		case length&0xC0 == 0xC0:
			return offset + 2, nil
		default:
			offset += 1 + length
		}
	}
	return 0, errors.New("netbios: bad name")
}
