package resolve

import "testing"

func TestParseNodeStatus(t *testing.T) {
	request := nodeStatusRequest()
	if len(request) != 50 || request[12] != 0x20 || request[13] != 'C' || request[14] != 'K' {
		t.Fatalf("request = %x", request)
	}

	packet := []byte{0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0}
	packet = append(packet, request[12:46]...) // the name, as echoed
	packet = append(packet, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0, 65)
	packet = append(packet, 2)
	packet = append(packet, entry("WORKGROUP", 0x00, 0x8400)...)
	packet = append(packet, entry("PC-MARIO", 0x00, 0x0400)...)
	packet = append(packet, 0x00, 0x15, 0x5d, 0x01, 0x02, 0x03)

	answer, err := parseNodeStatus(packet)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Name != "PC-MARIO" || answer.MAC != "00:15:5d:01:02:03" {
		t.Fatalf("answer = %+v", answer)
	}
}

func entry(name string, suffix byte, flags uint16) []byte {
	out := make([]byte, 18)
	copy(out, name)
	for i := len(name); i < 15; i++ {
		out[i] = ' '
	}
	out[15] = suffix
	out[16], out[17] = byte(flags>>8), byte(flags)
	return out
}
