package scanner

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTargetsSkipsNetworkBroadcastAndExcluded(t *testing.T) {
	targets, err := Targets([]string{"192.168.1.0/29"}, []string{"192.168.1.2", "192.168.1.4/31"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, addr := range targets {
		got = append(got, addr.String())
	}
	if strings.Join(got, ",") != "192.168.1.1,192.168.1.3,192.168.1.6" {
		t.Fatalf("targets = %v", got)
	}
	if _, err := Targets([]string{"10.0.0.0/8"}, nil); err == nil {
		t.Fatal("a /8 must be refused")
	}
	if !InScope(netip.MustParseAddr("192.168.1.3"), []string{"192.168.1.0/24"}, []string{"192.168.1.2"}) {
		t.Fatal("in scope expected")
	}
}

func TestParseArpOutput(t *testing.T) {
	windows := `
Interface: 192.168.1.10 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           00-50-56-c0-00-08     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
`
	mac := `? (192.168.1.20) at 0:1b:2c:3:4:5 on en0 ifscope [ethernet]
? (192.168.1.21) at (incomplete) on en0 ifscope [ethernet]`
	table := parseArpOutput(strings.NewReader(windows + mac))
	if table[netip.MustParseAddr("192.168.1.1")] != "00:50:56:c0:00:08" || table[netip.MustParseAddr("192.168.1.20")] != "00:1b:2c:03:04:05" || len(table) != 2 {
		t.Fatalf("table = %v", table)
	}
}
