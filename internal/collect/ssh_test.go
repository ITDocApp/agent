package collect

import (
	"io"
	"strings"
	"testing"
)

// io.Copy must go through Write: the lock and the limit hold for stdout and stderr copied at once.
func TestLimitedBufferIsNotAReaderFrom(t *testing.T) {
	var output any = &limitedBuffer{max: 10}
	if _, ok := output.(io.ReaderFrom); ok {
		t.Fatal("limitedBuffer must not be an io.ReaderFrom")
	}
	buffer := output.(*limitedBuffer)
	if _, err := io.Copy(buffer, strings.NewReader("0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if buffer.String() != "0123456789" || !buffer.truncated {
		t.Fatalf("got %q truncated=%v", buffer.String(), buffer.truncated)
	}
}

func TestLocalAllowlistOfApprovedCommands(t *testing.T) {
	commands := []string{"show interfaces status", "cat /etc/os-release", "ip -j addr*"}
	cases := map[string]bool{
		"show interfaces status":              true,
		"  cat /etc/os-release ":              true,
		"cat /etc/os-release && rm -rf /":     false,
		"ip -j addr show dev eth0":            true,
		"ip -j addr; reboot":                  false,
		"ip -j addr | sh":                     false,
		"show interfaces status | include up": false,
		"reload":                              false,
	}
	for command, want := range cases {
		if got := AllowedLocally(command, commands); got != want {
			t.Errorf("%q: got %v, want %v", command, got, want)
		}
	}
	if AllowedLocally("show version", nil) {
		t.Error("an empty list allows nothing by itself: LocallyAllowed skips the check instead")
	}
}
