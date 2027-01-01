package keys

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"github.com/itdocapp/agent/internal/secure"
)

func TestKeyIsKeptAndOpensSealedBoxes(t *testing.T) {
	dir := t.TempDir()
	pair, created, err := LoadOrCreate(dir)
	if err != nil || !created {
		t.Fatal(err)
	}
	again, created, err := LoadOrCreate(dir)
	if err != nil || created || again.PublicKey() != pair.PublicKey() {
		t.Fatal("the key must be reloaded, not recreated")
	}
	// Windows has no file modes: there the access list is what counts.
	if who := secure.Exposed(dir + "/agent.key"); who != "" {
		t.Fatalf("key file readable by %s", who)
	}
	if info, _ := os.Stat(dir + "/agent.key"); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", info.Mode().Perm())
	}

	sealed, _ := box.SealAnonymous(nil, []byte(`{"secret":{"community":"public"}}`), &pair.public, rand.Reader)
	plain, err := pair.Open(b64(sealed))
	if err != nil || !strings.Contains(string(plain), "public") {
		t.Fatalf("open: %v", err)
	}
}

// Same format as ITDoc: PHP sodium_crypto_box_seal (skipped without PHP).
func TestOpensBoxesSealedByPHP(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php not installed")
	}
	pair, _, _ := LoadOrCreate(t.TempDir())
	out, err := exec.Command(php, "-r", `echo base64_encode(sodium_crypto_box_seal("from php", base64_decode($argv[1])));`, pair.PublicKey()).Output()
	if err != nil {
		t.Skip("php without sodium")
	}
	plain, err := pair.Open(strings.TrimSpace(string(out)))
	if err != nil || string(plain) != "from php" {
		t.Fatalf("open PHP box: %v %q", err, plain)
	}
}

func b64(raw []byte) string {
	return base64.StdEncoding.EncodeToString(raw)
}
