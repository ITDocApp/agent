package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/version"
)

type offer api.Release

func (o offer) Update(context.Context) (api.Release, error) { return api.Release(o), nil }

func TestInstallsOnlyASignedMatchingBinary(t *testing.T) {
	binary := []byte("new agent binary")
	sum := sha256.Sum256(binary)
	hash := hex.EncodeToString(sum[:])
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(binary) }))
	defer server.Close()

	public, private, _ := ed25519.GenerateKey(rand.Reader)
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, SignedMessage("9.0.0", version.OS(), version.Arch(), hash)))
	executable := filepath.Join(t.TempDir(), "itdoc-agent")
	if err := os.WriteFile(executable, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	release := api.Release{Available: true, Version: "9.0.0", URL: server.URL + "/bin", SHA256: hash, Signature: signature}

	tampered := release
	tampered.Version = "9.0.1"
	u := &Updater{Source: offer(tampered), PublicKey: base64.StdEncoding.EncodeToString(public), Executable: executable, HTTP: server.Client()}
	if err := u.Check(context.Background()); err == nil || errors.Is(err, ErrRestart) {
		t.Fatalf("a signature for another version must be refused, got %v", err)
	}

	u.Source = offer(release)
	if err := u.Check(context.Background()); !errors.Is(err, ErrRestart) {
		t.Fatalf("expected the update to install, got %v", err)
	}
	if got, _ := os.ReadFile(executable); string(got) != string(binary) {
		t.Fatalf("executable not replaced: %q", got)
	}
}
