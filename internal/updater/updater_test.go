package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestSignatureBindsVersionAndPlatform(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(public)
	hash := "ab12"
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, SignedMessage("1.2.0", "linux", "amd64", hash)))

	if err := Verify(key, signature, SignedMessage("v1.2.0", "linux", "amd64", "AB12")); err != nil {
		t.Fatal(err)
	}
	if Verify(key, signature, SignedMessage("1.3.0", "linux", "amd64", hash)) == nil {
		t.Fatal("another version must not verify")
	}
	if Verify(key, signature, SignedMessage("1.2.0", "windows", "amd64", hash)) == nil {
		t.Fatal("another platform must not verify")
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.10.0", "1.9.3", true},
		{"1.2.0", "1.2.0", false},
		{"1.2.0", "1.2.0-beta.1", true},
		{"1.2.0-beta.2", "1.2.0-beta.1", true},
		{"1.1.9", "v1.2.0", false},
		{"0.1.0", "0.0.0-dev", true},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
