package tlsutil

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRefusesAnUntrustedCertificateAndReportsItsFingerprint(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()

	client, err := ClientFor(server.URL, "", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Get(server.URL + "/api2/json/version")
	var untrusted *UntrustedCertificateError
	if !errors.As(err, &untrusted) {
		t.Fatalf("want an untrusted certificate, got %v", err)
	}
	if want := Fingerprint(server.Certificate()); untrusted.Fingerprint != want {
		t.Fatalf("fingerprint %s, want %s", untrusted.Fingerprint, want)
	}
}

func TestAcceptsThePinnedCertificateOrAValidChain(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()

	pinned, _ := ClientFor(server.URL, strings.ToLower(Fingerprint(server.Certificate())), nil, 5*time.Second)
	if response, err := pinned.Get(server.URL); err != nil || response.StatusCode != 204 {
		t.Fatalf("pinned certificate refused: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	trusted, _ := ClientFor(server.URL, "", roots, 5*time.Second)
	if response, err := trusted.Get(server.URL); err != nil || response.StatusCode != 204 {
		t.Fatalf("certificate under a trusted authority refused: %v", err)
	}

	other, _ := ClientFor(server.URL, strings.Repeat("AB:", 31)+"AB", nil, 5*time.Second)
	if _, err := other.Get(server.URL); err == nil {
		t.Fatal("another pinned certificate must not open the connection")
	}
}

func TestStaysOnTheConfiguredHost(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
	}))
	defer server.Close()

	client, _ := ClientFor(server.URL, Fingerprint(server.Certificate()), nil, 5*time.Second)
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusFound {
		t.Fatalf("redirect followed: %d", response.StatusCode)
	}
	if _, err := client.Get("https://attacker.example/"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("request to another host not refused: %v", err)
	}
	if _, err := ClientFor("http://pve01:8006", "", nil, time.Second); err == nil {
		t.Fatal("plain http accepted")
	}
}
