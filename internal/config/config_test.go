package config

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServerURLIsRead(t *testing.T) {
	t.Setenv(envURL, "")
	t.Setenv(envLegacyURL, "")
	cfg, err := Load(write(t, `{"server_url":"https://itdoc.acme.it/api/v1/","api_key":"itd_ak_x"}`))
	if err != nil || cfg.ServerURL != "https://itdoc.acme.it/api/v1" {
		t.Fatalf("got %q, %v", cfg.ServerURL, err)
	}
}

func TestTheOldTenantURLStillWorks(t *testing.T) {
	t.Setenv(envURL, "")
	t.Setenv(envLegacyURL, "")
	cfg, err := Load(write(t, `{"tenant_url":"https://itdoc.acme.it/api/v1","api_key":"itd_ak_x"}`))
	if err != nil || cfg.ServerURL != "https://itdoc.acme.it/api/v1" {
		t.Fatalf("got %q, %v", cfg.ServerURL, err)
	}

	t.Setenv(envLegacyURL, "https://old.acme.it/api/v1")
	cfg, _ = Load(write(t, `{"api_key":"itd_ak_x"}`))
	if cfg.ServerURL != "https://old.acme.it/api/v1" {
		t.Fatalf("ITDOC_TENANT_URL ignored: %q", cfg.ServerURL)
	}

	t.Setenv(envURL, "https://new.acme.it/api/v1")
	cfg, _ = Load(write(t, `{"api_key":"itd_ak_x"}`))
	if cfg.ServerURL != "https://new.acme.it/api/v1" {
		t.Fatalf("ITDOC_SERVER_URL must win: %q", cfg.ServerURL)
	}
}

func TestAPlainHTTPServerIsRefused(t *testing.T) {
	t.Setenv(envURL, "")
	t.Setenv(envLegacyURL, "")
	if _, err := Load(write(t, `{"server_url":"http://itdoc.acme.it/api/v1","api_key":"itd_ak_x"}`)); err == nil {
		t.Fatal("http must be refused outside loopback")
	}
}

// SSH integrations run approved commands: only when the host turned them on.
func TestIntegrationSSHIsOffUnlessTurnedOn(t *testing.T) {
	for value, want := range map[string]bool{"": false, "off": false, "on": true, "ON": true, "true": true, "maybe": false} {
		if got := (Config{IntegrationSSH: value}).IntegrationSSHAllowed(); got != want {
			t.Errorf("%q: got %v", value, got)
		}
	}
}
