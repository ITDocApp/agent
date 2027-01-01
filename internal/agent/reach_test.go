package agent

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/itdocapp/agent/internal/api"
)

func TestInsideScopesHonoursExclusions(t *testing.T) {
	scopes := []api.Scope{{CIDRs: []string{"10.0.0.0/16"}, Excluded: []string{"10.0.5.0/24", "10.0.0.9"}}}
	for address, want := range map[string]bool{"10.0.1.10": true, "10.0.5.3": false, "10.0.0.9": false, "192.168.1.1": false} {
		if got := insideScopes(netip.MustParseAddr(address), scopes); got != want {
			t.Fatalf("%s: got %v", address, got)
		}
	}
}

func TestAnAgentReadsANameOnlyInsideItsNetworks(t *testing.T) {
	a := &Agent{reach: map[string]reach{}, integrationAttempts: map[string]time.Time{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.config.Scopes = []api.Scope{{CIDRs: []string{"127.0.0.0/8"}}}
	a.config.Integrations = []api.Integration{
		{ID: "local", Name: "local", Endpoint: "https://localhost:8006", CheckAddress: true, CredentialID: "c"},
		{ID: "elsewhere", Name: "elsewhere", Endpoint: "https://192.168.77.1:8006", CheckAddress: true, CredentialID: "c"},
		{ID: "routed", Name: "routed", Endpoint: "https://10.9.9.9", CredentialID: "c"},
		// Found here but not given to this agent yet: reported, not read.
		{ID: "unclaimed", Name: "unclaimed", Endpoint: "https://127.0.0.1:8006", CheckAddress: true},
	}
	a.checkAddresses(context.Background())

	if got := a.reachableIntegrations(); len(got) != 2 || got[0] != "local" || got[1] != "unclaimed" {
		t.Fatalf("reachable: %v", got)
	}
	due := map[string]bool{}
	for _, integration := range a.dueIntegrations(time.Now()) {
		due[integration.ID] = true
	}
	if !due["local"] || due["elsewhere"] || !due["routed"] || due["unclaimed"] {
		t.Fatalf("due: %v", due)
	}
}
