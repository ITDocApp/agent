package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/tlsutil"
)

func TestIntegrationsAreReadOnTheirIntervalOrWhenAsked(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	lastRun := now.Add(-30 * time.Minute).Format(time.RFC3339)
	a := &Agent{integrationAttempts: map[string]time.Time{}}
	a.config.Integrations = []api.Integration{
		{ID: "fresh", IntervalMinutes: 60, LastRunAt: &lastRun, CredentialID: "c"},
		{ID: "never", IntervalMinutes: 60, CredentialID: "c"},
	}

	if due := a.dueIntegrations(now); len(due) != 1 || due[0].ID != "never" {
		t.Fatalf("first round: %+v, want only the one never read", due)
	}
	if due := a.dueIntegrations(now.Add(31 * time.Minute)); len(due) != 1 || due[0].ID != "fresh" {
		t.Fatalf("after its interval: %+v, want fresh", due)
	}

	requested := now.Add(40 * time.Minute).Format(time.RFC3339)
	a.config.Integrations[1].RunRequestedAt = &requested
	if due := a.dueIntegrations(now.Add(41 * time.Minute)); len(due) != 1 || due[0].ID != "never" {
		t.Fatalf("asked for a reading: %+v", due)
	}
	if due := a.dueIntegrations(now.Add(42 * time.Minute)); len(due) != 0 {
		t.Fatalf("the same request read twice: %+v", due)
	}
}

func TestTheInventoryIsSplitInOrderedChunks(t *testing.T) {
	inventory := api.Inventory{Clusters: make([]api.InventoryCluster, 1), Hosts: make([]api.InventoryHost, 3), VirtualMachines: make([]api.InventoryVM, 6)}
	chunks := chunkInventory(inventory, 4)
	if len(chunks) != 3 || chunks[0].Size() != 4 || len(chunks[0].Clusters) != 1 || len(chunks[0].Hosts) != 3 || chunks[2].Size() != 2 {
		t.Fatalf("chunks: %+v", chunks)
	}
	if len(chunkInventory(api.Inventory{}, 4)) != 0 {
		t.Fatal("an empty inventory sends no chunk")
	}
}

// fakeServer records what the agent sends about a run.
type fakeServer struct {
	mu     sync.Mutex
	calls  []string
	bodies map[string]map[string]any
}

func (f *fakeServer) server(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		f.bodies[r.URL.Path] = body
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/runs"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"run_id":"run-1"}}`))
		default:
			_, _ = w.Write([]byte(`{"data":{}}`))
		}
	}))
}

func proxmoxSystem() *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api2/json/cluster/status":
			_, _ = w.Write([]byte(`{"data":[{"type":"node","name":"pve01","ip":"10.0.0.11","online":0}]}`))
		case "/api2/json/cluster/resources":
			_, _ = w.Write([]byte(`{"data":[{"type":"qemu","vmid":101,"name":"web01","node":"pve01","status":"running","maxcpu":2,"maxmem":2147483648}]}`))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
}

// proxmoxTemplate is the system template of ITDoc, as the flow tests use it.
func proxmoxTemplate(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("../flow/testdata/proxmox-ve.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func integrationAgent(itdoc *httptest.Server) *Agent {
	a := &Agent{
		Client:              api.New(itdoc.URL, "itd_ak_test", nil),
		Log:                 slog.New(slog.NewTextHandler(io.Discard, nil)),
		integrationAttempts: map[string]time.Time{},
		credentials: map[string]remote.Credential{
			"cred": {ID: "cred", Kind: "api_token", Username: "itdoc@pve!docs", Secret: map[string]string{"token": "secret-token"}},
		},
	}
	return a
}

func TestAReadingIsSentInChunksAndCompleted(t *testing.T) {
	recorder := &fakeServer{bodies: map[string]map[string]any{}}
	itdoc := recorder.server(t)
	defer itdoc.Close()
	system := proxmoxSystem()
	defer system.Close()

	pin := tlsutil.Fingerprint(system.Certificate())
	err := integrationAgent(itdoc).ReadIntegration(context.Background(), api.Integration{
		ID: "int-1", Template: proxmoxTemplate(t), Name: "PVE", Endpoint: system.URL, CredentialID: "cred", TLSFingerprint: &pin,
	})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"POST /agent/integrations/int-1/runs", "POST /agent/integration-runs/run-1/chunks", "POST /agent/integration-runs/run-1/complete"}
	if strings.Join(recorder.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls: %v", recorder.calls)
	}
	inventory := recorder.bodies["/agent/integration-runs/run-1/chunks"]["inventory"].(map[string]any)
	vms := inventory["virtual_machines"].([]any)
	if len(vms) != 1 || vms[0].(map[string]any)["key"] != "pve:pve01:vm:101" {
		t.Fatalf("inventory: %v", inventory)
	}
}

func TestAnUntrustedCertificateFailsTheRunWithItsFingerprint(t *testing.T) {
	recorder := &fakeServer{bodies: map[string]map[string]any{}}
	itdoc := recorder.server(t)
	defer itdoc.Close()
	system := proxmoxSystem()
	defer system.Close()

	err := integrationAgent(itdoc).ReadIntegration(context.Background(), api.Integration{
		ID: "int-1", Template: proxmoxTemplate(t), Name: "PVE", Endpoint: system.URL, CredentialID: "cred",
	})
	if err != nil {
		t.Fatal(err)
	}

	failure := recorder.bodies["/agent/integration-runs/run-1/fail"]
	if failure["presented_fingerprint"] != tlsutil.Fingerprint(system.Certificate()) {
		t.Fatalf("failure: %v (calls %v)", failure, recorder.calls)
	}
	if strings.Contains(failure["error"].(string), "secret-token") {
		t.Fatal("the token leaked into the error")
	}
}

func TestSNMPAddress(t *testing.T) {
	host, port, err := snmpAddress("snmp://sw-core01.alfa.local:1161")
	if err != nil || host != "sw-core01.alfa.local" || port != 1161 {
		t.Fatalf("got %s %d %v", host, port, err)
	}
	if _, port, _ := snmpAddress("snmp://10.0.0.2"); port != 161 {
		t.Fatalf("default port %d", port)
	}
	for _, bad := range []string{"https://10.0.0.2", "snmp://user@10.0.0.2", "snmp://10.0.0.2/x"} {
		if _, _, err := snmpAddress(bad); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}
