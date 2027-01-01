package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/tlsutil"
)

// fakeProxmox answers like a two-node Proxmox VE 9 cluster, from the shapes
// documented in the API viewer, and records the methods it was called with.
func fakeProxmox(t *testing.T, methods *[]string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	answers := map[string]string{
		"/api2/json/cluster/status": `{"data":[
			{"type":"cluster","name":"PVE-BS","id":"cluster","nodes":2,"quorate":1},
			{"type":"node","name":"pve01","id":"node/pve01","ip":"10.0.0.11","online":1,"nodeid":1},
			{"type":"node","name":"pve02","id":"node/pve02","ip":"10.0.0.12","online":0,"nodeid":2}]}`,
		"/api2/json/cluster/resources": `{"data":[
			{"id":"qemu/101","type":"qemu","vmid":101,"name":"web01","node":"pve01","status":"running","maxcpu":2,"maxmem":4294967296,"maxdisk":42949672960,"template":0},
			{"id":"lxc/200","type":"lxc","vmid":200,"name":"dns01","node":"pve01","status":"stopped","maxcpu":1,"maxmem":536870912,"maxdisk":8589934592,"template":0},
			{"id":"qemu/9000","type":"qemu","vmid":9000,"name":"tpl-debian","node":"pve01","status":"stopped","maxcpu":1,"maxmem":1073741824,"maxdisk":0,"template":1}]}`,
		"/api2/json/nodes/pve01/status":          `{"data":{"pveversion":"pve-manager/9.1.1/2c7e7d4c","cpuinfo":{"model":"Intel Xeon Silver 4314","cpus":32,"sockets":1},"memory":{"total":274877906944}}}`,
		"/api2/json/nodes/pve01/qemu/101/config": `{"data":{"name":"web01","smbios1":"uuid=4B6F0A2E-1C3D-4E5F-8A9B-0C1D2E3F4A5B","ostype":"l26"}}`,
		"/api2/json/nodes/pve01/lxc/200/config":  `{"data":{"hostname":"dns01.alfa.local","ostype":"debian"}}`,
	}
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*methods = append(*methods, r.Method)
		mu.Unlock()
		if r.Header.Get("Authorization") != "PVEAPIToken=itdoc@pve!docs=secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
}

// proxmoxTemplate is the system template of ITDoc, exported as is.
func proxmoxTemplate(t *testing.T) Template {
	t.Helper()
	raw, err := os.ReadFile("testdata/proxmox-ve.json")
	if err != nil {
		t.Fatal(err)
	}
	var template Template
	if err := json.Unmarshal(raw, &template); err != nil {
		t.Fatal(err)
	}
	return template
}

func httpConfig(t *testing.T, server *httptest.Server, credential remote.Credential) Config {
	t.Helper()
	client, err := tlsutil.ClientFor(server.URL, tlsutil.Fingerprint(server.Certificate()), nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Name: "PVE", Endpoint: server.URL, Credential: credential, HTTP: client}
}

var pveToken = remote.Credential{Kind: "api_token", Username: "itdoc@pve!docs", Secret: map[string]string{"token": "secret-token"}}

func TestTheProxmoxTemplateReadsClusterNodesAndGuests(t *testing.T) {
	var methods []string
	server := fakeProxmox(t, &methods)
	defer server.Close()

	inventory, err := Read(context.Background(), proxmoxTemplate(t), httpConfig(t, server, pveToken))
	if err != nil {
		t.Fatal(err)
	}

	if len(inventory.Clusters) != 1 || inventory.Clusters[0].Key != "pve:pve-bs:cluster" || inventory.Clusters[0].Name != "PVE-BS" || inventory.Clusters[0].ManagementURL != server.URL {
		t.Fatalf("clusters: %+v", inventory.Clusters)
	}
	if len(inventory.Hosts) != 2 {
		t.Fatalf("hosts: %+v", inventory.Hosts)
	}
	pve01 := inventory.Hosts[0]
	if pve01.Key != "pve:pve-bs:node:pve01" || pve01.ClusterKey != "pve:pve-bs:cluster" || pve01.IPAddress != "10.0.0.11" ||
		pve01.OSName != "Proxmox VE 9.1.1" || pve01.Facts["memory_mb"] != "262144" || pve01.Facts["cpu_threads"] != "32" {
		t.Fatalf("pve01: %+v", pve01)
	}
	if inventory.Hosts[1].OSName != "" || inventory.Hosts[1].Facts != nil {
		t.Fatalf("an offline node is listed without details: %+v", inventory.Hosts[1])
	}

	// The VM template of Proxmox is not a VM.
	if len(inventory.VirtualMachines) != 2 {
		t.Fatalf("vms: %+v", inventory.VirtualMachines)
	}
	web := inventory.VirtualMachines[0]
	if web.Key != "pve:pve-bs:vm:101" || web.HostKey != "pve:pve-bs:node:pve01" || web.ClusterKey != "pve:pve-bs:cluster" ||
		*web.VCPUs != 2 || *web.MemoryMB != 4096 || *web.DiskGB != 40 ||
		web.PowerState != "running" || web.UUID != "4b6f0a2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b" || web.OSName != "Linux" {
		t.Fatalf("web01: %+v", web)
	}
	dns := inventory.VirtualMachines[1]
	if dns.Hostname != "dns01.alfa.local" || dns.PowerState != "stopped" || *dns.MemoryMB != 512 || dns.OSName != "debian" {
		t.Fatalf("dns01: %+v", dns)
	}

	for _, method := range methods {
		if method != http.MethodGet {
			t.Fatalf("a reading must only use GET, it used %s", method)
		}
	}
}

func TestARefusedTokenSaysSoWithoutTheSecret(t *testing.T) {
	var methods []string
	server := fakeProxmox(t, &methods)
	defer server.Close()

	wrong := remote.Credential{Kind: "api_token", Username: "itdoc@pve!docs", Secret: map[string]string{"token": "wrong-secret"}}
	_, err := Read(context.Background(), proxmoxTemplate(t), httpConfig(t, server, wrong))
	if err == nil || !strings.Contains(err.Error(), "access denied") || strings.Contains(err.Error(), "wrong-secret") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestTheCredentialMustBeTheKindOfTheTemplate(t *testing.T) {
	_, err := Read(context.Background(), proxmoxTemplate(t), Config{Credential: remote.Credential{Kind: "ssh"}})
	if err == nil || !strings.Contains(err.Error(), "api_token") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValuesCannotLeaveThePathOrTheSystem(t *testing.T) {
	var paths []string
	var mu sync.Mutex
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.EscapedPath()+"?"+r.URL.RawQuery)
		mu.Unlock()
		switch r.URL.Path {
		case "/list":
			_, _ = w.Write([]byte(`[{"name":"../../admin"},{"name":"a b?x=1#y"}]`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer server.Close()

	template := Template{Protocol: "http", CredentialKind: "api_token", Definition: Definition{
		Steps: []Step{
			{ID: "list", Path: "/list"},
			{ID: "detail", ForEach: "steps.list", Path: "/items/{{ item.name }}?q={{ item.name }}"},
		},
		Inventory: map[string]Section{},
	}}
	if _, err := Read(context.Background(), template, httpConfig(t, server, pveToken)); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths[1:] {
		if !strings.HasPrefix(path, "/items/") || strings.Count(path, "/") != 2 || strings.Count(path, "?") != 1 || strings.Contains(path, "#") {
			t.Fatalf("a value changed the request: %s", path)
		}
	}
}

func TestLoginPostsOnceThenReadsWithTheSession(t *testing.T) {
	var calls []string
	var mu sync.Mutex
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			if user, password, ok := r.BasicAuth(); !ok || user != "reader@vsphere.local" || password != "pw" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`"session-123"`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/vcenter/vm" && r.Header.Get("vmware-api-session-id") == "session-123":
			_, _ = w.Write([]byte(`[{"vm":"vm-42","name":"app01","power_state":"POWERED_ON","cpu_count":4,"memory_size_MiB":8192}]`))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()

	template := Template{Protocol: "http", CredentialKind: "username_password"}
	raw := `{
		"auth": {"type": "login", "login": {"path": "/api/session", "basic": true, "token": {"body": "@"}},
		         "session_headers": {"vmware-api-session-id": "{{ session.token }}"}},
		"steps": [{"id": "vms", "path": "/api/vcenter/vm"}],
		"inventory": {"virtual_machines": {"from": "steps.vms", "fields": {
			"key": {"template": "vc:vm:{{ item.vm }}"}, "name": "item.name", "vcpus": "item.cpu_count", "memory_mb": "item.memory_size_MiB",
			"power_state": {"value": "item.power_state", "map": {"POWERED_ON": "running", "POWERED_OFF": "stopped", "SUSPENDED": "suspended"}, "map_only": true, "default": "unknown"}
		}}}
	}`
	if err := json.Unmarshal([]byte(raw), &template.Definition); err != nil {
		t.Fatal(err)
	}
	credential := remote.Credential{Kind: "username_password", Username: "reader@vsphere.local", Secret: map[string]string{"password": "pw"}}
	inventory, err := Read(context.Background(), template, httpConfig(t, server, credential))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, "|") != "POST /api/session|GET /api/vcenter/vm" {
		t.Fatalf("calls: %v", calls)
	}
	vm := inventory.VirtualMachines[0]
	if vm.Key != "vc:vm:vm-42" || vm.PowerState != "running" || *vm.VCPUs != 4 || *vm.MemoryMB != 8192 {
		t.Fatalf("vm: %+v", vm)
	}
}

type fakeShell struct{ commands []string }

func (s *fakeShell) RunApproved(_ context.Context, command string) (string, error) {
	s.commands = append(s.commands, command)
	return " Id   Name     State\n----------------------\n 1    web01    running\n -    db01     shut off\n", nil
}

func (s *fakeShell) Close() {}

func TestSSHRunsTheApprovedCommandAndParsesItsLines(t *testing.T) {
	shell := &fakeShell{}
	template := Template{Protocol: "ssh", CredentialKind: "ssh"}
	raw := `{
		"steps": [{"id": "vms", "command": "virsh list --all", "parse": {"regex": "^\\s*(?P<id>\\d+|-)\\s+(?P<name>\\S+)\\s+(?P<state>.+)$"}}],
		"inventory": {"virtual_machines": {"from": "steps.vms", "fields": {
			"key": {"template": "kvm:{{ item.name }}"}, "name": "item.name",
			"power_state": {"value": "item.state", "map": {"running": "running", "shut off": "stopped", "paused": "suspended"}, "map_only": true, "default": "unknown"}
		}}}
	}`
	if err := json.Unmarshal([]byte(raw), &template.Definition); err != nil {
		t.Fatal(err)
	}
	inventory, err := Read(context.Background(), template, Config{
		Endpoint: "ssh://kvm01:22", Credential: remote.Credential{Kind: "ssh", Username: "itdoc"},
		DialSSH: func(context.Context) (Shell, error) { return shell, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(shell.commands, "|") != "virsh list --all" {
		t.Fatalf("commands: %v", shell.commands)
	}
	if len(inventory.VirtualMachines) != 2 || inventory.VirtualMachines[1].Name != "db01" || inventory.VirtualMachines[1].PowerState != "stopped" {
		t.Fatalf("vms: %+v", inventory.VirtualMachines)
	}
}
