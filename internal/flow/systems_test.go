package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/tlsutil"
)

func systemTemplate(t *testing.T, key string) Template {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + key + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var template Template
	if err := json.Unmarshal(raw, &template); err != nil {
		t.Fatal(err)
	}
	return template
}

// fakeVCenter answers like vCenter 8 (vSphere Automation API).
func fakeVCenter(t *testing.T) *httptest.Server {
	t.Helper()
	answers := map[string]string{
		"/api/vcenter/cluster":                  `[{"cluster":"domain-c8","name":"Produzione","ha_enabled":true,"drs_enabled":true}]`,
		"/api/vcenter/host":                     `[{"host":"host-10","name":"esx01.alfa.local","connection_state":"CONNECTED","power_state":"POWERED_ON"},{"host":"host-20","name":"esx-lab.alfa.local","connection_state":"CONNECTED","power_state":"POWERED_ON"}]`,
		"/api/vcenter/host?clusters=domain-c8":  `[{"host":"host-10","name":"esx01.alfa.local"}]`,
		"/api/vcenter/vm?hosts=host-10":         `[{"vm":"vm-101","name":"web01","power_state":"POWERED_ON","cpu_count":2,"memory_size_MiB":4096}]`,
		"/api/vcenter/vm?hosts=host-20":         `[{"vm":"vm-201","name":"lab01","power_state":"POWERED_OFF","cpu_count":1,"memory_size_MiB":1024}]`,
		"/api/vcenter/vm/vm-101":                `{"name":"web01","guest_OS":"UBUNTU_64","cpu":{"count":2},"memory":{"size_MiB":4096},"identity":{"instance_uuid":"502E0B6A-1111-2222-3333-444455556666"},"disks":{"2000":{"capacity":42949672960},"2001":{"capacity":10737418240}}}`,
		"/api/vcenter/vm/vm-201":                `{"name":"lab01","cpu":{"count":1},"memory":{"size_MiB":1024},"disks":{}}`,
		"/api/vcenter/vm/vm-101/guest/identity": `{"host_name":"web01.alfa.local","full_name":{"default_message":"Ubuntu Linux (64-bit)"}}`,
	}
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/session" {
			user, password, ok := r.BasicAuth()
			if r.Method != http.MethodPost || !ok || user != "itdoc@vsphere.local" || password != "s3cret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`"session-123"`))
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("vmware-api-session-id") != "session-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		key := r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		body, ok := answers[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
}

func TestVCenterTemplate(t *testing.T) {
	server := fakeVCenter(t)
	defer server.Close()
	client, err := tlsutil.ClientFor(server.URL, tlsutil.Fingerprint(server.Certificate()), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	trace := NewTrace()
	inventory, err := Read(context.Background(), systemTemplate(t, "vmware-vcenter"), Config{
		Name: "vCenter", Endpoint: server.URL, HTTP: client, Trace: trace,
		Credential: remote.Credential{Kind: "username_password", Username: "itdoc@vsphere.local", Secret: map[string]string{"password": "s3cret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ns := strings.ToLower(strings.TrimPrefix(server.URL, "https://"))
	if len(inventory.Clusters) != 1 || inventory.Clusters[0].Key != "vc:"+ns+":cluster:domain-c8" {
		t.Fatalf("clusters: %+v", inventory.Clusters)
	}
	hosts := map[string]string{}
	for _, host := range inventory.Hosts {
		hosts[host.Name] = host.ClusterKey
	}
	if hosts["esx01.alfa.local"] != "vc:"+ns+":cluster:domain-c8" || hosts["esx-lab.alfa.local"] != "" {
		t.Fatalf("host clusters: %v", hosts)
	}
	if len(inventory.VirtualMachines) != 2 {
		t.Fatalf("vms: %+v", inventory.VirtualMachines)
	}
	web := inventory.VirtualMachines[0]
	if web.Name != "web01" || web.HostKey != "vc:"+ns+":host:host-10" || web.UUID != "502e0b6a-1111-2222-3333-444455556666" ||
		*web.VCPUs != 2 || *web.MemoryMB != 4096 || *web.DiskGB != 50 || web.PowerState != "running" ||
		web.Hostname != "web01.alfa.local" || web.OSName != "Ubuntu Linux (64-bit)" || web.ClusterKey == "" {
		t.Fatalf("web01: %+v", web)
	}
	lab := inventory.VirtualMachines[1]
	if lab.PowerState != "stopped" || lab.DiskGB != nil || lab.ClusterKey != "" {
		t.Fatalf("lab01: %+v", lab)
	}
	// The trace shows the requests, never the session token of the login.
	raw, _ := json.Marshal(trace)
	if strings.Contains(string(raw), "session-123") || strings.Contains(string(raw), "s3cret") || !strings.Contains(string(raw), "GET /api/vcenter/cluster") {
		t.Fatalf("trace: %s", raw)
	}
}

// fakeSwitch answers SNMP like a 2-port switch with LLDP.
type fakeSwitch struct{}

func (fakeSwitch) Get(oid string) (any, error) {
	return map[string]any{
		"1.3.6.1.2.1.1.5.0": "sw-core01", "1.3.6.1.2.1.1.1.0": "Cisco IOS Software, C9300", "1.3.6.1.2.1.1.2.0": "1.3.6.1.4.1.9.1.2494", "1.3.6.1.2.1.1.6.0": "CED Brescia",
	}[oid], nil
}

func (fakeSwitch) WalkFirst(oid string) (any, error) {
	return map[string]any{
		"1.3.6.1.2.1.47.1.1.1.1.11": "FOC1234X0AB", "1.3.6.1.2.1.47.1.1.1.1.12": "Cisco Systems", "1.3.6.1.2.1.47.1.1.1.1.13": "C9300-48P", "1.3.6.1.2.1.47.1.1.1.1.10": "17.9.4",
	}[oid], nil
}

func (fakeSwitch) Table(columns map[string]string, reindex string) (map[string]map[string]any, error) {
	switch {
	case columns["name"] == "1.3.6.1.2.1.31.1.1.1.1":
		return map[string]map[string]any{
			"1":  {"name": "Gi1/0/1", "alias": "Server pve01", "type": int64(6), "mtu": int64(1500), "mac": "00:11:22:33:44:01", "admin": int64(1), "oper": int64(1), "speed": int64(1000)},
			"2":  {"name": "Gi1/0/2", "type": int64(6), "admin": int64(2), "oper": int64(2), "speed": int64(0)},
			"99": {"name": "Lo0", "type": int64(24)},
		}, nil
	case columns["pvid"] != "":
		if reindex == "" {
			return nil, nil
		}
		return map[string]map[string]any{"1": {"pvid": int64(10)}, "2": {"pvid": int64(1)}}, nil
	case columns["name"] == "1.3.6.1.2.1.17.7.1.4.3.1.1":
		return map[string]map[string]any{"1": {"name": "default"}, "10": {"name": "Uffici"}}, nil
	case columns["port_id"] == "1.0.8802.1.1.2.1.3.7.1.3":
		return map[string]map[string]any{"1": {"port_id": "Gi1/0/1"}}, nil
	case columns["sys_name"] != "":
		return map[string]map[string]any{"0.1.3": {"sys_name": "pve01", "port_id": "eno1", "chassis": "aa:bb:cc:dd:ee:ff"}}, nil
	}
	return nil, nil
}

func (fakeSwitch) Close() {}

func TestSwitchSNMPTemplate(t *testing.T) {
	inventory, err := Read(context.Background(), systemTemplate(t, "switch-snmp-v2c"), Config{
		Name: "sw", Endpoint: "snmp://10.0.0.2:161",
		Credential: remote.Credential{Kind: "snmp_v2c", Secret: map[string]string{"community": "public-ro"}},
		DialSNMP:   func(context.Context) (SNMPSession, error) { return fakeSwitch{}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.NetworkDevices) != 1 {
		t.Fatalf("devices: %+v", inventory)
	}
	device := inventory.NetworkDevices[0]
	if device.Key != "snmp:snmp://10.0.0.2:161" || device.Name != "sw-core01" || device.IPAddress != "10.0.0.2" || device.Model != "C9300-48P" || device.SerialNumber != "FOC1234X0AB" {
		t.Fatalf("device: %+v", device)
	}
	if len(device.Interfaces) != 2 {
		t.Fatalf("interfaces: %+v", device.Interfaces)
	}
	first, second := device.Interfaces[0], device.Interfaces[1]
	if first.Name != "Gi1/0/1" || first.Description != "Server pve01" || *first.SpeedMbps != 1000 || !*first.Enabled || !*first.OperUp || *first.UntaggedVLAN != 10 || *first.MTU != 1500 {
		t.Fatalf("Gi1/0/1: %+v", first)
	}
	if second.Name != "Gi1/0/2" || *second.Enabled || second.SpeedMbps != nil || *second.UntaggedVLAN != 1 {
		t.Fatalf("Gi1/0/2: %+v", second)
	}
	if len(device.VLANs) != 2 || device.VLANs[1].VID != 10 || device.VLANs[1].Name != "Uffici" {
		t.Fatalf("vlans: %+v", device.VLANs)
	}
	if len(device.Neighbors) != 1 || device.Neighbors[0].Interface != "Gi1/0/1" || device.Neighbors[0].RemoteName != "pve01" || device.Neighbors[0].RemotePort != "eno1" {
		t.Fatalf("neighbors: %+v", device.Neighbors)
	}
}

type fakeIOS struct{ outputs map[string]string }

func (f fakeIOS) RunApproved(_ context.Context, command string) (string, error) {
	return f.outputs[command], nil
}

func (fakeIOS) Close() {}

func TestCiscoIOSTemplate(t *testing.T) {
	template := systemTemplate(t, "cisco-ios-ssh")
	// ITDoc sends the approved text in place of each key.
	texts := map[string]string{
		"cisco_show_version": "show version", "cisco_show_interfaces_status": "show interfaces status",
		"cisco_show_vlan_brief": "show vlan brief", "cisco_show_lldp_neighbors": "show lldp neighbors",
	}
	for index, step := range template.Definition.Steps {
		template.Definition.Steps[index].Command = texts[step.Command]
	}
	shell := fakeIOS{outputs: map[string]string{
		"show version": "Cisco IOS XE Software, Version 17.09.04a\nsw-acc01 uptime is 3 weeks, 2 days\ncisco C9200L-24P-4G (ARM64) processor with 600000K bytes of memory.\nProcessor board ID JAE12345ABC\n",
		"show interfaces status": "Port         Name               Status       Vlan       Duplex  Speed Type\n" +
			"Gi1/0/1      Stampante 2 piano  connected    20         a-full a-1000 10/100/1000BaseTX\n" +
			"Gi1/0/2                         notconnect   1            auto   auto 10/100/1000BaseTX\n" +
			"Gi1/0/24     Uplink core        connected    trunk      a-full a-1000 10/100/1000BaseTX\n" +
			"Gi1/0/3                         disabled     1            auto   auto 10/100/1000BaseTX\n",
		"show vlan brief":     "VLAN Name                             Status    Ports\n---- -------------------------------- --------- -------------------------------\n1    default                          active    Gi1/0/2\n20   Stampanti                        active    Gi1/0/1\n",
		"show lldp neighbors": "Capability codes:\n    (R) Router, (B) Bridge\n\nDevice ID           Local Intf     Hold-time  Capability      Port ID\nsw-core01           Gi1/0/24       120        B,R             Gi1/0/48\n\nTotal entries displayed: 1\n",
	}}
	inventory, err := Read(context.Background(), template, Config{
		Name: "sw-acc01", Endpoint: "ssh://10.0.0.3:22",
		Credential: remote.Credential{Kind: "ssh", Username: "itdoc", Secret: map[string]string{"password": "x"}},
		DialSSH:    func(context.Context) (Shell, error) { return shell, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	device := inventory.NetworkDevices[0]
	if device.Name != "sw-acc01" || device.Model != "C9200L-24P-4G" || device.SerialNumber != "JAE12345ABC" || device.OSName != "Cisco IOS 17.09.04a" || device.IPAddress != "10.0.0.3" {
		t.Fatalf("device: %+v", device)
	}
	byName := map[string]int{}
	for index, iface := range device.Interfaces {
		byName[iface.Name] = index
	}
	printer := device.Interfaces[byName["Gi1/0/1"]]
	uplink := device.Interfaces[byName["Gi1/0/24"]]
	off := device.Interfaces[byName["Gi1/0/3"]]
	if len(device.Interfaces) != 4 || printer.Description != "Stampante 2 piano" || *printer.UntaggedVLAN != 20 || printer.Mode != "access" || *printer.SpeedMbps != 1000 || !*printer.OperUp {
		t.Fatalf("Gi1/0/1: %+v", printer)
	}
	if uplink.Mode != "trunk" || uplink.UntaggedVLAN != nil || *off.Enabled {
		t.Fatalf("uplink %+v, off %+v", uplink, off)
	}
	if len(device.VLANs) != 2 || device.VLANs[1].Name != "Stampanti" {
		t.Fatalf("vlans: %+v", device.VLANs)
	}
	if len(device.Neighbors) != 1 || device.Neighbors[0].Interface != "Gi1/0/24" || device.Neighbors[0].RemoteName != "sw-core01" || device.Neighbors[0].RemotePort != "Gi1/0/48" {
		t.Fatalf("neighbors: %+v", device.Neighbors)
	}
}

// fakeArubaCX answers like an AOS-CX 10.13 switch: a form login that sets
// the cookie "id" and, when asked, a CSRF token every read must carry.
func fakeArubaCX(t *testing.T, csrf bool) (*httptest.Server, *[]string) {
	t.Helper()
	var reads []string
	api := "/rest/v10.09"
	answers := map[string]string{
		api + "/system?attributes=hostname,platform_name,software_version": `{"hostname":"cx-core01","platform_name":"6300","software_version":"FL.10.13.1000"}`,
		api + "/system/subsystems/chassis,1?attributes=product_info":       `{"product_info":{"serial_number":"SG12KXY0AB","product_name":"6300M 48G CL4 PoE 4SFP56 Swch","part_number":"JL661A"}}`,
		api + "/system/interfaces?depth=2&attributes=name,description,admin_state,link_state,link_speed,vlan_mode,vlan_tag,vlan_trunks": `{
			"1/1/1": {"name":"1/1/1","description":"Stampante","admin_state":"up","link_state":"up","link_speed":1000000000,"vlan_mode":"access","vlan_tag":{"20":"/rest/v10.09/system/vlans/20"},"vlan_trunks":{}},
			"1/1/2": {"name":"1/1/2","description":null,"admin_state":"down","link_state":"down","link_speed":0,"vlan_mode":"access","vlan_tag":{"1":"/rest/v10.09/system/vlans/1"},"vlan_trunks":{}},
			"1/1/48": {"name":"1/1/48","description":"Uplink","admin_state":"up","link_state":"up","link_speed":10000000000,"vlan_mode":"native-untagged","vlan_tag":{"1":"/rest/v10.09/system/vlans/1"},"vlan_trunks":{"1":"/rest/v10.09/system/vlans/1","20":"/rest/v10.09/system/vlans/20","30":"/rest/v10.09/system/vlans/30"}},
			"vlan20": {"name":"vlan20","description":null,"admin_state":"up","link_state":"up","link_speed":0,"vlan_mode":null,"vlan_tag":null,"vlan_trunks":{}}
		}`,
		api + "/system/vlans?depth=2&attributes=id,name":             `{"1":{"id":1,"name":"DEFAULT_VLAN_1"},"20":{"id":20,"name":"Stampanti"},"30":{"id":30,"name":"Server"}}`,
		api + "/system/interfaces/1%2F1%2F1/lldp_neighbors?depth=2":  `{}`,
		api + "/system/interfaces/1%2F1%2F48/lldp_neighbors?depth=2": `{"90:20:c2:bb:12:00,1/1/52":{"chassis_id":"90:20:c2:bb:12:00","port_id":"1/1/52","neighbor_info":{"chassis_name":"cx-dist01","port_description":"1/1/52","mgmt_ip_list":"10.0.0.2,fe80::1"}}}`,
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api+"/login" {
			_ = r.ParseForm()
			if r.Method != http.MethodPost || r.PostForm.Get("username") != "itdoc" || r.PostForm.Get("password") != "sw-pass" || r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "id", Value: "cx-session", Path: "/", HttpOnly: true, Secure: true})
			http.SetCookie(w, &http.Cookie{Name: "user", Value: "itdoc", Path: "/"})
			if csrf && r.Header.Get("x-use-csrf-token") == "true" {
				w.Header().Set("X-Csrf-Token", "csrf-1")
			}
			return
		}
		cookie, err := r.Cookie("id")
		wantCSRF := ""
		if csrf {
			wantCSRF = "csrf-1"
		}
		if r.URL.Path == api+"/logout" && r.Method == http.MethodPost && err == nil && cookie.Value == "cx-session" && r.Header.Get("X-Csrf-Token") == wantCSRF {
			reads = append(reads, "logout")
			return
		}
		if r.Method != http.MethodGet || err != nil || cookie.Value != "cx-session" || r.Header.Get("X-Csrf-Token") != wantCSRF {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		key := r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		reads = append(reads, key)
		body, ok := answers[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	return server, &reads
}

func TestArubaCXTemplate(t *testing.T) {
	for _, csrf := range []bool{true, false} {
		server, reads := fakeArubaCX(t, csrf)
		client, err := tlsutil.ClientFor(server.URL, tlsutil.Fingerprint(server.Certificate()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		trace := NewTrace()
		inventory, err := Read(context.Background(), systemTemplate(t, "aruba-aos-cx"), Config{
			Name: "cx-core01", Endpoint: server.URL, HTTP: client, Trace: trace,
			Credential: remote.Credential{Kind: "username_password", Username: "itdoc", Secret: map[string]string{"password": "sw-pass"}},
		})
		server.Close()
		if err != nil {
			t.Fatalf("csrf %v: %v", csrf, err)
		}
		if last := (*reads)[len(*reads)-1]; last != "logout" {
			t.Fatalf("the session was not closed at the end: %s", last)
		}
		device := inventory.NetworkDevices[0]
		if device.Name != "cx-core01" || device.Model != "6300M 48G CL4 PoE 4SFP56 Swch" || device.SerialNumber != "SG12KXY0AB" || device.OSName != "AOS-CX FL.10.13.1000" || device.Manufacturer != "HPE Aruba Networking" {
			t.Fatalf("device: %+v", device)
		}
		byName := map[string]int{}
		for index, iface := range device.Interfaces {
			byName[iface.Name] = index
		}
		if _, ok := byName["vlan20"]; ok || len(device.Interfaces) != 3 {
			t.Fatalf("interfaces: %+v", device.Interfaces)
		}
		printer, off, uplink := device.Interfaces[byName["1/1/1"]], device.Interfaces[byName["1/1/2"]], device.Interfaces[byName["1/1/48"]]
		if printer.Mode != "access" || *printer.UntaggedVLAN != 20 || *printer.SpeedMbps != 1000 || !*printer.OperUp || printer.Description != "Stampante" || len(printer.TaggedVLANs) != 0 {
			t.Fatalf("1/1/1: %+v", printer)
		}
		if *off.Enabled || *off.OperUp || off.SpeedMbps != nil {
			t.Fatalf("1/1/2: %+v", off)
		}
		if uplink.Mode != "trunk" || *uplink.UntaggedVLAN != 1 || *uplink.SpeedMbps != 10000 || fmt.Sprint(uplink.TaggedVLANs) != "[20 30]" {
			t.Fatalf("1/1/48: %+v", uplink)
		}
		names := map[int]string{}
		for _, vlan := range device.VLANs {
			names[vlan.VID] = vlan.Name
		}
		if len(device.VLANs) != 3 || names[20] != "Stampanti" {
			t.Fatalf("vlans: %+v", device.VLANs)
		}
		if len(device.Neighbors) != 1 || device.Neighbors[0].Interface != "1/1/48" || device.Neighbors[0].RemoteName != "cx-dist01" || device.Neighbors[0].RemoteIP != "10.0.0.2" || device.Neighbors[0].ChassisID != "90:20:c2:bb:12:00" {
			t.Fatalf("neighbors: %+v", device.Neighbors)
		}
		for _, entry := range trace.Entries {
			if strings.Contains(entry.Request+entry.Sample, "sw-pass") || strings.Contains(entry.Sample, "cx-session") {
				t.Fatalf("the trace shows a secret: %+v", entry)
			}
		}
	}
}

// fakeArubaAOSS answers like an ArubaOS-Switch 16.11 (REST v3).
func fakeArubaAOSS(t *testing.T) (*httptest.Server, *bool) {
	t.Helper()
	api := "/rest/v3"
	answers := map[string]string{
		api + "/system":               `{"uri":"/system","name":"sw-piano2","location":"Armadio 2","contact":""}`,
		api + "/system/status":        `{"name":"sw-piano2","serial_number":"SG93JQ01ZK","firmware_version":"WC.16.11.0012","hardware_revision":"","product_model":"JL322A"}`,
		api + "/system/status/switch": `{"switch_type":"ST_STANDALONE","product_name":"Aruba 2930M-48G-PoE+ Switch","product_number":"JL322A"}`,
		api + "/ports": `{"collection_result":{"total_elements_count":4},"port_element":[
			{"id":"1","name":"Stampante","is_port_enabled":true,"is_port_up":true,"trunk_group":""},
			{"id":"2","name":"","is_port_enabled":false,"is_port_up":false,"trunk_group":""},
			{"id":"47","name":"Uplink A","is_port_enabled":true,"is_port_up":true,"trunk_group":"Trk1"},
			{"id":"48","name":"Uplink B","is_port_enabled":true,"is_port_up":true,"trunk_group":"Trk1"}]}`,
		api + "/port-statistics": `{"port_statistics_element":[{"id":"1","port_speed_mbps":1000},{"id":"2","port_speed_mbps":0},{"id":"47","port_speed_mbps":10000}]}`,
		api + "/vlans":           `{"vlan_element":[{"vlan_id":1,"name":"DEFAULT_VLAN"},{"vlan_id":20,"name":"Stampanti"},{"vlan_id":30,"name":"Server"}]}`,
		api + "/vlans-ports": `{"vlan_port_element":[
			{"vlan_id":20,"port_id":"1","port_mode":"POM_UNTAGGED"},
			{"vlan_id":1,"port_id":"2","port_mode":"POM_UNTAGGED"},
			{"vlan_id":1,"port_id":"47","port_mode":"POM_UNTAGGED"},
			{"vlan_id":20,"port_id":"47","port_mode":"POM_TAGGED_STATIC"},
			{"vlan_id":30,"port_id":"47","port_mode":"POM_TAGGED_STATIC"},
			{"vlan_id":30,"port_id":"2","port_mode":"POM_FORBIDDEN"}]}`,
		api + "/lldp/remote-device": `{"lldp_remote_device_element":[{"local_port":"47","chassis_id":"90 20 c2 bb 12 00","port_id":"1/1/1","port_description":"1/1/1","system_name":"cx-core01","remote_management_address":[{"type":"AFM_IP4","address":"10.0.0.1"}]}]}`,
	}
	closed := new(bool)
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api+"/login-sessions" && r.Method == http.MethodDelete {
			if cookie, err := r.Cookie("sessionId"); err == nil && cookie.Value == "aoss-session" {
				*closed = true
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == api+"/login-sessions" {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if r.Method != http.MethodPost || body["userName"] != "itdoc" || body["password"] != "sw-pass" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"uri":"/login-sessions","cookie":"sessionId=aoss-session"}`))
			return
		}
		cookie, err := r.Cookie("sessionId")
		if r.Method != http.MethodGet || err != nil || cookie.Value != "aoss-session" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	})), closed
}

func TestArubaAOSSTemplate(t *testing.T) {
	server, closed := fakeArubaAOSS(t)
	defer server.Close()
	client, err := tlsutil.ClientFor(server.URL, tlsutil.Fingerprint(server.Certificate()), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := Read(context.Background(), systemTemplate(t, "aruba-aos-s"), Config{
		Name: "sw-piano2", Endpoint: server.URL, HTTP: client, Trace: NewTrace(),
		Credential: remote.Credential{Kind: "username_password", Username: "itdoc", Secret: map[string]string{"password": "sw-pass"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !*closed {
		t.Fatal("the session was not closed at the end")
	}
	device := inventory.NetworkDevices[0]
	if device.Name != "sw-piano2" || device.Model != "Aruba 2930M-48G-PoE+ Switch" || device.SerialNumber != "SG93JQ01ZK" || device.OSName != "ArubaOS-Switch WC.16.11.0012" {
		t.Fatalf("device: %+v", device)
	}
	byName := map[string]int{}
	for index, iface := range device.Interfaces {
		byName[iface.Name] = index
	}
	printer, off, uplink := device.Interfaces[byName["1"]], device.Interfaces[byName["2"]], device.Interfaces[byName["47"]]
	if len(device.Interfaces) != 4 || printer.Mode != "access" || *printer.UntaggedVLAN != 20 || *printer.SpeedMbps != 1000 || printer.Description != "Stampante" || len(printer.TaggedVLANs) != 0 {
		t.Fatalf("port 1: %+v", printer)
	}
	if *off.Enabled || off.SpeedMbps != nil || len(off.TaggedVLANs) != 0 || off.Mode != "access" {
		t.Fatalf("port 2: %+v", off)
	}
	if uplink.Mode != "trunk" || *uplink.UntaggedVLAN != 1 || fmt.Sprint(uplink.TaggedVLANs) != "[20 30]" || uplink.LAG != "Trk1" || *uplink.SpeedMbps != 10000 {
		t.Fatalf("port 47: %+v", uplink)
	}
	if len(device.VLANs) != 3 || device.VLANs[2].Name != "Server" {
		t.Fatalf("vlans: %+v", device.VLANs)
	}
	if len(device.Neighbors) != 1 || device.Neighbors[0].Interface != "47" || device.Neighbors[0].RemoteName != "cx-core01" || device.Neighbors[0].RemoteIP != "10.0.0.1" {
		t.Fatalf("neighbors: %+v", device.Neighbors)
	}
}
