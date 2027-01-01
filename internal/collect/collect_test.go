package collect

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/itdocapp/agent/internal/api"
)

func TestAllowedCommand(t *testing.T) {
	for _, command := range []string{"show version", "display device", "/system routerboard print", "/interface print detail"} {
		if !AllowedCommand(command) {
			t.Errorf("%q should be allowed", command)
		}
	}
	for _, command := range []string{"configure terminal", "show run; reload", "show version | include x", "/system reboot", "/interface set 0 disabled=yes", "reload", "show version\nreload"} {
		if AllowedCommand(command) {
			t.Errorf("%q should be refused", command)
		}
	}
}

func TestTemplatesMatchAndExtract(t *testing.T) {
	var source []api.Template
	raw := `[
	  {"id":"a","name":"Cisco","protocol":"ssh","priority":100,
	   "match":{"sys_object_id_prefixes":["1.3.6.1.4.1.9."],"sys_descr_pattern":"(?i)cisco ios","mac_vendors":["Cisco"]},
	   "fields":[
	     {"key":"serial_number","command":"show version","pattern":"(?m)^Processor board ID (?P<value>\\S+)"},
	     {"key":"interfaces","command":"show interfaces status","multiple":true,
	      "pattern":"(?m)^(?P<name>(?:Gi|Fa)\\S+)\\s+(?P<description>.*?)\\s+(?P<status>connected|notconnect|disabled)\\s+(?P<untagged_vlan>\\S+)\\s+(?P<duplex>\\S+)\\s+(?P<speed>\\S+)"}
	   ]},
	  {"id":"b","name":"Standard","protocol":"snmp","priority":500,"match":[],"fields":[{"key":"model","op":"get","oid":"1.3.6.1.2.1.1.1.0"}]}
	]`
	if err := json.Unmarshal([]byte(raw), &source); err != nil {
		t.Fatal(err)
	}
	templates, errs := CompileTemplates(source)
	if len(errs) > 0 || len(templates) != 2 || templates[0].Name != "Cisco" {
		t.Fatalf("templates = %+v, errs = %v", templates, errs)
	}
	if !templates[0].Matches(Device{SysObjectID: "1.3.6.1.4.1.9.1.1208"}) || !templates[0].Matches(Device{MacVendors: []string{"Cisco Systems"}}) {
		t.Fatal("Cisco template should match")
	}
	if templates[0].Matches(Device{SysObjectID: "1.3.6.1.4.1.99.1"}) || !templates[1].Matches(Device{}) {
		t.Fatal("matching rules misapplied")
	}

	version := "Cisco IOS Software\nProcessor board ID FOC1234X0YZ\n"
	if got := templates[0].Fields[0].Extract(version); got != "FOC1234X0YZ" {
		t.Fatalf("serial = %v", got)
	}
	status := "Port      Name               Status       Vlan       Duplex  Speed Type\n" +
		"Gi1/0/1   Uplink core        connected    trunk      a-full a-1000 10/100/1000BaseTX\n" +
		"Gi1/0/2                      notconnect   20           auto   auto 10/100/1000BaseTX\n"
	rows, _ := templates[0].Fields[1].Extract(status).([]map[string]any)
	interfaces := InterfacesFromRows(rows)
	if len(interfaces) != 2 || interfaces[0].Name != "Gi1/0/1" || interfaces[0].Description != "Uplink core" || *interfaces[0].SpeedMbps != 1000 || !*interfaces[0].OperUp {
		t.Fatalf("interfaces = %+v", interfaces)
	}
	if interfaces[1].UntaggedVLAN == nil || *interfaces[1].UntaggedVLAN != 20 || *interfaces[1].OperUp {
		t.Fatalf("second interface = %+v", interfaces[1])
	}
}

func TestInterfacesFromSNMP(t *testing.T) {
	rows := map[string]map[string]any{
		"1":  {"name": "lo", "type": int64(24)},
		"10": {"name": "ge-0/0/1", "type": int64(6), "mac": "00:1b:54:aa:bb:cc", "admin_up": int64(1), "oper_up": int64(2), "speed_mbps": int64(1000)},
	}
	vlans := map[string]map[string]any{"10": {"untagged_vlan": int64(30)}}
	list := InterfacesFromSNMP(rows, vlans)
	if len(list) != 1 || list[0].MAC != "00:1b:54:aa:bb:cc" || !*list[0].AdminUp || *list[0].OperUp || *list[0].UntaggedVLAN != 30 {
		t.Fatalf("interfaces = %+v", list)
	}
}

// A device whose only interfaces are loopbacks must not send "interfaces": null.
func TestDropEmptyInterfaces(t *testing.T) {
	collected := map[string]any{
		"model":      "X",
		"interfaces": InterfacesFromSNMP(map[string]map[string]any{"1": {"name": "lo", "type": int64(24)}}, nil),
	}
	dropEmptyInterfaces(collected)
	if _, present := collected["interfaces"]; present {
		t.Fatalf("empty interfaces kept: %#v", collected)
	}
	body, _ := json.Marshal(collected)
	if strings.Contains(string(body), "null") {
		t.Fatalf("body = %s", body)
	}

	collected = map[string]any{"interfaces": "not a list"}
	dropEmptyInterfaces(collected)
	if _, present := collected["interfaces"]; present {
		t.Fatal("non-list interfaces kept")
	}

	collected = map[string]any{"interfaces": []Interface{{Name: "ge-0/0/1"}}}
	dropEmptyInterfaces(collected)
	if list, ok := collected["interfaces"].([]Interface); !ok || len(list) != 1 {
		t.Fatalf("interfaces lost: %#v", collected)
	}
}

// Templates chosen by hand run alone, also when they would not match.
func TestTemplateApplies(t *testing.T) {
	descr := "(?i)cisco ios"
	templates, errs := CompileTemplates([]api.Template{
		{ID: "std", Name: "standard", Protocol: "snmp", Priority: 500},
		{ID: "cisco", Name: "cisco", Protocol: "ssh", Priority: 100, Match: api.TemplateMatch{SysDescrPattern: &descr}},
	})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	printer := Device{SysDescr: "HP LaserJet"}
	cisco, std := templates[0], templates[1]
	if !std.Applies(printer, nil) || cisco.Applies(printer, nil) {
		t.Fatal("automatic choice wrong")
	}
	if !cisco.Applies(printer, []string{"cisco"}) || std.Applies(printer, []string{"cisco"}) {
		t.Fatal("chosen templates not alone")
	}
}
