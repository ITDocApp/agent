package directory

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestIdentifiersComeAsText(t *testing.T) {
	// S-1-5-21-1004336348-1177238915-682003330-1104
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xdc, 0xf4, 0xdc, 0x3b, 0x83, 0x3d, 0x2b, 0x46, 0x82, 0x8b, 0xa6, 0x28, 0x50, 0x04, 0, 0}
	if got := SIDText(sid); got != "S-1-5-21-1004336348-1177238915-682003330-1104" {
		t.Fatal(got)
	}
	if SIDText(sid[:10]) != "" {
		t.Fatal("a truncated SID is no SID")
	}
	guid := []byte{0xe0, 0x04, 0x25, 0x3f, 0x89, 0x4f, 0xd3, 0x11, 0x9a, 0x0c, 0x03, 0x05, 0xe8, 0x2c, 0x33, 0x01}
	entry := Entry(&ldap.Entry{DN: "CN=Mario Rossi,DC=x", Attributes: []*ldap.EntryAttribute{
		{Name: "objectSid", ByteValues: [][]byte{sid}},
		{Name: "objectGUID", ByteValues: [][]byte{guid}},
		{Name: "mail", ByteValues: [][]byte{[]byte("mario@x.it")}},
		{Name: "memberOf", ByteValues: [][]byte{[]byte("CN=A"), []byte("CN=B")}},
		{Name: "thumbnailPhoto", ByteValues: [][]byte{{0xff, 0xd8, 0xff, 0xe0}}},
	}})
	if entry["objectGUID"] != "3f2504e0-4f89-11d3-9a0c-0305e82c3301" || entry["mail"] != "mario@x.it" || entry["dn"] != "CN=Mario Rossi,DC=x" {
		t.Fatalf("entry: %+v", entry)
	}
	if list, ok := entry["memberOf"].([]any); !ok || len(list) != 2 {
		t.Fatalf("memberOf: %+v", entry["memberOf"])
	}
	if _, ok := entry["thumbnailPhoto"]; ok {
		t.Fatal("binary values are left out")
	}
}

func TestOnlyLDAPSOrStartTLS(t *testing.T) {
	for endpoint, want := range map[string]string{
		"ldaps://dc01.x.local":      "ldaps://dc01.x.local:636",
		"ldap://dc01.x.local":       "ldap://dc01.x.local:389",
		"ldaps://dc01.x.local:3269": "ldaps://dc01.x.local:3269",
	} {
		address, _, startTLS, err := Address(endpoint)
		if err != nil || address != want || startTLS != (want[:5] == "ldap:") {
			t.Fatalf("%s: %s %v %v", endpoint, address, startTLS, err)
		}
	}
	for _, endpoint := range []string{"https://dc01", "ldaps://u:p@dc01", "ldaps://dc01/DC=x", "dc01"} {
		if _, _, _, err := Address(endpoint); err == nil {
			t.Fatalf("%s accepted", endpoint)
		}
	}
}
