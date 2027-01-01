package backup

import (
	"strings"
	"testing"
)

func TestNormalizeDropsVolatileLines(t *testing.T) {
	a := "Building configuration...\r\n\r\nCurrent configuration : 1234 bytes\r\n! Last configuration change at 10:00:00 UTC Mon Nov 9 2026\r\nhostname sw1   \r\n!\r\nend\r\n"
	b := "Building configuration...\n\nCurrent configuration : 1240 bytes\n! Last configuration change at 11:00:00 UTC Mon Nov 9 2026\nhostname sw1\n!\nend\n"
	if Normalize("cisco_ios", a) != Normalize("cisco_ios", b) {
		t.Fatalf("normalized texts differ:\n%q\n%q", Normalize("cisco_ios", a), Normalize("cisco_ios", b))
	}
	if got := Normalize("cisco_ios", a); got != "hostname sw1\n!\nend\n" {
		t.Fatalf("unexpected: %q", got)
	}
	ros := "# 2026-11-13 08:00:01 by RouterOS 7.16\n# software id = ABCD-1234\n/interface bridge\nadd name=br0\n"
	if got := Normalize("routeros", ros); got != "/interface bridge\nadd name=br0\n" {
		t.Fatalf("routeros: %q", got)
	}
}

func TestMaskCiscoSecrets(t *testing.T) {
	in := strings.Join([]string{
		"enable secret 9 $9$abcdefgh",
		"username admin privilege 15 secret 5 $1$xyz",
		"snmp-server community s3cr3t RO",
		" key-string 7 0822455D0A16",
		"tacacs-server key 7 1234ABCD",
		" neighbor 10.0.0.1 password 7 0011223344",
		"interface Gi1/0/1",
		" description link to fw",
	}, "\n")
	out := Mask("cisco_ios", in)
	for _, secret := range []string{"$9$abcdefgh", "$1$xyz", "s3cr3t", "0822455D0A16", "1234ABCD", "0011223344"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q not masked:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "snmp-server community "+Masked+" RO") || !strings.Contains(out, " description link to fw") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestMaskFortiGateRouterOSAndXML(t *testing.T) {
	forti := "config system admin\n    edit \"admin\"\n        set password ENC SH2abcdef\n        set accprofile \"super_admin\"\n    next\nend\n    set psksecret ENC xyz123\n"
	out := Mask("fortigate", forti)
	if strings.Contains(out, "SH2abcdef") || strings.Contains(out, "xyz123") || !strings.Contains(out, `set accprofile "super_admin"`) {
		t.Fatalf("fortigate:\n%s", out)
	}

	ros := "/interface wireless security-profiles\nset [ find default=yes ] wpa2-pre-shared-key=Segreta123 mode=dynamic-keys\n/ppp secret\nadd name=vpn password=\"pw with space\"\n"
	out = Mask("routeros", ros)
	if strings.Contains(out, "Segreta123") || strings.Contains(out, "pw with space") || !strings.Contains(out, "mode=dynamic-keys") {
		t.Fatalf("routeros:\n%s", out)
	}

	xml := "<opnsense>\n  <system>\n    <user>\n      <name>root</name>\n      <password>$2y$10$hash</password>\n    </user>\n  </system>\n  <cert>\n    <prv>LS0tLS1CRUdJTi</prv>\n  </cert>\n  <ipsec><psk></psk></ipsec>\n</opnsense>\n"
	out = Mask("opnsense", xml)
	if strings.Contains(out, "$2y$10$hash") || strings.Contains(out, "LS0tLS1CRUdJTi") || !strings.Contains(out, "<name>root</name>") || !strings.Contains(out, "<psk></psk>") {
		t.Fatalf("opnsense:\n%s", out)
	}
}

func TestMaskPrivateKeys(t *testing.T) {
	in := "crypto key\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
	if out := Mask("aruba", in); strings.Contains(out, "MIIEpAIBAAKCAQEA") {
		t.Fatalf("private key not masked:\n%s", out)
	}
}
