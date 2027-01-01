package oui

import "testing"

func TestMacHelpers(t *testing.T) {
	if got := Format("00-50-56-AB-CD-EF"); got != "00:50:56:ab:cd:ef" {
		t.Fatalf("Format = %q", got)
	}
	if Vendor("00:50:56:ab:cd:ef") != "VMware" {
		t.Fatal("VMware OUI not found")
	}
	if !IsRandomized("da:a1:19:00:00:01") || IsRandomized("00:50:56:00:00:01") {
		t.Fatal("randomized bit misread")
	}
	if IsUsable("01:00:5e:00:00:01") || IsUsable("ff:ff:ff:ff:ff:ff") || !IsUsable("00:50:56:00:00:01") {
		t.Fatal("usable misread")
	}
	if Normalize("zz:00") != "" {
		t.Fatal("garbage accepted")
	}
}
