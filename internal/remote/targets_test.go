package remote

import "testing"

func TestCredentialGoesOnlyToItsTargets(t *testing.T) {
	credential := Credential{AllowedTargets: []string{"10.0.0.0/24", "192.168.1.10", "vcenter.acme.local", "*.sw.acme.local"}}
	cases := map[string]bool{
		"10.0.0.7":                         true,
		"10.0.1.7":                         false,
		"192.168.1.10":                     true,
		"192.168.1.11":                     false,
		"VCenter.acme.local.":              true,
		"evil.example":                     false,
		"core1.sw.acme.local":              true,
		"sw.acme.local":                    false,
		"core1.sw.acme.local.evil.example": false,
		"[::ffff:10.0.0.9]":                true,
		"":                                 false,
	}
	for host, want := range cases {
		if got := credential.AllowedAt(host); got != want {
			t.Errorf("%q: got %v, want %v", host, got, want)
		}
	}
	if !(Credential{}).AllowedAt("anything.example") {
		t.Error("a credential without targets goes anywhere")
	}
	if got := UsableAt([]Credential{credential, {ID: "free"}}, "evil.example"); len(got) != 1 || got[0].ID != "free" {
		t.Errorf("UsableAt kept %v", got)
	}
}
