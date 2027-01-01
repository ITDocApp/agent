package agent

import (
	"testing"
	"time"

	"github.com/itdocapp/agent/internal/api"
)

func newScheduler(targets ...api.CollectTarget) *Agent {
	a := &Agent{nextCollect: map[string]time.Time{}, collectSignature: map[string]string{}}
	a.config.CollectTargets = targets
	a.planCollections(targets)
	return a
}

func ids(targets []api.CollectTarget) []string {
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		out = append(out, target.DeviceID)
	}
	return out
}

func TestCollectionsAreReadAtOnceThenOnTheirInterval(t *testing.T) {
	now := time.Now()
	a := newScheduler(
		api.CollectTarget{DeviceID: "sw", IP: "10.0.0.2", CredentialIDs: []string{"ssh"}, IntervalMinutes: 15},
		api.CollectTarget{DeviceID: "fw", IP: "10.0.0.1", IntervalMinutes: 0},
	)

	if got := ids(a.dueCollections(now)); len(got) != 2 {
		t.Fatalf("first round = %v, want both devices", got)
	}
	if got := a.dueCollections(now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("read again after a minute: %v", ids(got))
	}
	if got := ids(a.dueCollections(now.Add(16 * time.Minute))); len(got) != 1 || got[0] != "sw" {
		t.Fatalf("after 16 minutes = %v, want only sw", got)
	}
	// No interval: once an hour.
	if got := ids(a.dueCollections(now.Add(61 * time.Minute))); len(got) != 2 {
		t.Fatalf("after an hour = %v, want both", got)
	}
}

func TestChangedCredentialsAreReadAtTheNextTick(t *testing.T) {
	now := time.Now()
	a := newScheduler(api.CollectTarget{DeviceID: "sw", IP: "10.0.0.2", CredentialIDs: []string{"ssh"}, IntervalMinutes: 60})
	a.dueCollections(now)

	unchanged := []api.CollectTarget{{DeviceID: "sw", IP: "10.0.0.2", CredentialIDs: []string{"ssh"}, IntervalMinutes: 60}}
	a.config.CollectTargets = unchanged
	a.planCollections(unchanged)
	if got := a.dueCollections(now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("unchanged target read again: %v", ids(got))
	}

	changed := []api.CollectTarget{{DeviceID: "sw", IP: "10.0.0.2", CredentialIDs: []string{"snmp", "ssh"}, IntervalMinutes: 60}}
	a.config.CollectTargets = changed
	a.planCollections(changed)
	if got := a.dueCollections(now.Add(time.Minute)); len(got) != 1 {
		t.Fatalf("changed target not read at once")
	}

	a.config.CollectTargets = nil
	a.planCollections(nil)
	if len(a.nextCollect) != 0 {
		t.Fatalf("removed target still scheduled: %v", a.nextCollect)
	}
}
