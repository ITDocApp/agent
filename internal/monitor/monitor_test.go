package monitor

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/itdocapp/agent/internal/api"
)

type fakeProber struct{ alive bool }

func (f *fakeProber) Probe(context.Context, netip.Addr) (bool, time.Duration) {
	return f.alive, 3 * time.Millisecond
}

type fakeReporter struct{ sent [][]api.Check }

func (f *fakeReporter) Presence(_ context.Context, checks []api.Check) (int, error) {
	f.sent = append(f.sent, append([]api.Check(nil), checks...))
	return len(checks), nil
}

func TestOfflineNeedsTwoFailures(t *testing.T) {
	prober, reporter := &fakeProber{alive: true}, &fakeReporter{}
	m := &Monitor{Prober: prober, Reporter: reporter}
	m.SetTargets([]Target{{DeviceID: "d1", IP: netip.MustParseAddr("192.0.2.10"), Interval: time.Minute}})
	now := time.Now()

	m.Round(context.Background(), now)
	if len(reporter.sent) != 1 || !reporter.sent[0][0].Online || *reporter.sent[0][0].RTTMs != 3 {
		t.Fatalf("first round = %+v", reporter.sent)
	}

	prober.alive = false
	now = now.Add(time.Minute)
	m.Round(context.Background(), now)
	if len(reporter.sent) != 1 {
		t.Fatal("one failure must not be reported")
	}

	now = now.Add(30 * time.Second)
	m.Round(context.Background(), now)
	if len(reporter.sent) != 2 || reporter.sent[1][0].Online {
		t.Fatalf("second failure must report offline: %+v", reporter.sent)
	}
}
