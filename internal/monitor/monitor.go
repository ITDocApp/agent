// Package monitor checks whether the linked devices are online and reports
// it to ITDoc. A device is reported offline only after two failed
// checks in a row, so one lost ping does not make noise in ITDoc.
package monitor

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/oui"
	"github.com/itdocapp/agent/internal/scanner"
)

// FailuresBeforeOffline: consecutive failed checks before reporting offline.
const FailuresBeforeOffline = 2

// DefaultInterval when the device's network has none.
const DefaultInterval = 5 * time.Minute

// Reporter sends the checks (the API client).
type Reporter interface {
	Presence(ctx context.Context, checks []api.Check) (int, error)
}

// Target is a device to check, with how often.
type Target struct {
	DeviceID string
	IP       netip.Addr
	MACs     []string
	Interval time.Duration
}

type state struct {
	failures int
	next     time.Time
	reported *bool
}

// Monitor keeps the targets and their state between rounds (memory only).
type Monitor struct {
	Prober    scanner.Prober
	Neighbors scanner.Neighbors
	Reporter  Reporter
	Log       *slog.Logger

	mu      sync.Mutex
	targets []Target
	states  map[string]*state
}

// SetTargets replaces the targets (new configuration); known devices keep their state.
func (m *Monitor) SetTargets(targets []Target) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.states == nil {
		m.states = map[string]*state{}
	}
	keep := map[string]*state{}
	for _, target := range targets {
		if existing, ok := m.states[target.DeviceID]; ok {
			keep[target.DeviceID] = existing
		} else {
			keep[target.DeviceID] = &state{}
		}
	}
	m.targets, m.states = targets, keep
}

// Run checks the due targets every tick until the context ends.
func (m *Monitor) Run(ctx context.Context, tick time.Duration) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		m.Round(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Round checks the targets that are due and reports what is certain.
func (m *Monitor) Round(ctx context.Context, now time.Time) {
	m.mu.Lock()
	var due []Target
	for _, target := range m.targets {
		if st := m.states[target.DeviceID]; st != nil && !now.Before(st.next) {
			due = append(due, target)
		}
	}
	m.mu.Unlock()
	if len(due) == 0 {
		return
	}

	results := m.check(ctx, due)

	var checks []api.Check
	m.mu.Lock()
	for _, target := range due {
		st := m.states[target.DeviceID]
		if st == nil {
			continue
		}
		interval := target.Interval
		if interval <= 0 {
			interval = DefaultInterval
		}
		st.next = now.Add(interval)
		result := results[target.DeviceID]
		if result.online {
			st.failures = 0
		} else {
			st.failures++
			// Retry sooner to confirm, unless already known offline.
			if st.failures < FailuresBeforeOffline {
				st.next = now.Add(min(interval, 30*time.Second))
				if st.reported == nil || *st.reported {
					continue
				}
			}
		}
		online := result.online
		st.reported = &online
		check := api.Check{DeviceID: target.DeviceID, Online: online}
		if online && result.rtt > 0 {
			ms := int(result.rtt.Milliseconds())
			check.RTTMs = &ms
		}
		checks = append(checks, check)
	}
	m.mu.Unlock()

	for start := 0; start < len(checks); start += 5000 {
		end := min(start+5000, len(checks))
		if _, err := m.Reporter.Presence(ctx, checks[start:end]); err != nil {
			m.log().Warn("presence not sent", "error", err)
		}
	}
}

type outcome struct {
	online bool
	rtt    time.Duration
}

func (m *Monitor) check(ctx context.Context, targets []Target) map[string]outcome {
	results := make(map[string]outcome, len(targets))
	var mu sync.Mutex
	var wg sync.WaitGroup
	limit := make(chan struct{}, 64)
	for _, target := range targets {
		if !target.IP.IsValid() {
			continue
		}
		wg.Add(1)
		limit <- struct{}{}
		go func(target Target) {
			defer wg.Done()
			defer func() { <-limit }()
			alive, rtt := m.Prober.Probe(ctx, target.IP)
			mu.Lock()
			results[target.DeviceID] = outcome{online: alive, rtt: rtt}
			mu.Unlock()
		}(target)
	}
	wg.Wait()

	// A device that does not answer may still be on the segment with a
	// new address: its MAC in the neighbor table says it is there.
	if m.Neighbors != nil {
		table, err := m.Neighbors.Table(ctx)
		if err == nil {
			present := map[string]bool{}
			for _, mac := range table {
				present[oui.Normalize(mac)] = true
			}
			for _, target := range targets {
				if results[target.DeviceID].online {
					continue
				}
				for _, mac := range target.MACs {
					if present[oui.Normalize(mac)] {
						results[target.DeviceID] = outcome{online: true}
						break
					}
				}
			}
		}
	}
	return results
}

func (m *Monitor) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}
