package scanner

import (
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Host is a host found alive.
type Host struct {
	Addr      netip.Addr
	MAC       string // from the neighbor table, "" when behind a router
	RTT       *time.Duration
	OpenPorts []int
}

// Sweep probes every target, then reads the neighbor table: a host that
// answered nothing but whose MAC the system learned is alive too.
type Sweep struct {
	Prober      Prober
	Neighbors   Neighbors
	Concurrency int
	PortTimeout time.Duration
}

func (s Sweep) Run(ctx context.Context, targets []netip.Addr, ports []int) []Host {
	concurrency := s.Concurrency
	if concurrency <= 0 {
		concurrency = 128
	}

	var mu sync.Mutex
	found := map[netip.Addr]*Host{}
	limit := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for _, addr := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		limit <- struct{}{}
		go func(addr netip.Addr) {
			defer wg.Done()
			defer func() { <-limit }()
			alive, rtt := s.Prober.Probe(ctx, addr)
			if !alive {
				return
			}
			host := &Host{Addr: addr}
			if rtt > 0 {
				host.RTT = &rtt
			}
			mu.Lock()
			found[addr] = host
			mu.Unlock()
		}(addr)
	}
	wg.Wait()

	if s.Neighbors != nil {
		table, err := s.Neighbors.Table(ctx)
		if err != nil {
			slog.Warn("neighbor table not readable: no MAC addresses this round", "error", err)
		}
		wanted := make(map[netip.Addr]bool, len(targets))
		for _, addr := range targets {
			wanted[addr] = true
		}
		for addr, mac := range table {
			if !wanted[addr] {
				continue
			}
			if host, ok := found[addr]; ok {
				host.MAC = mac
			} else {
				found[addr] = &Host{Addr: addr, MAC: mac}
			}
		}
	}

	hosts := make([]Host, 0, len(found))
	for _, host := range found {
		hosts = append(hosts, *host)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Addr.Less(hosts[j].Addr) })

	if len(ports) > 0 {
		timeout := s.PortTimeout
		if timeout <= 0 {
			timeout = 800 * time.Millisecond
		}
		var wg sync.WaitGroup
		limit := make(chan struct{}, 32)
		for i := range hosts {
			wg.Add(1)
			limit <- struct{}{}
			go func(host *Host) {
				defer wg.Done()
				defer func() { <-limit }()
				host.OpenPorts = OpenPorts(ctx, host.Addr, ports, timeout)
			}(&hosts[i])
		}
		wg.Wait()
	}
	return hosts
}
