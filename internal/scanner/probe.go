package scanner

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	probing "github.com/prometheus-community/pro-bing"
)

// Prober tells whether a host answers and how fast.
type Prober interface {
	Probe(ctx context.Context, addr netip.Addr) (alive bool, rtt time.Duration)
}

// DefaultProber pings (ICMP) and, when the host does not answer or ICMP is
// not allowed to the process, tries a few TCP ports: a refused connection
// also proves the host is there.
type DefaultProber struct {
	Timeout  time.Duration
	TCPPorts []int

	once       sync.Once
	icmpMode   int // 0 unknown, 1 privileged, 2 unprivileged, 3 unavailable
	icmpModeMu sync.Mutex
}

// FallbackPorts are tried when ICMP is blocked: common on Windows, printers, web UIs.
var FallbackPorts = []int{445, 22, 80, 443, 3389, 9100, 135, 161}

func (p *DefaultProber) timeout() time.Duration {
	if p.Timeout <= 0 {
		return time.Second
	}
	return p.Timeout
}

func (p *DefaultProber) Probe(ctx context.Context, addr netip.Addr) (bool, time.Duration) {
	if rtt, ok := p.ping(ctx, addr); ok {
		return true, rtt
	}
	ports := p.TCPPorts
	if len(ports) == 0 {
		ports = FallbackPorts
	}
	return TCPAlive(ctx, addr, ports, p.timeout())
}

func (p *DefaultProber) mode() int {
	p.icmpModeMu.Lock()
	defer p.icmpModeMu.Unlock()
	return p.icmpMode
}

func (p *DefaultProber) setMode(mode int) {
	p.icmpModeMu.Lock()
	p.icmpMode = mode
	p.icmpModeMu.Unlock()
}

func (p *DefaultProber) ping(ctx context.Context, addr netip.Addr) (time.Duration, bool) {
	mode := p.mode()
	if mode == 3 {
		return 0, false
	}
	modes := []int{mode}
	if mode == 0 {
		modes = []int{1, 2}
	}
	for _, candidate := range modes {
		rtt, ok, err := p.pingWith(ctx, addr, candidate == 1)
		if err == nil {
			if mode == 0 {
				p.setMode(candidate)
			}
			return rtt, ok
		}
		if !isPermission(err) {
			return 0, false
		}
	}
	p.once.Do(func() {
		slog.Warn("ICMP not allowed to the agent: hosts are detected through TCP only (grant CAP_NET_RAW or run as administrator)")
	})
	p.setMode(3)
	return 0, false
}

func (p *DefaultProber) pingWith(ctx context.Context, addr netip.Addr, privileged bool) (time.Duration, bool, error) {
	pinger, err := probing.NewPinger(addr.String())
	if err != nil {
		return 0, false, err
	}
	pinger.SetPrivileged(privileged)
	pinger.Count = 2
	pinger.Interval = 200 * time.Millisecond
	pinger.Timeout = p.timeout() + pinger.Interval
	if err := pinger.RunWithContext(ctx); err != nil {
		return 0, false, err
	}
	stats := pinger.Statistics()
	if stats.PacketsRecv == 0 {
		return 0, false, nil
	}
	return stats.MinRtt, true, nil
}

func isPermission(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPROTONOSUPPORT) ||
		containsAny(err.Error(), "operation not permitted", "permission denied", "access is denied", "socket: protocol not supported")
}

func containsAny(text string, parts ...string) bool {
	text = strings.ToLower(text)
	for _, part := range parts {
		if strings.Contains(text, part) {
			return true
		}
	}
	return false
}

// TCPAlive connects to the ports in parallel; an open or refused port means the host is up.
func TCPAlive(ctx context.Context, addr netip.Addr, ports []int, timeout time.Duration) (bool, time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type answer struct {
		rtt time.Duration
	}
	answers := make(chan answer, len(ports))
	var wg sync.WaitGroup
	for _, port := range ports {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			start := time.Now()
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
			if err == nil {
				conn.Close()
				answers <- answer{time.Since(start)}
				return
			}
			if errors.Is(err, syscall.ECONNREFUSED) || containsAny(err.Error(), "refused", "actively refused") {
				answers <- answer{time.Since(start)}
			}
		}(port)
	}
	go func() {
		wg.Wait()
		close(answers)
	}()
	for a := range answers {
		cancel()
		return true, a.rtt
	}
	return false, 0
}

// OpenPorts returns the TCP ports that accept a connection.
func OpenPorts(ctx context.Context, addr netip.Addr, ports []int, timeout time.Duration) []int {
	var mu sync.Mutex
	var open []int
	var wg sync.WaitGroup
	limit := make(chan struct{}, 16)
	for _, port := range ports {
		wg.Add(1)
		limit <- struct{}{}
		go func(port int) {
			defer wg.Done()
			defer func() { <-limit }()
			dialer := net.Dialer{Timeout: timeout}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
			if err != nil {
				return
			}
			conn.Close()
			mu.Lock()
			open = append(open, port)
			mu.Unlock()
		}(port)
	}
	wg.Wait()
	sort.Ints(open)
	return open
}
