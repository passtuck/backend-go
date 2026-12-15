package api

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const paddleIPsTTL = time.Hour

type paddleIPs struct {
	mu   sync.RWMutex
	nets []*net.IPNet
	at   time.Time
}

func parseCIDRs(list []string) []*net.IPNet {
	var nets []*net.IPNet
	for _, c := range list {
		c = strings.TrimSpace(c)
		if !strings.Contains(c, "/") {
			c += "/32"
		}
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}

func (p *paddleIPs) set(nets []*net.IPNet) {
	p.mu.Lock()
	p.nets, p.at = nets, time.Now()
	p.mu.Unlock()
}

func (p *paddleIPs) stale() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.nets) == 0 || time.Since(p.at) > paddleIPsTTL
}

func (p *paddleIPs) allows(ip string) (bool, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.nets) == 0 {
		return true, false
	}
	addr := net.ParseIP(strings.TrimSpace(ip))
	if addr == nil {
		return false, true
	}
	for _, n := range p.nets {
		if n.Contains(addr) {
			return true, true
		}
	}
	return false, true
}

func (s *Server) refreshPaddleIPs(ctx context.Context) error {
	if !s.paddleOn() {
		return nil
	}
	var out struct {
		IPv4CIDRs []string `json:"ipv4_cidrs"`
	}
	if err := s.paddle.Do(ctx, http.MethodGet, "/ips", nil, &out); err != nil {
		return err
	}
	if nets := parseCIDRs(out.IPv4CIDRs); len(nets) > 0 {
		s.pips.set(nets)
	}
	return nil
}
