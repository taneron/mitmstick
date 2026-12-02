package main

import (
	"bufio"
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// Upstream decides how the stick itself reaches the internet:
//   - "lte": there is a default route (LTE, or anything else NetworkManager brought up)
//   - "socks": no default route, but a SOCKS5 proxy listens on UPSTREAM_SOCKS
//     (uplink.sh opens one with `ssh -R 1080` from a laptop over USB)
//   - "none": no way out; connections fail
type Upstream struct {
	socksAddr string
	wifi      string
	direct    net.Dialer

	mu      sync.Mutex
	mode    string
	checked time.Time
}

func newUpstream(cfg Config) *Upstream {
	return &Upstream{socksAddr: cfg.Socks, wifi: cfg.WifiIface, direct: net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}}
}

func (u *Upstream) Mode() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if time.Since(u.checked) < 3*time.Second && u.mode != "" {
		return u.mode
	}
	u.checked = time.Now()
	switch {
	case hasDefaultRoute(u.wifi):
		u.mode = "lte"
	case u.socksAddr != "" && canConnect(u.socksAddr):
		u.mode = "socks"
	default:
		u.mode = "none"
	}
	return u.mode
}

func (u *Upstream) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if u.Mode() == "socks" {
		d, err := proxy.SOCKS5("tcp", u.socksAddr, nil, &u.direct)
		if err != nil {
			return nil, err
		}
		return d.(proxy.ContextDialer).DialContext(ctx, network, addr)
	}
	return u.direct.DialContext(ctx, network, addr)
}

// hasDefaultRoute reads /proc/net/route for a default route that doesn't point back
// into the hotspot.
func hasDefaultRoute(wifi string) bool {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return true // not Linux: assume the dev machine is online
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) > 2 && fs[1] == "00000000" && fs[0] != wifi && fs[0] != "lo" {
			return true
		}
	}
	return false
}

func canConnect(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
