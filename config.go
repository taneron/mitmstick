package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Set at build time by deploy.sh (-ldflags "-X main.version=... -X main.buildUnix=...").
var (
	version   = "dev"
	buildUnix = "1795000000" // fallback floor for the clock, see effectiveNow
)

type Config struct {
	WifiIface   string   // hotspot interface whose clients get intercepted
	UIIfaces    []string // extra interfaces (besides WifiIface) where the web UI is reachable
	DataDir     string
	UIPassword  string
	HTTPPort    int
	HTTPSPort   int
	ProxyPort   int
	DNSPort     int
	BodyLimit   int64    // max stored bytes per HTTP body
	StreamLimit int64    // max stored bytes per raw TCP/WebSocket direction
	SkipBodies  []string // Content-Type prefixes whose HTTP bodies are counted but never stored
	MaxMinutes  int
	Socks       string // SOCKS5 uplink used when the stick has no default route (ssh -R)
	DNSUpstream string // where intercepted DNS queries go; empty = dnsmasq on the hotspot IP
	NFTTable    string // nftables table name (the self-test uses its own)
	MDNSName    string // answer <MDNSName>.local over mDNS on the UI interfaces; "off" disables
	NoFirewall  bool   // development only: do not touch nftables
}

func loadConfig() Config {
	c := Config{
		WifiIface:   env("WIFI_IFACE", "wlan0"),
		DataDir:     env("DATA_DIR", "/var/lib/mitmstick"),
		UIPassword:  os.Getenv("UI_PASSWORD"),
		HTTPPort:    envInt("HTTP_PORT", 80),
		HTTPSPort:   envInt("HTTPS_PORT", 443),
		ProxyPort:   envInt("PROXY_PORT", 9080),
		DNSPort:     envInt("DNS_PORT", 9053),
		BodyLimit:   int64(envInt("BODY_LIMIT_MB", 4)) << 20,
		StreamLimit: int64(envInt("STREAM_LIMIT_KB", 512)) << 10,
		SkipBodies:  skipList(env("SKIP_BODIES", "video/,audio/")),
		MaxMinutes:  envInt("MAX_MINUTES", 240),
		Socks:       env("UPSTREAM_SOCKS", "127.0.0.1:1080"),
		DNSUpstream: os.Getenv("DNS_UPSTREAM"),
		NFTTable:    env("NFT_TABLE", "mitmstick"),
		MDNSName:    env("MDNS_NAME", "mitmstick"),
		NoFirewall:  os.Getenv("NO_FIREWALL") == "1",
	}
	for _, s := range strings.Split(os.Getenv("UI_IFACES"), ",") {
		if s = strings.TrimSpace(s); s != "" && s != c.WifiIface {
			c.UIIfaces = append(c.UIIfaces, s)
		}
	}
	return c
}

// skipList parses SKIP_BODIES: comma-separated Content-Type prefixes, "none" keeps everything.
func skipList(v string) []string {
	var out []string
	for _, s := range strings.Split(strings.ToLower(v), ",") {
		if s = strings.TrimSpace(s); s != "" && s != "none" {
			out = append(out, s)
		}
	}
	return out
}

// skipBody reports whether a body with this Content-Type should not be stored.
func (c Config) skipBody(ctype string) bool {
	ctype = strings.ToLower(strings.TrimSpace(ctype))
	for _, p := range c.SkipBodies {
		if strings.HasPrefix(ctype, p) {
			return true
		}
	}
	return false
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

// effectiveNow never goes below the build time. The stick has no RTC battery, so
// right after boot (before NTP) its clock can be days or decades behind; certificates
// minted with such a clock would be "expired" for the phone.
func effectiveNow() time.Time {
	now := time.Now()
	if s, err := strconv.ParseInt(buildUnix, 10, 64); err == nil {
		if floor := time.Unix(s, 0); now.Before(floor) {
			return floor
		}
	}
	return now
}
