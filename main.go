// mitmstick: a small transparent HTTPS-intercepting proxy for an OpenStick (or any
// Linux box with a Wi-Fi hotspot). Phones join the hotspot, install the stick's CA from
// http://<hotspot-ip>/, and while a timed capture runs, their traffic is decrypted and
// recorded for inspection in the web UI.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	cleanup := flag.Bool("cleanup", false, "remove mitmstick's firewall rules and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	log.SetFlags(0)
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *cleanup {
		if err := cleanupFirewallIfLinux(loadConfig().NFTTable); err != nil {
			log.Fatal(err)
		}
		return
	}

	cfg := loadConfig()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	wifiIP := waitForIPv4(cfg.WifiIface)
	log.Printf("mitmstick %s, hotspot %s on %s, uplink check via %s", version, wifiIP, cfg.WifiIface, cfg.Socks)
	if cfg.UIPassword == "" {
		log.Printf("WARNING: UI_PASSWORD is empty, the dashboard is open to everyone on the hotspot")
	}

	ca, err := loadOrCreateCA(cfg.DataDir)
	if err != nil {
		log.Fatal("CA: ", err)
	}
	log.Printf("CA %q sha256 %s", ca.Cert.Subject.CommonName, ca.Fingerprint())

	store, err := newStore(cfg.DataDir)
	if err != nil {
		log.Fatal(err)
	}
	uiIPs := []netip.Addr{wifiIP, netip.MustParseAddr("127.0.0.1")}
	mdnsIfaces := map[string]netip.Addr{cfg.WifiIface: wifiIP}
	for _, ifc := range cfg.UIIfaces {
		if ip, err := ifaceIPv4(ifc); err == nil {
			uiIPs = append(uiIPs, ip)
			mdnsIfaces[ifc] = ip
		} else {
			log.Printf("UI_IFACES: %s has no IPv4 address, skipping", ifc)
		}
	}
	fw, err := newFirewall(cfg, wifiIP, uiIPs)
	if err != nil {
		log.Fatal("firewall: ", err)
	}
	up := newUpstream(cfg)
	names := newNameCache()
	capture := newCapture(fw, store, cfg.MaxMinutes)

	proxyAddr := netip.AddrPortFrom(wifiIP, uint16(cfg.ProxyPort))
	pl, err := net.Listen("tcp4", proxyAddr.String())
	if err != nil {
		log.Fatal(err)
	}
	proxy := newProxy(cfg, ca, up, capture, names)
	proxy.self = proxyAddr
	go proxy.Serve(pl)
	log.Printf("transparent proxy on %s", proxyAddr)

	dnsConn, err := listenDNS(netip.AddrPortFrom(wifiIP, uint16(cfg.DNSPort)).String())
	if err != nil {
		log.Fatal(err)
	}
	dnsUp := cfg.DNSUpstream
	if dnsUp == "" {
		dnsUp = net.JoinHostPort(wifiIP.String(), "53") // NetworkManager's dnsmasq for the hotspot
	}
	dns := &DNS{conn: dnsConn, upstream: dnsUp, up: up, capture: capture, names: names}
	go dns.Serve()

	localName := ""
	if name, ok := mdnsName(cfg.MDNSName); ok {
		if m, err := startMDNS(name, mdnsIfaces); err != nil {
			log.Printf("mdns: %v (open the UI by IP instead)", err)
		} else {
			localName = strings.TrimSuffix(name.String(), ".")
			go m.Serve()
			log.Printf("mdns: answering %s", localName)
		}
	}

	web := newWeb(cfg, ca, store, capture, up, wifiIP, localName)
	handler := web.Handler()
	tlsCfg := &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := h.ServerName
		if name == "" {
			name = wifiIP.String()
			if h.Conn != nil {
				if ap, err := netip.ParseAddrPort(h.Conn.LocalAddr().String()); err == nil {
					name = ap.Addr().String()
				}
			}
		}
		return ca.Leaf(name)
	}}
	for _, ip := range uiIPs {
		for _, port := range []int{cfg.HTTPPort, cfg.HTTPSPort} {
			addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
			l, err := net.Listen("tcp4", addr)
			if err != nil {
				log.Printf("ui: cannot listen on %s: %v", addr, err)
				continue
			}
			srv := &http.Server{Handler: handler, ReadHeaderTimeout: 15 * time.Second,
				ErrorLog: log.New(discard{}, "", 0)}
			if port == cfg.HTTPSPort {
				srv.TLSConfig = tlsCfg
				l = tls.NewListener(l, tlsCfg)
			}
			go srv.Serve(l)
			log.Printf("web ui on %s", addr)
		}
	}

	go httpClockLoop(up)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("shutting down")
	capture.Stop("shutdown")
	if err := fw.Close(); err != nil {
		log.Printf("firewall cleanup: %v", err)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func waitForIPv4(iface string) netip.Addr {
	for i := 0; ; i++ {
		ip, err := ifaceIPv4(iface)
		if err == nil {
			return ip
		}
		if i%15 == 0 {
			log.Printf("waiting for %s to get an IPv4 address: %v", iface, err)
		}
		time.Sleep(2 * time.Second)
	}
}

func ifaceIPv4(name string) (netip.Addr, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if pfx, err := netip.ParsePrefix(a.String()); err == nil && pfx.Addr().Is4() {
			return pfx.Addr(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 address on %s", name)
}
