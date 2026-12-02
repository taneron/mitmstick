//go:build !linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"time"
)

// Non-Linux builds exist only so the proxy can be developed and tested on a laptop.

func originalDst(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("transparent proxying needs Linux")
}

func setClock(time.Time) error { return errors.New("setting the clock needs Linux") }

func diskFree(string) (uint64, error) { return 1 << 40, nil }

func newFirewall(Config, netip.Addr, []netip.Addr) (Firewall, error) { return noFirewall{}, nil }

func cleanupFirewallIfLinux(string) error { return nil }
