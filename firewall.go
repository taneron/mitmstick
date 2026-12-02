package main

import "net/netip"

// Firewall switches interception on and off.
type Firewall interface {
	StartCapture(clients []netip.Addr) error
	StopCapture() error
	Close() error
}

type noFirewall struct{}

func (noFirewall) StartCapture([]netip.Addr) error { return nil }
func (noFirewall) StopCapture() error              { return nil }
func (noFirewall) Close() error                    { return nil }
