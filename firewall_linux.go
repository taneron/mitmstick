package main

import (
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// All rules live in one table ("ip stickmitm" by default), so removing it restores the
// stick to a plain router. The kernel on the stick has no nft "redirect", so traffic is
// DNAT'ed to the hotspot IP instead; SO_ORIGINAL_DST still reports the real destination.
//
// Interception is IPv4 only. While a capture runs, a second table ("ip6 stickmitm")
// rejects IPv6 from the hotspot, so a phone that got IPv6 falls back to IPv4 instead of
// going around the proxy.

type nftFirewall struct {
	cfg    Config
	wifiIP netip.Addr
	table  *nftables.Table
	table6 *nftables.Table
}

func newFirewall(cfg Config, wifiIP netip.Addr, _ []netip.Addr) (Firewall, error) {
	if cfg.NoFirewall {
		return noFirewall{}, nil
	}
	f := &nftFirewall{cfg: cfg, wifiIP: wifiIP,
		table:  &nftables.Table{Family: nftables.TableFamilyIPv4, Name: cfg.NFTTable},
		table6: &nftables.Table{Family: nftables.TableFamilyIPv6, Name: cfg.NFTTable}}
	if err := f.init(); err != nil {
		return nil, err
	}
	return f, nil
}

// cleanupFirewall removes the tables; used at startup and by `stickmitm -cleanup`.
func cleanupFirewall(name string) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	found := false
	for _, fam := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		tables, err := c.ListTablesOfFamily(fam)
		if err != nil {
			return err
		}
		for _, t := range tables {
			if t.Name == name {
				c.DelTable(t)
				found = true
			}
		}
	}
	if !found {
		return nil
	}
	return c.Flush()
}

// init installs the guard: the UI, proxy and DNS ports only answer on the hotspot
// (plus UI_IFACES and loopback), never on LTE or Tailscale.
func (f *nftFirewall) init() error {
	if err := cleanupFirewall(f.cfg.NFTTable); err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}
	c.AddTable(f.table)
	ch := c.AddChain(&nftables.Chain{Name: "guard", Table: f.table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter})
	for _, ifc := range append([]string{"lo", f.cfg.WifiIface}, f.cfg.UIIfaces...) {
		c.AddRule(&nftables.Rule{Table: f.table, Chain: ch, Exprs: concat(iif(ifc), accept())})
	}
	for _, p := range []int{f.cfg.HTTPPort, f.cfg.HTTPSPort, f.cfg.ProxyPort} {
		c.AddRule(&nftables.Rule{Table: f.table, Chain: ch, Exprs: concat(l4(unix.IPPROTO_TCP), dport(p), drop())})
	}
	c.AddRule(&nftables.Rule{Table: f.table, Chain: ch, Exprs: concat(l4(unix.IPPROTO_UDP), dport(f.cfg.DNSPort), drop())})
	return c.Flush()
}

func (f *nftFirewall) StartCapture(clients []netip.Addr) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	nat := c.AddChain(&nftables.Chain{Name: "capture_nat", Table: f.table, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest})
	fwd := c.AddChain(&nftables.Chain{Name: "capture_fwd", Table: f.table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter})

	srcs := [][]expr.Any{nil} // nil = every client on the hotspot
	if len(clients) > 0 {
		srcs = nil
		for _, ip := range clients {
			srcs = append(srcs, saddr(ip))
		}
	}
	wifi := iif(f.cfg.WifiIface)
	for _, src := range srcs {
		// DNS (to the stick's dnsmasq or anywhere else) → our logging forwarder.
		c.AddRule(&nftables.Rule{Table: f.table, Chain: nat, Exprs: concat(wifi, src, l4(unix.IPPROTO_UDP), dport(53), dnat(f.wifiIP, f.cfg.DNSPort))})
		// Everything else addressed to the stick itself (UI, ssh, dnsmasq TCP) is left alone.
		c.AddRule(&nftables.Rule{Table: f.table, Chain: nat, Exprs: concat(wifi, src, daddr(f.wifiIP), ret())})
		// All other TCP → transparent proxy.
		c.AddRule(&nftables.Rule{Table: f.table, Chain: nat, Exprs: concat(wifi, src, l4(unix.IPPROTO_TCP), dnat(f.wifiIP, f.cfg.ProxyPort))})

		// New TCP connections never reach FORWARD any more (they're DNAT'ed to the stick),
		// so TCP seen here belongs to a connection opened before the capture: reset it
		// and the app reconnects through the proxy.
		c.AddRule(&nftables.Rule{Table: f.table, Chain: fwd, Exprs: concat(wifi, src, l4(unix.IPPROTO_TCP),
			&expr.Reject{Type: unix.NFT_REJECT_TCP_RST})})
		// Block QUIC/HTTP3 so apps fall back to TCP+TLS, which we can decrypt.
		for _, p := range []int{443, 80} {
			c.AddRule(&nftables.Rule{Table: f.table, Chain: fwd, Exprs: concat(wifi, src, l4(unix.IPPROTO_UDP), dport(p),
				&expr.Reject{Type: unix.NFT_REJECT_ICMP_UNREACH, Code: 3})})
		}
	}

	// IPv6 isn't intercepted, so it's refused while capturing (for every device on the
	// hotspot: a selected device's IPv6 addresses aren't known). Forwarded traffic is
	// rejected, TCP with a reset so apps fall back fast; DNS to the stick over IPv6 too,
	// so lookups go through the logging forwarder.
	c.AddTable(f.table6)
	fwd6 := c.AddChain(&nftables.Chain{Name: "capture_fwd", Table: f.table6, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter})
	in6 := c.AddChain(&nftables.Chain{Name: "capture_in", Table: f.table6, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter})
	rst := &expr.Reject{Type: unix.NFT_REJECT_TCP_RST}
	prohibited := &expr.Reject{Type: unix.NFT_REJECT_ICMP_UNREACH, Code: 1} // ICMPv6 administratively prohibited
	c.AddRule(&nftables.Rule{Table: f.table6, Chain: fwd6, Exprs: concat(wifi, l4(unix.IPPROTO_TCP), rst)})
	c.AddRule(&nftables.Rule{Table: f.table6, Chain: fwd6, Exprs: concat(wifi, prohibited)})
	c.AddRule(&nftables.Rule{Table: f.table6, Chain: in6, Exprs: concat(wifi, l4(unix.IPPROTO_TCP), dport(53), rst)})
	c.AddRule(&nftables.Rule{Table: f.table6, Chain: in6, Exprs: concat(wifi, l4(unix.IPPROTO_UDP), dport(53), prohibited)})
	return c.Flush()
}

func (f *nftFirewall) StopCapture() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return err
	}
	for _, ch := range chains {
		if ch.Table.Name == f.cfg.NFTTable && (ch.Name == "capture_nat" || ch.Name == "capture_fwd") {
			c.FlushChain(ch)
			c.DelChain(ch)
		}
	}
	tables6, err := c.ListTablesOfFamily(nftables.TableFamilyIPv6)
	if err != nil {
		return err
	}
	for _, t := range tables6 {
		if t.Name == f.cfg.NFTTable {
			c.DelTable(t) // the ip6 table holds nothing but capture rules
		}
	}
	return c.Flush()
}

func (f *nftFirewall) Close() error { return cleanupFirewall(f.cfg.NFTTable) }

// --- tiny expression builders ---

func concat(parts ...any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		switch v := p.(type) {
		case []expr.Any:
			out = append(out, v...)
		case expr.Any:
			out = append(out, v)
		}
	}
	return out
}

func iif(name string) []expr.Any {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, name)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: b},
	}
}

func l4(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	}
}

func dport(p int) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(p))},
	}
}

func saddr(ip netip.Addr) []expr.Any {
	a := ip.As4()
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: a[:]},
	}
}

func daddr(ip netip.Addr) []expr.Any {
	a := ip.As4()
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: a[:]},
	}
}

func dnat(ip netip.Addr, port int) []expr.Any {
	a := ip.As4()
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: a[:]},
		&expr.Immediate{Register: 2, Data: binaryutil.BigEndian.PutUint16(uint16(port))},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2, Specified: true},
	}
}

func accept() expr.Any { return &expr.Verdict{Kind: expr.VerdictAccept} }
func drop() expr.Any   { return &expr.Verdict{Kind: expr.VerdictDrop} }
func ret() expr.Any    { return &expr.Verdict{Kind: expr.VerdictReturn} }

func cleanupFirewallIfLinux(name string) error { return cleanupFirewall(name) }
