package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

// MDNS answers "<name>.local" with the stick's address on the hotspot, so phones can
// open http://mitmstick.local/ instead of remembering an IP. It is a minimal multicast
// DNS responder (RFC 6762): A records only, for one name, on the interfaces where the
// web UI is reachable. It shares UDP 5353 with avahi-daemon if that is running.
type MDNS struct {
	name   dnsmessage.Name    // fully qualified, e.g. "mitmstick.local."
	ifaces map[int]netip.Addr // interface index → address to answer with
	pc     *ipv4.PacketConn
	group  *net.UDPAddr
}

var mdnsGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

// mdnsName turns the MDNS_NAME setting into a fully qualified .local name.
// "", "off", "none" and "-" disable the responder.
func mdnsName(s string) (dnsmessage.Name, bool) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	switch s {
	case "", "off", "none", "-":
		return dnsmessage.Name{}, false
	}
	s = strings.TrimSuffix(s, ".local")
	n, err := dnsmessage.NewName(s + ".local.")
	return n, err == nil && s != ""
}

// startMDNS listens on 224.0.0.251:5353 on each interface in ifaces (name → IPv4).
func startMDNS(name dnsmessage.Name, ifaces map[string]netip.Addr) (*MDNS, error) {
	lc := net.ListenConfig{Control: reuseAddrPort}
	c, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353")
	if err != nil {
		return nil, err
	}
	m := &MDNS{name: name, ifaces: map[int]netip.Addr{}, pc: ipv4.NewPacketConn(c), group: mdnsGroup}
	m.pc.SetMulticastTTL(255)
	m.pc.SetMulticastLoopback(false)
	if err := m.pc.SetControlMessage(ipv4.FlagInterface, true); err != nil {
		c.Close()
		return nil, err
	}
	for ifName, ip := range ifaces {
		ifi, err := net.InterfaceByName(ifName)
		if err != nil {
			log.Printf("mdns: %v", err)
			continue
		}
		if err := m.pc.JoinGroup(ifi, m.group); err != nil {
			log.Printf("mdns: cannot join the multicast group on %s: %v", ifName, err)
			continue
		}
		m.ifaces[ifi.Index] = ip
	}
	if len(m.ifaces) == 0 {
		c.Close()
		return nil, errNoMDNSIface
	}
	return m, nil
}

var errNoMDNSIface = errors.New("no interface to answer on")

func (m *MDNS) Serve() {
	buf := make([]byte, 9000)
	for {
		n, cm, src, err := m.pc.ReadFrom(buf)
		if err != nil {
			if strings.Contains(err.Error(), "use of closed") {
				return
			}
			continue
		}
		if cm == nil {
			continue
		}
		ip, ok := m.ifaces[cm.IfIndex]
		if !ok {
			continue
		}
		from, ok := src.(*net.UDPAddr)
		if !ok {
			continue
		}
		resp, unicast := mdnsAnswer(buf[:n], m.name, ip, from.Port)
		if resp == nil {
			continue
		}
		dst := m.group
		if unicast {
			dst = from
		}
		ifi, err := net.InterfaceByIndex(cm.IfIndex)
		if err != nil {
			continue
		}
		m.pc.SetMulticastInterface(ifi)
		m.pc.WriteTo(resp, &ipv4.ControlMessage{IfIndex: cm.IfIndex}, dst)
	}
}

func (m *MDNS) Close() error { return m.pc.Close() }

// mdnsAnswer builds the reply to an mDNS query, or returns nil when the query isn't
// for name/A. unicast says whether to send it straight back to the asker: when the
// question has the QU bit set, or for a one-shot "legacy" query that didn't come from
// port 5353 (RFC 6762 §5.4, §6.7), which also needs the query ID and question echoed.
func mdnsAnswer(query []byte, name dnsmessage.Name, ip netip.Addr, srcPort int) (resp []byte, unicast bool) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil, false
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, false
	}
	legacy := srcPort != 5353
	var match *dnsmessage.Question
	for i := range qs {
		q := &qs[i]
		if !strings.EqualFold(q.Name.String(), name.String()) {
			continue
		}
		if q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeALL {
			continue
		}
		match = q
		if q.Class&0x8000 != 0 {
			unicast = true
		}
		break
	}
	if match == nil || !ip.Is4() {
		return nil, false
	}
	unicast = unicast || legacy

	rh := dnsmessage.Header{Response: true, Authoritative: true}
	class := dnsmessage.ClassINET | 0x8000 // cache-flush: we are the only owner of this name
	if legacy {
		rh.ID = h.ID
		class = dnsmessage.ClassINET // legacy resolvers don't know the cache-flush bit
	}
	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	if legacy {
		if b.StartQuestions() != nil || b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}) != nil {
			return nil, false
		}
	}
	if b.StartAnswers() != nil {
		return nil, false
	}
	ttl := uint32(120)
	if legacy {
		ttl = 10 // RFC 6762 §6.7: keep it short for unicast DNS caches
	}
	if b.AResource(dnsmessage.ResourceHeader{Name: name, Class: class, TTL: ttl}, dnsmessage.AResource{A: ip.As4()}) != nil {
		return nil, false
	}
	out, err := b.Finish()
	if err != nil {
		return nil, false
	}
	return out, unicast
}
