package main

import (
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS is a logging forwarder. During a capture, port 53 from the hotspot is DNAT'ed
// here. Queries go on to dnsmasq (LTE) or, in SOCKS mode, over TCP through the tunnel.
type DNS struct {
	conn     *net.UDPConn
	upstream string // host:port
	up       *Upstream
	capture  *Capture
	names    *NameCache
}

func (d *DNS) Serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := d.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if strings.Contains(err.Error(), "use of closed") {
				return
			}
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go d.handle(q, from)
	}
}

func (d *DNS) handle(q []byte, from netip.AddrPort) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	var resp []byte
	var err error
	if d.up.Mode() == "socks" {
		resp, err = d.viaTCP(ctx, "1.1.1.1:53", q)
	} else {
		resp, err = d.viaUDP(ctx, q)
	}
	if err == nil {
		d.conn.WriteToUDPAddrPort(resp, from)
	}

	sess := d.capture.Current()
	if sess == nil {
		return
	}
	f := Flow{ID: sess.NewID(), Kind: "dns", State: "done", Start: start, Ms: time.Since(start).Milliseconds(),
		Client: from.Addr().String(), ReqSize: int64(len(q)), ResSize: int64(len(resp))}
	name, qtype := parseQuestion(q)
	f.Host = name
	f.DNS = &DNSInfo{QType: qtype}
	if err != nil {
		f.Error = err.Error()
	} else {
		f.DNS.RCode, f.DNS.Answers = d.parseAnswers(resp)
	}
	sess.Put(f)
}

func (d *DNS) viaUDP(ctx context.Context, q []byte) ([]byte, error) {
	var dl net.Dialer
	c, err := dl.DialContext(ctx, "udp", d.upstream)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dead, _ := ctx.Deadline()
	c.SetDeadline(dead)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (d *DNS) viaTCP(ctx context.Context, server string, q []byte) ([]byte, error) {
	c, err := d.up.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dead, _ := ctx.Deadline()
	c.SetDeadline(dead)
	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg, uint16(len(q)))
	copy(msg[2:], q)
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(c, resp)
	return resp, err
}

func parseQuestion(msg []byte) (name, qtype string) {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil {
		return "", ""
	}
	q, err := p.Question()
	if err != nil {
		return "", ""
	}
	return strings.TrimSuffix(q.Name.String(), "."), typeName(q.Type)
}

func typeName(t dnsmessage.Type) string {
	return strings.TrimPrefix(t.String(), "Type")
}

func (d *DNS) parseAnswers(msg []byte) (rcode string, answers []string) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return "malformed", nil
	}
	rcode = strings.TrimPrefix(h.RCode.String(), "RCode")
	p.SkipAllQuestions()
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		owner := strings.TrimSuffix(rh.Name.String(), ".")
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return
			}
			ip := netip.AddrFrom4(r.A)
			d.names.Add(ip, owner, rh.TTL)
			answers = append(answers, "A "+ip.String())
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return
			}
			ip := netip.AddrFrom16(r.AAAA)
			d.names.Add(ip, owner, rh.TTL)
			answers = append(answers, "AAAA "+ip.String())
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return
			}
			answers = append(answers, "CNAME "+strings.TrimSuffix(r.CNAME.String(), "."))
		default:
			answers = append(answers, typeName(rh.Type))
			if p.SkipAnswer() != nil {
				return
			}
		}
	}
	return
}

// NameCache remembers which hostname resolved to which IP, so connections without
// SNI or Host header (raw TCP) still get a readable name.
type NameCache struct {
	mu sync.Mutex
	m  map[netip.Addr]nameEntry
}

type nameEntry struct {
	name string
	exp  time.Time
}

func newNameCache() *NameCache { return &NameCache{m: map[netip.Addr]nameEntry{}} }

func (n *NameCache) Add(ip netip.Addr, name string, ttl uint32) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.m) > 20000 {
		now := time.Now()
		for k, v := range n.m {
			if now.After(v.exp) {
				delete(n.m, k)
			}
		}
	}
	keep := time.Duration(ttl)*time.Second + time.Hour
	n.m[ip.Unmap()] = nameEntry{name: name, exp: time.Now().Add(keep)}
}

func (n *NameCache) Lookup(ip netip.Addr) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.m[ip.Unmap()].name
}

func listenDNS(addr string) (*net.UDPConn, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", a)
	if err != nil {
		return nil, err
	}
	log.Printf("dns forwarder on %s", addr)
	return c, nil
}
