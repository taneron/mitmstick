package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type harness struct {
	t       *testing.T
	proxy   *Proxy
	addr    string
	capture *Capture
	caPool  *x509.CertPool
	dstMu   sync.Mutex
	dstAP   netip.AddrPort
}

func (h *harness) setDst(ap netip.AddrPort) { h.dstMu.Lock(); h.dstAP = ap; h.dstMu.Unlock() }

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{DataDir: dir, BodyLimit: 1 << 20, StreamLimit: 1 << 16, MaxMinutes: 60}
	ca, err := loadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := newCapture(noFirewall{}, st, 60)
	if _, err := c.Start(5, nil); err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, capture: c, caPool: x509.NewCertPool()}
	h.caPool.AddCert(ca.Cert)
	p := newProxy(cfg, ca, newUpstream(cfg), c, newNameCache())
	p.origDst = func(net.Conn) (netip.AddrPort, error) { h.dstMu.Lock(); defer h.dstMu.Unlock(); return h.dstAP, nil }
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); c.Stop("test") })
	go p.Serve(l)
	h.proxy, h.addr = p, l.Addr().String()
	return h
}

func (h *harness) target(srv *httptest.Server) {
	h.setDst(netip.MustParseAddrPort(strings.TrimPrefix(strings.TrimPrefix(srv.URL, "https://"), "http://")))
	if srv.TLS != nil {
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		h.proxy.setUpstreamTLS(&tls.Config{RootCAs: pool})
	}
}

func (h *harness) client(trustCA bool) *http.Client {
	tc := &tls.Config{RootCAs: h.caPool}
	if !trustCA {
		tc.RootCAs = x509.NewCertPool()
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", h.addr)
		},
		TLSClientConfig:   tc,
		ForceAttemptHTTP2: true,
	}}
}

// waitFlow polls the session until a finished flow matches.
func (h *harness) waitFlow(match func(*Flow) bool) *Flow {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, f := range h.capture.Current().All() {
			if f.State == "done" && match(f) {
				return f
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, f := range h.capture.Current().All() {
		h.t.Logf("flow: %+v", *f)
	}
	h.t.Fatal("expected flow not recorded")
	return nil
}

func upstreamHandler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		io.WriteString(gz, `{"secret":"tracking-id-42","proto":"`+r.Proto+`"}`)
		gz.Close()
	case "/echo":
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		w.Write(bytes.ToUpper(b))
	case "/ws":
		if !isWebSocket(r.Header) {
			http.Error(w, "not ws", 400)
			return
		}
		conn, brw, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		// echo one frame back unmasked
		hdr := make([]byte, 6)
		io.ReadFull(brw, hdr)
		n := int(hdr[1] & 0x7f)
		payload := make([]byte, n)
		io.ReadFull(brw, payload)
		for i := range payload {
			payload[i] ^= hdr[2+i%4]
		}
		conn.Write(append([]byte{0x81, byte(n)}, payload...))
	default:
		w.WriteHeader(404)
	}
}

func TestHTTPSInterceptHTTP2(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(upstreamHandler))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	h.target(srv)

	resp, err := h.client(true).Get("https://example.com/json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Errorf("client side proto = %s, want HTTP/2", resp.Proto)
	}
	if !strings.Contains(string(body), "tracking-id-42") || !strings.Contains(string(body), `"proto":"HTTP/2.0"`) {
		t.Errorf("body = %s", body)
	}
	f := h.waitFlow(func(f *Flow) bool { return f.Kind == "http" && f.Path == "/json" })
	if f.Status != 200 || f.Host != "example.com" || f.SNI != "example.com" || f.Bodies["res"] == nil {
		t.Fatalf("flow = %+v", *f)
	}
	data, _, derr, ok := readBody(h.capture.Current(), f, "res", false)
	if !ok || derr != nil || !strings.Contains(string(data), "tracking-id-42") {
		t.Errorf("decoded body = %q, %v", data, derr)
	}

	// POST over HTTP/1.1
	c := h.client(true)
	c.Transport.(*http.Transport).ForceAttemptHTTP2 = false
	c.Transport.(*http.Transport).TLSClientConfig.NextProtos = []string{"http/1.1"}
	resp, err = c.Post("https://example.com/echo", "text/plain", strings.NewReader("hello device id"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "HELLO DEVICE ID" || resp.ProtoMajor != 1 {
		t.Errorf("echo = %q %s", body, resp.Proto)
	}
	f = h.waitFlow(func(f *Flow) bool { return f.Path == "/echo" })
	if data, _, _, _ := readBody(h.capture.Current(), f, "req", false); string(data) != "hello device id" {
		t.Errorf("recorded request body = %q", data)
	}
}

func TestUntrustedClientRecordsTLSFail(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(upstreamHandler))
	defer srv.Close()
	h.target(srv)
	if _, err := h.client(false).Get("https://pinned.example.com/json"); err == nil {
		t.Fatal("expected certificate error")
	}
	f := h.waitFlow(func(f *Flow) bool { return f.Kind == "tls-fail" })
	if f.SNI != "pinned.example.com" || f.Note == "" {
		t.Errorf("flow = %+v", *f)
	}
}

func TestPlainHTTPAndWebSocket(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewServer(http.HandlerFunc(upstreamHandler))
	defer srv.Close()
	h.target(srv)

	resp, err := h.client(true).Post("http://plain.example/echo", "text/plain", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "ABC" {
		t.Errorf("got %q", b)
	}
	h.waitFlow(func(f *Flow) bool { return f.URL == "http://plain.example/echo" && f.Status == 200 })

	conn, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: ws.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err = http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	msg := []byte("hi server")
	key := []byte{1, 2, 3, 4}
	frame := []byte{0x81, 0x80 | byte(len(msg))}
	frame = append(frame, key...)
	for i, c := range msg {
		frame = append(frame, c^key[i%4])
	}
	conn.Write(frame)
	reply := make([]byte, 2+len(msg))
	if _, err := io.ReadFull(br, reply); err != nil || string(reply[2:]) != "hi server" {
		t.Fatalf("ws echo = %q %v", reply, err)
	}
	conn.Close()
	f := h.waitFlow(func(f *Flow) bool { return f.Status == 101 })
	data, _, _, _ := readBody(h.capture.Current(), f, "up", true)
	msgs := parseWSFrames(data, "up")
	if len(msgs) != 1 || msgs[0].Text != "hi server" {
		t.Errorf("ws frames = %+v", msgs)
	}
}

func TestRawTCPTunnel(t *testing.T) {
	h := newHarness(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c)
		c.Close()
	}()
	h.setDst(netip.MustParseAddrPort(l.Addr().String()))
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "\x00\x01binary-protocol")
	buf := make([]byte, 17)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf[2:]) != "binary-protocol" {
		t.Fatalf("echo %q %v", buf, err)
	}
	c.(*net.TCPConn).CloseWrite()
	io.Copy(io.Discard, c)
	c.Close()
	f := h.waitFlow(func(f *Flow) bool { return f.Kind == "tcp" })
	if f.ReqSize != 17 || f.ResSize != 17 {
		t.Errorf("sizes %d/%d", f.ReqSize, f.ResSize)
	}
}

func TestDNSAnswersFeedNameCache(t *testing.T) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	b.StartQuestions()
	name := dnsmessage.MustNewName("tracker.example.")
	b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	d := &DNS{names: newNameCache()}
	rcode, answers := d.parseAnswers(msg)
	if rcode != "Success" || len(answers) != 1 || answers[0] != "A 93.184.216.34" {
		t.Errorf("rcode=%q answers=%v", rcode, answers)
	}
	if got := d.names.Lookup(netip.MustParseAddr("93.184.216.34")); got != "tracker.example" {
		t.Errorf("name cache = %q", got)
	}
	if n, q := parseQuestion(msg); n != "tracker.example" || q != "A" {
		t.Errorf("question = %q %q", n, q)
	}
	var lenbuf [2]byte
	binary.BigEndian.PutUint16(lenbuf[:], 1)
}

func TestMobileConfigAndLeaf(t *testing.T) {
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mc := string(ca.MobileConfig())
	if !strings.Contains(mc, "com.apple.security.root") || !strings.Contains(mc, "<data>") {
		t.Error("mobileconfig looks wrong")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	for _, name := range []string{"api.example.com", "10.1.2.3"} {
		c, err := ca.Leaf(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if d := c.Leaf.NotAfter.Sub(c.Leaf.NotBefore); d > 398*24*time.Hour {
			t.Errorf("leaf validity %s too long for iOS", d)
		}
	}
}
