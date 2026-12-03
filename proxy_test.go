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
	"os"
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
	cfg := Config{DataDir: dir, BodyLimit: 1 << 20, StreamLimit: 1 << 16, MaxMinutes: 60, SkipBodies: skipList("video/,audio/")}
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
	case "/video":
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "Video/MP4; codecs=avc1")
		w.Write(bytes.Repeat(b, 1000))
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

func TestLeafCacheRenewsNotYetValidCert(t *testing.T) {
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := ca.Leaf("a.example")
	c1.Leaf.NotBefore = time.Now().Add(48 * time.Hour) // minted while the clock was ahead
	c2, _ := ca.Leaf("a.example")
	if c2 == c1 {
		t.Fatal("served a cached certificate that isn't valid yet")
	}
	if c3, _ := ca.Leaf("a.example"); c3 != c2 {
		t.Error("valid certificate was not cached")
	}
}

// tlsUpstream starts a TLS server with a certificate for name, signed by its own CA,
// and tells the proxy to trust that CA upstream.
func (h *harness) tlsUpstream(name string, serve func(net.Listener)) net.Listener {
	h.t.Helper()
	upCA, err := loadOrCreateCA(h.t.TempDir())
	if err != nil {
		h.t.Fatal(err)
	}
	leaf, err := upCA.Leaf(name)
	if err != nil {
		h.t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*leaf}})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { l.Close() })
	pool := x509.NewCertPool()
	pool.AddCert(upCA.Cert)
	h.proxy.setUpstreamTLS(&tls.Config{RootCAs: pool})
	go serve(l)
	return l
}

func echoOnce(l net.Listener) {
	c, err := l.Accept()
	if err != nil {
		return
	}
	io.Copy(c, c)
	c.Close()
}

// Raw TLS without SNI: the device checked our certificate against the IP it dialed,
// so the server's certificate must be valid for that IP too.
func TestRawTLSWithoutSNIChecksUpstreamIP(t *testing.T) {
	for _, tc := range []struct {
		certFor string
		ok      bool
	}{{"127.0.0.1", true}, {"forged.example", false}} {
		t.Run(tc.certFor, func(t *testing.T) {
			h := newHarness(t)
			l := h.tlsUpstream(tc.certFor, echoOnce)
			h.setDst(netip.MustParseAddrPort(l.Addr().String()))
			// An IP as ServerName: Go sends no SNI but verifies our certificate for the IP.
			conn, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: "127.0.0.1", RootCAs: h.caPool, NextProtos: []string{"x-custom"}})
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(conn, "ping")
			buf := make([]byte, 4)
			_, err = io.ReadFull(conn, buf)
			conn.Close()
			if tc.ok && (err != nil || string(buf) != "ping") {
				t.Fatalf("echo through a verified upstream = %q, %v", buf, err)
			}
			if !tc.ok && err == nil {
				t.Fatal("relayed to a server whose certificate doesn't match the IP")
			}
			f := h.waitFlow(func(f *Flow) bool { return f.Kind == "tls" })
			if tc.ok != (f.Error == "") {
				t.Errorf("flow error = %q", f.Error)
			}
		})
	}
}

// Plain HTTP with the same Host header to two servers must not share a pooled
// upstream connection; the same goes for HTTPS with the same SNI.
func TestUpstreamPoolKeyedByDestination(t *testing.T) {
	h := newHarness(t)
	named := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, name) })
	}
	get := func(url string) string {
		t.Helper()
		c := h.client(true)
		defer c.CloseIdleConnections()
		resp, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	a, b := httptest.NewServer(named("A")), httptest.NewServer(named("B"))
	defer a.Close()
	defer b.Close()
	h.target(a)
	if got := get("http://same.example/"); got != "A" {
		t.Fatalf("first server = %q", got)
	}
	h.target(b)
	if got := get("http://same.example/"); got != "B" {
		t.Fatalf("second server = %q: reused a connection to the other server", got)
	}

	for _, name := range []string{"A", "B"} {
		l := h.tlsUpstream("same.example", func(l net.Listener) { http.Serve(l, named("TLS "+name)) })
		h.setDst(netip.MustParseAddrPort(l.Addr().String()))
		if got := get("https://same.example/"); got != "TLS "+name {
			t.Fatalf("HTTPS server %s answered %q", name, got)
		}
	}
}

// A WebSocket over TLS must reach the upstream over HTTP/1.1 even when the server
// also speaks HTTP/2.
func TestWebSocketOverTLS(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(upstreamHandler))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	h.target(srv)

	conn, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: "example.com", RootCAs: h.caPool, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	frame := []byte{0x81, 0x82, 0, 0, 0, 0, 'h', 'i'}
	conn.Write(frame)
	reply := make([]byte, 4)
	if _, err := io.ReadFull(br, reply); err != nil || string(reply[2:]) != "hi" {
		t.Fatalf("ws echo = %q %v", reply, err)
	}
	conn.Close()
	f := h.waitFlow(func(f *Flow) bool { return f.Status == 101 })
	if f.Note != "WebSocket" || f.Bodies["order"] == nil {
		t.Errorf("flow = %+v", *f)
	}
}

func TestStopDoesNotRecordFalseRejections(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(upstreamHandler))
	defer srv.Close()
	h.target(srv)
	dial := func() net.Conn {
		t.Helper()
		c, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: "idle.example", RootCAs: h.caPool, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Control: an app that hangs up after the handshake is recorded.
	dial().Close()
	h.waitFlow(func(f *Flow) bool { return f.Kind == "tls-noreq" })

	sess := h.capture.Current()
	before := len(sess.All())
	idle := dial()
	defer idle.Close()
	time.Sleep(100 * time.Millisecond) // handed to the HTTP server, waiting for a request
	h.capture.Stop("test")
	time.Sleep(200 * time.Millisecond)
	if n := len(sess.All()); n != before {
		for _, f := range sess.All()[before:] {
			t.Errorf("recorded after Stop cut the connection: %s %s", f.Kind, f.Note)
		}
	}
}

// When the client side can't be hijacked (HTTP/2) the upgrade fails; the flow must
// still end instead of staying open forever.
func TestFailedUpgradeEndsFlow(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, brw, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n")
		brw.Flush()
		time.Sleep(100 * time.Millisecond)
	}))
	defer srv.Close()
	h.target(srv)
	resp, err := h.client(true).Get("https://example.com/switch")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusBadGateway {
		t.Errorf("client got %s %d", resp.Proto, resp.StatusCode)
	}
	f := h.waitFlow(func(f *Flow) bool { return f.Path == "/switch" })
	if !strings.HasPrefix(f.Error, "upgrade:") {
		t.Errorf("flow error = %q", f.Error)
	}
}

func TestSkipBodiesCountsButDoesNotStore(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewServer(http.HandlerFunc(upstreamHandler))
	defer srv.Close()
	h.target(srv)

	// The request body is audio (skipped), the response video (skipped); the
	// device must still get every byte.
	resp, err := h.client(true).Post("http://media.example/video", "audio/aac", strings.NewReader("frame"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(b) != 5000 {
		t.Fatalf("client got %d bytes, want 5000", len(b))
	}
	f := h.waitFlow(func(f *Flow) bool { return f.URL == "http://media.example/video" })
	for part, total := range map[string]int64{"req": 5, "res": 5000} {
		ref := f.Bodies[part]
		if ref == nil || !ref.Skipped || ref.Stored != 0 || ref.Total != total {
			t.Errorf("%s ref = %+v, want skipped, 0 stored, %d total", part, ref, total)
		}
		if _, err := os.Stat(h.capture.Current().BodyPath(ref)); !os.IsNotExist(err) {
			t.Errorf("%s body file exists (err=%v)", part, err)
		}
	}
	if f.ResSize != 5000 {
		t.Errorf("ResSize = %d", f.ResSize)
	}

	// Other types are still stored.
	resp, err = h.client(true).Post("http://plain.example/echo", "text/plain", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f = h.waitFlow(func(f *Flow) bool { return f.URL == "http://plain.example/echo" })
	if ref := f.Bodies["res"]; ref == nil || ref.Skipped || ref.Stored != 3 {
		t.Errorf("echo res ref = %+v", ref)
	}
}

func TestSkipList(t *testing.T) {
	c := Config{SkipBodies: skipList(" Video/ , audio/,, image/png")}
	for ct, want := range map[string]bool{"video/mp4": true, "AUDIO/mpeg": true, "image/png": true,
		"image/jpeg": false, "application/json": false, "": false} {
		if got := c.skipBody(ct); got != want {
			t.Errorf("skipBody(%q) = %v", ct, got)
		}
	}
	if l := skipList("none"); len(l) != 0 {
		t.Errorf(`skipList("none") = %v`, l)
	}
}
