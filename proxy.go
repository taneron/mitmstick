package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Proxy is the transparent interceptor. Every TCP connection from the hotspot lands
// here; it peeks at the first bytes and then:
//   - TLS: terminates it with a certificate for the SNI, then serves HTTP/1.1 or HTTP/2
//     (or tunnels the decrypted bytes if it isn't HTTP)
//   - plain HTTP: serves it
//   - anything else: tunnels and records the raw bytes
type Proxy struct {
	cfg     Config
	ca      *CA
	up      *Upstream
	capture *Capture
	names   *NameCache
	origDst func(net.Conn) (netip.AddrPort, error)
	self    netip.AddrPort // our own listener, to refuse loops

	upstreamTLS *tls.Config // nil = system roots; tests override
	transport   *http.Transport
	srv         *http.Server
	httpConns   *chanListener
}

type ctxKey struct{}

type connMeta struct {
	sess       *Session
	client     netip.AddrPort
	dst        netip.AddrPort
	start      time.Time
	tls        bool
	sni        string
	alpn       string
	clientALPN []string
	requests   atomic.Int32
	untrack    func()
}

// metaConn carries connMeta through http.Server and replays peeked bytes.
type metaConn struct {
	net.Conn
	r    io.Reader
	meta *connMeta
	once sync.Once
}

func (c *metaConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *metaConn) Close() error {
	c.once.Do(func() {
		if c.meta.untrack != nil {
			c.meta.untrack()
		}
	})
	return c.Conn.Close()
}
func (c *metaConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func metaOf(c net.Conn) *connMeta {
	switch v := c.(type) {
	case *metaConn:
		return v.meta
	case *tls.Conn:
		if m, ok := v.NetConn().(*metaConn); ok {
			return m.meta
		}
	}
	return nil
}

func newProxy(cfg Config, ca *CA, up *Upstream, capture *Capture, names *NameCache) *Proxy {
	p := &Proxy{cfg: cfg, ca: ca, up: up, capture: capture, names: names, origDst: originalDst}
	p.httpConns = newChanListener()
	p.transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if m, ok := ctx.Value(ctxKey{}).(*connMeta); ok {
				addr = m.dst.String() // go where the app was going, not where DNS says
			}
			return p.up.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, ctxKey{}, metaOf(c))
		},
		ConnState: func(c net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				if m := metaOf(c); m != nil && m.tls && m.requests.Load() == 0 {
					p.recordNoRequest(m)
				}
			}
		},
	}
	return p
}

func (p *Proxy) setUpstreamTLS(cfg *tls.Config) {
	p.upstreamTLS = cfg
	p.transport.TLSClientConfig = cfg.Clone()
}

func (p *Proxy) Serve(l net.Listener) error {
	go p.srv.Serve(p.httpConns)
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go p.handle(c)
	}
}

func (p *Proxy) handle(c net.Conn) {
	sess := p.capture.Current()
	dst, err := p.origDst(c)
	if sess == nil || err != nil || dst == p.self || !dst.IsValid() {
		c.Close()
		return
	}
	client, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	meta := &connMeta{sess: sess, client: client, dst: dst, start: time.Now()}
	meta.untrack = p.capture.Track(c)

	br := bufio.NewReaderSize(c, 8192)
	mc := &metaConn{Conn: c, r: br, meta: meta}

	// Server-speaks-first protocols (SMTP, SSH, ...) send nothing; give up waiting after 2s.
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = br.Peek(1)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			p.tunnel(mc, false)
			return
		}
		mc.Close()
		return
	}
	head, _ := br.Peek(br.Buffered())
	switch {
	case head[0] == 0x16:
		p.handleTLS(mc)
	case looksHTTP(head):
		p.httpConns.push(mc)
	default:
		p.tunnel(mc, false)
	}
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

func looksHTTP(b []byte) bool {
	for _, m := range httpMethods {
		if len(b) >= len(m) && string(b[:len(m)]) == m {
			return true
		}
		if len(b) < len(m) && strings.HasPrefix(m, string(b)) {
			return true // short first segment; let the HTTP server decide
		}
	}
	return false
}

func (p *Proxy) handleTLS(mc *metaConn) {
	meta := mc.meta
	cfg := &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			meta.sni = h.ServerName
			meta.clientALPN = h.SupportedProtos
			name := h.ServerName
			if name == "" {
				name = meta.dst.Addr().String()
			}
			cert, err := p.ca.Leaf(name)
			if err != nil {
				return nil, err
			}
			return &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: pickALPN(h.SupportedProtos), MinVersion: tls.VersionTLS10}, nil
		},
	}
	tc := tls.Server(mc, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		p.recordTLSFail(meta, err)
		tc.Close()
		mc.Close()
		return
	}
	meta.tls = true
	meta.alpn = tc.ConnectionState().NegotiatedProtocol
	switch meta.alpn {
	case "h2", "http/1.1":
		p.httpConns.push(tc)
		return
	}
	// No ALPN (or something exotic): look at the decrypted bytes.
	dr := bufio.NewReaderSize(tc, 8192)
	tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, perr := dr.Peek(1)
	tc.SetReadDeadline(time.Time{})
	dc := &metaConn{Conn: tc, r: dr, meta: meta}
	if perr == nil {
		if head, _ := dr.Peek(dr.Buffered()); looksHTTP(head) && meta.alpn == "" {
			p.httpConns.push(dc)
			return
		}
	} else if ne, ok := perr.(net.Error); !ok || !ne.Timeout() {
		p.recordNoRequest(meta)
		dc.Close()
		return
	}
	p.tunnel(dc, true)
}

// pickALPN offers the client HTTP if it asks for it; otherwise echo its list so
// non-HTTP protocols (MQTT, gRPC-ish custom stuff) still handshake.
func pickALPN(client []string) []string {
	var out []string
	for _, p := range []string{"h2", "http/1.1"} {
		for _, c := range client {
			if c == p {
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return client
	}
	return out
}

func (p *Proxy) baseFlow(meta *connMeta, kind string) Flow {
	f := Flow{ID: meta.sess.NewID(), Kind: kind, Start: meta.start, Client: meta.client.Addr().String(),
		Dst: meta.dst.String(), SNI: meta.sni, TLS: meta.tls, ALPN: meta.alpn}
	f.Host = meta.sni
	if f.Host == "" {
		f.Host = p.names.Lookup(meta.dst.Addr())
	}
	return f
}

func (p *Proxy) recordTLSFail(meta *connMeta, err error) {
	f := p.baseFlow(meta, "tls-fail")
	f.State = "done"
	f.Ms = time.Since(meta.start).Milliseconds()
	f.Error = err.Error()
	msg := strings.ToLower(f.Error)
	switch {
	case strings.Contains(msg, "unknown certificate") || strings.Contains(msg, "bad certificate") ||
		strings.Contains(msg, "certificate unknown") || strings.Contains(msg, "unknown ca"):
		f.Note = "The app rejected the stick's certificate: the CA isn't trusted on this device, or the app pins its certificates."
	case errors.Is(err, io.EOF) || strings.Contains(msg, "reset") || strings.Contains(msg, "closed"):
		f.Note = "The app hung up during the handshake. Usually certificate pinning (or the CA isn't trusted)."
	case strings.Contains(msg, "first record does not look like"):
		f.Note = "Not TLS after all."
	}
	meta.sess.Put(f)
}

func (p *Proxy) recordNoRequest(meta *connMeta) {
	f := p.baseFlow(meta, "tls-noreq")
	f.State = "done"
	f.Ms = time.Since(meta.start).Milliseconds()
	f.Note = "TLS handshake succeeded but the app sent nothing and closed. Often certificate pinning checked after the handshake (OkHttp, TrustKit), sometimes just an unused pre-connect."
	meta.sess.Put(f)
}

// ServeHTTP proxies one request and records it.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	meta, _ := r.Context().Value(ctxKey{}).(*connMeta)
	if meta == nil {
		http.Error(w, "stickmitm: no connection metadata", http.StatusInternalServerError)
		return
	}
	meta.requests.Add(1)
	sess := meta.sess
	start := time.Now()

	scheme := "http"
	if meta.tls {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = meta.sni
	}
	if host == "" {
		host = meta.dst.String()
	}
	// The transport pools and sets SNI by URL host; use the client's SNI for that.
	urlHost := host
	if meta.sni != "" {
		urlHost = meta.sni
		if port := meta.dst.Port(); !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
			urlHost = net.JoinHostPort(meta.sni, strconv.Itoa(int(port)))
		}
	}

	f := p.baseFlow(meta, "http")
	f.Start = start
	f.Method = r.Method
	f.Proto = r.Proto
	f.Host = hostOnly(host)
	f.Path = r.URL.RequestURI()
	f.URL = scheme + "://" + host + f.Path
	f.ReqHeaders = r.Header.Clone()
	if h := r.Header.Get("Host"); h == "" && r.Host != "" && r.ProtoMajor == 1 {
		f.ReqHeaders.Set("Host", r.Host)
	}

	reqBody := sess.Body(f.ID, "req", p.cfg.BodyLimit)
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme = scheme
	out.URL.Host = urlHost
	out.Host = host
	isWS := isWebSocket(r.Header)
	removeHopHeaders(out.Header, isWS)
	if isWS {
		out.Header.Del("Sec-Websocket-Extensions") // no permessage-deflate, so frames stay readable
	}
	if r.Body != nil && r.Body != http.NoBody {
		out.Body = &teeBody{r: r.Body, w: reqBody}
	}
	sess.Put(f)

	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		f.Status = http.StatusBadGateway
		f.Error = "upstream: " + err.Error()
		f.State = "done"
		f.Ms = time.Since(start).Milliseconds()
		f.ReqSize = reqBody.Total()
		f.Bodies = bodies("req", reqBody.Ref())
		sess.Put(f)
		http.Error(w, "stickmitm: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	f.Status = resp.StatusCode
	f.CType = resp.Header.Get("Content-Type")
	f.ResHeaders = resp.Header.Clone()
	if resp.Proto != "" {
		f.Proto = r.Proto + " → " + resp.Proto
	}
	sess.Put(f)

	if resp.StatusCode == http.StatusSwitchingProtocols {
		p.upgrade(w, sess, resp, f, reqBody)
		return
	}

	h := w.Header()
	for k, vv := range resp.Header {
		h[k] = vv
	}
	removeHopHeaders(h, false)
	for k := range resp.Trailer {
		h.Add("Trailer", k)
	}
	w.WriteHeader(resp.StatusCode)

	resBody := sess.Body(f.ID, "res", p.cfg.BodyLimit)
	cerr := copyFlush(w, resp.Body, resBody)
	for k, vv := range resp.Trailer {
		h[k] = vv
	}
	if len(resp.Trailer) > 0 {
		f.ResTrailers = resp.Trailer.Clone()
	}
	f.ReqSize = reqBody.Total()
	f.ResSize = resBody.Total()
	f.Bodies = bodies("req", reqBody.Ref(), "res", resBody.Ref())
	if cerr != nil && !errors.Is(cerr, io.EOF) {
		f.Error = "body: " + cerr.Error()
	}
	f.State = "done"
	f.Ms = time.Since(start).Milliseconds()
	sess.Put(f)
}

// upgrade handles 101 Switching Protocols (WebSockets): hijack the client side and
// splice it to the upstream connection, recording both directions.
func (p *Proxy) upgrade(w http.ResponseWriter, sess *Session, resp *http.Response, f Flow, reqBody *BodyFile) {
	upConn, ok := resp.Body.(io.ReadWriteCloser)
	hj, ok2 := w.(http.Hijacker)
	if !ok || !ok2 {
		http.Error(w, "stickmitm: cannot upgrade this connection", http.StatusBadGateway)
		return
	}
	cc, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer cc.Close()
	fmt.Fprintf(brw, "HTTP/1.1 101 %s\r\n", http.StatusText(101))
	resp.Header.Write(brw)
	brw.WriteString("\r\n")
	brw.Flush()

	f.Note = "WebSocket / upgraded connection"
	upRec := sess.Body(f.ID, "up", p.cfg.StreamLimit)
	downRec := sess.Body(f.ID, "down", p.cfg.StreamLimit)
	splice(&readerConn{Conn: cc, r: brw.Reader}, upConn, upRec, downRec)
	f.ReqSize, f.ResSize = upRec.Total(), downRec.Total()
	f.Bodies = bodies("req", reqBody.Ref(), "up", upRec.Ref(), "down", downRec.Ref())
	f.State = "done"
	f.Ms = time.Since(f.Start).Milliseconds()
	sess.Put(f)
}

// tunnel relays a non-HTTP connection (decrypted when tlsUp) and records the bytes.
func (p *Proxy) tunnel(mc *metaConn, tlsUp bool) {
	defer mc.Close()
	meta := mc.meta
	kind := "tcp"
	if tlsUp {
		kind = "tls"
	}
	f := p.baseFlow(meta, kind)
	meta.sess.Put(f)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	upc, err := p.up.DialContext(ctx, "tcp", meta.dst.String())
	if err == nil && tlsUp {
		cfg := &tls.Config{ServerName: meta.sni, NextProtos: meta.clientALPN}
		if p.upstreamTLS != nil {
			cfg.RootCAs = p.upstreamTLS.RootCAs
		}
		if meta.alpn != "" {
			cfg.NextProtos = []string{meta.alpn}
		}
		if meta.sni == "" {
			cfg.InsecureSkipVerify = true
			f.Note = "No SNI; upstream certificate was not verified."
		}
		tc := tls.Client(upc, cfg)
		if err = tc.HandshakeContext(ctx); err != nil {
			upc.Close()
		}
		upc = tc
	}
	cancel()
	if err != nil {
		f.Error = "upstream: " + err.Error()
		f.State = "done"
		f.Ms = time.Since(meta.start).Milliseconds()
		meta.sess.Put(f)
		return
	}
	defer upc.Close()
	upRec := meta.sess.Body(f.ID, "up", p.cfg.StreamLimit)
	downRec := meta.sess.Body(f.ID, "down", p.cfg.StreamLimit)
	splice(mc, upc, upRec, downRec)
	f.ReqSize, f.ResSize = upRec.Total(), downRec.Total()
	f.Bodies = bodies("up", upRec.Ref(), "down", downRec.Ref())
	f.State = "done"
	f.Ms = time.Since(meta.start).Milliseconds()
	meta.sess.Put(f)
}

// splice copies both ways until both sides are done (or one side is closed hard).
func splice(client io.ReadWriteCloser, server io.ReadWriteCloser, upRec, downRec io.Writer) {
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst io.ReadWriteCloser, src io.Reader, rec io.Writer) {
		defer wg.Done()
		_, err := io.Copy(dst, io.TeeReader(src, rec))
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go pipe(server, client, upRec)
	go pipe(client, server, downRec)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(24 * time.Hour):
	}
	client.Close()
	server.Close()
}

type readerConn struct {
	net.Conn
	r io.Reader
}

func (c *readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type teeBody struct {
	r io.ReadCloser
	w io.Writer
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.w.Write(p[:n])
	}
	return n, err
}
func (t *teeBody) Close() error { return t.r.Close() }

func copyFlush(w http.ResponseWriter, src io.Reader, rec io.Writer) error {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			rec.Write(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			rc.Flush()
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func removeHopHeaders(h http.Header, keepUpgrade bool) {
	for _, f := range h.Values("Connection") {
		for _, k := range strings.Split(f, ",") {
			if k = strings.TrimSpace(k); k != "" && !(keepUpgrade && strings.EqualFold(k, "upgrade")) {
				h.Del(k)
			}
		}
	}
	for _, k := range hopHeaders {
		if keepUpgrade && (k == "Connection" || k == "Upgrade") {
			continue
		}
		h.Del(k)
	}
	if keepUpgrade {
		h.Set("Connection", "Upgrade")
	}
}

func isWebSocket(h http.Header) bool {
	return strings.EqualFold(h.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(h.Get("Connection")), "upgrade")
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

func bodies(kv ...any) map[string]*BodyRef {
	m := map[string]*BodyRef{}
	for i := 0; i+1 < len(kv); i += 2 {
		if ref, ok := kv[i+1].(*BodyRef); ok && ref != nil {
			m[kv[i].(string)] = ref
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// chanListener feeds prepared connections into http.Server.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.done:
		c.Close()
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }
