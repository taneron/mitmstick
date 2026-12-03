package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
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

	upstreamTLS *tls.Config // only RootCAs is used; nil = system roots; tests override
	transport   *http.Transport
	srv         *http.Server
	httpConns   *chanListener
}

type ctxKey struct{}

// upstreamKey carries where an HTTPS request really goes to the TLS dialer.
type upstreamKey struct{}

type upstreamTarget struct {
	addr       string // the app's original destination
	serverName string // SNI and name the upstream certificate is checked against
	h1Only     bool   // upgrade requests must not negotiate HTTP/2
}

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
	// Connections are pooled by URL host. ServeHTTP sets it to the real destination
	// (plain HTTP) or to a key made of destination and server name (HTTPS), so requests
	// with the same Host header never share a connection to the wrong server.
	p.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           p.up.DialContext, // plain HTTP: addr is the app's destination
		DialTLSContext:        p.dialUpstreamTLS,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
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

func (p *Proxy) setUpstreamTLS(cfg *tls.Config) { p.upstreamTLS = cfg }

func (p *Proxy) upstreamRoots() *tls.Config {
	cfg := &tls.Config{}
	if p.upstreamTLS != nil {
		cfg.RootCAs = p.upstreamTLS.RootCAs
	}
	return cfg
}

// dialUpstreamTLS opens the HTTPS connection to the server for the transport. The
// target comes from the request context; addr is only the pool key.
func (p *Proxy) dialUpstreamTLS(ctx context.Context, network, _ string) (net.Conn, error) {
	t, ok := ctx.Value(upstreamKey{}).(upstreamTarget)
	if !ok {
		return nil, errors.New("no upstream target")
	}
	c, err := p.up.DialContext(ctx, network, t.addr)
	if err != nil {
		return nil, err
	}
	cfg := p.upstreamRoots()
	cfg.ServerName = t.serverName
	cfg.NextProtos = []string{"h2", "http/1.1"}
	if t.h1Only {
		cfg.NextProtos = []string{"http/1.1"}
	}
	tc := tls.Client(c, cfg)
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// poolKey is the transport's URL host for an HTTPS request: one pool per destination
// and server name. The dialer ignores it and takes the target from the context.
func poolKey(dst netip.AddrPort, serverName string) string {
	return net.JoinHostPort(hex.EncodeToString(dst.Addr().AsSlice())+"--"+serverName, fmt.Sprint(dst.Port()))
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
	dst, err := p.origDst(c)
	if err != nil || dst == p.self || !dst.IsValid() {
		c.Close()
		return
	}
	sess, untrack := p.capture.Track(c)
	if sess == nil {
		c.Close()
		return
	}
	client, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	meta := &connMeta{sess: sess, client: client, dst: dst, start: time.Now(), untrack: untrack}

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

// cutByStop reports whether the capture that owned this connection has ended. Stop
// closes its connections, and that must not look like the app hanging up.
func (p *Proxy) cutByStop(meta *connMeta) bool { return p.capture.Current() != meta.sess }

func (p *Proxy) recordTLSFail(meta *connMeta, err error) {
	if p.cutByStop(meta) {
		return
	}
	f := p.baseFlow(meta, "tls-fail")
	f.State = "done"
	f.Ms = time.Since(meta.start).Milliseconds()
	f.Error = err.Error()
	msg := strings.ToLower(f.Error)
	switch {
	case strings.Contains(msg, "unknown certificate") || strings.Contains(msg, "bad certificate") ||
		strings.Contains(msg, "certificate unknown") || strings.Contains(msg, "unknown ca"):
		f.Note = "The app rejected the stick's certificate: the CA isn't trusted on this device (on iPhone, check that it's switched on in Settings → General → About → Certificate Trust Settings), or the app pins its certificates."
	case errors.Is(err, io.EOF) || strings.Contains(msg, "reset") || strings.Contains(msg, "closed"):
		f.Note = "The app hung up during the handshake: certificate pinning, or the CA isn't trusted (on iPhone, check Settings → General → About → Certificate Trust Settings). If every host does this, it's the trust setting."
	case strings.Contains(msg, "first record does not look like"):
		f.Note = "Not TLS after all."
	}
	meta.sess.Put(f)
}

func (p *Proxy) recordNoRequest(meta *connMeta) {
	if p.cutByStop(meta) {
		return
	}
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
		http.Error(w, "mitmstick: no connection metadata", http.StatusInternalServerError)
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
	if p.cfg.skipBody(r.Header.Get("Content-Type")) {
		reqBody.Skip()
	}
	isWS := isWebSocket(r.Header)
	// Go where the app was going, not where DNS says. Upstream TLS uses the client's
	// SNI (or the Host name if it sent none).
	target := upstreamTarget{addr: meta.dst.String(), serverName: meta.sni, h1Only: isWS}
	if target.serverName == "" {
		target.serverName = hostOnly(host)
	}
	out := r.Clone(context.WithValue(r.Context(), upstreamKey{}, target))
	out.RequestURI = ""
	out.URL.Scheme = scheme
	out.URL.Host = meta.dst.String()
	if meta.tls {
		out.URL.Host = poolKey(meta.dst, target.serverName)
	}
	out.Host = host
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
		http.Error(w, "mitmstick: "+err.Error(), http.StatusBadGateway)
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
	if p.cfg.skipBody(f.CType) {
		resBody.Skip()
	}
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
	fail := func(msg string) {
		f.Error = "upgrade: " + msg
		f.State = "done"
		f.Ms = time.Since(f.Start).Milliseconds()
		f.ReqSize = reqBody.Total()
		f.Bodies = bodies("req", reqBody.Ref())
		sess.Put(f)
	}
	upConn, ok := resp.Body.(io.ReadWriteCloser)
	hj, ok2 := w.(http.Hijacker)
	if !ok || !ok2 {
		fail("cannot upgrade this connection")
		http.Error(w, "mitmstick: cannot upgrade this connection", http.StatusBadGateway)
		return
	}
	cc, brw, err := hj.Hijack()
	if err != nil {
		fail(err.Error())
		return
	}
	defer cc.Close()
	fmt.Fprintf(brw, "HTTP/1.1 101 %s\r\n", http.StatusText(101))
	resp.Header.Write(brw)
	brw.WriteString("\r\n")
	brw.Flush()

	f.Note = "Upgraded connection (" + resp.Header.Get("Upgrade") + ")"
	if isWebSocket(f.ReqHeaders) {
		f.Note = "WebSocket"
	}
	upRec := sess.Body(f.ID, "up", p.cfg.StreamLimit)
	downRec := sess.Body(f.ID, "down", p.cfg.StreamLimit)
	order := &orderLog{out: sess.Body(f.ID, "order", p.cfg.StreamLimit), limit: p.cfg.StreamLimit}
	splice(&readerConn{Conn: cc, r: brw.Reader}, upConn, order.tap(0, upRec), order.tap(1, downRec))
	f.ReqSize, f.ResSize = upRec.Total(), downRec.Total()
	f.Bodies = bodies("req", reqBody.Ref(), "up", upRec.Ref(), "down", downRec.Ref(), "order", order.out.Ref())
	f.State = "done"
	f.Ms = time.Since(f.Start).Milliseconds()
	sess.Put(f)
}

// orderLog records the order in which chunks crossed the two directions of a spliced
// connection: one 9-byte entry per chunk, the direction (0 up, 1 down) and the offset
// where the chunk starts in that direction's stream. It lets the WebSocket view put
// messages from both sides back into conversation order.
type orderLog struct {
	mu    sync.Mutex
	out   *BodyFile
	limit int64
	off   [2]int64
}

func (o *orderLog) tap(dir int, rec io.Writer) io.Writer { return orderTap{o, dir, rec} }

type orderTap struct {
	o   *orderLog
	dir int
	rec io.Writer
}

func (t orderTap) Write(p []byte) (int, error) {
	o := t.o
	o.mu.Lock()
	if o.off[t.dir] < o.limit { // beyond this nothing of the stream is stored anyway
		var e [9]byte
		e[0] = byte(t.dir)
		binary.BigEndian.PutUint64(e[1:], uint64(o.off[t.dir]))
		o.out.Write(e[:])
	}
	o.off[t.dir] += int64(len(p))
	o.mu.Unlock()
	return t.rec.Write(p)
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
		cfg := p.upstreamRoots()
		cfg.ServerName, cfg.NextProtos = meta.sni, meta.clientALPN
		if meta.alpn != "" {
			cfg.NextProtos = []string{meta.alpn}
		}
		if meta.sni == "" {
			// The device got a certificate for the IP it dialed, so the server must
			// prove the same. Otherwise a forged certificate would look valid to it.
			cfg.ServerName = meta.dst.Addr().String()
			f.Note = "No SNI; the upstream certificate was checked against the IP address."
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
