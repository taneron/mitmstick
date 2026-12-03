package main

import (
	"archive/zip"
	"bufio"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

//go:embed web
var webFS embed.FS

type Web struct {
	cfg     Config
	ca      *CA
	store   *Store
	capture *Capture
	up      *Upstream
	wifiIP  netip.Addr
	local   string // e.g. "mitmstick.local" when the mDNS responder runs, else ""
	started time.Time
	landing *template.Template
}

func newWeb(cfg Config, ca *CA, st *Store, c *Capture, up *Upstream, wifiIP netip.Addr, local string) *Web {
	return &Web{cfg: cfg, ca: ca, store: st, capture: c, up: up, wifiIP: wifiIP, local: local, started: time.Now(),
		landing: template.Must(template.ParseFS(webFS, "web/index.html"))}
}

func (wb *Web) Handler() http.Handler {
	mux := http.NewServeMux()
	// Open to anyone on the hotspot: the CA install page.
	mux.HandleFunc("GET /{$}", wb.index)
	mux.HandleFunc("GET /ca.crt", wb.caFile("application/x-x509-ca-cert", "mitmstick-ca.crt", func() []byte { return wb.ca.DER }))
	mux.HandleFunc("GET /ca.pem", wb.caFile("application/x-pem-file", "mitmstick-ca.pem", wb.ca.PEM))
	mux.HandleFunc("GET /ca.mobileconfig", wb.caFile("application/x-apple-aspen-config", "mitmstick-ca.mobileconfig", wb.ca.MobileConfig))
	mux.HandleFunc("GET /trust-check.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, `<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>`)
	})
	static, _ := fs.Sub(webFS, "web")
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Embedded files carry no modification time, so nothing revalidates: without
		// this every page load would fetch the 110 KB font again. It never changes.
		if strings.HasPrefix(r.URL.Path, "/static/fonts/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		files.ServeHTTP(w, r)
	}))

	// Password-protected: the dashboard and its API.
	auth := wb.auth
	mux.Handle("GET /app", auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := webFS.ReadFile("web/app.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
	})))
	mux.Handle("GET /api/status", auth(http.HandlerFunc(wb.status)))
	mux.Handle("POST /api/capture/start", auth(http.HandlerFunc(wb.start)))
	mux.Handle("POST /api/capture/stop", auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wb.capture.Stop("ui")
		writeJSON(w, wb.capture.Status())
	})))
	mux.Handle("POST /api/capture/extend", auth(http.HandlerFunc(wb.extend)))
	mux.Handle("POST /api/clock", auth(http.HandlerFunc(wb.clock)))
	mux.Handle("GET /api/sessions", auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, wb.store.List())
	})))
	mux.Handle("DELETE /api/sessions/{id}", auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := wb.store.Delete(r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("GET /api/sessions/{id}/flows", auth(wb.withSession(wb.flows)))
	mux.Handle("GET /api/sessions/{id}/flows/{fid}", auth(wb.withSession(wb.flow)))
	mux.Handle("GET /api/sessions/{id}/flows/{fid}/body/{part}", auth(wb.withSession(wb.body)))
	mux.Handle("GET /api/sessions/{id}/flows/{fid}/ws", auth(wb.withSession(wb.ws)))
	mux.Handle("GET /api/sessions/{id}/hosts", auth(wb.withSession(wb.hosts)))
	mux.Handle("GET /api/sessions/{id}/har", auth(wb.withSession(wb.har)))
	mux.Handle("GET /api/sessions/{id}/zip", auth(wb.withSession(wb.zip)))
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func (wb *Web) auth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wb.cfg.UIPassword != "" {
			_, pw, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(pw), []byte(wb.cfg.UIPassword)) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="mitmstick", charset="UTF-8"`)
				http.Error(w, "password required (user name: anything)", http.StatusUnauthorized)
				return
			}
		}
		// Custom header = CORS preflight for cross-site requests, which we never answer.
		if r.Method != http.MethodGet && r.Header.Get("X-Mitmstick") != "1" {
			http.Error(w, "missing X-Mitmstick header", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (wb *Web) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	wb.landing.Execute(w, map[string]any{
		"CAName":      wb.ca.Cert.Subject.CommonName,
		"Fingerprint": wb.ca.Fingerprint(),
		"NotAfter":    wb.ca.Cert.NotAfter.Format("2006-01-02"),
		"HTTPSCheck":  "https://" + hostPort(wb.wifiIP.String(), wb.cfg.HTTPSPort, 443) + "/trust-check.svg",
		"HTTPSApp":    "https://" + hostPort(wb.wifiIP.String(), wb.cfg.HTTPSPort, 443) + "/app",
		"IP":          hostPort(wb.wifiIP.String(), wb.cfg.HTTPPort, 80),
		"LocalName":   localHost(wb.local, wb.cfg.HTTPPort),
		"Version":     version,
	})
}

// localHost is the mDNS name with the UI port, or "" when there is no name.
func localHost(name string, port int) string {
	if name == "" {
		return ""
	}
	return hostPort(name, port, 80)
}

func hostPort(host string, port, def int) string {
	if port == def {
		return host
	}
	return host + ":" + strconv.Itoa(port)
}

func (wb *Web) caFile(ctype, name string, body func() []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Write(body())
	}
}

type clientInfo struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname,omitempty"`
}

// wifiClients lists devices on the hotspot from the ARP table and dnsmasq's leases.
func (wb *Web) wifiClients() []clientInfo {
	names := map[string]string{}
	for _, lf := range []string{"/var/lib/NetworkManager/dnsmasq-" + wb.cfg.WifiIface + ".leases"} {
		if f, err := os.Open(lf); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				// expiry mac ip hostname clientid
				if fs := strings.Fields(sc.Text()); len(fs) >= 4 && fs[3] != "*" {
					names[fs[2]] = fs[3]
				}
			}
			f.Close()
		}
	}
	out := []clientInfo{}
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		// IP HWtype Flags HWaddress Mask Device
		fs := strings.Fields(sc.Text())
		if len(fs) >= 6 && fs[5] == wb.cfg.WifiIface && fs[2] != "0x0" {
			out = append(out, clientInfo{IP: fs[0], MAC: fs[3], Hostname: names[fs[0]]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

func (wb *Web) status(w http.ResponseWriter, r *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	free, _ := diskFree(wb.cfg.DataDir)
	_, synced := os.Stat("/run/systemd/timesync/synchronized")
	writeJSON(w, map[string]any{
		"capture":     wb.capture.Status(),
		"uplink":      wb.up.Mode(),
		"clients":     wb.wifiClients(),
		"wifiIP":      wb.wifiIP.String(),
		"now":         time.Now(),
		"ntpSynced":   synced == nil,
		"fingerprint": wb.ca.Fingerprint(),
		"caName":      wb.ca.Cert.Subject.CommonName,
		"diskFreeMB":  free >> 20,
		"heapMB":      ms.HeapAlloc >> 20,
		"version":     version,
		"maxMinutes":  wb.cfg.MaxMinutes,
		"uptime":      time.Since(wb.started).Round(time.Second).String(),
	})
}

func (wb *Web) start(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int      `json:"minutes"`
		Clients []string `json:"clients"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m, err := wb.capture.Start(req.Minutes, req.Clients)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, m)
}

func (wb *Web) extend(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
	if err := wb.capture.Extend(req.Minutes); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, wb.capture.Status())
}

// clock lets the dashboard fix the stick's clock (no RTC battery, no NTP without LTE).
func (wb *Web) clock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ms int64 `json:"ms"`
	}
	json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
	writeJSON(w, map[string]any{"changed": maybeSetClock(time.UnixMilli(req.Ms), "browser")})
}

type sessHandler func(w http.ResponseWriter, r *http.Request, s *Session)

func (wb *Web) withSession(h sessHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := wb.store.Open(r.PathValue("id"))
		if err != nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		h(w, r, s)
	})
}

func (wb *Web) flows(w http.ResponseWriter, r *http.Request, s *Session) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	flows, rev := s.Since(since)
	writeJSON(w, map[string]any{"rev": rev, "flows": flows, "meta": s.Meta()})
}

func flowOf(w http.ResponseWriter, r *http.Request, s *Session) *Flow {
	id, _ := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	f := s.Get(id)
	if f == nil {
		http.Error(w, "flow not found", http.StatusNotFound)
	}
	return f
}

func (wb *Web) flow(w http.ResponseWriter, r *http.Request, s *Session) {
	if f := flowOf(w, r, s); f != nil {
		writeJSON(w, f)
	}
}

// readBody returns the stored bytes of a body part, decoded unless raw.
func readBody(s *Session, f *Flow, part string, raw bool) (data []byte, ctype string, decodeErr error, ok bool) {
	ref := f.Bodies[part]
	if ref == nil {
		return nil, "", nil, false
	}
	data, err := os.ReadFile(s.BodyPath(ref))
	if err != nil {
		return nil, "", nil, false
	}
	var h map[string][]string
	switch part {
	case "req":
		h = f.ReqHeaders
	case "res":
		h = f.ResHeaders
	}
	if h != nil {
		ctype = http.Header(h).Get("Content-Type")
		if enc := http.Header(h).Get("Content-Encoding"); enc != "" && !raw {
			data, decodeErr = decodeBody(data, enc)
		}
	}
	return data, ctype, decodeErr, true
}

func (wb *Web) body(w http.ResponseWriter, r *http.Request, s *Session) {
	f := flowOf(w, r, s)
	if f == nil {
		return
	}
	part := r.PathValue("part")
	data, ctype, derr, ok := readBody(s, f, part, r.URL.Query().Has("raw"))
	if !ok {
		http.Error(w, "no body", http.StatusNotFound)
		return
	}
	// Captured content is never rendered in our origin: always octet-stream + sandbox.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Body-Type", ctype)
	ref := f.Bodies[part]
	w.Header().Set("X-Body-Total", strconv.FormatInt(ref.Total, 10))
	w.Header().Set("X-Body-Stored", strconv.FormatInt(ref.Stored, 10))
	if derr != nil {
		w.Header().Set("X-Decode-Error", derr.Error())
	}
	if r.URL.Query().Has("download") {
		w.Header().Set("Content-Disposition", `attachment; filename="flow`+strconv.FormatInt(f.ID, 10)+"-"+part+extFor(ctype)+`"`)
	}
	w.Write(data)
}

// extTypes is checked in order, so "xhtml+xml" is .html and "svg+xml" is .svg.
var extTypes = [][2]string{{"json", ".json"}, {"html", ".html"}, {"svg", ".svg"}, {"xml", ".xml"},
	{"javascript", ".js"}, {"png", ".png"}, {"jpeg", ".jpg"}, {"gif", ".gif"}, {"webp", ".webp"},
	{"protobuf", ".pb"}, {"text/plain", ".txt"}}

func extFor(ctype string) string {
	ct := strings.ToLower(ctype)
	for _, kv := range extTypes {
		if strings.Contains(ct, kv[0]) {
			return kv[1]
		}
	}
	return ".bin"
}

func (wb *Web) ws(w http.ResponseWriter, r *http.Request, s *Session) {
	f := flowOf(w, r, s)
	if f == nil {
		return
	}
	if !isWebSocket(f.ReqHeaders) {
		http.Error(w, "not a WebSocket", http.StatusNotFound)
		return
	}
	var frames [2][]wsMessage
	for i, dir := range []string{"up", "down"} {
		if data, _, _, ok := readBody(s, f, dir, true); ok {
			frames[i] = parseWSFrames(data, dir)
		}
	}
	order, _, _, _ := readBody(s, f, "order", true)
	msgs := orderWSMessages(frames[0], frames[1], order)
	if msgs == nil {
		msgs = []wsMessage{}
	}
	writeJSON(w, msgs)
}

type hostStat struct {
	Host      string         `json:"host"`
	Flows     int            `json:"flows"`
	Kinds     map[string]int `json:"kinds"`
	Up        int64          `json:"up"`
	Down      int64          `json:"down"`
	First     time.Time      `json:"first"`
	Last      time.Time      `json:"last"`
	IPs       []string       `json:"ips"`
	Clients   []string       `json:"clients"`
	TLSIssues int            `json:"tlsIssues"`
	Errors    int            `json:"errors"`
}

func (wb *Web) hosts(w http.ResponseWriter, r *http.Request, s *Session) {
	m := map[string]*hostStat{}
	ips := map[string]map[string]bool{}
	clients := map[string]map[string]bool{}
	for _, f := range s.All() {
		key := f.Host
		if key == "" {
			key = hostOnly(f.Dst)
		}
		h := m[key]
		if h == nil {
			h = &hostStat{Host: key, Kinds: map[string]int{}, First: f.Start}
			m[key] = h
			ips[key], clients[key] = map[string]bool{}, map[string]bool{}
		}
		h.Flows++
		h.Kinds[f.Kind]++
		h.Up += f.ReqSize
		h.Down += f.ResSize
		if f.Start.Before(h.First) {
			h.First = f.Start
		}
		if f.Start.After(h.Last) {
			h.Last = f.Start
		}
		if f.Dst != "" {
			ips[key][hostOnly(f.Dst)] = true
		}
		if f.DNS != nil {
			for _, a := range f.DNS.Answers {
				if i := strings.IndexByte(a, ' '); i > 0 && (a[:i] == "A" || a[:i] == "AAAA") {
					ips[key][a[i+1:]] = true
				}
			}
		}
		clients[key][f.Client] = true
		if f.Kind == "tls-fail" || f.Kind == "tls-noreq" {
			h.TLSIssues++
		}
		if f.Error != "" {
			h.Errors++
		}
	}
	out := make([]*hostStat, 0, len(m))
	for k, h := range m {
		h.IPs, h.Clients = keys(ips[k]), keys(clients[k])
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Flows > out[j].Flows })
	writeJSON(w, out)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// har streams an HTTP Archive (HAR 1.2) entry by entry to keep memory low.
func (wb *Web) har(w http.ResponseWriter, r *http.Request, s *Session) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="mitmstick-`+s.Meta().ID+`.har"`)
	io.WriteString(w, `{"log":{"version":"1.2","creator":{"name":"mitmstick","version":"`+version+`"},"entries":[`)
	first := true
	full, done := s.FullFlows()
	defer done()
	for _, f := range s.All() {
		if f.Kind != "http" {
			continue
		}
		b, err := json.Marshal(harEntry(s, full(f)))
		if err != nil {
			continue
		}
		if !first {
			io.WriteString(w, ",")
		}
		first = false
		w.Write(b)
	}
	io.WriteString(w, "]}}")
}

type harNV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func harHeaders(h http.Header) []harNV {
	out := []harNV{}
	for k, vv := range h {
		for _, v := range vv {
			out = append(out, harNV{k, v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func harEntry(s *Session, f *Flow) map[string]any {
	content := map[string]any{"size": f.ResSize, "mimeType": f.CType}
	if data, _, _, ok := readBody(s, f, "res", false); ok {
		harText(content, data)
	}
	// Proto is "client side → upstream side"; HAR describes what the device saw.
	proto, _, _ := strings.Cut(f.Proto, " → ")
	req := map[string]any{
		"method": f.Method, "url": f.URL, "httpVersion": proto, "headers": harHeaders(f.ReqHeaders),
		"queryString": []harNV{}, "cookies": []harNV{}, "headersSize": -1, "bodySize": f.ReqSize,
	}
	if data, ctype, _, ok := readBody(s, f, "req", false); ok {
		post := map[string]any{"mimeType": ctype}
		harText(post, data)
		req["postData"] = post
	}
	status := f.Status
	errText := f.Error
	if f.State != "done" && errText == "" {
		// Status 0 is how HAR marks a request without a (complete) response.
		errText = "incomplete: the exchange was still open when it was last recorded"
	}
	return map[string]any{
		"startedDateTime": f.Start.Format(time.RFC3339Nano),
		"time":            f.Ms,
		"request":         req,
		"response": map[string]any{
			"status": status, "statusText": http.StatusText(status), "httpVersion": proto,
			"headers": harHeaders(f.ResHeaders), "cookies": []harNV{}, "content": content,
			"redirectURL": http.Header(f.ResHeaders).Get("Location"), "headersSize": -1, "bodySize": f.ResSize,
		},
		"cache":           map[string]any{},
		"timings":         map[string]any{"send": 0, "wait": f.Ms, "receive": 0},
		"serverIPAddress": hostOnly(f.Dst),
		"_client":         f.Client,
		"_error":          errText,
	}
}

// harText stores a body as text, or as base64 with "encoding" when it isn't UTF-8
// (as HAR does for response content; tools that read it accept it in postData too).
func harText(m map[string]any, data []byte) {
	if utf8.Valid(data) {
		m["text"] = string(data)
		return
	}
	m["text"] = base64.StdEncoding.EncodeToString(data)
	m["encoding"] = "base64"
}

func (wb *Web) zip(w http.ResponseWriter, r *http.Request, s *Session) {
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="mitmstick-`+s.Meta().ID+`.zip"`)
	zw := zip.NewWriter(w)
	defer zw.Close()
	filepath.WalkDir(s.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(s.dir, path)
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		zf, err := zw.Create(s.Meta().ID + "/" + filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		io.Copy(zf, f)
		return nil
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}
