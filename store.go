package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Flow is one recorded thing: an HTTP exchange, a DNS query, a raw TCP/TLS stream,
// or a failed TLS handshake. Published flows are immutable snapshots; producers
// build a new value and call Session.Put again to update it.
type Flow struct {
	ID          int64               `json:"id"`
	Rev         int64               `json:"rev"`
	Kind        string              `json:"kind"`  // http, dns, tcp, tls, tls-fail, tls-noreq
	State       string              `json:"state"` // open, done
	Start       time.Time           `json:"start"`
	Ms          int64               `json:"ms"`
	Client      string              `json:"client"`
	Dst         string              `json:"dst,omitempty"`
	Host        string              `json:"host,omitempty"`
	SNI         string              `json:"sni,omitempty"`
	ALPN        string              `json:"alpn,omitempty"`
	TLS         bool                `json:"tls,omitempty"`
	Method      string              `json:"method,omitempty"`
	URL         string              `json:"url,omitempty"`
	Path        string              `json:"path,omitempty"`
	Proto       string              `json:"proto,omitempty"`
	Status      int                 `json:"status,omitempty"`
	CType       string              `json:"ctype,omitempty"`
	ReqSize     int64               `json:"reqSize"`
	ResSize     int64               `json:"resSize"`
	Error       string              `json:"error,omitempty"`
	Note        string              `json:"note,omitempty"`
	DNS         *DNSInfo            `json:"dns,omitempty"`
	ReqHeaders  http.Header         `json:"reqHeaders,omitempty"`
	ResHeaders  http.Header         `json:"resHeaders,omitempty"`
	ResTrailers http.Header         `json:"resTrailers,omitempty"`
	Bodies      map[string]*BodyRef `json:"bodies,omitempty"` // req, res, up, down
}

type DNSInfo struct {
	QType   string   `json:"qtype"`
	RCode   string   `json:"rcode"`
	Answers []string `json:"answers,omitempty"`
}

type BodyRef struct {
	File    string `json:"file"`
	Stored  int64  `json:"stored"`
	Total   int64  `json:"total"`
	Skipped bool   `json:"skipped,omitempty"` // its Content-Type is in SKIP_BODIES: counted, not stored
}

func (f Flow) summary() Flow {
	f.ReqHeaders, f.ResHeaders, f.ResTrailers = nil, nil, nil
	return f
}

type SessionMeta struct {
	ID      string    `json:"id"`
	Seq     int64     `json:"seq,omitempty"` // creation order; unlike ID and times it survives clock jumps
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitzero"`
	Until   time.Time `json:"until,omitzero"`
	Clients []string  `json:"clients,omitempty"`
	Flows   int       `json:"flows"`
	Active  bool      `json:"active"`
}

type Session struct {
	dir string

	mu      sync.Mutex
	meta    SessionMeta
	flows   []*Flow
	pos     map[int64]int
	rev     int64
	nextID  int64
	dropped int
	jsonl   *os.File
	// finished is set once a recorded session is closed; flows that complete later are
	// still appended to flows.jsonl.
	finished bool
	// offsets is set for sessions loaded from disk: flows holds summaries only, and the
	// full flow is read from flows.jsonl at this offset when needed.
	offsets map[int64]int64

	noBodies atomic.Bool // disk is low: count body bytes but store no more of them
}

const maxFlowsPerSession = 50000

func (s *Session) Meta() SessionMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.meta
	m.Flows = len(s.flows)
	return m
}

func (s *Session) NewID() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	return s.nextID
}

// Put publishes a snapshot of f. When f.State is "done" it is also appended to flows.jsonl.
func (s *Session) Put(f Flow) {
	s.mu.Lock()
	added, late := s.putLocked(f)
	s.mu.Unlock()
	if added && late {
		s.writeMeta() // keep the flow count in meta.json in step with flows.jsonl
	}
}

func (s *Session) putLocked(f Flow) (added, late bool) {
	s.rev++
	f.Rev = s.rev
	if f.State == "" {
		f.State = "open"
	}
	if i, ok := s.pos[f.ID]; ok {
		s.flows[i] = &f
	} else {
		if len(s.flows) >= maxFlowsPerSession {
			s.dropped++
			return false, false
		}
		s.pos[f.ID] = len(s.flows)
		s.flows = append(s.flows, &f)
		added = true
	}
	if f.State != "done" {
		return added, false
	}
	switch {
	case s.jsonl != nil:
		appendFlow(s.jsonl, &f)
	case s.finished:
		// Finished after the capture stopped (slow upstream): append it anyway, so the
		// final state survives a restart. On load the last line for an ID wins.
		if fh, err := os.OpenFile(filepath.Join(s.dir, "flows.jsonl"), os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			appendFlow(fh, &f)
			fh.Close()
		}
		return added, true
	}
	return added, false
}

func appendFlow(w io.Writer, f *Flow) {
	if b, err := json.Marshal(f); err == nil {
		w.Write(append(b, '\n'))
	}
}

// Since returns summaries of all flows changed after rev, and the current rev.
func (s *Session) Since(rev int64) ([]Flow, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Flow{}
	for _, f := range s.flows {
		if f.Rev > rev {
			out = append(out, f.summary())
		}
	}
	return out, s.rev
}

func (s *Session) All() []*Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Flow(nil), s.flows...)
}

// Get returns the full flow (with headers).
func (s *Session) Get(id int64) *Flow {
	s.mu.Lock()
	var f *Flow
	if i, ok := s.pos[id]; ok {
		f = s.flows[i]
	}
	off, onDisk := s.offsets[id]
	s.mu.Unlock()
	if f == nil || !onDisk {
		return f
	}
	fh, err := os.Open(filepath.Join(s.dir, "flows.jsonl"))
	if err != nil {
		return f
	}
	defer fh.Close()
	return fullFlow(fh, off, f)
}

// FullFlows returns a function that turns a summary from All into the full flow,
// reading flows.jsonl through one file handle. Call done when finished.
func (s *Session) FullFlows() (full func(*Flow) *Flow, done func()) {
	s.mu.Lock()
	offsets := s.offsets // never modified after loading
	s.mu.Unlock()
	if offsets == nil {
		return func(f *Flow) *Flow { return f }, func() {}
	}
	fh, err := os.Open(filepath.Join(s.dir, "flows.jsonl"))
	if err != nil {
		return func(f *Flow) *Flow { return f }, func() {}
	}
	return func(f *Flow) *Flow {
		if off, ok := offsets[f.ID]; ok {
			return fullFlow(fh, off, f)
		}
		return f
	}, func() { fh.Close() }
}

// fullFlow reads the flows.jsonl line at off; on any problem it returns the summary.
func fullFlow(fh *os.File, off int64, summary *Flow) *Flow {
	line, err := bufio.NewReader(io.NewSectionReader(fh, off, 1<<62)).ReadBytes('\n')
	if err != nil && err != io.EOF {
		return summary
	}
	var f Flow
	if json.Unmarshal(line, &f) != nil || f.ID != summary.ID {
		return summary
	}
	f.Rev = summary.Rev
	return &f
}

func (s *Session) Body(id int64, part string, limit int64) *BodyFile {
	name := fmt.Sprintf("%d.%s", id, part)
	return &BodyFile{path: filepath.Join(s.dir, "bodies", name), name: name, limit: limit, stop: &s.noBodies}
}

func (s *Session) BodyPath(ref *BodyRef) string {
	return filepath.Join(s.dir, "bodies", filepath.Base(ref.File))
}

func (s *Session) writeMeta() {
	m := s.Meta()
	b, _ := json.MarshalIndent(m, "", "  ")
	os.WriteFile(filepath.Join(s.dir, "meta.json"), b, 0o644)
}

// BodyFile stores up to limit bytes of a stream and counts the rest. Writes never fail,
// so recording problems can't break the proxied connection.
type BodyFile struct {
	path, name string
	limit      int64
	stop       *atomic.Bool // when set, store nothing more (low disk)
	skipped    bool         // set by Skip: count the bytes, store none

	mu     sync.Mutex
	f      *os.File
	stored int64
	total  int64
	closed bool
}

func (b *BodyFile) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	if b.closed || b.stored >= b.limit || len(p) == 0 || (b.stop != nil && b.stop.Load()) {
		return len(p), nil
	}
	if b.f == nil {
		f, err := os.OpenFile(b.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			b.closed = true
			return len(p), nil
		}
		b.f = f
	}
	chunk := p
	if rem := b.limit - b.stored; int64(len(chunk)) > rem {
		chunk = chunk[:rem]
	}
	n, _ := b.f.Write(chunk)
	b.stored += int64(n)
	return len(p), nil
}

// Skip makes the body count its bytes but store none of them (SKIP_BODIES).
// Call it before the first Write.
func (b *BodyFile) Skip() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.skipped, b.limit = true, 0
}

func (b *BodyFile) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.f != nil {
		b.f.Close()
		b.f = nil
	}
	b.closed = true
}

// Ref closes the file and describes it; nil when nothing was seen.
func (b *BodyFile) Ref() *BodyRef {
	b.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total == 0 {
		return nil
	}
	return &BodyRef{File: b.name, Stored: b.stored, Total: b.total, Skipped: b.skipped}
}

func (b *BodyFile) Total() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

// Store keeps sessions on disk: <dir>/sessions/<id>/{meta.json,flows.jsonl,bodies/}.
type Store struct {
	dir string

	mu     sync.Mutex
	active *Session
	cached *Session // last opened finished session
	seq    int64    // highest SessionMeta.Seq handed out
}

// Session IDs are the start time; a suffix keeps them unique when two captures start
// in the same second or the clock was set back.
var sessionIDRe = regexp.MustCompile(`^\d{8}-\d{6}(-\d{1,4})?$`)

func newStore(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "sessions"), 0o700); err != nil {
		return nil, err
	}
	st := &Store{dir: dir}
	for _, m := range st.List() {
		st.seq = max(st.seq, m.Seq)
		// Sessions left "active" by a crash are closed now.
		if m.Active {
			if s, err := st.Open(m.ID); err == nil {
				s.mu.Lock()
				s.meta.Active = false
				if s.meta.Ended.IsZero() {
					s.meta.Ended = time.Now()
				}
				s.mu.Unlock()
				s.writeMeta()
			}
		}
	}
	return st, nil
}

func (st *Store) Create(until time.Time, clients []string) (*Session, error) {
	now := time.Now()
	base := now.Format("20060102-150405")
	var id, dir string
	for n := 1; ; n++ {
		id = base
		if n > 1 {
			id = fmt.Sprintf("%s-%d", base, n)
		}
		dir = filepath.Join(st.dir, "sessions", id)
		err := os.Mkdir(dir, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || n >= 9999 {
			return nil, err
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "bodies"), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "flows.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	st.mu.Lock()
	st.seq++
	seq := st.seq
	st.mu.Unlock()
	s := &Session{dir: dir, pos: map[int64]int{}, jsonl: f,
		meta: SessionMeta{ID: id, Seq: seq, Started: now, Until: until, Clients: clients, Active: true}}
	s.writeMeta()
	st.mu.Lock()
	st.active = s
	st.mu.Unlock()
	return s, nil
}

func (st *Store) Finish(s *Session) {
	s.mu.Lock()
	s.meta.Active = false
	s.meta.Ended = time.Now()
	if s.jsonl != nil {
		// Flows still open at the end are kept as they were last seen. If they finish
		// later, Put appends the final state.
		for _, f := range s.flows {
			if f.State != "done" {
				appendFlow(s.jsonl, f)
			}
		}
		s.jsonl.Close()
		s.jsonl = nil
		s.finished = true
	}
	s.mu.Unlock()
	s.writeMeta()
	st.mu.Lock()
	if st.active == s {
		st.active = nil
	}
	st.cached = s
	st.mu.Unlock()
}

func (st *Store) List() []SessionMeta {
	entries, _ := os.ReadDir(filepath.Join(st.dir, "sessions"))
	out := []SessionMeta{}
	st.mu.Lock()
	active := st.active
	st.mu.Unlock()
	for _, e := range entries {
		if !e.IsDir() || !sessionIDRe.MatchString(e.Name()) {
			continue
		}
		if active != nil && active.meta.ID == e.Name() {
			out = append(out, active.Meta())
			continue
		}
		var m SessionMeta
		b, err := os.ReadFile(filepath.Join(st.dir, "sessions", e.Name(), "meta.json"))
		if err != nil || json.Unmarshal(b, &m) != nil {
			m = SessionMeta{ID: e.Name()}
		}
		out = append(out, m)
	}
	// Newest first. Seq orders sessions correctly even after the clock jumped; older
	// sessions without one sort after, by ID.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Seq != out[j].Seq {
			return out[i].Seq > out[j].Seq
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// Open returns the active session or loads a finished one from disk. Loading runs
// without the store lock, so a big session doesn't hold up List, Finish or Stop.
func (st *Store) Open(id string) (*Session, error) {
	if !sessionIDRe.MatchString(id) {
		return nil, errors.New("bad session id")
	}
	if s := st.opened(id); s != nil {
		return s, nil
	}
	s, err := loadSession(filepath.Join(st.dir, "sessions", id))
	if err != nil {
		return nil, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.cached != nil && st.cached.meta.ID == id {
		return st.cached, nil // loaded by someone else meanwhile
	}
	if _, err := os.Stat(s.dir); err != nil {
		return nil, err // deleted while loading
	}
	st.cached = s
	return s, nil
}

func (st *Store) opened(id string) *Session {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.active != nil && st.active.meta.ID == id {
		return st.active
	}
	if st.cached != nil && st.cached.meta.ID == id {
		return st.cached
	}
	return nil
}

// loadSession reads a finished session. Only flow summaries stay in memory; Get reads
// headers back from flows.jsonl.
func loadSession(dir string) (*Session, error) {
	s := &Session{dir: dir, pos: map[int64]int{}, offsets: map[int64]int64{}}
	b, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.meta); err != nil {
		return nil, err
	}
	if f, err := os.Open(filepath.Join(dir, "flows.jsonl")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 16<<20)
		var off int64
		for sc.Scan() {
			line := sc.Bytes()
			var fl Flow
			if json.Unmarshal(line, &fl) == nil {
				s.putLocked(fl.summary())
				if _, kept := s.pos[fl.ID]; kept {
					s.offsets[fl.ID] = off // the last line for an ID is its final state
				}
				s.nextID = max(s.nextID, fl.ID)
			}
			off += int64(len(line)) + 1
		}
		f.Close()
	}
	sort.Slice(s.flows, func(i, j int) bool { return s.flows[i].ID < s.flows[j].ID })
	for i, f := range s.flows {
		s.pos[f.ID] = i
	}
	return s, nil
}

func (st *Store) Delete(id string) error {
	if !sessionIDRe.MatchString(id) {
		return errors.New("bad session id")
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.active != nil && st.active.meta.ID == id {
		return errors.New("session is still capturing")
	}
	if st.cached != nil && st.cached.meta.ID == id {
		st.cached = nil
	}
	return os.RemoveAll(filepath.Join(st.dir, "sessions", id))
}

// Prune deletes the oldest finished sessions while free disk space is below min.
func (st *Store) Prune(min uint64) {
	for {
		free, err := diskFree(st.dir)
		if err != nil || free >= min {
			return
		}
		list := st.List()
		var oldest string
		for i := len(list) - 1; i >= 0; i-- {
			if !list[i].Active {
				oldest = list[i].ID
				break
			}
		}
		if oldest == "" {
			return
		}
		log.Printf("disk low (%d MB free), deleting session %s", free>>20, oldest)
		if st.Delete(oldest) != nil {
			return
		}
	}
}
