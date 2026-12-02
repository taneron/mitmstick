package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st, dir
}

// reopen loads a session the way the service does after a restart.
func reopen(t *testing.T, dir, id string) *Session {
	t.Helper()
	st, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := st.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFinishPersistsOpenAndLateFlows(t *testing.T) {
	st, dir := newTestStore(t)
	s, err := st.Create(time.Now().Add(time.Minute), nil)
	if err != nil {
		t.Fatal(err)
	}
	id := s.Meta().ID
	s.Put(Flow{ID: s.NewID(), Kind: "http", State: "done", Status: 200})
	stuck := Flow{ID: s.NewID(), Kind: "http", Path: "/stuck"}
	s.Put(stuck)
	slow := Flow{ID: s.NewID(), Kind: "http", Path: "/slow"}
	s.Put(slow)
	st.Finish(s)

	// /slow finishes after the capture stopped.
	slow.State, slow.Status = "done", 204
	s.Put(slow)
	// A DNS answer that raced Stop shows up as a new flow.
	s.Put(Flow{ID: s.NewID(), Kind: "dns", State: "done"})

	got := reopen(t, dir, id)
	if n := len(got.All()); n != 4 {
		t.Fatalf("after restart %d flows, want 4", n)
	}
	if f := got.Get(stuck.ID); f == nil || f.State != "open" {
		t.Errorf("open flow = %+v, want kept as open", f)
	}
	if f := got.Get(slow.ID); f == nil || f.State != "done" || f.Status != 204 {
		t.Errorf("late flow = %+v, want its final state", f)
	}
	var m SessionMeta
	b, _ := os.ReadFile(filepath.Join(dir, "sessions", id, "meta.json"))
	json.Unmarshal(b, &m)
	if m.Flows != 4 {
		t.Errorf("meta.json flows = %d, want 4", m.Flows)
	}
}

func TestSessionIDsStayUnique(t *testing.T) {
	st, dir := newTestStore(t)
	a, err := st.Create(time.Time{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Put(Flow{ID: a.NewID(), Kind: "dns", State: "done"})
	st.Finish(a)
	// Same second (or a clock set back): a new directory, not the old one.
	b, err := st.Create(time.Time{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Finish(b)
	if a.Meta().ID == b.Meta().ID {
		t.Fatalf("both sessions got ID %s", a.Meta().ID)
	}
	if !sessionIDRe.MatchString(b.Meta().ID) {
		t.Fatalf("ID %q is rejected by the API", b.Meta().ID)
	}
	if n := len(reopen(t, dir, b.Meta().ID).All()); n != 0 {
		t.Errorf("second session has %d flows of the first", n)
	}
}

func TestListOrdersByCreationNotClock(t *testing.T) {
	st, dir := newTestStore(t)
	// Two sessions whose IDs (clock) say the opposite of their creation order.
	for _, s := range []struct {
		id  string
		seq int64
	}{{"20300101-000000", 1}, {"20250101-000000", 2}} {
		d := filepath.Join(dir, "sessions", s.id)
		os.MkdirAll(d, 0o700)
		b, _ := json.Marshal(SessionMeta{ID: s.id, Seq: s.seq})
		os.WriteFile(filepath.Join(d, "meta.json"), b, 0o600)
	}
	st, _ = newStore(dir)
	list := st.List()
	if len(list) != 2 || list[0].ID != "20250101-000000" {
		t.Fatalf("list = %+v, want the later-created session first", list)
	}
	s, err := st.Create(time.Time{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Meta().Seq != 3 {
		t.Errorf("seq = %d, want 3 (continues after restart)", s.Meta().Seq)
	}
	st.Finish(s)
}

func TestLoadedSessionKeepsHeadersOnDisk(t *testing.T) {
	st, dir := newTestStore(t)
	s, _ := st.Create(time.Time{}, nil)
	id := s.Meta().ID
	f := Flow{ID: s.NewID(), Kind: "http", State: "done", Method: "POST", URL: "https://x.example/p",
		Proto: "HTTP/2.0 → HTTP/1.1", Status: 200, ReqHeaders: http.Header{"X-Device": {"abc"}, "Content-Type": {"application/x-protobuf"}}}
	body := s.Body(f.ID, "req", 1<<20)
	body.Write([]byte{0x08, 0x96, 0x01, 0xff, 0x00})
	f.Bodies = bodies("req", body.Ref())
	s.Put(f)
	st.Finish(s)

	got := reopen(t, dir, id)
	if all := got.All(); len(all) != 1 || all[0].ReqHeaders != nil {
		t.Fatalf("summaries in memory = %+v, want headers left on disk", all)
	}
	if full := got.Get(f.ID); full == nil || full.ReqHeaders.Get("X-Device") != "abc" {
		t.Fatalf("Get = %+v, want headers read back", full)
	}

	// HAR export reads the full flows and keeps binary bodies intact.
	rec := httptest.NewRecorder()
	(&Web{}).har(rec, httptest.NewRequest("GET", "/", nil), got)
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					HTTPVersion string `json:"httpVersion"`
					Headers     []harNV
					PostData    struct{ Text, Encoding string }
				}
			}
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &har); err != nil || len(har.Log.Entries) != 1 {
		t.Fatalf("har: %v %s", err, rec.Body)
	}
	e := har.Log.Entries[0].Request
	if e.HTTPVersion != "HTTP/2.0" {
		t.Errorf("httpVersion = %q", e.HTTPVersion)
	}
	if len(e.Headers) != 2 {
		t.Errorf("headers = %+v", e.Headers)
	}
	if e.PostData.Encoding != "base64" || e.PostData.Text != "CJYB/wA=" {
		t.Errorf("postData = %+v, want the exact bytes in base64", e.PostData)
	}
}

func TestHAROpenFlowIsMarked(t *testing.T) {
	st, _ := newTestStore(t)
	s, _ := st.Create(time.Time{}, nil)
	defer st.Finish(s)
	e := harEntry(s, &Flow{ID: 1, Kind: "http", State: "open", Method: "GET", URL: "https://x.example/"})
	if msg, _ := e["_error"].(string); !strings.Contains(msg, "incomplete") {
		t.Errorf("_error = %q, want it marked incomplete", msg)
	}
}

func TestExtForIsDeterministic(t *testing.T) {
	for ct, want := range map[string]string{
		"application/xhtml+xml": ".html", "image/svg+xml": ".svg", "application/xml": ".xml",
		"application/json": ".json", "application/x-protobuf": ".pb", "": ".bin",
	} {
		for range 20 {
			if got := extFor(ct); got != want {
				t.Fatalf("extFor(%q) = %q, want %q", ct, got, want)
			}
		}
	}
}
