package main

import (
	"errors"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Capture turns interception on for a limited time and owns the active session.
type Capture struct {
	fw    Firewall
	store *Store
	max   int

	mu      sync.Mutex
	sess    *Session
	until   time.Time
	clients []string
	timer   *time.Timer
	conns   map[net.Conn]struct{}
}

func newCapture(fw Firewall, st *Store, maxMinutes int) *Capture {
	return &Capture{fw: fw, store: st, max: maxMinutes, conns: map[net.Conn]struct{}{}}
}

func (c *Capture) Current() *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess
}

type CaptureStatus struct {
	Active  bool      `json:"active"`
	Session string    `json:"session,omitempty"`
	Until   time.Time `json:"until,omitzero"`
	Clients []string  `json:"clients,omitempty"`
	Conns   int       `json:"conns"`
}

func (c *Capture) Status() CaptureStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := CaptureStatus{Active: c.sess != nil, Until: c.until, Clients: c.clients, Conns: len(c.conns)}
	if c.sess != nil {
		s.Session = c.sess.meta.ID
	}
	return s
}

func (c *Capture) Start(minutes int, clients []string) (SessionMeta, error) {
	if minutes < 1 || minutes > c.max {
		return SessionMeta{}, errors.New("duration out of range")
	}
	var ips []netip.Addr
	for _, s := range clients {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() {
			return SessionMeta{}, errors.New("bad client IP " + s)
		}
		ips = append(ips, ip)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil {
		return SessionMeta{}, errors.New("a capture is already running")
	}
	c.store.Prune(300 << 20)
	until := time.Now().Add(time.Duration(minutes) * time.Minute)
	sess, err := c.store.Create(until, clients)
	if err != nil {
		return SessionMeta{}, err
	}
	// Publish the session before the rules go live, so the first packets are recorded.
	c.sess, c.until, c.clients = sess, until, clients
	if err := c.fw.StartCapture(ips); err != nil {
		c.fw.StopCapture()
		c.sess = nil
		c.store.Finish(sess)
		return SessionMeta{}, err
	}
	c.timer = time.AfterFunc(time.Until(until), func() { c.Stop("timer") })
	log.Printf("capture %s started for %d min, clients=%v", sess.meta.ID, minutes, clients)
	return sess.Meta(), nil
}

func (c *Capture) Extend(minutes int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		return errors.New("no capture running")
	}
	until := c.until.Add(time.Duration(minutes) * time.Minute)
	if minutes < 1 || time.Until(until) > time.Duration(c.max)*time.Minute {
		return errors.New("duration out of range")
	}
	c.until = until
	c.sess.mu.Lock()
	c.sess.meta.Until = until
	c.sess.mu.Unlock()
	c.timer.Reset(time.Until(until))
	return nil
}

func (c *Capture) Stop(reason string) {
	c.mu.Lock()
	sess := c.sess
	if sess == nil {
		c.mu.Unlock()
		return
	}
	if err := c.fw.StopCapture(); err != nil {
		log.Printf("stop capture rules: %v", err)
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	c.sess, c.until, c.clients = nil, time.Time{}, nil
	conns := c.conns
	c.conns = map[net.Conn]struct{}{}
	c.mu.Unlock()

	// Proxied connections are cut so apps reconnect directly, unrecorded.
	for conn := range conns {
		conn.Close()
	}
	time.Sleep(200 * time.Millisecond) // let handlers publish their last snapshots
	c.store.Finish(sess)
	log.Printf("capture %s stopped (%s), %d flows", sess.meta.ID, reason, sess.Meta().Flows)
}

// Track registers a proxied connection; the returned func unregisters it.
func (c *Capture) Track(conn net.Conn) func() {
	c.mu.Lock()
	c.conns[conn] = struct{}{}
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			delete(c.conns, conn)
			c.mu.Unlock()
		})
	}
}
