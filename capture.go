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

	// Disk space is checked every diskEvery while a capture runs.
	diskFree  func() (uint64, error)
	diskEvery time.Duration

	mu      sync.Mutex
	sess    *Session
	until   time.Time
	clients []string
	timer   *time.Timer
	done    chan struct{} // closed when the capture stops
	conns   map[net.Conn]struct{}
}

// Free-space thresholds while capturing. /var/lib shares the root filesystem with
// journald and NetworkManager, so the capture backs off well before it is full.
const (
	diskPruneTo  = 300 << 20 // delete old sessions until this much is free
	diskNoBodies = 150 << 20 // below this, stop storing bodies
	diskStop     = 50 << 20  // below this, stop the capture
)

func newCapture(fw Firewall, st *Store, maxMinutes int) *Capture {
	return &Capture{fw: fw, store: st, max: maxMinutes, conns: map[net.Conn]struct{}{},
		diskFree: func() (uint64, error) { return diskFree(st.dir) }, diskEvery: 15 * time.Second}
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
	LowDisk bool      `json:"lowDisk,omitempty"` // bodies are no longer stored
}

func (c *Capture) Status() CaptureStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := CaptureStatus{Active: c.sess != nil, Until: c.until, Clients: c.clients, Conns: len(c.conns)}
	if c.sess != nil {
		s.Session = c.sess.meta.ID
		s.LowDisk = c.sess.noBodies.Load()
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
	c.store.Prune(diskPruneTo)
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
	// Extend may move the deadline after this timer already fired, so the callback
	// checks the deadline under the lock before stopping.
	c.timer = time.AfterFunc(time.Until(until), func() {
		c.stopIf("timer", func() bool { return c.sess == sess && !time.Now().Before(c.until) })
	})
	c.done = make(chan struct{})
	go c.watchDisk(sess, c.done)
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

func (c *Capture) Stop(reason string) { c.stopIf(reason, func() bool { return true }) }

// stopIf stops the capture if one runs and ok, called with c.mu held, agrees.
func (c *Capture) stopIf(reason string, ok func() bool) {
	c.mu.Lock()
	sess := c.sess
	if sess == nil || !ok() {
		c.mu.Unlock()
		return
	}
	if err := c.fw.StopCapture(); err != nil {
		log.Printf("stop capture rules: %v", err)
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	if c.done != nil {
		close(c.done)
		c.done = nil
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

// Track registers a proxied connection with the running capture, so Stop cuts it, and
// returns that capture's session; the returned func unregisters it. With no capture
// running it returns nil. Checking and registering under one lock means a connection
// can't slip in between Stop's cut and the session closing.
func (c *Capture) Track(conn net.Conn) (*Session, func()) {
	c.mu.Lock()
	sess := c.sess
	if sess == nil {
		c.mu.Unlock()
		return nil, nil
	}
	c.conns[conn] = struct{}{}
	c.mu.Unlock()
	var once sync.Once
	return sess, func() {
		once.Do(func() {
			c.mu.Lock()
			delete(c.conns, conn)
			c.mu.Unlock()
		})
	}
}

// watchDisk keeps a long capture from filling the disk: it deletes old sessions,
// then stops storing bodies, then stops the capture.
func (c *Capture) watchDisk(sess *Session, done <-chan struct{}) {
	t := time.NewTicker(c.diskEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		free, err := c.diskFree()
		if err != nil {
			continue
		}
		if free < diskNoBodies {
			c.store.Prune(diskPruneTo)
			if free, err = c.diskFree(); err != nil {
				continue
			}
		}
		if free < diskStop {
			log.Printf("disk almost full (%d MB free), stopping capture %s", free>>20, sess.meta.ID)
			c.stopIf("disk full", func() bool { return c.sess == sess })
			return
		}
		low := free < diskNoBodies
		if sess.noBodies.Swap(low) != low {
			if low {
				log.Printf("disk low (%d MB free), no longer storing bodies in %s", free>>20, sess.meta.ID)
			} else {
				log.Printf("disk space back (%d MB free), storing bodies in %s again", free>>20, sess.meta.ID)
			}
		}
	}
}
