package main

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCapture(t *testing.T) *Capture {
	t.Helper()
	st, _ := newTestStore(t)
	c := newCapture(noFirewall{}, st, 240)
	t.Cleanup(func() { c.Stop("test") })
	return c
}

// The timer may fire while Extend holds the lock; its callback must then see the new
// deadline and leave the capture running.
func TestTimerDoesNotStopExtendedCapture(t *testing.T) {
	c := newTestCapture(t)
	if _, err := c.Start(1, nil); err != nil {
		t.Fatal(err)
	}
	sess := c.Current()
	if err := c.Extend(15); err != nil {
		t.Fatal(err)
	}
	// What the original timer's callback does when it runs late.
	c.stopIf("timer", func() bool { return c.sess == sess && !time.Now().Before(c.until) })
	if c.Current() != sess {
		t.Fatal("stale timer stopped an extended capture")
	}

	c.mu.Lock()
	c.until = time.Now().Add(-time.Second)
	c.timer.Reset(0)
	c.mu.Unlock()
	deadline := time.Now().Add(3 * time.Second)
	for c.Current() != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if c.Current() != nil {
		t.Fatal("timer did not stop the capture once its time was up")
	}
}

func TestTrackAfterStop(t *testing.T) {
	c := newTestCapture(t)
	a, b := net.Pipe()
	defer b.Close()
	if sess, _ := c.Track(a); sess != nil {
		t.Fatal("tracked a connection with no capture running")
	}
	c.Start(5, nil)
	sess, untrack := c.Track(a)
	if sess == nil || sess != c.Current() {
		t.Fatal("Track did not return the running session")
	}
	untrack()
	c.Stop("test")
	if sess, _ := c.Track(a); sess != nil {
		t.Fatal("tracked a connection after Stop")
	}
}

func TestDiskWatchBacksOff(t *testing.T) {
	c := newTestCapture(t)
	var free atomic.Uint64
	free.Store(1 << 30)
	c.diskFree = func() (uint64, error) { return free.Load(), nil }
	c.diskEvery = 5 * time.Millisecond
	c.Start(5, nil)
	sess := c.Current()

	wait := func(cond func() bool, what string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	free.Store(100 << 20)
	wait(func() bool { return c.Status().LowDisk }, "bodies still stored with the disk low")
	b := sess.Body(1, "res", 1<<20)
	b.Write([]byte("payload"))
	if ref := b.Ref(); ref == nil || ref.Stored != 0 || ref.Total != 7 {
		t.Errorf("body ref = %+v, want counted but not stored", ref)
	}
	free.Store(1 << 30)
	wait(func() bool { return !c.Status().LowDisk }, "bodies not stored again after space came back")

	free.Store(10 << 20)
	wait(func() bool { return c.Current() == nil }, "capture kept running with the disk nearly full")
}
