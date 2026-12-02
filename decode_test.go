package main

import (
	"encoding/binary"
	"testing"
)

func TestParseWSFramesBogusLength(t *testing.T) {
	// 64-bit length near 2^64: must not wrap around and panic.
	frame := []byte{0x82, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0, 1, 2, 3}
	msgs := parseWSFrames(frame, "down")
	if len(msgs) != 1 || msgs[0].Base64 != "AQID" {
		t.Errorf("msgs = %+v", msgs)
	}
	masked := append([]byte{0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 1, 2, 3, 4, 'a')
	parseWSFrames(masked, "up")
}

func TestWSOpName(t *testing.T) {
	if got := wsOpName(11); got != "op11" {
		t.Errorf("wsOpName(11) = %q", got)
	}
}

func textFrame(s string) []byte { return append([]byte{0x81, byte(len(s))}, s...) }

func TestWSMessagesInConversationOrder(t *testing.T) {
	up := append(textFrame("hello"), textFrame("bye")...)
	down := append(textFrame("hi"), textFrame("ok")...)
	// Chunks as they crossed the proxy: up "hello", down "hi", up "bye", down "ok".
	var order []byte
	for _, e := range []struct {
		dir byte
		off uint64
	}{{0, 0}, {1, 0}, {0, 7}, {1, 4}} {
		var b [9]byte
		b[0] = e.dir
		binary.BigEndian.PutUint64(b[1:], e.off)
		order = append(order, b[:]...)
	}
	msgs := orderWSMessages(parseWSFrames(up, "up"), parseWSFrames(down, "down"), order)
	var got []string
	for _, m := range msgs {
		got = append(got, m.Text)
	}
	if want := []string{"hello", "hi", "bye", "ok"}; len(got) != 4 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || got[3] != want[3] {
		t.Errorf("order = %v, want %v", got, want)
	}
	// Without an order log (older recordings): device first, then server.
	if msgs := orderWSMessages(parseWSFrames(up, "up"), parseWSFrames(down, "down"), nil); msgs[1].Text != "bye" {
		t.Errorf("fallback order = %+v", msgs)
	}
}
