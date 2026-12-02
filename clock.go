package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
)

var clockMu sync.Mutex

func ntpSynced() bool {
	_, err := os.Stat("/run/systemd/timesync/synchronized")
	return err == nil
}

// maybeSetClock sets the system clock to t when NTP hasn't synced and the clock is off
// by more than a minute. Returns whether it changed the clock.
func maybeSetClock(t time.Time, source string) bool {
	clockMu.Lock()
	defer clockMu.Unlock()
	if ntpSynced() || t.Year() < 2025 {
		return false
	}
	skew := time.Until(t)
	if skew < time.Minute && skew > -time.Minute {
		return false
	}
	if err := setClock(t); err != nil {
		log.Printf("clock: cannot set from %s: %v", source, err)
		return false
	}
	log.Printf("clock: set from %s (was off by %s)", source, skew.Round(time.Second))
	return true
}

// httpClockLoop fixes the clock from an HTTP Date header while NTP has not synced
// (e.g. uplink via SOCKS, where NTP's UDP can't get through).
func httpClockLoop(up *Upstream) {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: up.DialContext}}
	for {
		if !ntpSynced() && up.Mode() != "none" {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "http://connectivitycheck.gstatic.com/generate_204", nil)
			if resp, err := client.Do(req); err == nil {
				resp.Body.Close()
				if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
					maybeSetClock(d, "http date")
				}
			}
			cancel()
		}
		time.Sleep(5 * time.Minute)
	}
}
