package agent

import (
	"fmt"
	"strings"
	"time"
)

// Drift events (a control remediated again, a firewall rule added again)
// are evidence of tampering: their repeats are not dropped by the event
// window but counted, and reported as one aggregate line per hour
// ("repeated 14 times since T: remediated net.tcp"), so the console shows
// how often a user turned a control off again.

// driftReport is how long repeats of one drift event are collected.
const driftReport = time.Hour

// driftPrefixes mark drift events.
var driftPrefixes = []string{"remediated ", "firewall rule missing, added again: "}

func driftEvent(msg string) bool {
	for _, p := range driftPrefixes {
		if strings.HasPrefix(msg, p) {
			return true
		}
	}
	return false
}

// driftCount counts the dropped repeats of one drift event.
type driftCount struct {
	n     int
	since time.Time // first counted repeat
}

// countDriftLocked counts a repeat the event window dropped (evMu held).
func (a *Agent) countDriftLocked(msg string, now time.Time) {
	if a.drift == nil || len(a.drift) > 2000 {
		a.drift = map[string]driftCount{}
	}
	d := a.drift[msg]
	if d.n == 0 {
		d.since = now
	}
	d.n++
	a.drift[msg] = d
}

// flushDriftLocked queues the aggregate line of every drift event whose
// repeats were collected for driftReport (evMu held).
func (a *Agent) flushDriftLocked(now time.Time) {
	for msg, d := range a.drift {
		if now.Sub(d.since) < driftReport {
			continue
		}
		a.addEventLocked(now.Add(time.Duration(a.clockSkew.Load())).UTC().Format(time.RFC3339) + " " +
			fmt.Sprintf("repeated %d times since %s: %s", d.n, d.since.UTC().Format(time.RFC3339), msg))
		delete(a.drift, msg)
	}
}
