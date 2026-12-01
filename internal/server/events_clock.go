package server

import (
	"strings"
	"time"
)

// eventSlack allows for the time a check in takes and for small clock
// differences before a device time counts as out of range.
const eventSlack = 10 * time.Minute

// eventTime splits a device event line "<RFC3339> <message>" into its time
// and message. The time comes from the device clock: it is clamped to the
// span the event can have happened in, from the previous check in (since,
// as the agent queues events only after it) to now. A wrong or tampered
// clock thus neither reorders the timeline, nor escapes or hits retention
// early, nor moves a tamper report into an old release window. The tamper
// audit entry keeps the line as sent, with the device time.
func eventTime(ev string, now, since time.Time) (time.Time, string) {
	ts, rest, ok := strings.Cut(ev, " ")
	if !ok {
		return now, ev
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return now, ev
	}
	switch {
	case t.After(now):
		return now, rest
	case !since.IsZero() && t.Before(since.Add(-eventSlack)):
		return since.Add(-eventSlack), rest
	}
	return t, rest
}
