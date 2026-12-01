package agent

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestParseScheduledShutdown(t *testing.T) {
	for _, c := range []struct {
		out string
		err error
		typ string
		at  time.Time
		ok  bool
	}{
		{`(st) "" 18446744073709551615`, nil, "", time.Time{}, true},
		{`(st) "reboot" 1764590000000000`, nil, "reboot", time.UnixMicro(1764590000000000), true},
		{`(st) "poweroff" 1764590000000000`, nil, "poweroff", time.UnixMicro(1764590000000000), true},
		{"", errors.New("no busctl"), "", time.Time{}, false},
		{"garbage", nil, "", time.Time{}, false},
	} {
		if typ, at, ok := parseScheduledShutdown(c.out, c.err); typ != c.typ || !at.Equal(c.at) || ok != c.ok {
			t.Errorf("%q: got %q %v %v", c.out, typ, at, ok)
		}
	}
}

// A post update reboot cancelled at the device, or replaced by another or a
// far later shutdown, is scheduled again; the agent's own schedule, or none
// pending, is left alone. A cancel noticed only hours later still counts.
func TestGuardScheduledReboot(t *testing.T) {
	var calls []int
	oldIn, oldSched := shutdownIn, shutdownScheduled
	t.Cleanup(func() { shutdownIn, shutdownScheduled = oldIn, oldSched })
	shutdownIn = func(m int) error { calls = append(calls, m); return nil }
	typ, when := "", time.Time{}
	shutdownScheduled = func() (string, time.Time, bool) { return typ, when, true }

	a := &Agent{log: slog.New(slog.DiscardHandler)}
	a.polView.Store(&api.Policy{Updates: api.Updates{Reboot: true, RebootDefer: api.RebootDefer{NoticeMinutes: 10}}})
	now := time.Now().Round(0)
	a.guardScheduledReboot(now) // nothing pending
	a.state.RebootPlanned, a.state.RebootAt = now, now.Add(8*time.Minute)
	typ, when = "reboot", now.Add(8*time.Minute+10*time.Second)
	a.guardScheduledReboot(now)
	if len(calls) != 0 {
		t.Fatalf("rescheduled without a cancel: %v", calls)
	}
	typ, when = "", time.Time{}
	a.guardScheduledReboot(now)
	if len(calls) != 1 || calls[0] != 8 || !a.state.RebootAt.Equal(now.Add(8*time.Minute)) {
		t.Fatalf("cancel before the time: %v %v", calls, a.state.RebootAt)
	}
	typ, when = "reboot", now.Add(365*24*time.Hour) // shutdown -r +525600
	a.guardScheduledReboot(now)
	if len(calls) != 2 || calls[1] != 8 {
		t.Fatalf("far reboot kept: %v", calls)
	}
	typ, when = "poweroff", now.Add(8*time.Minute)
	a.guardScheduledReboot(now)
	if len(calls) != 3 {
		t.Fatalf("power off in place of the reboot kept: %v", calls)
	}
	typ, when = "", time.Time{}
	later := now.Add(3 * time.Hour) // cancelled, the time long passed, no restart since
	a.guardScheduledReboot(later)
	if len(calls) != 4 || calls[3] != 10 || !a.state.RebootAt.Equal(later.Add(10*time.Minute)) {
		t.Fatalf("cancel after the time: %v %v", calls, a.state.RebootAt)
	}
}
