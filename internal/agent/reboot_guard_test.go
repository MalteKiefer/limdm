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
		out           string
		err           error
		scheduled, ok bool
	}{
		{`(st) "" 18446744073709551615`, nil, false, true},
		{`(st) "reboot" 1764590000000000`, nil, true, true},
		{"", errors.New("no busctl"), false, false},
		{"garbage", nil, false, false},
	} {
		if s, ok := parseScheduledShutdown(c.out, c.err); s != c.scheduled || ok != c.ok {
			t.Errorf("%q: got %v %v", c.out, s, ok)
		}
	}
}

// A post update reboot cancelled at the device is scheduled again for the
// planned time; one still scheduled, or none pending, is left alone.
func TestGuardScheduledReboot(t *testing.T) {
	var calls []int
	oldIn, oldSched := shutdownIn, shutdownScheduled
	t.Cleanup(func() { shutdownIn, shutdownScheduled = oldIn, oldSched })
	shutdownIn = func(m int) error { calls = append(calls, m); return nil }
	scheduled := false
	shutdownScheduled = func() (bool, bool) { return scheduled, true }

	a := &Agent{log: slog.New(slog.DiscardHandler)}
	a.polView.Store(&api.Policy{Updates: api.Updates{Reboot: true, RebootDefer: api.RebootDefer{NoticeMinutes: 10}}})
	now := time.Now().Round(0)
	a.guardScheduledReboot(now) // nothing pending
	a.state.RebootPlanned, a.state.RebootAt = now, now.Add(8*time.Minute)
	scheduled = true
	a.guardScheduledReboot(now)
	if len(calls) != 0 {
		t.Fatalf("rescheduled without a cancel: %v", calls)
	}
	scheduled = false
	a.guardScheduledReboot(now)
	if len(calls) != 1 || calls[0] != 8 || !a.state.RebootAt.Equal(now.Add(8*time.Minute)) {
		t.Fatalf("cancel before the time: %v %v", calls, a.state.RebootAt)
	}
	later := now.Add(20 * time.Minute) // cancelled, and the time passed
	a.guardScheduledReboot(later)
	if len(calls) != 2 || calls[1] != 10 || !a.state.RebootAt.Equal(later.Add(10*time.Minute)) {
		t.Fatalf("cancel after the time: %v %v", calls, a.state.RebootAt)
	}
}
