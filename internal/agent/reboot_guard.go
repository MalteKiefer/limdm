package agent

import (
	"strings"
	"time"
)

// polkit lets every active local session cancel a scheduled shutdown
// ("shutdown -c") without authentication, which would skip the post update
// reboot and its deferral limit unnoticed. The agent checks logind's
// schedule while its reboot is pending and schedules it again.

// shutdownScheduled reads logind's ScheduledShutdown; ok is false when it
// cannot tell (no logind, no busctl).
var shutdownScheduled = func() (scheduled, ok bool) {
	out, err := run(10*time.Second, "busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1",
		"org.freedesktop.login1.Manager", "ScheduledShutdown")
	return parseScheduledShutdown(out, err)
}

// parseScheduledShutdown reads busctl's `(st) "reboot" 1733...`; an empty
// type means nothing is scheduled.
func parseScheduledShutdown(out string, err error) (scheduled, ok bool) {
	f := strings.Fields(out)
	if err != nil || len(f) < 2 || f[0] != "(st)" {
		return false, false
	}
	return f[1] != `""`, true
}

// guardScheduledReboot schedules the pending post update reboot again when
// it was cancelled at the device, at the planned time (NoticeMinutes from
// now once that passed), and reports it.
func (a *Agent) guardScheduledReboot(now time.Time) {
	a.evMu.Lock()
	planned, at := a.state.RebootPlanned, a.state.RebootAt
	a.evMu.Unlock()
	u := a.policy().Updates
	if at.IsZero() || !u.Reboot || !now.Before(at.Add(time.Hour)) || bootTime().After(planned) {
		return // nothing pending, or the device restarted since
	}
	if scheduled, ok := shutdownScheduled(); !ok || scheduled {
		return
	}
	mins := rebootDefaults(u.RebootDefer).NoticeMinutes
	if now.Before(at) {
		mins = max(int(at.Sub(now).Round(time.Minute).Minutes()), 1)
	}
	if err := shutdownIn(mins); err != nil {
		return
	}
	next := now.Add(time.Duration(mins) * time.Minute).Round(0)
	a.evMu.Lock()
	if a.state.RebootAt.Equal(at) { // not postponed meanwhile
		a.state.RebootAt = next
	}
	a.evMu.Unlock()
	a.event("restart cancelled at the device, scheduled again for %s", next.Format("15:04"))
}
