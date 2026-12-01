package agent

import (
	"strconv"
	"strings"
	"time"
)

// polkit lets every active local session cancel a scheduled shutdown
// ("shutdown -c") without authentication, which would skip the post update
// reboot and its deferral limit unnoticed. The agent checks logind's
// schedule while its reboot is pending and schedules it again. A seat user
// may also replace the schedule with a far one: only a reboot at the
// agent's time counts as the agent's.

// shutdownScheduled reads logind's ScheduledShutdown; ok is false when it
// cannot tell (no logind, no busctl).
var shutdownScheduled = func() (typ string, at time.Time, ok bool) {
	out, err := run(10*time.Second, "busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1",
		"org.freedesktop.login1.Manager", "ScheduledShutdown")
	return parseScheduledShutdown(out, err)
}

// parseScheduledShutdown reads busctl's `(st) "reboot" 1733...` (the time
// in microseconds); an empty type means nothing is scheduled.
func parseScheduledShutdown(out string, err error) (typ string, at time.Time, ok bool) {
	f := strings.Fields(out)
	if err != nil || len(f) < 3 || f[0] != "(st)" {
		return "", time.Time{}, false
	}
	typ = strings.Trim(f[1], `"`)
	if usec, perr := strconv.ParseInt(f[2], 10, 64); perr == nil && typ != "" {
		at = time.UnixMicro(usec)
	}
	return typ, at, true
}

// ownSchedule: the scheduled shutdown is the agent's reboot, within a
// minute of its time.
func ownSchedule(typ string, at, want time.Time) bool {
	d := at.Sub(want)
	return typ == "reboot" && d < time.Minute && d > -time.Minute
}

// guardScheduledReboot schedules the pending post update reboot again when
// it was cancelled at the device, at the planned time (NoticeMinutes from
// now once that passed), and reports it.
func (a *Agent) guardScheduledReboot(now time.Time) {
	onRunit := isRunit()
	if onRunit {
		a.runitPowerDue(now) // an administrator's delayed restart or shutdown
	}
	a.evMu.Lock()
	planned, at := a.state.RebootPlanned, a.state.RebootAt
	a.evMu.Unlock()
	u := a.policy().Updates
	// enforced until the device restarted: a cancel unnoticed for more
	// than an hour (suspend, agent stopped) does not end it
	if at.IsZero() || !u.Reboot || bootTime().After(planned) {
		return // nothing pending, or the device restarted since
	}
	if onRunit { // logind (elogind) never sees runit's schedule
		a.runitRebootDue(now, at, rebootDefaults(u.RebootDefer))
		return
	}
	if typ, when, ok := shutdownScheduled(); !ok || ownSchedule(typ, when, at) {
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
