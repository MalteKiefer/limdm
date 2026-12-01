package agent

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// replayUnsafe reports whether running a command twice does harm: these
// run only after their done marker reached the disk.
func replayUnsafe(typ string) bool {
	switch typ {
	case "reboot", "shutdown", "script", "shell":
		return true
	}
	return false
}

// survive runs fn and turns a panic into an error, with the stack in the
// log and an event: one bad request, log pass or command must not end the
// root agent, which systemd would restart into the same panic forever.
func (a *Agent) survive(what string, fn func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			a.log.Error("panic", "in", what, "err", r, "stack", string(debug.Stack()))
			a.event("internal error in %s: %v", what, r)
			err = fmt.Errorf("internal error in %s: %v", what, r)
		}
	}()
	fn()
	return nil
}

// runSafe runs a command; a panic becomes its failed result, so the
// command is answered and not delivered again.
func (a *Agent) runSafe(run func(api.Command) api.CommandResult, c api.Command) (r api.CommandResult) {
	if err := a.survive("command "+c.Type, func() { r = run(c) }); err != nil {
		r = api.CommandResult{ID: c.ID, Output: err.Error()}
	}
	return r
}

// saveMarker persists the done marker of a command (tests replace it).
var saveMarker = (*Agent).saveStateErr

// clampFutureTimes resets stored times that lie in the future: run times
// to unknown (the run is due again), the reboot time to now. A run
// recorded while the clock was ahead (a wrong RTC, a restored VM) would
// otherwise stop patching and keep updates.security passing until real
// time catches up. The reference is the later of the local and the server
// time, so a local clock that is behind does not discard real times.
func (a *Agent) clampFutureTimes(now time.Time) {
	ref := now
	if s := now.Add(time.Duration(a.clockSkew.Load())); s.After(ref) {
		ref = s
	}
	limit := ref.Add(clockTolerance)
	var reset []string
	clamp := func(name string, t *time.Time, to time.Time) {
		if t.After(limit) {
			reset = append(reset, name+" "+t.UTC().Format(time.RFC3339))
			*t = to
		}
	}
	a.evMu.Lock()                                                 // maintenance writes the runs beside the cycle
	clamp("last update run", &a.state.LastUpdateRun, time.Time{}) // no run known: due again
	clamp("reboot required since", &a.state.RebootSince, now.Round(0))
	for k, r := range a.state.UpdateRuns {
		clamp("update run "+k, &r.At, time.Time{})
		a.state.UpdateRuns[k] = r
	}
	a.evMu.Unlock()
	for _, r := range reset {
		a.event("stored time in the future (clock jump) reset: %s", r)
	}
}

// bootGraceTime is how long after boot a clock behind the last contact
// counts as a lost hardware clock rather than tampering, while time sync
// has not finished yet.
const bootGraceTime = 10 * time.Minute

// bootGrace: the system booted less than bootGraceTime ago and the clock
// is not synchronized yet (a reset RTC at boot, NTP still pending).
var bootGrace = func() bool {
	f := strings.Fields(readFile("/proc/uptime"))
	if len(f) == 0 {
		return false
	}
	up, err := strconv.ParseFloat(f[0], 64)
	if err != nil || up > bootGraceTime.Seconds() {
		return false
	}
	out, err := run(10*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	return err == nil && strings.TrimSpace(out) == "no"
}
