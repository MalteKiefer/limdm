package agent

import (
	"encoding/json"
	"os"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// On runit (Void Linux) the agent schedules delayed restarts and shutdowns
// itself. runit-void's shutdown script sleeps on the monotonic clock (a
// suspend moves the restart past the time the agent announced), writes
// /etc/nologin for up to its last 5 minutes (every non root login, SSH keys
// included, is refused meanwhile) and is invisible to elogind, so the
// reboot guard took it for a cancelled one and scheduled it again every
// minute. The agent compares the wall clock every minute (maintainLoop)
// and runs "shutdown -r now" once the time is due.

var isRunit = runit

// runitPowerFile keeps an administrator's delayed restart or shutdown
// across an agent restart.
var runitPowerFile = stateDir + "/power-pending.json"

type runitPower struct {
	Flag string    `json:"flag"` // -r or -h
	Text string    `json:"text"`
	Set  time.Time `json:"set"` // when it was requested: a boot after it ends it
	At   time.Time `json:"at"`
}

// runitLate is how late a due time may be noticed (the minute tick, a
// busy agent) and still run without a new notice.
const runitLate = 2 * time.Minute

var runitShutdownNow = func(flag, text string) error { return runitShutdown(flag, "now", text) }

// runitRebootDue restarts the device once the post update reboot at is
// due. A time missed by more than runitLate (the device slept, the agent
// was stopped) is announced again NoticeMinutes ahead instead of
// restarting without notice.
func (a *Agent) runitRebootDue(now, at time.Time, d api.RebootDefer) {
	late := now.Sub(at)
	if late < 0 {
		return
	}
	if late <= runitLate {
		if err := runitShutdownNow("-r", rebootText); err != nil {
			a.log.Warn("restart after updates", "err", err)
		}
		return
	}
	next := now.Add(time.Duration(d.NoticeMinutes) * time.Minute).Round(0)
	a.evMu.Lock()
	same := a.state.RebootAt.Equal(at) // not postponed meanwhile
	if same {
		a.state.RebootAt = next
	}
	a.evMu.Unlock()
	if same {
		a.event("reboot scheduled at %s after updates", next.Format("15:04"))
		a.announceReboot(next, 0, d)
	}
}

// scheduleRunitPower records an administrator's restart (-r) or shutdown
// (-h) at the time at; a new one replaces a pending one.
func scheduleRunitPower(flag, text string, now, at time.Time) error {
	b, _ := json.Marshal(runitPower{Flag: flag, Text: text, Set: now.Round(0), At: at.Round(0)})
	return os.WriteFile(runitPowerFile, b, 0o600)
}

// runitPowerDue runs a recorded restart or shutdown once it is due; it
// ends with the next boot. Past due after a suspend, it runs at once: the
// administrator asked for it.
func (a *Agent) runitPowerDue(now time.Time) {
	b, err := os.ReadFile(runitPowerFile)
	if err != nil {
		return
	}
	var p runitPower
	if json.Unmarshal(b, &p) != nil || (p.Flag != "-r" && p.Flag != "-h") || bootTime().After(p.Set) {
		_ = os.Remove(runitPowerFile)
		return
	}
	if now.Before(p.At) {
		return
	}
	if err := runitShutdownNow(p.Flag, p.Text); err != nil {
		a.log.Warn("restart or shutdown requested by the administrator", "err", err)
	}
}
