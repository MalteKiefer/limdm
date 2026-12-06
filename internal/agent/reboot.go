package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

const rebootText = "LiMDM: rebooting to finish updates"

// shutdownIn (re)schedules the reboot; a new schedule replaces the pending
// one. On runit the agent keeps the time itself (state.RebootAt) and
// reboots once it is due (runitRebootDue).
var shutdownIn = func(minutes int) error {
	if isRunit() {
		return nil
	}
	_, err := sh("shutdown", "-r", "+"+strconv.Itoa(minutes), rebootText)
	return err
}

// runitShutdownPid is where runit's shutdown keeps the PID of a pending one.
const runitShutdownPid = "/run/runit/shutdown.pid"

// runitShutdown reboots or powers off with runit's shutdown script (the
// agent passes "now" and keeps delays itself, reboot_runit.go): it runs
// detached, so neither the command timeout nor an agent restart ends it. A pending
// one is cancelled first (a new schedule replaces it, as with logind),
// without the "shutdown cancelled" message of shutdown -c.
func runitShutdown(flag, when, text string) error {
	if pid, err := strconv.Atoi(strings.TrimSpace(readFile(runitShutdownPid))); err == nil && pid > 1 &&
		strings.Contains(readFile("/proc/"+strconv.Itoa(pid)+"/cmdline"), "shutdown") {
		_ = syscall.Kill(pid, syscall.SIGTERM)
		if fi, err := os.Stat("/etc/nologin"); err == nil && fi.Size() == 0 {
			_ = os.Remove("/etc/nologin") // written in its last 5 minutes
		}
	}
	cmd := exec.CommandContext(context.Background(), "shutdown", flag, when, text)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// rebootDefaults fills the unset deferral fields of the updates declaration.
func rebootDefaults(d api.RebootDefer) api.RebootDefer {
	if d.NoticeMinutes == 0 {
		d.NoticeMinutes = 5
	}
	if d.DeferMinutes == 0 {
		d.DeferMinutes = 60
	}
	return d
}

// scheduleReboot plans the reboot NoticeMinutes ahead with shutdown
// (logind keeps the schedule, also across an agent restart; on runit the
// agent's state) and asks the people at the device whether to postpone
// it. app is the app whose install it finishes, "" for updates.
func (a *Agent) scheduleReboot(now time.Time, d api.RebootDefer, app string) error {
	d = rebootDefaults(d)
	if err := shutdownIn(d.NoticeMinutes); err != nil {
		return err
	}
	at := now.Add(time.Duration(d.NoticeMinutes) * time.Minute).Round(0)
	a.evMu.Lock()
	a.state.RebootPlanned, a.state.RebootAt, a.state.RebootDefers = now.Round(0), at, 0
	if a.state.Hooks != nil || app != "" {
		if a.state.Hooks == nil {
			a.state.Hooks = &hookState{}
		}
		a.state.Hooks.RebootApp = app
	}
	a.evMu.Unlock()
	a.rebootEvent(at)
	a.announceReboot(at, d.MaxDefers, d)
	return nil
}

// rebootEvent reports the planned reboot and what it finishes.
func (a *Agent) rebootEvent(at time.Time) {
	if app := a.rebootApp(); app != "" {
		a.event("reboot scheduled at %s to finish installing %s", at.Format("15:04"), app)
	} else {
		a.event("reboot scheduled at %s after updates", at.Format("15:04"))
	}
}

func (a *Agent) rebootApp() string {
	a.evMu.Lock()
	defer a.evMu.Unlock()
	if a.state.Hooks == nil {
		return ""
	}
	return a.state.Hooks.RebootApp
}

// announceReboot notifies every graphical session and, while deferrals are
// left, opens the desktop helper's dialog that offers to postpone.
func (a *Agent) announceReboot(at time.Time, left int, d api.RebootDefer) {
	if app := a.rebootApp(); app != "" {
		a.notifyUsers(urgent, "Restart scheduled", "%s restarts this device at %s to finish installing %s. Save your work.", a.company(), at.Format("15:04"), app)
	} else {
		a.notifyUsers(urgent, "Restart scheduled", "%s restarts this device at %s to finish updates. Save your work.", a.company(), at.Format("15:04"))
	}
	if left <= 0 {
		return
	}
	// in the user's service manager: the dialog's "postpone" is a changing
	// request, refused from the seatless session runuser opens
	for _, s := range graphicalSessions() {
		unit := "limdm-reboot-dialog-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		_ = launchInManager(s.user, unit, s.env, "/usr/bin/limdm-desktop", "--reboot-at="+at.Format("15:04"),
			"--reboot-defers="+strconv.Itoa(left), "--reboot-defer-minutes="+strconv.Itoa(d.DeferMinutes))
	}
}

// deferReboot postpones the scheduled reboot by DeferMinutes, at most
// MaxDefers times; the declaration bounds both. who is the local user.
func (a *Agent) deferReboot(who string, now time.Time) (time.Time, error) {
	d := rebootDefaults(a.policy().Updates.RebootDefer)
	if hd := a.hookRebootDefer(); hd != nil { // a hook asked for it (hooks.go)
		d = *hd
	}
	a.evMu.Lock()
	at, n := a.state.RebootAt, a.state.RebootDefers
	if at.IsZero() || now.After(at) {
		a.evMu.Unlock()
		return time.Time{}, errors.New("no restart is scheduled")
	}
	if n >= d.MaxDefers {
		a.evMu.Unlock()
		return at, errors.New("the restart cannot be postponed any further")
	}
	at = now.Add(time.Duration(d.DeferMinutes) * time.Minute).Round(0)
	a.state.RebootAt, a.state.RebootDefers = at, n+1
	a.evMu.Unlock()
	// replace the pending shutdown: a new schedule overrides the old one
	if err := shutdownIn(d.DeferMinutes); err != nil {
		return at, err
	}
	a.event("restart postponed to %s by %s (%d of %d)", at.Format("15:04"), who, n+1, d.MaxDefers)
	a.notifyUsers(normal, "Restart postponed", "%s restarts this device at %s.", a.company(), at.Format("15:04"))
	// ask again shortly before the new time, unless the schedule changed meanwhile
	time.AfterFunc(max(at.Sub(now)-time.Duration(d.NoticeMinutes)*time.Minute, 0), func() {
		a.evMu.Lock()
		same := a.state.RebootAt.Equal(at)
		a.evMu.Unlock()
		if same {
			a.announceReboot(at, d.MaxDefers-n-1, d)
		}
	})
	return at, nil
}

// rebootPending reports whether a planned reboot has not happened yet; the
// maintenance window must not plan another one meanwhile (that would reset
// the deferrals).
func (a *Agent) rebootPending(now time.Time) bool {
	a.evMu.Lock()
	defer a.evMu.Unlock()
	return now.Sub(a.state.RebootPlanned) < time.Hour || !a.state.RebootAt.IsZero() && now.Before(a.state.RebootAt.Add(time.Hour))
}
