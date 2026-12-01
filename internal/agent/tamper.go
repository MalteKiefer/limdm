package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Tamper protection. The agent unit refuses "systemctl stop" and restarts
// after a kill; limdm-watchdog.timer checks every 5 minutes that the agent is
// enabled, unmasked and running, and the agent checks the timer in turn.
// Package removal needs a release from the console. Everything found and
// fixed is reported as a tamper event. root can still defeat all of this
// (for example by deleting the binaries); the server then sees the device go
// silent and marks it stale.

const (
	tamperLog        = stateDir + "/tamper.log"
	unitOverrides    = stateDir + "/unit-overrides" // the overrides last reported, so each is reported once
	uninstallRelease = stateDir + "/uninstall-allowed"
	agentUnit        = "limdm-agent.service"
	watchdogTimer    = "limdm-watchdog.timer"
)

// TamperReport queues a tamper event and wakes the agent (used by the
// watchdog).
func TamperReport(msg string) error {
	_, err := queueTamper(msg)
	return err
}

// TamperReportWait is the "tamper-report" command of the package scripts.
// They stop the agent right after it, so it waits up to wait until the
// running agent has sent the event (a quick check in on the wake signal).
func TamperReportWait(msg string, wait time.Duration) error {
	woken, err := queueTamper(msg)
	if err != nil || !woken {
		return err
	}
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		logB, _ := os.ReadFile(tamperLog)
		stateB, _ := os.ReadFile(stateFile)
		if !tamperPending(logB, stateB, msg) {
			return nil
		}
	}
	return errors.New("the agent has not sent the tamper event yet; it stays queued")
}

func queueTamper(msg string) (woken bool, err error) {
	f, err := os.OpenFile(tamperLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	_, err = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339), tamperText(msg))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	_, kerr := run(10*time.Second, "systemctl", "kill", "--kill-who=main", "--signal=SIGUSR1", agentUnit) // check in now, if running
	return kerr == nil, err
}

// tamperText is msg as one line, as it is queued and reported.
func tamperText(msg string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(msg)
}

// tamperPending: msg is still in tamper.log, or queued in the saved agent
// state and not yet confirmed by a check in. collectTamper saves the state
// before it removes tamper.log, so the event is always in one of them.
func tamperPending(logB, stateB []byte, msg string) bool {
	msg = tamperText(msg)
	for _, line := range strings.Split(string(logB), "\n") {
		if _, m, ok := strings.Cut(line, " "); ok && m == msg {
			return true
		}
	}
	var st struct {
		Events []string `json:"events"`
	}
	_ = json.Unmarshal(stateB, &st)
	return slices.ContainsFunc(st.Events, func(e string) bool { return strings.HasSuffix(e, " tamper: "+msg) })
}

// RestartRunning restarts an agent that is already running after "enroll",
// so it uses the new server, device ID and state instead of the ones in its
// memory. RefuseManualStop blocks "restart"; Restart=always starts it again.
func RestartRunning() {
	switch {
	case systemd():
		if unitStatus(agentUnit).active {
			_, _ = run(15*time.Second, "systemctl", "kill", "--kill-who=main", "--signal=SIGTERM", agentUnit)
		}
	case openrc():
		if unitActive("limdm-agent") {
			_, _ = sh("rc-service", "limdm-agent", "restart")
		}
	}
}

// ensureUnit makes unit enabled, unmasked and active; it reports what it fixed.
func ensureUnit(unit string, start bool) []string {
	var fixed []string
	if state, _ := run(15*time.Second, "systemctl", "is-enabled", unit); strings.TrimSpace(state) == "masked" || strings.TrimSpace(state) == "masked-runtime" {
		if _, err := sh("systemctl", "unmask", unit); err == nil {
			fixed = append(fixed, unit+" was masked, unmasked")
		}
	}
	if _, err := run(15*time.Second, "systemctl", "is-enabled", "--quiet", unit); err != nil {
		if _, err := sh("systemctl", "enable", unit); err == nil {
			fixed = append(fixed, unit+" was disabled, enabled again")
		}
	}
	if start && !unitStatus(unit).active { // a pending auto restart (agent update, rollback) counts as running
		if _, err := sh("systemctl", "start", unit); err == nil {
			fixed = append(fixed, unit+" was not running, started")
		}
	}
	return fixed
}

// Watchdog is the "watchdog" command run by limdm-watchdog.timer.
func Watchdog() error {
	if !Enrolled() {
		return nil // nothing to protect yet
	}
	fixed := append(ensureUnit(agentUnit, true), ensureUnit(watchdogTimer, true)...)
	for _, msg := range append(fixed, ensureRunnable()...) {
		if err := TamperReport("watchdog: " + msg); err != nil {
			return err
		}
	}
	return nil
}

// agentRun is what systemd says about the running agent beyond active: a
// frozen cgroup and a stopped main process look active and running too.
type agentRun struct {
	frozen    bool
	pid       int
	overrides []string // unit files that replace or extend the packaged unit
}

func parseAgentRun(out string) agentRun {
	var st agentRun
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "FreezerState":
			st.frozen = v == "frozen" || v == "freezing"
		case "MainPID":
			st.pid, _ = strconv.Atoi(v)
		case "FragmentPath":
			if v != "" && !strings.HasPrefix(v, "/usr/lib/systemd/") && !strings.HasPrefix(v, "/lib/systemd/") {
				st.overrides = append(st.overrides, v)
			}
		case "DropInPaths":
			for _, d := range strings.Fields(v) {
				// the package removal lifts the stop protection with this one
				if d != "/run/systemd/system/"+agentUnit+".d/release.conf" {
					st.overrides = append(st.overrides, d)
				}
			}
		}
	}
	return st
}

// procStopped reports a /proc/PID/stat line whose state is stopped (SIGSTOP)
// or traced. The command name in parentheses may contain anything.
func procStopped(stat string) bool {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 || i+2 >= len(stat) {
		return false
	}
	return stat[i+2] == 'T' || stat[i+2] == 't'
}

// ensureRunnable thaws a frozen agent and continues a stopped one: both halt
// all management while systemd still shows the unit as running. Overrides of
// the agent unit (drop ins, a replacing unit file) are reported once each.
func ensureRunnable() []string {
	if !systemd() {
		return nil
	}
	out, _ := run(30*time.Second, "systemctl", "show", "--property=FreezerState,MainPID,FragmentPath,DropInPaths", agentUnit)
	st := parseAgentRun(out)
	var fixed []string
	if st.frozen {
		if _, err := sh("systemctl", "thaw", agentUnit); err == nil {
			fixed = append(fixed, agentUnit+" was frozen, thawed")
		}
	}
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(st.pid) + "/stat"); st.pid > 0 && err == nil && procStopped(string(b)) {
		if syscall.Kill(st.pid, syscall.SIGCONT) == nil {
			fixed = append(fixed, agentUnit+" was stopped (SIGSTOP), continued")
		}
	}
	msg := ""
	if len(st.overrides) > 0 {
		msg = agentUnit + " is overridden by " + strings.Join(st.overrides, ", ")
	}
	if old, _ := os.ReadFile(unitOverrides); string(old) != msg {
		if msg != "" {
			fixed = append(fixed, msg)
			_ = os.WriteFile(unitOverrides, []byte(msg), 0o600)
		} else {
			_ = os.Remove(unitOverrides)
		}
	}
	return fixed
}

// guardWatchdog is the agent's half: it keeps the watchdog timer in place.
func (a *Agent) guardWatchdog() {
	for _, msg := range ensureUnit(watchdogTimer, true) {
		a.tamperEvent("agent: " + msg)
	}
}

func (a *Agent) tamperEvent(msg string) {
	a.event("tamper: %s", msg)
}

// collectTamper forwards queued tamper events.
func (a *Agent) collectTamper() {
	b, err := os.ReadFile(tamperLog)
	if err != nil || len(b) == 0 {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if _, msg, ok := strings.Cut(line, " "); ok && msg != "" {
			a.tamperEvent(msg)
		}
	}
	// on disk before tamper.log goes: the agent may be stopped before the
	// check in (package removal), and tamper-report waits for the state
	a.saveState()
	if err := os.Remove(tamperLog); err != nil {
		a.log.Error("remove tamper log", "err", err) // sent again with the next cycle
	}
}

// packageReleaseEnv marks the "release" run of the package removal script,
// which checks the console release and reports the removal itself.
const packageReleaseEnv = "LIMDM_PACKAGE_RELEASE"

// ReleaseCommand is the "release" command. Run by hand it strips access and
// software controls from a managed device, so it needs the console's release
// like a package removal and is always reported.
func ReleaseCommand() error {
	if os.Getenv(packageReleaseEnv) == "" && Enrolled() {
		if !uninstallAllowed(time.Now()) {
			_ = TamperReport("release attempted without release from the console")
			return errors.New("refused: ask IT to allow the uninstall for this device in the console")
		}
		_ = TamperReport("release run by hand with release from the console")
	}
	return Release()
}

// uninstallAllowed: the console's release is younger than one hour.
func uninstallAllowed(now time.Time) bool {
	st, err := os.Stat(uninstallRelease)
	return err == nil && now.Sub(st.ModTime()) <= time.Hour
}

// allowUninstall is the "allow_uninstall" command: removal is possible for one hour.
func allowUninstall() (string, error) {
	if err := os.WriteFile(uninstallRelease, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		return "", err
	}
	return "package removal allowed for one hour", nil
}
