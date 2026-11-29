package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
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
	for _, msg := range append(ensureUnit(agentUnit, true), ensureUnit(watchdogTimer, true)...) {
		if err := TamperReport("watchdog: " + msg); err != nil {
			return err
		}
	}
	return nil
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

// allowUninstall is the "allow_uninstall" command: removal is possible for one hour.
func allowUninstall() (string, error) {
	if err := os.WriteFile(uninstallRelease, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		return "", err
	}
	return "package removal allowed for one hour", nil
}
