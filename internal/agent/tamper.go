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
	watchdogService  = "limdm-watchdog.service"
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
	err = appendTamper(msg)
	kerr := wakeAgent() // check in now, if running
	return kerr == nil, err
}

// appendTamper queues msg for the next check in.
func appendTamper(msg string) error {
	f, err := os.OpenFile(tamperLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339), tamperText(msg))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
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
	case runit():
		if runitStatus(runitAgent).up {
			_, _ = sh("sv", "restart", runitAgent)
		}
	}
}

// ensureUnit makes unit enabled, unmasked and active; it reports what it fixed.
func ensureUnit(unit string, start bool) []string {
	if runit() {
		return ensureRunit(unit, start)
	}
	fixed := unmaskUnit(unit)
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

// unmaskUnit lifts a mask of unit and reports it once it is really gone. A
// runtime mask (/run) needs "unmask --runtime": a plain unmask leaves it in
// place and still exits 0.
func unmaskUnit(unit string) []string {
	state, _ := run(15*time.Second, "systemctl", "is-enabled", unit)
	args := unmaskArgs(strings.TrimSpace(state))
	if args == nil {
		return nil
	}
	_, _ = sh("systemctl", append(args, unit)...)
	if after, _ := run(15*time.Second, "systemctl", "is-enabled", unit); unmaskArgs(strings.TrimSpace(after)) != nil {
		return []string{unit + " is masked, unmasking failed"}
	}
	return []string{unit + " was masked, unmasked"}
}

// unmaskArgs is the unmask command for an is-enabled state, nil when the
// unit is not masked.
func unmaskArgs(state string) []string {
	switch state {
	case "masked":
		return []string{"unmask"}
	case "masked-runtime":
		return []string{"unmask", "--runtime"}
	}
	return nil
}

// Watchdog is the "watchdog" command run by limdm-watchdog.timer.
func Watchdog() error {
	if !enrolledDevice() {
		return nil // nothing to protect yet
	}
	fixed := append(ensureUnit(agentUnit, true), ensureUnit(watchdogTimer, true)...)
	fixed = append(fixed, missingIdentity()...)
	fixed = append(fixed, checkRemoveHook()...)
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
	frozen bool // frozen by systemd, also through a frozen parent slice
	pid    int
	cgroup string // ControlGroup, relative to /sys/fs/cgroup
}

func parseAgentRun(out string) agentRun {
	var st agentRun
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "FreezerState": // frozen, freezing, frozen-by-parent, freezing-by-parent
			st.frozen = strings.HasPrefix(v, "frozen") || strings.HasPrefix(v, "freezing")
		case "MainPID":
			st.pid, _ = strconv.Atoi(v)
		case "ControlGroup":
			if strings.HasPrefix(v, "/") && !strings.Contains(v, "..") {
				st.cgroup = v
			}
		}
	}
	return st
}

// cgroupFrozen reads a cgroup.events text: "frozen 1" also when root froze
// the cgroup directly (cgroup.freeze), which systemd's FreezerState misses.
func cgroupFrozen(events string) bool {
	for _, l := range strings.Split(events, "\n") {
		if strings.TrimSpace(l) == "frozen 1" {
			return true
		}
	}
	return false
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
// all management while systemd still shows the unit as running. Overrides and
// changes of the packaged units and scripts are reported once each.
func ensureRunnable() []string {
	if runit() {
		return runitRunnable()
	}
	if !systemd() {
		return nil
	}
	out, _ := run(30*time.Second, "systemctl", "show", "--property=FreezerState,MainPID,ControlGroup,"+cgroupLimitProps, agentUnit)
	st := parseAgentRun(out)
	var fixed []string
	if msg := thawAgent(st); msg != "" {
		fixed = append(fixed, msg)
	}
	if st.cgroup != "" {
		pidCg := ""
		if st.pid > 0 {
			pidCg = procCgroup(readFile("/proc/" + strconv.Itoa(st.pid) + "/cgroup"))
		}
		fixed = append(fixed, strayAgent(st.pid, st.cgroup, pidCg, subCgroups("/sys/fs/cgroup"+st.cgroup), func(p, v string) error {
			return os.WriteFile(p, []byte(v), 0o600)
		})...)
		fixed = append(fixed, restoreCgroupLimits(out, "/sys/fs/cgroup"+st.cgroup, readFile, func(p, v string) error {
			return os.WriteFile(p, []byte(v), 0o600)
		})...)
	}
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(st.pid) + "/stat"); st.pid > 0 && err == nil && procStopped(string(b)) {
		if syscall.Kill(st.pid, syscall.SIGCONT) == nil {
			fixed = append(fixed, agentUnit+" was stopped (SIGSTOP), continued")
		}
	}
	return append(fixed, integrityChanges()...)
}

// thawAgent thaws an agent frozen by systemd or directly in its cgroup.
// When the watchdog cannot write the cgroup, the agent is killed instead:
// Restart=always starts it in a fresh, thawed cgroup.
func thawAgent(st agentRun) string {
	cg := ""
	if st.cgroup != "" {
		cg = "/sys/fs/cgroup" + st.cgroup
	}
	cgFrozen := func() bool { return cg != "" && cgroupFrozen(readFile(cg+"/cgroup.events")) }
	if !st.frozen && !cgFrozen() {
		return ""
	}
	if st.frozen {
		_, _ = sh("systemctl", "thaw", agentUnit)
	}
	if !cgFrozen() {
		return agentUnit + " was frozen, thawed"
	}
	if os.WriteFile(cg+"/cgroup.freeze", []byte("0"), 0o600) == nil {
		return agentUnit + " was frozen through its cgroup, thawed"
	}
	if _, err := sh("systemctl", "kill", "--signal=SIGKILL", agentUnit); err == nil {
		return agentUnit + " was frozen, killed for a restart"
	}
	return agentUnit + " is frozen, thawing failed"
}

// guardWatchdog is the agent's half: it keeps the watchdog timer and service
// in place and checks what the watchdog cannot check while it is disabled.
func (a *Agent) guardWatchdog() {
	a.keepEnrollmentMark() // before checkUninstallGrant reads it
	fixed := ensureUnit(watchdogTimer, true)
	if systemd() {
		fixed = append(fixed, unmaskUnit(watchdogService)...) // static: never enabled, only unmasked
		fixed = append(fixed, removeHookOverride()...)
		fixed = append(fixed, integrityChanges()...)
		fixed = append(fixed, watchdogHealth()...)
	} else if runit() {
		fixed = append(fixed, integrityChanges()...)
		fixed = append(fixed, runitSupervision()...)
		fixed = append(fixed, runitCgroup(os.Getpid())...)
	}
	for _, msg := range fixed {
		a.tamperEvent("agent: " + msg)
	}
	a.checkUninstallGrant()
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
// which reports the removal itself. It only skips that second report: any
// root shell can set it, so the console release is checked all the same.
const packageReleaseEnv = "LIMDM_PACKAGE_RELEASE"

// ReleaseCommand is the "release" command. It strips access and software
// controls from a managed device and ends an IT lock, so it needs the
// console's release like a package removal, and a run by hand is reported.
// A retired device needs no release: it can no longer receive one.
func ReleaseCommand() error {
	if enrolledDevice() && !retiredRelease() {
		if !uninstallAllowed(time.Now()) {
			_ = TamperReport("release attempted without release from the console")
			return errors.New("refused: ask IT to allow the uninstall for this device in the console")
		}
		if os.Getenv(packageReleaseEnv) == "" {
			_ = TamperReport("release run by hand with release from the console")
		}
	}
	return Release()
}
