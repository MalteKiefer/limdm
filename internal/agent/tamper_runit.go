package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Tamper protection on runit (Void Linux). runsv restarts the agent after
// a kill; "sv down" or a removed link in /var/service stops it for good, so
// the limdm-watchdog service (a run script that sleeps 5 minutes and runs
// the watchdog) links and starts it again, and the agent does the same for
// the watchdog. runit has no service watchdog: the agent touches
// heartbeatFile while it works, and the watchdog kills an agent whose
// heartbeat went stale (hung, frozen through its cgroup) for runsv to
// restart it.

const (
	runitAgent    = "limdm-agent"
	runitWatchdog = "limdm-watchdog"
)

// heartbeatSuspect marks a stale heartbeat seen once: the agent is killed
// only when the next watchdog run still sees it, so a watchdog run right
// after a resume from suspend, before the agent's next tick, kills nothing.
var heartbeatSuspect = "/run/limdm/heartbeat-suspect"

// ensureRunit makes a runit service linked to its packaged directory,
// without a down file, and running; it reports what it fixed. Nothing
// happens once the console released the removal (or the device was never
// enrolled): the package scripts then stop and unlink the services.
func ensureRunit(unit string, start bool) []string {
	name := runitName(unit)
	dir := filepath.Join(svDir, name)
	if name == "" || !exists(dir) || RemovalCheck() != 1 {
		return nil // a missing run script is reported by integrityChanges
	}
	var fixed []string
	if os.Remove(filepath.Join(dir, "down")) == nil {
		fixed = append(fixed, name+" had a down file (not started at boot), removed")
	}
	if name == runitAgent && (!runitLinked(name) || start && !runitStatus(name).up) {
		_ = os.Remove(heartbeatFile) // reported here, not as a heartbeat gap at its start
	}
	if !runitLinked(name) {
		link := filepath.Join(runitDir, name)
		_ = os.Remove(link) // a link to another directory
		if os.Symlink(dir, link) == nil {
			// runsvdir starts it within 5 seconds
			return append(fixed, name+" was disabled, enabled again")
		}
	}
	if start && !runitStatus(name).up {
		if _, err := sh("sv", "up", name); err == nil {
			fixed = append(fixed, name+" was not running, started")
		}
	}
	return fixed
}

// runitRunnable is ensureRunnable on runit: it continues a stopped agent
// and kills one whose heartbeat went stale.
func runitRunnable() []string {
	fixed := append(runitSupervision(), runitCgroupThaw()...)
	st := runitStatus(runitAgent)
	if st.up && st.pid > 0 {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(st.pid) + "/stat")
		cg := runitCgroupGuard(st.pid, readFile, func(p, v string) error { return os.WriteFile(p, []byte(v), 0o600) }, killAgent)
		switch {
		case cg != "":
			_ = os.Remove(heartbeatSuspect) // judged again once it runs freely
			fixed = append(fixed, cg)
		case err == nil && procStopped(string(stat)):
			if syscall.Kill(st.pid, syscall.SIGCONT) == nil {
				fixed = append(fixed, runitAgent+" was stopped (SIGSTOP), continued")
			}
		default:
			fixed = append(fixed, runitHeartbeat(st)...)
		}
	}
	return append(fixed, integrityChanges()...)
}

// runitHeartbeat kills an agent whose heartbeat stayed stale over two
// watchdog runs.
func runitHeartbeat(st svState) []string {
	fi, err := os.Stat(heartbeatFile)
	var age time.Duration
	if err == nil {
		age = time.Since(fi.ModTime())
	}
	if !heartbeatStale(time.Duration(st.seconds)*time.Second, age, err != nil) {
		_ = os.Remove(heartbeatSuspect)
		return nil
	}
	if !exists(heartbeatSuspect) {
		_ = os.WriteFile(heartbeatSuspect, nil, 0o600)
		return nil
	}
	_ = os.Remove(heartbeatSuspect)
	what := "no heartbeat"
	if err == nil {
		what = fmt.Sprintf("no heartbeat for %d min", int(age.Minutes()))
	}
	_ = os.Remove(heartbeatFile) // reported here, not as a heartbeat gap at its start
	// the pid itself, not "sv kill": a control/k hook exiting 0 would make
	// runsv skip the signal
	if killAgent(st.pid) != nil || !restarted(st.pid, 10*time.Second) {
		return []string{runitAgent + " sent " + what + " (hung or frozen), killing it failed"}
	}
	return []string{runitAgent + " sent " + what + " (hung or frozen), killed for a restart"}
}

func killAgent(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }

// restarted waits until runsv runs the agent with another pid than old or
// old is gone.
func restarted(old int, wait time.Duration) bool {
	for deadline := time.Now().Add(wait); ; time.Sleep(500 * time.Millisecond) {
		if st := runitStatus(runitAgent); st.pid != old || !exists("/proc/"+strconv.Itoa(old)) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// heartbeatStale: the agent has run longer than heartbeatTimeout and its
// heartbeat is missing or older than that.
// ponytail: an agent binary without the heartbeat file would be killed
// every 10 minutes; no such binary runs on Void (older ones refuse the
// distribution).
func heartbeatStale(uptime, age time.Duration, missing bool) bool {
	return uptime > heartbeatTimeout && (missing || age > heartbeatTimeout)
}

// wakeAgent asks the running agent to check in now (SIGUSR1 to its main
// process).
func wakeAgent() error {
	if runit() {
		// the pid itself, not "sv 1": a control/1 hook could swallow it, and
		// runsv does not read commands while it runs the control/d hook
		st := runitStatus(runitAgent)
		if !st.up || st.pid <= 0 {
			return errors.New(runitAgent + " is not running")
		}
		return syscall.Kill(st.pid, syscall.SIGUSR1)
	}
	_, err := run(10*time.Second, "systemctl", "kill", "--kill-who=main", "--signal=SIGUSR1", agentUnit)
	return err
}
