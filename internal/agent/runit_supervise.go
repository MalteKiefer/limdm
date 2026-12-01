package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Liveness of the runit supervision chain (Void Linux). runit has no
// service watchdog: "sv status" reads runsv's status file, so a stopped
// (SIGSTOP) runsv, watchdog script or its sleep still reads as running,
// and an agent killed under a stopped runsv is never started again. The
// agent and the watchdog each run runitSupervision: a stopped runsv of
// either service is continued, and a watchdog run in its run state far
// longer than its pause plus its timeout is killed for runsv to start it
// again.

// watchdogStuck: a watchdog run pauses 5 minutes, and timeout ends its
// script after 10 more (packaging/runit/limdm-watchdog/run).
const watchdogStuck = 20 * time.Minute

var procDir = "/proc"

// procInfo reads the parent PID and the stopped state of a process.
func procInfo(pid int) (ppid int, stopped, ok bool) {
	stat := readFile(filepath.Join(procDir, strconv.Itoa(pid), "stat"))
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, false, false
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 {
		return 0, false, false
	}
	ppid, _ = strconv.Atoi(f[1])
	return ppid, procStopped(stat), true
}

// runsvPids finds the runsv processes of the services named, and the
// children of the PIDs in kids, in one pass over procDir.
func runsvPids(names []string, kids map[int]bool) (runsv map[string]int, children []int) {
	runsv = map[string]int{}
	ents, _ := os.ReadDir(procDir)
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		cmd := readFile(filepath.Join(procDir, e.Name(), "cmdline"))
		for _, n := range names {
			if cmd == "runsv\x00"+n+"\x00" {
				runsv[n] = pid
			}
		}
		if len(kids) > 0 {
			if ppid, _, ok := procInfo(pid); ok && kids[ppid] {
				children = append(children, pid)
			}
		}
	}
	return runsv, children
}

// runitSupervision continues a stopped runsv of the agent or the watchdog
// and kills a stuck watchdog run; it reports what it fixed.
func runitSupervision() []string {
	var fixed []string
	runsv, _ := runsvPids([]string{runitAgent, runitWatchdog}, nil)
	continued := false
	for _, name := range []string{runitAgent, runitWatchdog} {
		pid := runsv[name]
		if _, stopped, ok := procInfo(pid); pid > 0 && ok && stopped && syscall.Kill(pid, syscall.SIGCONT) == nil {
			fixed = append(fixed, "runsv "+name+" was stopped (SIGSTOP), continued")
			continued = true
		}
	}
	if continued {
		return fixed // its status file was stale, judged at the next run
	}
	st := runitStatus(runitWatchdog)
	if !watchdogRunStuck(st, runsv[runitWatchdog]) {
		return fixed
	}
	// the run script and its sleep or timeout: a stopped child keeps the
	// script waiting, a stopped script keeps runsv waiting
	_, kids := runsvPids(nil, map[int]bool{st.pid: true})
	for _, pid := range append(kids, st.pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return append(fixed, fmt.Sprintf("%s stayed in one run for %d min (stopped or hung), killed for a restart", runitWatchdog, st.seconds/60))
}

// watchdogRunStuck: the watchdog has been in its run state longer than
// watchdogStuck, and its PID is still the child of its runsv (not a PID
// reused since).
func watchdogRunStuck(st svState, runsvPid int) bool {
	if !st.up || st.pid <= 1 || runsvPid <= 1 || time.Duration(st.seconds)*time.Second <= watchdogStuck {
		return false
	}
	ppid, _, ok := procInfo(st.pid)
	return ok && ppid == runsvPid
}
