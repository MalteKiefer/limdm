package agent

import (
	"strconv"
	"strings"
)

// Resource limits written straight into the agent's cgroup (cpu.max at
// 0.1 %, pids.max of 5) halt every check and command while the unit looks
// active and unfrozen, and leave no drop in to report. The watchdog compares
// them with what systemd says the unit sets and writes those values back.

const cgroupLimitProps = "CPUQuotaPerSecUSec,TasksMax,MemoryMax,MemoryHigh"

// cgroupLimits maps a cgroup file to the unit property that sets it.
var cgroupLimits = []struct{ file, prop string }{
	{"cpu.max", "CPUQuotaPerSecUSec"},
	{"pids.max", "TasksMax"},
	{"memory.max", "MemoryMax"},
	{"memory.high", "MemoryHigh"},
}

// cgroupValue is the cgroup file value for a unit property value: "max"
// for infinity, the number otherwise. A CPU quota other than infinity is
// left alone (a drop in that sets it is reported as an override).
func cgroupValue(file, prop string) (string, bool) {
	switch {
	case prop == "infinity":
		return "max", true
	case file == "cpu.max":
		return "", false
	}
	if _, err := strconv.ParseUint(prop, 10, 64); err != nil {
		return "", false
	}
	return prop, true
}

// sameLimit compares a cgroup value with the unit's; the kernel rounds
// memory limits down to whole pages (up to 64 KiB).
func sameLimit(file, cur, want string) bool {
	c, cerr := strconv.ParseUint(cur, 10, 64)
	w, werr := strconv.ParseUint(want, 10, 64)
	if cerr != nil || werr != nil || !strings.HasPrefix(file, "memory.") {
		return cur == want
	}
	return c <= w && w-c < 64<<10
}

// restoreCgroupLimits checks the limit files in cg against the unit's
// values in show (systemctl show output). A limit it cannot write back
// kills the agent: Restart=always starts it in a fresh cgroup.
func restoreCgroupLimits(show, cg string, read func(string) string, write func(path, value string) error) []string {
	props := map[string]string{}
	for _, l := range strings.Split(show, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			props[k] = v
		}
	}
	var out []string
	for _, l := range cgroupLimits {
		want, ok := cgroupValue(l.file, props[l.prop])
		cur := strings.Fields(read(cg + "/" + l.file)) // cpu.max: "<quota> <period>"
		if !ok || len(cur) == 0 || sameLimit(l.file, cur[0], want) {
			continue
		}
		if write(cg+"/"+l.file, want) == nil {
			out = append(out, agentUnit+" was limited through its cgroup ("+l.file+" "+cur[0]+"), restored to "+want)
			continue
		}
		if _, err := sh("systemctl", "kill", "--signal=SIGKILL", agentUnit); err == nil {
			out = append(out, agentUnit+" was limited through its cgroup ("+l.file+" "+cur[0]+"), killed for a restart")
		} else {
			out = append(out, agentUnit+" is limited through its cgroup ("+l.file+" "+cur[0]+"), restoring failed")
		}
		break
	}
	return out
}
