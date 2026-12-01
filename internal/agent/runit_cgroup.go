package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Resource limits of the agent on runit (Void Linux), as MemoryHigh=2G and
// TasksMax=4096 of the systemd unit. runsv starts the agent in the root
// cgroup, so it moves itself, and with it everything it starts later
// (package transactions, scripts), into its own cgroup v2 group. chpst -m
// would limit the address space of every process and break the Go
// runtime. The cpu controller stays off: enabled at the root it would make
// every elogind session a weighted group; the run script's nice 10 stays.

var cgroupRoot = "/sys/fs/cgroup"

const runitCgroupName = "limdm-agent"

// runitCgroupLimits in the order they are checked.
var runitCgroupLimits = [][2]string{{"memory.high", "2147483648"}, {"pids.max", "4096"}}

// runitCgroupThaw thaws the agent's cgroup: the watchdog kills an agent
// frozen through it, and the agent restarted by runsv would move itself
// back into the frozen group.
func runitCgroupThaw() []string {
	f := filepath.Join(cgroupRoot, runitCgroupName, "cgroup.freeze")
	if strings.TrimSpace(readFile(f)) != "1" {
		return nil
	}
	if os.WriteFile(f, []byte("0"), 0o644) != nil { //nolint:gosec // a cgroup interface file
		return []string{runitCgroupName + " cgroup is frozen, thawing failed"}
	}
	return []string{runitCgroupName + " cgroup was frozen, thawed"}
}

// runitCgroup creates the agent's cgroup with its limits, moves the agent
// (pid) into it, and reports limits changed since it set them.
func runitCgroup(pid int) []string {
	avail := strings.Fields(readFile(filepath.Join(cgroupRoot, "cgroup.controllers")))
	if len(avail) == 0 {
		return nil // no cgroup v2 hierarchy
	}
	sub := filepath.Join(cgroupRoot, "cgroup.subtree_control")
	on := strings.Fields(readFile(sub))
	for _, c := range []string{"memory", "pids"} {
		if slices.Contains(avail, c) && !slices.Contains(on, c) {
			_ = os.WriteFile(sub, []byte("+"+c), 0o644) //nolint:gosec // a cgroup interface file
		}
	}
	dir := filepath.Join(cgroupRoot, runitCgroupName)
	_, err := os.Stat(dir)
	existed := err == nil
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) { //nolint:gosec // a cgroup, as systemd's
		return nil
	}
	fixed := runitCgroupThaw()
	for _, l := range runitCgroupLimits {
		f := filepath.Join(dir, l[0])
		if !exists(f) || strings.TrimSpace(readFile(f)) == l[1] {
			continue // the controller is not enabled, or the limit holds
		}
		if os.WriteFile(f, []byte(l[1]), 0o644) == nil && existed { //nolint:gosec // a cgroup interface file
			fixed = append(fixed, runitCgroupName+" cgroup "+l[0]+" was changed, reset")
		}
	}
	if !slices.Contains(strings.Fields(readFile(filepath.Join(dir, "cgroup.procs"))), strconv.Itoa(pid)) {
		_ = os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644) //nolint:gosec // a cgroup interface file
	}
	return fixed
}
