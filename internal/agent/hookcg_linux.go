package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// hookCgroup is the cgroup v2 group of one hook run without systemd
// (OpenRC, runit): a child of the agent's own group (its limits hold), so
// nothing the hook starts escapes the kill after its exit.
type hookCgroup struct {
	dir string
	fd  int
}

// newHookCgroup creates the group; nil without cgroup v2 or with systemd
// (there the hook runs in a transient unit, and systemd owns the agent's
// group).
func newHookCgroup() *hookCgroup {
	own := procCgroup(readFile("/proc/self/cgroup"))
	if own == "" || systemd() || !exists(filepath.Join(cgroupRoot, "cgroup.controllers")) {
		return nil
	}
	dir, err := os.MkdirTemp(filepath.Join(cgroupRoot, own), "limdm-hook-")
	if err != nil {
		return nil
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = os.Remove(dir)
		return nil
	}
	return &hookCgroup{dir: dir, fd: fd}
}

// attach starts the child in the group (clone3, Linux 5.7).
func (c *hookCgroup) attach(a *syscall.SysProcAttr) {
	if c != nil {
		a.UseCgroupFD, a.CgroupFD = true, c.fd
	}
}

// add moves pid into the group.
func (c *hookCgroup) add(pid int) {
	if c != nil {
		_ = os.WriteFile(filepath.Join(c.dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644) //nolint:gosec // a cgroup interface file
	}
}

func (c *hookCgroup) procs() []string {
	return strings.Fields(readFile(filepath.Join(c.dir, "cgroup.procs")))
}

// kill kills every process in the group: cgroup.kill (Linux 5.14), else
// each listed process.
func (c *hookCgroup) kill() {
	if c == nil {
		return
	}
	if os.WriteFile(filepath.Join(c.dir, "cgroup.kill"), []byte("1"), 0o644) == nil { //nolint:gosec // a cgroup interface file
		return
	}
	for _, p := range c.procs() {
		if pid, err := strconv.Atoi(p); err == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// end kills what the hook left in the group and removes it. left: there
// were processes; err: some survived the kill.
func (c *hookCgroup) end() (left bool, err error) {
	if c == nil {
		return false, nil
	}
	defer syscall.Close(c.fd) //nolint:errcheck // read only
	if left = len(c.procs()) > 0; left {
		c.kill()
		for i := 0; i < 100 && len(c.procs()) > 0; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if n := len(c.procs()); n > 0 {
		return left, errors.New("processes the script started survived the kill (" + strconv.Itoa(n) + " left in " + c.dir + ")")
	}
	_ = os.Remove(c.dir)
	return left, nil
}
