package agent

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/packaging"
)

// Tamper checks that only runit (Void Linux) needs: xbps records no modes
// or owners and keeps the package scripts in its database, runsv runs any
// hook placed in a service directory, and runit puts no service into a
// cgroup of its own.

// runitEntries are what the packaged service directories hold; down is
// handled by ensureRunit.
var runitEntries = map[string][]string{
	runitAgent:                           {"run", "finish", "log", "supervise", "control", "down"},
	filepath.Join(runitAgent, "log"):     {"run", "supervise"},
	filepath.Join(runitAgent, "control"): {"d", "x"},
	runitWatchdog:                        {"run", "log", "supervise", "down"},
	filepath.Join(runitWatchdog, "log"):  {"run", "supervise"},
}

// runitExtras lists what was added to the packaged service directories:
// runsv runs control/<c> before acting on c (an "exit 0" control/k makes
// the watchdog's kill a no op), finish after every stop and check for
// "sv check". remove deletes what runsv runs (a symlink itself, never its
// target); other files are only reported, so a package manager's file in
// the middle of an update stays.
func runitExtras(dir string, remove bool) (removed, left []string) {
	for _, sub := range slices.Sorted(maps.Keys(runitEntries)) {
		d := filepath.Join(dir, sub)
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() {
			continue // a replaced control directory is an extra of its parent
		}
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if slices.Contains(runitEntries[sub], e.Name()) && (e.Name() != "control" || e.IsDir()) {
				continue
			}
			p := filepath.Join(d, e.Name())
			runs := filepath.Base(sub) == "control" || slices.Contains([]string{"control", "finish", "check"}, e.Name())
			if remove && runs && os.RemoveAll(p) == nil {
				removed = append(removed, p+" is not part of the package (runsv runs it), removed")
			} else {
				left = append(left, p+" is not part of the package")
			}
		}
	}
	return removed, left
}

// runitBinaries are the packaged programs root runs.
var runitBinaries = []string{"/usr/bin/limdm-agent", "/usr/bin/limdm", "/usr/bin/limdm-desktop"}

// runitPkgDirs are the packaged directories on runit and their widest mode.
func runitPkgDirs() []guardedDir {
	return []guardedDir{
		{filepath.Join(svDir, runitAgent), 0o755},
		{filepath.Join(svDir, runitAgent, "log"), 0o755},
		{filepath.Join(svDir, runitAgent, "control"), 0o755},
		{filepath.Join(svDir, runitWatchdog), 0o755},
		{filepath.Join(svDir, runitWatchdog, "log"), 0o755},
		{"/usr/lib/limdm", 0o755},
	}
}

// runitModeIssues checks modes and owners of the packaged files and
// directories, which xbps-pkgdb does not: a world writable script that
// root runs, or a binary owned by a user, is a way to root.
func runitModeIssues(files []string) []string {
	more, _ := filepath.Glob("/usr/lib/limdm/*")
	files = append(append(slices.Clone(files), runitBinaries...), more...)
	slices.Sort(files)
	return append(dirModeIssues(runitPkgDirs(), os.Lstat), fileModeIssues(slices.Compact(files), os.Lstat)...)
}

// fileModeIssues reports files that are no regular file (a symlink to a
// file someone else writes), not owned by root, writable by group or
// others, or setuid or setgid. Missing files are left to the content check.
func fileModeIssues(files []string, lstat func(string) (os.FileInfo, error)) []string {
	var out []string
	for _, f := range files {
		fi, err := lstat(f)
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !fi.Mode().IsRegular():
			out = append(out, f+" is not a regular file")
		case ok && (st.Uid != 0 || st.Gid != 0):
			out = append(out, f+" is not owned by root")
		case fi.Mode().Perm()&0o022 != 0 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0:
			m := uint32(fi.Mode().Perm())
			if fi.Mode()&os.ModeSetuid != 0 {
				m |= 0o4000
			}
			if fi.Mode()&os.ModeSetgid != 0 {
				m |= 0o2000
			}
			out = append(out, fmt.Sprintf("%s has mode %04o, at most 0755 expected", f, m))
		}
	}
	return out
}

// xbpsScripts are the package scripts as scripts/build-xbps.sh assembles
// them: the Void head and the shared script without its first line.
func xbpsScripts() map[string]string {
	tail := func(s string) string { _, rest, _ := strings.Cut(s, "\n"); return rest }
	return map[string]string{
		"install-script": packaging.VoidInstall + tail(packaging.PostInstallScript),
		"remove-script":  packaging.VoidRemove + tail(packaging.PreRemoveScript),
	}
}

// xbpsScriptIssues compares the INSTALL and REMOVE scripts that xbps keeps
// in its package database (not as files) with the packaged ones: the
// REMOVE script is the removal gate, replaced by "exit 0" it lets the
// agent go without a release and without a report. query prints a
// property of the installed package.
func xbpsScriptIssues(query func(prop string) (string, error)) []string {
	var issues []string
	want := xbpsScripts()
	for _, prop := range sortedKeys(want) {
		got, err := query(prop)
		if err == nil && got != want[prop] {
			issues = append(issues, "the "+prop+" of limdm-agent in the xbps package database differs from the packaged one")
		}
	}
	return issues
}

func xbpsQueryProp(prop string) (string, error) {
	return run(30*time.Second, "xbps-query", "-p", prop, "limdm-agent")
}

// runitCgroupGuard moves an agent that left its expected cgroup back: the
// agent's own /limdm-agent group (runitCgroup) when it exists, else init's,
// where runit starts every service. Any other cgroup was made by hand to
// freeze or limit the agent (cpu.max, memory.max, pids.max), which the
// heartbeat does not show. Moving it back thaws it; when that fails it is
// killed and runsv starts it again.
func runitCgroupGuard(pid int, read func(string) string, write func(p, v string) error, kill func(int) error) string {
	want := procCgroup(read("/proc/1/cgroup"))
	if read(filepath.Join(cgroupRoot, runitCgroupName, "cgroup.procs")) != "" || exists(filepath.Join(cgroupRoot, runitCgroupName)) {
		want = "/" + runitCgroupName
	}
	got := procCgroup(read("/proc/" + strconv.Itoa(pid) + "/cgroup"))
	if pid <= 0 || want == "" || got == "" || got == want {
		return ""
	}
	if write(filepath.Join(cgroupRoot, want, "cgroup.procs"), strconv.Itoa(pid)) == nil {
		return runitAgent + " ran in cgroup " + got + " (frozen or limited there), moved back"
	}
	if kill(pid) == nil {
		return runitAgent + " ran in cgroup " + got + " (frozen or limited there), killed for a restart"
	}
	return runitAgent + " runs in cgroup " + got + " (frozen or limited there), moving it back failed"
}

// heartbeatGap is the tamper text for an agent starting while the
// heartbeat of its last run in this boot (/run is a tmpfs) is older than
// heartbeatTimeout: it was stopped (both services with "sv down") or hung.
// The watchdog removes the heartbeat when it restarts the agent itself.
func heartbeatGap(age time.Duration, err error) string {
	if err != nil || age <= heartbeatTimeout {
		return ""
	}
	return fmt.Sprintf("%s started after %d min without a heartbeat (stopped or hung)", runitAgent, int(age.Minutes()))
}

// reportHeartbeatGap queues heartbeatGap at the agent's start; the next
// check in sends it.
func reportHeartbeatGap() {
	fi, err := os.Stat(heartbeatFile)
	var age time.Duration
	if err == nil {
		age = time.Since(fi.ModTime())
	}
	if msg := heartbeatGap(age, err); msg != "" {
		_ = appendTamper("agent: " + msg)
	}
}
