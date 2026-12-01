package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func fakeProc(t *testing.T, procs map[int]string) {
	t.Helper()
	old := procDir
	t.Cleanup(func() { procDir = old })
	procDir = t.TempDir()
	for pid, stat := range procs {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644)
	}
}

// A watchdog run far beyond its pause and timeout, still the child of its
// runsv, is stuck; a short run, a reused PID or a missing runsv is not.
func TestWatchdogRunStuck(t *testing.T) {
	fakeProc(t, map[int]string{
		7596: "7596 (sh) S 28734 28734 28734 0 -1",
		7597: "7597 (sleep) T 7596 28734 28734 0 -1",
		9000: "9000 (a (b) c) S 1 9000 9000 0 -1",
	})
	if ppid, stopped, ok := procInfo(7597); !ok || !stopped || ppid != 7596 {
		t.Fatalf("procInfo: %d %v %v", ppid, stopped, ok)
	}
	if ppid, stopped, ok := procInfo(9000); !ok || stopped || ppid != 1 {
		t.Fatalf("procInfo odd name: %d %v %v", ppid, stopped, ok)
	}
	if _, _, ok := procInfo(4); ok {
		t.Fatal("missing process read")
	}
	for _, c := range []struct {
		st    svState
		runsv int
		want  bool
	}{
		{svState{up: true, pid: 7596, seconds: 1500}, 28734, true},
		{svState{up: true, pid: 7596, seconds: 400}, 28734, false},
		{svState{up: true, pid: 9000, seconds: 1500}, 28734, false}, // reused PID
		{svState{up: true, pid: 7596, seconds: 1500}, 0, false},
		{svState{pid: 7596, seconds: 1500}, 28734, false},
	} {
		if got := watchdogRunStuck(c.st, c.runsv); got != c.want {
			t.Errorf("%+v %d: %v", c.st, c.runsv, got)
		}
	}
	_, kids := runsvPids(nil, map[int]bool{7596: true})
	if len(kids) != 1 || kids[0] != 7597 {
		t.Fatalf("children: %v", kids)
	}
}

// The agent's cgroup gets the systemd unit's limits, a changed limit is
// reset and reported, and a frozen group is thawed.
func TestRunitCgroup(t *testing.T) {
	old := cgroupRoot
	t.Cleanup(func() { cgroupRoot = old })
	cgroupRoot = t.TempDir()
	if got := runitCgroup(42); got != nil || exists(filepath.Join(cgroupRoot, runitCgroupName)) {
		t.Fatalf("no cgroup v2: %v", got)
	}
	_ = os.WriteFile(filepath.Join(cgroupRoot, "cgroup.controllers"), []byte("cpuset cpu io memory pids\n"), 0o644)
	dir := filepath.Join(cgroupRoot, runitCgroupName)
	_ = os.Mkdir(dir, 0o755)
	for _, f := range []string{"memory.high", "pids.max", "cgroup.freeze", "cgroup.procs"} {
		_ = os.WriteFile(filepath.Join(dir, f), nil, 0o644)
	}
	_ = runitCgroup(42)
	if readFile(filepath.Join(dir, "memory.high")) != "2147483648" || readFile(filepath.Join(dir, "pids.max")) != "4096" ||
		readFile(filepath.Join(dir, "cgroup.procs")) != "42" {
		t.Fatal("limits or move missing")
	}
	_ = os.WriteFile(filepath.Join(dir, "pids.max"), []byte("max\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte("1\n"), 0o644)
	got := runitCgroup(42)
	if len(got) != 2 || !strings.Contains(got[0], "frozen, thawed") || !strings.Contains(got[1], "pids.max was changed") {
		t.Fatalf("fixed: %q", got)
	}
	if got := runitCgroup(42); got != nil {
		t.Fatalf("again: %q", got)
	}
}

// Release removes LiMDM's table, its file and the runit boot service.
func TestReleaseNftables(t *testing.T) {
	_, calls := stubTools(t, "nft", "sv")
	runitDirs(t)
	oldFile := nftFile
	t.Cleanup(func() { nftFile = oldFile })
	nftFile = filepath.Join(t.TempDir(), "limdm.nft")
	if err := ensureNftRunit("/usr/bin/nft"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFile(filepath.Join(svDir, "limdm-firewall", "log", "run")), "svlogd -tt /var/log/limdm-firewall") {
		t.Fatal("no log service")
	}
	_ = os.WriteFile(nftFile, []byte("table inet limdm {}\n"), 0o600)
	if err := releaseNftables(); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(calls(), "\n")
	if !strings.Contains(got, "nft delete table inet limdm") || !strings.Contains(got, "sv down limdm-firewall") {
		t.Fatalf("calls: %s", got)
	}
	if exists(nftFile) || exists(filepath.Join(svDir, "limdm-firewall")) || runitLinked("limdm-firewall") {
		t.Fatal("left behind")
	}
}
