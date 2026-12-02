package agent

import (
	"errors"
	"os"
	"reflect"
	"syscall"
	"testing"
	"time"
)

// Limits written into the agent's cgroup are put back to the unit's values;
// values systemd set (page rounded memory included) are left alone.
func TestRestoreCgroupLimits(t *testing.T) {
	const show = "ControlGroup=/system.slice/limdm-agent.service\nCPUQuotaPerSecUSec=infinity\nTasksMax=4096\nMemoryMax=infinity\nMemoryHigh=2147483650\nCPUWeight=20\nMemorySwapMax=infinity\n"
	const cg = "/cg"
	for _, c := range []struct {
		name    string
		files   map[string]string
		failing bool
		want    map[string]string
		reports int
	}{
		{"as the unit says", map[string]string{"cpu.max": "max 100000", "pids.max": "4096", "memory.max": "max", "memory.high": "2147483648"}, false, nil, 0},
		{"cgroup v1, no files", map[string]string{}, false, nil, 0},
		{"throttled", map[string]string{"cpu.max": "1000 1000000", "pids.max": "5", "memory.max": "max", "memory.high": "2147483648"}, false,
			map[string]string{"/cg/cpu.max": "max", "/cg/pids.max": "4096"}, 2},
		{"memory squeezed", map[string]string{"memory.max": "1048576"}, false, map[string]string{"/cg/memory.max": "max"}, 1},
		{"idle, starved, no swap", map[string]string{"cpu.idle": "1", "cpu.weight": "1", "memory.swap.max": "0"}, false,
			map[string]string{"/cg/cpu.idle": "0", "/cg/cpu.weight": "20", "/cg/memory.swap.max": "max"}, 3},
		{"weight as the unit says", map[string]string{"cpu.idle": "0", "cpu.weight": "20", "memory.swap.max": "max"}, false, nil, 0},
		{"write refused", map[string]string{"pids.max": "5", "memory.max": "1"}, true, map[string]string{}, 1},
	} {
		written := map[string]string{}
		read := func(p string) string { return c.files[p[len(cg)+1:]] }
		write := func(p, v string) error {
			if c.failing {
				return errors.New("denied")
			}
			written[p] = v
			return nil
		}
		got := restoreCgroupLimits(show, cg, read, write)
		if len(got) != c.reports {
			t.Errorf("%s: reports %q", c.name, got)
		}
		if c.want == nil {
			c.want = map[string]string{}
		}
		if !reflect.DeepEqual(written, c.want) {
			t.Errorf("%s: wrote %v, want %v", c.name, written, c.want)
		}
	}
}

// Changed or missing packaged files count, configuration files do not.
func TestVerifyIssues(t *testing.T) {
	out := "??5??????   /usr/bin/limdm-agent\nmissing     /usr/bin/limdm\n??5?????? c /etc/limdm/x.conf\nS.5....T.    /usr/lib/limdm/limdm-watchdog.sh\n.M.......    /usr/bin/limdm-desktop\n" +
		".....U...    /usr/lib/limdm/limdm-desktop-ui\n......G..    /var/lib/limdm\n.M....... c /etc/xdg/autostart/limdm-desktop.desktop\n.......T.    /usr/bin/limdm-tray\n........P    /usr/bin/limdm\n\n"
	want := []string{"/usr/bin/limdm-agent differs from the packaged file", "/usr/bin/limdm differs from the packaged file",
		"/usr/lib/limdm/limdm-watchdog.sh differs from the packaged file", "/usr/bin/limdm-desktop has another mode or owner than packaged",
		"/usr/lib/limdm/limdm-desktop-ui has another mode or owner than packaged", "/var/lib/limdm has another mode or owner than packaged",
		"/usr/bin/limdm has other capabilities than packaged"}
	if got := verifyIssues(out); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

type fakeDirInfo struct {
	mode os.FileMode
	uid  uint32
}

func (f fakeDirInfo) Name() string       { return "d" }
func (f fakeDirInfo) Size() int64        { return 0 }
func (f fakeDirInfo) Mode() os.FileMode  { return f.mode }
func (f fakeDirInfo) ModTime() time.Time { return time.Time{} }
func (f fakeDirInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeDirInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }

// The agent's directories stay root's and closed; a missing one is not
// reported here.
func TestDirModeIssues(t *testing.T) {
	infos := map[string]fakeDirInfo{
		"/ok": {os.ModeDir | 0o700, 0}, "/run": {os.ModeDir | 0o755, 0}, "/open": {os.ModeDir | 0o777, 0},
		"/user": {os.ModeDir | 0o700, 1000}, "/link": {os.ModeSymlink | 0o777, 0},
	}
	lstat := func(p string) (os.FileInfo, error) {
		if f, ok := infos[p]; ok {
			return f, nil
		}
		return nil, os.ErrNotExist
	}
	dirs := []guardedDir{{"/ok", 0o700}, {"/run", 0o755}, {"/open", 0o755}, {"/user", 0o700}, {"/link", 0o700}, {"/gone", 0o700}}
	want := []string{"/open has mode 0777, at most 0755 expected", "/user is not owned by root", "/link is not a directory"}
	if got := dirModeIssues(dirs, lstat); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

// A child cgroup below the agent's unit (frozen or limited by hand) is found,
// deepest first; the main process's cgroup comes from /proc/PID/cgroup.
func TestSubCgroups(t *testing.T) {
	cg := t.TempDir()
	if got := subCgroups(cg); len(got) != 0 {
		t.Errorf("empty: %q", got)
	}
	if err := os.MkdirAll(cg+"/a/b", 0o755); err != nil {
		t.Fatal(err)
	}
	if got, want := subCgroups(cg), []string{cg + "/a/b", cg + "/a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := procCgroup("0::/system.slice/limdm-agent.service/aud4\n"); got != "/system.slice/limdm-agent.service/aud4" {
		t.Errorf("procCgroup: %q", got)
	}
	if got := strayAgent(0, "/u", "/u", nil, nil); got != nil {
		t.Errorf("in place: %q", got)
	}
}
