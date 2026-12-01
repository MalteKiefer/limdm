package agent

import (
	"errors"
	"reflect"
	"testing"
)

// Limits written into the agent's cgroup are put back to the unit's values;
// values systemd set (page rounded memory included) are left alone.
func TestRestoreCgroupLimits(t *testing.T) {
	const show = "ControlGroup=/system.slice/limdm-agent.service\nCPUQuotaPerSecUSec=infinity\nTasksMax=4096\nMemoryMax=infinity\nMemoryHigh=2147483650\n"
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
	out := "??5??????   /usr/bin/limdm-agent\nmissing     /usr/bin/limdm\n??5?????? c /etc/limdm/x.conf\nS.5....T.    /usr/lib/limdm/limdm-watchdog.sh\n.M.......    /usr/bin/limdm-desktop\n\n"
	want := []string{"/usr/bin/limdm-agent differs from the packaged file", "/usr/bin/limdm differs from the packaged file",
		"/usr/lib/limdm/limdm-watchdog.sh differs from the packaged file"}
	if got := verifyIssues(out); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
