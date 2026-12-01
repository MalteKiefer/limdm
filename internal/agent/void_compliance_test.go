package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Fixes of the round 6 Void Linux audit (compliance and system checks).

func TestSteadyUp(t *testing.T) {
	old := runitSettle
	runitSettle = time.Millisecond // a fresh run state is any below a second
	defer func() { runitSettle = old }()
	for _, c := range []struct {
		name    string
		samples []svState
		want    bool
	}{
		{"down", []svState{{}}, false},
		{"long up", []svState{{up: true, pid: 5, seconds: 900}}, true},
		{"fresh, still up", []svState{{up: true, pid: 5}, {up: true, pid: 5, seconds: 2}}, true},
		{"fresh, then down", []svState{{up: true, pid: 5}, {}}, false},
		{"fresh, restarted", []svState{{up: true, pid: 5}, {up: true, pid: 9}}, false},
	} {
		i := 0
		got := steadyUp(func() svState { s := c.samples[min(i, len(c.samples)-1)]; i++; return s })
		if got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestVoidKernelPkg(t *testing.T) {
	for out, want := range map[string]string{
		"linux6.18-6.18.66_1: /boot/vmlinuz-6.18.66_1 (regular file)\n":  "linux6.18",
		"linux5.4-5.4.300_1: /boot/vmlinuz-5.4.300_1 (regular file)\n":   "linux5.4",
		"linux-mainline-6.19.1_1: /boot/vmlinuz-6.19.1_1 (regular file)": "",
		"": "",
	} {
		if got := voidKernelPkg(out); got != want {
			t.Errorf("%q: %q, want %q", out, got, want)
		}
	}
}

func TestVoidAppArmorGap(t *testing.T) {
	for conf, gap := range map[string]bool{
		"APPARMOR=enforce\n":               false,
		"APPARMOR=\"complain\"\n":          false,
		"APPARMOR=disable\n":               true,
		"#APPARMOR=enforce\nWRITE_CACHE=1": true,
		"":                                 true,
	} {
		if got := voidAppArmorGap(conf) != ""; got != gap {
			t.Errorf("%q: gap %v", conf, got)
		}
	}
}

// On runit the journald source reads the socklog files, and /var/log/*.log
// keeps sudo.log since no journal ships those lines.
func TestSocklogSources(t *testing.T) {
	old := socklogHost
	defer func() { socklogHost = old }()
	files := func(runit bool) []string {
		socklogHost = func() bool { return runit }
		c := newLogCollector(t.TempDir())
		if err := c.configure(api.Logging{Enabled: true, Journald: true, Files: []string{"/var/log/nonexistent-limdm-test.log"}, MinPriority: "debug"}); err != nil {
			t.Fatal(err)
		}
		return c.logFiles()
	}
	if got := files(true); !slices.Contains(got, socklogFiles[0]) || !slices.Contains(got, socklogFiles[1]) {
		t.Errorf("runit: %v", got)
	}
	if got := files(false); slices.Contains(got, socklogFiles[0]) {
		t.Errorf("systemd: %v", got)
	}

	d := t.TempDir()
	cur := filepath.Join(d, "current")
	if got := rotatedName(cur); got != cur+".1" {
		t.Errorf("no rotation: %s", got)
	}
	for _, n := range []string{"@400000006925a1b2.s", "@400000006925c3d4.u", "config", "lock"} {
		os.WriteFile(filepath.Join(d, n), nil, 0o644)
	}
	if got := rotatedName(cur); got != filepath.Join(d, "@400000006925c3d4.u") {
		t.Errorf("svlogd: %s", got)
	}
	if got := rotatedName("/var/log/messages"); got != "/var/log/messages.1" {
		t.Errorf("plain: %s", got)
	}
}
