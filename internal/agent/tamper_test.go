package agent

import (
	"strings"
	"testing"
	"time"
)

func TestTamperPending(t *testing.T) {
	const msg = "package removed with release from the console"
	queued := []byte("2026-11-29T10:00:00Z " + msg + "\n")
	saved := []byte(`{"events":["2026-11-29T10:00:01Z tamper: ` + msg + `"]}`)
	sent := []byte(`{"events":["2026-11-29T10:00:01Z declarations updated"]}`)
	for _, c := range []struct {
		name       string
		log, state []byte
		want       bool
	}{
		{"still in tamper.log", queued, sent, true},
		{"collected, not yet sent", nil, saved, true},
		{"sent", nil, sent, false},
		{"other message in log", []byte("2026-11-29T10:00:00Z something else\n"), nil, false},
	} {
		if got := tamperPending(c.log, c.state, msg); got != c.want {
			t.Errorf("%s: pending %v, want %v", c.name, got, c.want)
		}
	}
}

// A frozen or stopped agent looks active to systemd, also when a parent
// slice is frozen.
func TestParseAgentRun(t *testing.T) {
	for _, c := range []struct {
		name, out string
		frozen    bool
		pid       int
		cgroup    string
	}{
		{"healthy", "FreezerState=running\nMainPID=5622\nControlGroup=/system.slice/limdm-agent.service\n", false, 5622, "/system.slice/limdm-agent.service"},
		{"frozen", "FreezerState=frozen\nMainPID=12\n", true, 12, ""},
		{"frozen by parent", "FreezerState=frozen-by-parent\n", true, 0, ""},
		{"freezing", "FreezerState=freezing\n", true, 0, ""},
		{"thawing", "FreezerState=thawing\n", false, 0, ""},
		{"bad cgroup", "ControlGroup=/system.slice/../../x\n", false, 0, ""},
	} {
		st := parseAgentRun(c.out)
		if st.frozen != c.frozen || st.pid != c.pid || st.cgroup != c.cgroup {
			t.Errorf("%s: got %+v", c.name, st)
		}
	}
}

// A freeze written to cgroup.freeze shows only in cgroup.events.
func TestCgroupFrozen(t *testing.T) {
	if !cgroupFrozen("populated 1\nfrozen 1\n") || cgroupFrozen("populated 1\nfrozen 0\n") || cgroupFrozen("") {
		t.Error("cgroupFrozen")
	}
}

// A runtime mask needs unmask --runtime: a plain unmask exits 0 and leaves it.
func TestUnmaskArgs(t *testing.T) {
	for state, want := range map[string]string{"masked": "unmask", "masked-runtime": "unmask --runtime", "enabled": "", "static": "", "": ""} {
		if got := strings.Join(unmaskArgs(state), " "); got != want {
			t.Errorf("%q: %q, want %q", state, got, want)
		}
	}
}

// Overrides of the packaged units are reported; the package removal's
// release and the agent's proxy drop in only with their exact content.
func TestOverridesOf(t *testing.T) {
	const pkg = "/usr/lib/systemd/system/limdm-agent.service"
	release := "/run/systemd/system/limdm-agent.service.d/release.conf"
	files := map[string]string{
		pkg: "packaged",
		"/lib/systemd/system/limdm-agent.service": "edited",
		release:   releaseDropIn,
		proxyUnit: managedHeader + "[Service]\nEnvironment=HTTPS_PROXY=http://p:3128\nEnvironment=https_proxy=http://p:3128\n",
		"/run/systemd/system/limdm-watchdog.timer.d/release.conf": "[Timer]\nOnUnitInactiveSec=10y\n",
	}
	read := func(p string) string { return files[p] }
	for _, c := range []struct {
		name, unit, frag string
		dropins          []string
		want             int
	}{
		{"packaged", agentUnit, pkg, nil, 0},
		{"not loaded", agentUnit, "", nil, 0},
		{"edited in place", agentUnit, "/lib/systemd/system/limdm-agent.service", nil, 1},
		{"replaced", agentUnit, "/etc/systemd/system/limdm-agent.service", nil, 1},
		{"release and proxy", agentUnit, pkg, []string{release, proxyUnit}, 0},
		{"exec override", agentUnit, pkg, []string{"/etc/systemd/system/limdm-agent.service.d/override.conf", release}, 1},
		{"proxy drop in elsewhere", watchdogService, "", []string{proxyUnit}, 1},
		{"release with other content", watchdogTimer, "", []string{"/run/systemd/system/limdm-watchdog.timer.d/release.conf"}, 1},
	} {
		if got := overridesOf(c.unit, "packaged", c.frag, c.dropins, true, read); len(got) != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	// without a release from the console the packaged release drop in is
	// only a way to lift the stop protection
	if got := overridesOf(agentUnit, "packaged", pkg, []string{release, proxyUnit}, false, read); len(got) != 1 {
		t.Errorf("release.conf without release: %q", got)
	}
	files[release] = "[Service]\nExecStart=\nExecStart=/usr/bin/sleep infinity\n"
	if got := overridesOf(agentUnit, "packaged", pkg, []string{release}, true, read); len(got) != 1 {
		t.Errorf("release.conf with ExecStart: %q", got)
	}
}

func TestOwnProxyDropIn(t *testing.T) {
	for content, want := range map[string]bool{
		managedHeader + "[Service]\nEnvironment=http_proxy=http://p:3128\nEnvironment=NO_PROXY=localhost\n": true,
		managedHeader + "[Service]\nEnvironment=http_proxy=http://p\nExecStart=\n":                          false,
		managedHeader + "[Service]\nEnvironment=LD_PRELOAD=/tmp/x.so\n":                                     false,
		"[Service]\nEnvironment=http_proxy=http://p\n":                                                      false,
	} {
		if ownProxyDropIn(content) != want {
			t.Errorf("%q: want %v", content, want)
		}
	}
}

// The heartbeat stops for a cycle that runs far too long.
func TestCycleHealthy(t *testing.T) {
	fresh, stuck := time.Now(), time.Now().Add(-hungCycle-time.Minute)
	if !cycleHealthy(nil) || !cycleHealthy(&fresh) || cycleHealthy(&stuck) {
		t.Error("cycleHealthy")
	}
}

func TestProcStopped(t *testing.T) {
	for _, c := range []struct {
		stat string
		want bool
	}{
		{"5622 (limdm-agent) S 1 5622", false},
		{"5622 (limdm-agent) T 1 5622", true},
		{"5622 (limdm-agent) t 1 5622", true},
		{"5622 (a) T (b) R 1 5622", false}, // the name may contain ") T"
		{"garbage", false},
		{"5622 (limdm-agent)", false},
	} {
		if got := procStopped(c.stat); got != c.want {
			t.Errorf("%q: stopped %v, want %v", c.stat, got, c.want)
		}
	}
}
