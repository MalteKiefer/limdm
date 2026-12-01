package agent

import "testing"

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

// A frozen or stopped agent looks active to systemd; overrides of its unit
// are reported, the drop in of the package removal is not.
func TestParseAgentRun(t *testing.T) {
	for _, c := range []struct {
		name, out string
		frozen    bool
		pid       int
		overrides int
	}{
		{"healthy", "FreezerState=running\nMainPID=5622\nFragmentPath=/usr/lib/systemd/system/limdm-agent.service\nDropInPaths=\n", false, 5622, 0},
		{"frozen", "FreezerState=frozen\nMainPID=12\nFragmentPath=/lib/systemd/system/limdm-agent.service\n", true, 12, 0},
		{"removal drop in", "FreezerState=running\nMainPID=1\nDropInPaths=/run/systemd/system/limdm-agent.service.d/release.conf\n", false, 1, 0},
		{"exec override", "DropInPaths=/etc/systemd/system/limdm-agent.service.d/override.conf /run/systemd/system/limdm-agent.service.d/release.conf\n", false, 0, 1},
		{"replaced unit", "FragmentPath=/etc/systemd/system/limdm-agent.service\n", false, 0, 1},
	} {
		st := parseAgentRun(c.out)
		if st.frozen != c.frozen || st.pid != c.pid || len(st.overrides) != c.overrides {
			t.Errorf("%s: got %+v", c.name, st)
		}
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
