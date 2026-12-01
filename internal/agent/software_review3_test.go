package agent

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// release (retire, package removal) hands the updates back to the
// distribution: no unattended-upgrades override, no snapd hold or timer.
func TestReleaseRestoresDistroUpdates(t *testing.T) {
	f := filepath.Join(t.TempDir(), "99-limdm-no-auto-upgrade")
	old := aptNoAutoUpgrade
	aptNoAutoUpgrade = f
	t.Cleanup(func() { aptNoAutoUpgrade = old })
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian"}}
	if err := a.applyDistroAutoUpgrade(api.Updates{Mode: "security"}); err != nil || !exists(f) {
		t.Fatal("override not written", err)
	}
	if err := a.applyDistroAutoUpgrade(api.Updates{}); err != nil || exists(f) {
		t.Fatal("override stays", err)
	}
	for prev, want := range map[string]string{"hold": "snap refresh --unhold", "timer=02:00-05:00": "snap unset system refresh.timer"} {
		calls := fwStubs(t, "", "snap")
		a.state.SnapRefresh = prev
		if err := a.applySnapRefresh(api.Updates{}); err != nil || a.state.SnapRefresh != "" || !strings.Contains(calls(), want) {
			t.Errorf("%s: %v %q %q", prev, err, a.state.SnapRefresh, calls())
		}
	}
}

// A hold or timer undone locally is set again; one still in place is not.
func TestSnapRefreshDrift(t *testing.T) {
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian"}}
	a.state.SnapRefresh = "hold"
	calls := fwStubs(t, `"snap get system refresh.hold") echo forever;;`, "snap")
	if err := a.applySnapRefresh(api.Updates{SnapRefresh: "hold"}); err != nil || strings.Contains(calls(), "--hold") {
		t.Fatalf("%v %q", err, calls())
	}
	calls = fwStubs(t, `"snap get system refresh.hold") exit 1;;`, "snap")
	if err := a.applySnapRefresh(api.Updates{SnapRefresh: "hold"}); err != nil || !strings.Contains(calls(), "snap refresh --hold") || strings.Contains(calls(), "--unhold") {
		t.Fatalf("%v %q", err, calls())
	}
	for _, c := range []struct {
		want, hold, timer string
		ok                bool
	}{
		{"hold", "forever", "", true},
		{"hold", "2026-12-01T12:21:06Z", "", false},
		{"timer=02:00-05:00", "", "02:00-05:00", true},
		{"timer=02:00-05:00", "", "00:00~24:00/4", false},
	} {
		if got := snapRefreshHolds(c.want, c.hold, c.timer); got != c.ok {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestSnapRefreshRun(t *testing.T) {
	list := "Name     Version  Rev   Size   Publisher   Notes\nfirefox  161.0-1  9269  290MB  mozilla**   -\ncore24   20261120 1200  70MB   canonical** base\n"
	if got := parseSnapRefreshList(list); !slices.Equal(got, []string{"firefox", "core24"}) {
		t.Fatal(got)
	}
	if got := parseSnapRefreshList("All snaps up to date.\n"); len(got) != 0 {
		t.Fatal(got)
	}
	calls := fwStubs(t, `"snap refresh --list") printf '`+strings.ReplaceAll(list, "\n", `\n`)+`';;`, "snap")
	if _, err := snapRefresh(); err != nil || !strings.Contains(calls(), "snap refresh -- firefox core24") {
		t.Fatalf("%v %q", err, calls())
	}
}

// unattended-upgrade stops on battery, metered connections and a held
// lock: those runs are deferred and tried again soon, without a problem.
func TestUpdateDeferral(t *testing.T) {
	for out, want := range map[string]string{
		"WARNING System is on battery power, stopping\n":                                                         "on battery power",
		"WARNING System is on metered connection, stopping":                                                      "on a metered connection",
		"Lock could not be acquired (another package manager running?)\nCache lock can not be acquired, exiting": "another package manager holds the lock",
		"E: some other error": "",
	} {
		if got := uuDeferral(out); got != want {
			t.Errorf("%q: %q", out, got)
		}
	}
	now := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	r := api.UpdateRule{Source: api.SourceOSSecurity}
	if due, _ := runDue(r, api.UpdateRun{At: now.Add(-20 * time.Minute), Result: "failed", Detail: deferredPrefix + "on battery power"}, nil, now); !due {
		t.Error("deferred run not retried")
	}
	if due, _ := runDue(r, api.UpdateRun{At: now.Add(-5 * time.Minute), Result: "failed", Detail: deferredPrefix + "on battery power"}, nil, now); due {
		t.Error("deferred run retried at once")
	}
}

func TestSecurityLeftDetail(t *testing.T) {
	names := make([]string, 12)
	for i := range names {
		names[i] = "p" + string(rune('a'+i))
	}
	d := securityLeftDetail(names)
	if !strings.HasPrefix(d, "12 security updates still pending") || !strings.Contains(d, "pa pb") || !strings.HasSuffix(d, "and 2 more") {
		t.Fatal(d)
	}
}

// Ubuntu's App Center installs snaps through snapd's own polkit actions.
func TestStoreLockSnapd(t *testing.T) {
	r := storeLockRule(storeLockActions)
	for _, id := range []string{"io.snapcraft.snapd.manage", "io.snapcraft.snapd.manage-interfaces", "org.freedesktop.packagekit.package-downgrade", "org.freedesktop.packagekit.trigger-offline-update"} {
		if !strings.Contains(r, `"`+id+`"`) || !strings.Contains(storeLockPkla(storeLockActions), id) {
			t.Errorf("%s not locked", id)
		}
	}
}

func TestSnapDetection(t *testing.T) {
	for v, want := range map[string]bool{"1:1snap1-0ubuntu11": true, "2:1snap1-0ubuntu5": true, "157.0.1+build1-0ubuntu1": false, "1.0-1": false} {
		if snapVersionRe.MatchString(v) != want {
			t.Errorf("%s: %v", v, !want)
		}
	}
	root := t.TempDir()
	old := snapRoots
	snapRoots = []string{root}
	t.Cleanup(func() { snapRoots = old })
	if err := os.MkdirAll(filepath.Join(root, "firefox", "9036"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("9036", filepath.Join(root, "firefox", "current")); err != nil {
		t.Fatal(err)
	}
	if !snapInstalled("firefox") || snapInstalled("thunderbird") || snapInstalled("../firefox") {
		t.Fatal("snap detection")
	}
}
