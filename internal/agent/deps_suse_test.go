package agent

import (
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// openSUSE packages no AppIndicator extension: asking zypper for it aborted
// the whole install, notify-send included.
func TestSUSESkipsUnpackagedDependency(t *testing.T) {
	gnome := func(c string) bool { return c == "gnome-shell" }
	p := missingPackages("suse", true, false, gnome)
	if slices.Contains(p, "gnome-shell-extension-appindicator") || slices.Contains(p, "") || !slices.Contains(p, "libnotify-tools") {
		t.Fatalf("%v", p)
	}
	for _, d := range dependencies {
		if strings.Contains(d.cmd, "appindicator") {
			a := &Agent{host: &host{family: "suse"}}
			if err := a.installPkg(d); err == nil || !strings.Contains(err.Error(), "no package") {
				t.Fatalf("%v", err)
			}
		}
	}
}

// One package the repositories lack does not block the others, and the
// round is not repeated hourly for it.
func TestDependenciesInstallOneByOne(t *testing.T) {
	calls := fwStubs(t, `"apt-get "*install*hdparm*) exit 100;;`, "apt-get")
	old := depsChecked
	t.Cleanup(func() { depsChecked = old })
	depsChecked = time.Time{}
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian"}}
	a.ensureDependencies()
	if d := time.Since(depsChecked); d > time.Minute {
		t.Errorf("retried in %v, want the daily round", 24*time.Hour-d)
	}
	ev := ""
	for _, e := range a.state.Events {
		ev += e + "\n"
	}
	if !strings.Contains(ev, "installing missing tools [hdparm] failed") || !strings.Contains(ev, "installed missing tools [cryptsetup-bin") {
		t.Errorf("events:\n%s\ncalls:\n%s", ev, calls())
	}
}
