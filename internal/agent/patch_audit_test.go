package agent

import (
	"errors"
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

// Every source runs in the first window: a run of an earlier source does
// not make the later ones that never ran look done for today.
func TestMaintenanceRunsEverySource(t *testing.T) {
	fwStubs(t, `"dpkg-query "*) printf 'ii \tfoo\t1\tamd64\t\t\n';;`, "apt-get", "dpkg-query")
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian", ID: "debian"},
		pol: api.Policy{Updates: api.Updates{Mode: "all", Window: "02:00-04:00"}}}
	a.maintenance(time.Date(2026, 11, 28, 2, 30, 0, 0, time.Local))
	for _, s := range []string{api.SourceOSAll, api.SourceThirdParty, api.SourceFlatpak} {
		if _, ok := a.state.UpdateRuns[s]; !ok {
			t.Errorf("%s never ran: %+v", s, a.state.UpdateRuns)
		}
	}
}

// Without an unrestricted third party rule OS runs install the
// distribution's updates of a fresh list only, Fedora's security run too.
func TestInstallSourceSelectsDistribution(t *testing.T) {
	calls := fwStubs(t, `"dnf -q -y check-update --refresh") printf 'glibc.x86_64 2.40-9.fc41 updates\nvim.x86_64 9.1-1.fc41 updates\ngoogle-chrome-stable.x86_64 131.0-1 google-chrome\n';;
"dnf -q updateinfo list --security") echo 'FEDORA-2026-abc Important/Sec. glibc-2.40-9.fc41.x86_64';;`, "dnf")
	h := &host{family: "fedora", ID: "fedora"}
	h.pending = pendingCache{at: time.Now(), err: errors.New("network down an hour ago")}
	if _, err := h.installSource(api.UpdateRule{Source: api.SourceOSAll}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := h.installSource(api.UpdateRule{Source: api.SourceOSSecurity}, false); err != nil {
		t.Fatal(err)
	}
	var upgrades []string
	for _, l := range strings.Split(strings.TrimSpace(calls()), "\n") {
		if strings.HasPrefix(l, "dnf upgrade") {
			upgrades = append(upgrades, l)
		}
	}
	want := []string{"dnf upgrade -y -q --refresh glibc-2.40-9.fc41 vim-9.1-1.fc41", "dnf upgrade -y -q --refresh glibc-2.40-9.fc41"}
	if !slices.Equal(upgrades, want) {
		t.Fatalf("upgrades %q", upgrades)
	}
}

func TestUpdateGapFollowsRules(t *testing.T) {
	weekly := api.Updates{Window: "02:00-04:00", Rules: []api.UpdateRule{{Source: api.SourceOSSecurity, Mode: "install", Days: []string{"sat"}}}}
	if g := updateGap(weekly); g != 8*24*time.Hour {
		t.Fatal(g)
	}
	if g := updateGap(api.Updates{Mode: "all", Window: "02:00-04:00"}); g != 48*time.Hour {
		t.Fatal(g)
	}
	if osSuccess(api.UpdateRun{Source: api.SourceOSAll, Result: "failed"}) || !osSuccess(api.UpdateRun{Source: api.SourceOSAll, Result: "no_updates"}) {
		t.Fatal("osSuccess")
	}
}

func TestDnfRebootRequired(t *testing.T) {
	fwStubs(t, `"dnf "*) echo "$OUT"; exit 1;;`, "dnf")
	t.Setenv("OUT", "No such command: needs-restarting. Please use /usr/bin/dnf --help")
	if dnfRebootRequired(run(time.Minute, "dnf", "needs-restarting", "-r")) {
		t.Fatal("missing plugin read as reboot required")
	}
	t.Setenv("OUT", "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.")
	if !dnfRebootRequired(run(time.Minute, "dnf", "needs-restarting", "-r")) {
		t.Fatal("reboot not seen")
	}
}

// A timeout asks the command to stop (SIGTERM to its group) before it is killed.
func TestRunTimeoutTerminates(t *testing.T) {
	fwStubs(t, `"slow"*) trap 'echo term; exit 3' TERM; sleep 5 & wait;;`, "slow")
	t.Setenv("PATH", os.Getenv("PATH")+":/bin:/usr/bin")
	old := killGrace
	killGrace = 2 * time.Second
	defer func() { killGrace = old }()
	start := time.Now()
	out, err := run(time.Second, "slow") // a second: the shell has set its trap before the timeout under load
	if err == nil || !strings.Contains(err.Error(), "timed out") || !strings.Contains(out, "term") || time.Since(start) > 5*time.Second {
		t.Fatalf("%q %v after %v", out, err, time.Since(start))
	}
}

func TestPkgNamesWithArch(t *testing.T) {
	n := pkgNames([]api.Package{{Name: "glibc", Arch: "i686"}, {Name: "steam-libs", Arch: "i386"}, {Name: "linux"}})
	for _, k := range []string{"glibc", "glibc.i686", "steam-libs:i386", "linux"} {
		if !n[k] {
			t.Errorf("%s not found", k)
		}
	}
	if n["glibc.x86_64"] {
		t.Fatal("other arch found")
	}
}

// SUSE: declared holds become zypper locks; a lock set by hand is not LiMDM's.
func TestApplyHoldsSUSE(t *testing.T) {
	calls := fwStubs(t, `"zypper --non-interactive locks") printf '\n# | Name           | Type    | Repository\n--+----------------+---------+-----------\n1 | kernel-default | package | (any)\n2 | devel_basis    | pattern | (any)\n';;`, "zypper", "rpm")
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "suse"}}
	if err := a.applyHolds([]string{"kernel-default", "vim"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(calls(), "zypper --non-interactive addlock -- vim\n") || !slices.Equal(a.state.Held, []string{"vim"}) {
		t.Fatalf("held %v\n%s", a.state.Held, calls())
	}
	if !zypperOK(106) || zypperOK(4) {
		t.Fatal("zypperOK")
	}
}

// IgnorePkg on several lines: every name set by hand stays.
func TestSyncINIListSeveralLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pacman.conf")
	if err := os.WriteFile(p, []byte("[options]\nIgnorePkg = linux\nIgnorePkg = nvidia-dkms\n[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	owned, err := syncINIList(p, "options", "IgnorePkg", " ", []string{"firefox"}, "")
	if b, _ := os.ReadFile(p); err != nil || iniValues(string(b), "options", "IgnorePkg") != "linux nvidia-dkms firefox" {
		t.Fatalf("hold: %v\n%s", err, b)
	}
	_, err = syncINIList(p, "options", "IgnorePkg", " ", nil, owned)
	if b, _ := os.ReadFile(p); err != nil || iniValues(string(b), "options", "IgnorePkg") != "linux nvidia-dkms" {
		t.Fatalf("release: %v\n%s", err, b)
	}
}

func TestFlatpakNoninteractiveCount(t *testing.T) {
	out := "Looking for updates…\nUpdating appstream data for remote flathub\nUpdating app/org.mozilla.firefox/x86_64/stable\nUpdating runtime/org.freedesktop.Platform/x86_64/24.08\n"
	if n := len(flatpakDoneRe.FindAllString(out, -1)); n != 2 {
		t.Fatal(n)
	}
}
