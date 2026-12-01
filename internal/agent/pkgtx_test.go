package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestPkgTransaction(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{"pacman -Syu --noconfirm", true},
		{"pacman -S --noconfirm --needed -- vim", true},
		{"pacman -R --noconfirm -- vim", true},
		{"pacman -U --noconfirm -- /x.pkg.tar.zst", true},
		{"pacman -Rc --print --print-format %n -- vim", false},
		{"pacman -Si vim", false},
		{"pacman -Sy --dbpath /var/lib/limdm/pacman-db", false},
		{"pacman -T -- vim", false},
		{"pacman -Q", false},
		{"apt-get install -y -q -- vim", true},
		{"apt-get -s upgrade", false},
		{"apt-get update -q", false},
		{"dnf upgrade -y -q --refresh", true},
		{"dnf remove --assumeno --disablerepo=* -- vim", false},
		{"dnf check-update", false},
		{"zypper --non-interactive install -- vim", true},
		{"zypper --non-interactive remove --dry-run -- vim", false},
		{"apk add --no-interactive -- vim", true},
		{"apk del -r --simulate -- vim", false},
		{"unattended-upgrade -v", true},
		{"flatpak --system update -y --noninteractive", true},
		{"flatpak --user update -y", false},
		{"flatpak --system remotes", false},
		{"systemctl restart x", false},
		{"dpkg --force-confdef --force-confold --configure -a", true},
		{"dpkg --audit", false},
	} {
		f := strings.Fields(c.cmd)
		if got := pkgTransaction(f[0], f[1:]); got != c.want {
			t.Errorf("%s: %v", c.cmd, got)
		}
	}
	a := txUnitArgs("limdm-pkg-1", "/var/lib/limdm/limdm-pkg-1.log", []string{"X=1"}, "pacman", []string{"-Syu", "--noconfirm"})
	if i := slices.Index(a, "--"); i < 0 || !slices.Equal(a[i:], []string{"--", "pacman", "-Syu", "--noconfirm"}) ||
		!slices.Contains(a, "--wait") || !slices.Contains(a, "--setenv=X=1") || !slices.Contains(a, "--property=StandardOutput=file:/var/lib/limdm/limdm-pkg-1.log") {
		t.Fatal(a)
	}
}

func TestPacmanInterrupted(t *testing.T) {
	done := "[2026-12-01T07:26:50+0100] [ALPM] transaction started\n[2026-12-01T07:26:50+0100] [ALPM] transaction completed\n"
	failed := "[2026-12-01T07:26:50+0100] [ALPM] transaction started\n[2026-12-01T07:26:51+0100] [ALPM] transaction failed\n"
	cut := done + "[2026-12-01T08:00:00+0100] [ALPM] transaction started\n[2026-12-01T08:00:01+0100] [ALPM] upgraded glibc (1-1 -> 2-1)\n"
	for log, want := range map[string]bool{"": false, done: false, failed: false, cut: true} {
		if got := pacmanInterrupted(log); got != want {
			t.Errorf("%q: %v", log, got)
		}
	}
}

func TestPacmanHoldPlan(t *testing.T) {
	if got := pacmanPrintArgs([]string{"-S", "--noconfirm", "--needed", "--", "vim"}); !slices.Equal(got,
		[]string{"-S", "--noconfirm", "--needed", "--print", "--print-format", "%n", "--", "vim"}) {
		t.Fatal(got)
	}
	if got := pacmanPrintArgs([]string{"-Syu", "--noconfirm"}); !slices.Equal(got, []string{"-Syu", "--noconfirm", "--print", "--print-format", "%n"}) {
		t.Fatal(got)
	}
	plan := ":: Synchronizing package databases...\n core is up to date\nwarning: cowsay: ignoring package upgrade (1-1 => 2-1)\nglibc\ncowsay\n"
	if got := heldInPlan([]string{"cowsay", "firefox"}, plan); !slices.Equal(got, []string{"cowsay"}) {
		t.Fatal(got)
	}
	if got := heldInPlan([]string{"firefox"}, plan); got != nil {
		t.Fatal(got)
	}
}

func TestArchRebootPkgs(t *testing.T) {
	boot := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	log := "[2026-11-30T06:52:16+0100] [ALPM] upgraded systemd (261-1 -> 262-1)\n" + // before boot
		"[2026-12-01T07:52:16+0100] [ALPM] upgraded linux-firmware (20260622-1 -> 20261019-1)\n" +
		"[2026-12-01T07:52:16+0100] [ALPM] installed linux73 (7.3.4-3)\n" + // a new kernel beside the running one
		"[2026-12-01T07:52:17+0100] [ALPM] upgraded linux-headers (7.3-1 -> 7.3-2)\n" +
		"[2026-12-01T07:52:17+0100] [ALPM] upgraded intel-ucode (1 -> 2)\n" +
		"[2026-12-01T07:52:17+0100] [ALPM] upgraded firefox (1 -> 2)\n" +
		"[2026-12-01T07:52:18+0100] [ALPM] upgraded glibc (2.41-1 -> 2.42-1)\n"
	if got := archRebootPkgs(log, boot); !slices.Equal(got, []string{"linux-firmware", "intel-ucode", "glibc"}) {
		t.Fatal(got)
	}
	if got := archRebootPkgs(log, time.Time{}); got != nil {
		t.Fatal("unknown boot time must not ask for a reboot", got)
	}
}

func TestRemoteVerifies(t *testing.T) {
	conf := "[remote \"flatpark\"]\ngpg-verify=true\nurl=https://dl.flatpark.org/\n\n[remote \"oci\"]\ngpg-verify=false\nurl=oci+https://x/\n"
	if !remoteVerifies(conf, "flatpark") || remoteVerifies(conf, "oci") || remoteVerifies(conf, "missing") {
		t.Fatal("gpg-verify misread")
	}
	if keylessHint("https://dl.flatpark.org/") == "" || keylessHint("https://dl.flathub.org/repo/flathub.flatpakrepo") != "" {
		t.Fatal("hint")
	}
}

func TestUserAppAllowed(t *testing.T) {
	c := &api.Catalog{RestrictFlathub: true, Apps: []api.CatalogApp{{Sources: []api.AppSource{{Kind: "flatpak", Flatpak: "org.gimp.GIMP"}}}}}
	managed := map[string]api.CatalogRemote{
		"flathub": {Name: "flathub", State: "allowed", CatalogOnly: true},
		"fedora":  {Name: "fedora", State: "blocked"},
		"kde":     {Name: "kde", State: "allowed"},
	}
	declared := map[string]bool{"user/corp": true}
	for _, x := range []struct {
		id, origin string
		want       bool
	}{
		{"org.gimp.GIMP", "flathub", true},
		{"org.gnome.Calculator", "flathub", false}, // not a catalog app
		{"org.example.Declared", "flathub", true},  // a com.limdm.flatpak install
		{"org.kde.kate", "kde", true},              // not catalog only
		{"org.fedora.X", "fedora", false},          // blocked
		{"org.gnome.Calculator", "audittest", false},
		{"org.gnome.Calculator", "org.gnome.Calculator-origin", false}, // a .flatpakref
		{"com.corp.App", "corp", true},
	} {
		app := api.FlatpakApp{ID: x.id, Origin: x.origin}
		if got := userAppAllowed(app, c, managed, declared, []string{"org.example.Declared"}); got != x.want {
			t.Errorf("%s from %s: %v", x.id, x.origin, got)
		}
	}
	if r := storeLockRule(slices.Concat(storeLockActions, flatpakUpdateActions)); !strings.Contains(r, `"org.freedesktop.Flatpak.install-bundle",`) ||
		!strings.Contains(r, `"org.freedesktop.Flatpak.runtime-update"`+"\n    ];") {
		t.Fatal(r)
	}
}

func TestFirewalldDefaultZone(t *testing.T) {
	list := "block\n  target: %%REJECT%%\n\nmydefault (active)\n  target: default\n\npublic (default, active)\n  target: default\n"
	if got := firewalldDefaultZone(list); got != "public" {
		t.Fatal(got)
	}
	if got := firewalldDefaultZone("public (active)\n  target: default\n"); got != "" {
		t.Fatal(got)
	}
}

func TestSeedPacmanDBs(t *testing.T) {
	from, dir := t.TempDir(), filepath.Join(t.TempDir(), "pacman-db")
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := privateDir(dir); err != nil { // wrong mode: made again
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatal(fi, err)
	}
	old, newer := time.Now().Add(-2*time.Hour).Truncate(time.Second), time.Now().Add(-time.Hour).Truncate(time.Second)
	write := func(p, s string, m time.Time) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, m, m); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(from, "core.db"), "real", old)
	seedPacmanDBs(from, dir)
	if readFile(filepath.Join(dir, "core.db")) != "real" {
		t.Fatal("missing copy not seeded")
	}
	write(filepath.Join(dir, "core.db"), "private", newer) // refreshed privately since
	seedPacmanDBs(from, dir)
	if readFile(filepath.Join(dir, "core.db")) != "private" {
		t.Fatal("newer private copy replaced")
	}
	write(filepath.Join(from, "core.db"), "synced", newer.Add(time.Hour)) // the update run synced
	seedPacmanDBs(from, dir)
	if readFile(filepath.Join(dir, "core.db")) != "synced" {
		t.Fatal("newer real database not taken")
	}
}
