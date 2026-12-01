package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// fakeRemoveSim answers removal simulations with out per family; no
// package manager runs.
func fakeRemoveSim(t *testing.T, out map[string]string, err error) {
	t.Helper()
	old := removeSim
	removeSim = func(family string, pkgs []string) (string, error) { return out[family], err }
	t.Cleanup(func() { removeSim = old })
}

func TestRemoveGuard(t *testing.T) {
	sims := map[string]string{"debian": "Remv evince [43]\nRemv gnome-core [1:43]\n"}
	fakeRemoveSim(t, sims, nil)
	deb := &host{family: "debian"}
	if _, err := deb.removeGuard([]string{"hdparm"}, []string{"hdparm"}); err == nil {
		t.Fatal("an agent dependency was not protected, even confirmed")
	}
	var ar *alsoRemoves
	if _, err := deb.removeGuard([]string{"evince"}, nil); !errors.As(err, &ar) || strings.Join(ar.More, " ") != "gnome-core" {
		t.Fatalf("a removal dragging dependents along was allowed: %v", err)
	}
	if more, err := deb.removeGuard([]string{"evince", "gnome-core"}, nil); err != nil || len(more) != 0 {
		t.Fatalf("removal of exactly the requested packages refused: %v %v", more, err)
	}
	// confirmed: a superset passes, a new extra package refuses again
	if more, err := deb.removeGuard([]string{"evince"}, []string{"gnome-core", "other"}); err != nil || strings.Join(more, " ") != "gnome-core" {
		t.Fatalf("confirmed dependents refused: %v %v", more, err)
	}
	sims["debian"] += "Remv gnome-shell [43]\n"
	if _, err := deb.removeGuard([]string{"evince"}, []string{"gnome-core"}); !errors.As(err, &ar) || strings.Join(ar.More, " ") != "gnome-core gnome-shell" {
		t.Fatalf("an unconfirmed new dependent was allowed: %v", err)
	}
	sims["debian"] += "Remv limdm-agent [1]\n"
	if _, err := deb.removeGuard([]string{"evince"}, []string{"gnome-core", "gnome-shell", "limdm-agent"}); err == nil || errors.As(err, &ar) {
		t.Fatalf("a protected dependent must refuse hard, even confirmed: %v", err)
	}
	fakeRemoveSim(t, map[string]string{}, errors.New("exit 100"))
	if _, err := deb.removeGuard([]string{"evince"}, nil); err == nil {
		t.Fatal("a failed simulation did not refuse")
	}
}

// Sample outputs of each family's simulation (captured, shortened).
func TestSimRemovals(t *testing.T) {
	cases := []struct{ family, out, want string }{
		{"debian", "NOTE: This is only a simulation!\nRemv gnome-core [1:44+1]\nRemv evince [43.1-2+b1]\n", "evince gnome-core"},
		{"fedora", `Dependencies resolved.
================================================================================
 Package                  Arch       Version             Repository       Size
================================================================================
Removing:
 evince                   x86_64     46.3-1.fc40         @updates         10 M
Removing dependent packages:
 gnome-shell-extension-very-long-name-that-wraps
                          noarch     46-1.fc40           @fedora          45 k
Removing unused dependencies:
 libgxps                  x86_64     0.3.2-8.fc40        @fedora         232 k

Transaction Summary
================================================================================
Remove  3 Packages

Freed space: 11 M
Operation aborted.
`, "evince gnome-shell-extension-very-long-name-that-wraps libgxps"},
		{"fedora", `Package             Arch   Version       Repository      Size
Removing:
 evince             x86_64 46.3-1.fc41   updates      10.0 MiB
Removing dependent packages:
 evince-nautilus    x86_64 46.3-1.fc41   updates      20.0 KiB

Transaction Summary:
 Removing:           2 packages
Operation aborted by the user.
`, "evince evince-nautilus"},
		{"suse", `Loading repository data...
Reading installed packages...
Resolving package dependencies...

The following 3 packages are going to be REMOVED:
  evince evince-plugin-pdfdocument
  nautilus-evince

3 packages to remove.
After the operation, 12.0 MiB will be freed.
`, "evince evince-plugin-pdfdocument nautilus-evince"},
		{"arch", "evince\ngnome-shell\n", "evince gnome-shell"},
		{"alpine", "(1/3) Purging gnome-shell (46.0-r0)\n(2/3) Purging evince (46.3-r0)\n(3/3) Purging libgxps (0.3.2-r4)\nOK: 500 MiB in 900 packages\n", "evince gnome-shell libgxps"},
	}
	for _, c := range cases {
		if got := strings.Join(simRemovals(c.family, c.out), " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.family, got, c.want)
		}
	}
	// dnf exits 1 after --assumeno: the listed transaction counts
	fakeRemoveSim(t, map[string]string{"fedora": cases[2].out}, errors.New("exit status 1"))
	var ar *alsoRemoves
	if _, err := (&host{family: "fedora"}).removeGuard([]string{"evince"}, nil); !errors.As(err, &ar) || strings.Join(ar.More, " ") != "evince-nautilus" {
		t.Fatalf("fedora: %v", err)
	}
}

// The console's software_remove result carries the machine readable lines.
func TestRemoveSoftwareReportsDependents(t *testing.T) {
	fakeRemoveSim(t, map[string]string{"arch": "evince\ngnome-shell\n"}, nil)
	fwStubs(t, "", "pacman") // pacman -T: installed
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "arch"}}
	_, err := a.removeSoftware(`{"kind":"package","name":"evince"}`)
	if err == nil || !strings.Contains(err.Error(), "\n"+api.RemoveRequestedPrefix+"evince\n"+api.AlsoRemovesPrefix+"gnome-shell") {
		t.Fatalf("%v", err)
	}
}

func TestTruncateRuneBoundary(t *testing.T) {
	note := " " + strings.Repeat("я", 300)
	got := truncate(note, 500)
	b, _ := json.Marshal(got)
	var back string
	_ = json.Unmarshal(b, &back)
	if len(got) > 500 || len(back) > 500 || strings.ContainsRune(back, '�') {
		t.Fatalf("cut inside a character: %d bytes, %d after JSON", len(got), len(back))
	}
}

func TestArtifactBackoff(t *testing.T) {
	now := time.Now()
	if at, final := (artifactFail{}).retry("deb"); final || !at.IsZero() {
		t.Fatal("no failure: due now")
	}
	if at, final := (artifactFail{N: 2, At: now}).retry("deb"); final || !at.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("second failure waits 30 minutes: %v", at)
	}
	if at, _ := (artifactFail{N: 30, At: now}).retry("rpm"); !at.Equal(now.Add(24 * time.Hour)) {
		t.Fatalf("capped at a day: %v", at)
	}
	if _, final := (artifactFail{N: artifactScriptTries, At: now}).retry("script"); !final {
		t.Fatal("a failing script must stop")
	}
}

func TestPGPKeyIDs(t *testing.T) {
	b, err := os.ReadFile("../server/vendorkeys/netbird-fedora.asc")
	if err != nil {
		t.Fatal(err)
	}
	// gpg --show-keys: key ID DFFEAB2FD267A61F, created 1632596259
	if ids := pgpKeyIDs(string(b)); len(ids) != 1 || ids[0] != "gpg-pubkey-d267a61f-614f7123" {
		t.Fatalf("ids %v", ids)
	}
}

func TestTrustKeysRetries(t *testing.T) {
	calls := 0
	fail := true
	rpmRun = func(args ...string) (string, error) {
		calls++
		if fail {
			return "rpmdb locked", errors.New("exit 1")
		}
		return "", nil
	}
	t.Cleanup(func() { rpmRun = func(args ...string) (string, error) { return sh("rpm", args...) } })
	p := filepath.Join(t.TempDir(), "RPM-GPG-KEY-limdm-x")
	if err := os.WriteFile(p, []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &host{family: "suse"}
	if err := h.trustKeys(p); err == nil {
		t.Fatal("failed import not reported")
	}
	fail = false
	_ = h.trustKeys(p)
	_ = h.trustKeys(p)
	if calls != 2 {
		t.Fatalf("a failed import must be retried once, a successful one not repeated: %d calls", calls)
	}
}

func TestAptServedBy(t *testing.T) {
	existing := []api.Repo{
		{URL: "https://download.docker.com/linux/debian/", Suites: "bookworm", Enabled: true, File: "/etc/apt/sources.list.d/docker.list"},
		{URL: "https://repository.mullvad.net/deb/stable", Suites: "stable", Enabled: true, File: "/etc/apt/sources.list.d/limdm-app-mullvad-1234abcd.sources"},
	}
	own := func(f string) bool { return strings.HasPrefix(filepath.Base(f), "limdm-app-") }
	docker := api.Repository{URL: "https://download.docker.com/linux/debian", Suites: "bookworm"}
	if f := aptServedBy("debian", existing, docker, own); f != "/etc/apt/sources.list.d/docker.list" {
		t.Fatalf("docker: %q", f)
	}
	if f := aptServedBy("debian", existing, api.Repository{URL: "https://repository.mullvad.net/deb/stable", Suites: "stable"}, own); f != "" {
		t.Fatalf("own files do not count: %q", f)
	}
	if f := aptServedBy("debian", existing, api.Repository{URL: docker.URL, Suites: "trixie"}, own); f != "" {
		t.Fatalf("other suite: %q", f)
	}
}

func TestDownloadResumes(t *testing.T) {
	body := bytes.Repeat([]byte("limdm artifact "), 1000)
	sum := sha256.Sum256(body)
	var ranges []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ranges = append(ranges, r.Header.Get("Range"))
		http.ServeContent(w, r, "x", time.Time{}, bytes.NewReader(body))
	}))
	defer srv.Close()
	a := &Agent{cfg: Config{Server: srv.URL}, client: srv.Client()}
	dst := filepath.Join(t.TempDir(), "x.deb")
	if err := os.WriteFile(dst+".part", body[:5000], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.downloadVerified(context.Background(), "/a", dst, hex.EncodeToString(sum[:]), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, body) || len(ranges) != 1 || ranges[0] != "bytes=5000-" {
		t.Fatalf("ranges %v, %d bytes", ranges, len(got))
	}
	if exists(dst + ".part") {
		t.Fatal("part left")
	}
}

func TestArtifactRollback(t *testing.T) {
	a1 := api.Artifact{SHA256: "a", Name: "vpn", Kind: "deb"}
	b := api.Artifact{SHA256: "b", Name: "vpn", Kind: "deb"}
	done := map[string]time.Time{artifactKey(a1): {}, artifactKey(b): {}}
	one := map[string]int{"deb:vpn": 1}
	if !artifactInstalled(a1, done, map[string]string{}, one) {
		t.Fatal("no record yet: installed once is enough")
	}
	if artifactInstalled(a1, done, map[string]string{"deb:vpn": "b"}, one) {
		t.Fatal("rolled back to a: must install again")
	}
	if !artifactInstalled(a1, done, map[string]string{"deb:vpn": "b"}, map[string]int{"deb:vpn": 2}) {
		t.Fatal("two declared under one name: no flip flop")
	}
}

// Arch: an install uses the synced databases and never falls back to a
// full upgrade outside the update rules; provided names count as installed.
func TestArchInstallNoFullUpgrade(t *testing.T) {
	calls := fwStubs(t, `"pacman -S --noconfirm --needed -- gone") exit 1;;
"pacman -T -- cron") exit 0;;`, "pacman")
	h := &host{family: "arch"}
	if err := h.installLocked("cronie"); err != nil || strings.Contains(calls(), "-Syu") {
		t.Fatalf("full upgrade for a plain install: %v\n%s", err, calls())
	}
	if err := h.installLocked("gone"); err == nil || strings.Contains(calls(), "-Sy") {
		t.Fatalf("a missing target ends in a sync or full upgrade: %v\n%s", err, calls())
	}
	if !h.isInstalled("cron") {
		t.Fatal("cron is provided by cronie")
	}
}

// Arch: a held package (IgnorePkg) in the transaction refuses the install
// and the full upgrade instead of letting --noconfirm answer "Install anyway?".
func TestArchHeldPackageRefused(t *testing.T) {
	calls := fwStubs(t, `"pacman-conf IgnorePkg") echo cowsay;;
"pacman -S --noconfirm --needed --print --print-format %n -- cowsay") echo cowsay;;
"pacman -S --noconfirm --needed --print --print-format %n -- vim") echo vim;;
"pacman -Syu --noconfirm --print --print-format %n") printf 'glibc\ncowsay\n';;`, "pacman", "pacman-conf")
	h := &host{family: "arch"}
	if err := h.installLocked("cowsay"); err == nil || !strings.Contains(err.Error(), "held package cowsay") {
		t.Fatalf("held install: %v", err)
	}
	if _, err := h.upgrade(false); err == nil {
		t.Fatal("full upgrade pulling in a held package ran")
	}
	if err := h.installLocked("vim"); err != nil {
		t.Fatal(err)
	}
	c := calls()
	if strings.Contains(c, "pacman -S --noconfirm --needed -- cowsay") || strings.Contains(c, "pacman -Syu --noconfirm\n") ||
		!strings.Contains(c, "pacman -S --noconfirm --needed -- vim") {
		t.Fatal(c)
	}
}

func TestAptInstallNoRemove(t *testing.T) {
	calls := fwStubs(t, "", "apt-get")
	if _, err := aptGet(time.Minute, "install", "-y", "x"); err != nil || !strings.Contains(calls(), "apt-get install --no-remove -y x") {
		t.Fatalf("%v\n%s", err, calls())
	}
}

func TestKernelLinkStale(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "vmlinuz")
	if kernelLinkStale("6.1.0-25-amd64", link) {
		t.Fatal("no link: unknown, not stale")
	}
	if err := os.Symlink("boot/vmlinuz-6.1.0-26-amd64", link); err != nil {
		t.Fatal(err)
	}
	if !kernelLinkStale("6.1.0-25-amd64", link) || kernelLinkStale("6.1.0-26-amd64", link) {
		t.Fatal("newer kernel installed must need a reboot, the running one not")
	}
}
